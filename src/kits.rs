//! sbx sandbox kits on OpenShell.
//!
//! Supported formats:
//! - v3 (docker/sandbox-kit-spec SPEC-v3): an OCI image whose staged
//!   descriptor lives at `/usr/share/sandbox/kit/<stem>/kit.yaml`. Source
//!   directories are built with the official `docker/sandbox-kit:3` BuildKit
//!   frontend (`docker buildx build -f <descriptor> <dir>`).
//! - v1/v2: a directory (or ZIP) with `spec.yaml` and an optional `files/`.
//!
//! A composition is one workload (a workload kit, or a built-in agent on the
//! osbx image) plus mixins. osbx assembles it into an ordinary image (mixin
//! overlays, static files, root install hooks) and applies the rest of the
//! declared capabilities through its own machinery: sandbox-scoped network
//! rules, stored secrets, lifecycle hooks and files run in the sandbox,
//! published ports, SSH reverse tunnels for host ports, bind mounts.

use crate::state;
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const STAGE_DIR: &str = "/usr/share/sandbox/kit";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Workload,
    Mixin,
}

/// One requested capability, after group flattening.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Cap {
    pub r#type: String,
    pub optional: bool,
    pub config: Value,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Kit {
    /// Kit name (v3: descriptor stem; v1/v2: `name`).
    pub name: String,
    pub reference: String,
    pub schema: u8,
    pub kind: Kind,
    /// v3: the kit image (workload rootfs or mixin overlay). v1/v2: the
    /// sandbox image of a workload.
    pub image: Option<String>,
    /// v1/v2 `extends:` a built-in agent.
    pub extends: Option<String>,
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    pub interactive: Option<Vec<String>>,
    /// Image-config env of a v3 mixin (merged at assembly).
    pub image_env: Vec<(String, String)>,
    /// Image user of a v3 workload.
    pub user: Option<String>,
    pub workdir: Option<String>,
    pub display_name: String,
    pub description: String,
    /// Raw descriptor (JSON form) for `kit inspect`.
    pub descriptor: Value,
    pub args: BTreeMap<String, Value>,
    pub caps: Vec<Cap>,
    /// v1/v2 `files/` directory.
    pub files_dir: Option<PathBuf>,
    /// v2 `requires.agent`.
    pub requires_agent: Option<String>,
}

// ------------------------------------------------------------- references

/// Is `s` a kit reference rather than an agent or sandbox name? Bare names
/// keep their agent/sandbox meaning (sbx).
/// A reference that still resolves from another directory: local kit paths
/// become absolute (sandbox records outlive the shell's working directory).
pub fn stable_reference(r: &str) -> String {
    let p = std::path::Path::new(r);
    if !r.starts_with("git+") && p.exists() {
        if let Ok(abs) = std::fs::canonicalize(p) {
            return abs.to_string_lossy().into_owned();
        }
    }
    r.to_string()
}

pub fn is_reference(s: &str) -> bool {
    s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with('/')
        || s.starts_with("~/")
        || s.starts_with("git+")
        || s.ends_with(".zip")
        || s.contains('/')
        || s.contains(':')
}

fn scratch(tag: &str) -> Result<PathBuf> {
    let d = std::env::temp_dir().join(format!("osbx-kit-{tag}-{}-{}", std::process::id(), crate::netpolicy::now()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

fn run(cmd: &mut Command, what: &str, verbose: bool) -> Result<String> {
    if verbose {
        eprintln!("+ {what}");
    }
    let o = cmd.stdin(Stdio::null()).output().with_context(|| format!("running {what}"))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        let tail: Vec<&str> = err.lines().rev().take(15).collect();
        bail!("{what} failed:\n{}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// `git+https://host/repo.git#ref=v1&dir=sub` → checked-out directory.
pub fn fetch_git(r: &str, verbose: bool) -> Result<PathBuf> {
    let url = r.strip_prefix("git+").unwrap();
    let (url, frag) = url.split_once('#').unwrap_or((url, ""));
    let mut gref = None;
    let mut dir = None;
    for kv in frag.split('&').filter(|x| !x.is_empty()) {
        match kv.split_once('=') {
            Some(("ref", v)) => gref = Some(v.to_string()),
            Some(("dir", v)) => dir = Some(v.to_string()),
            _ => bail!("unsupported git kit parameter {kv:?} (use ref= and dir=)"),
        }
    }
    let d = scratch("git")?;
    run(Command::new("git").args(["clone", "--quiet", url]).arg(&d), &format!("git clone {url}"), verbose)?;
    if let Some(g) = &gref {
        run(Command::new("git").arg("-C").arg(&d).args(["checkout", "--quiet", g]), &format!("git checkout {g}"), verbose)?;
    }
    let out = match dir {
        Some(sub) => {
            if sub.split('/').any(|c| c == "..") {
                bail!("dir= must stay inside the repository");
            }
            d.join(sub)
        }
        None => d,
    };
    if !out.is_dir() {
        bail!("{r}: no such directory in the repository");
    }
    Ok(out)
}

fn extract_zip(path: &Path) -> Result<PathBuf> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut z = zip::ZipArchive::new(f).with_context(|| format!("reading {}", path.display()))?;
    let d = scratch("zip")?;
    z.extract(&d).with_context(|| format!("extracting {}", path.display()))?;
    // A single top-level directory is the kit.
    let entries: Vec<_> = std::fs::read_dir(&d)?.filter_map(|e| e.ok()).collect();
    if entries.len() == 1 && entries[0].path().is_dir() && !d.join("spec.yaml").exists() {
        return Ok(entries[0].path());
    }
    Ok(d)
}

/// Kit source policy (settings `kit.allowLocalKits`, `kit.allowedSources`).
fn check_source(r: &str, local: bool) -> Result<()> {
    if local {
        if !crate::settings::get_bool("kit.allowLocalKits") {
            bail!("local kits are disabled (kit.allowLocalKits=false)");
        }
        return Ok(());
    }
    let allowed: Vec<String> = match crate::settings::find("kit.allowedSources").map(crate::settings::eval) {
        Ok((Value::Array(a), _)) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
        _ => vec![],
    };
    let norm = normalize_oci(r);
    let src = r.strip_prefix("git+https://").or_else(|| r.strip_prefix("git+ssh://")).map(|x| x.trim_start_matches("git@").replace(':', "/"));
    let target = src.unwrap_or(norm);
    if !allowed.iter().any(|a| target.starts_with(a.as_str())) {
        bail!(
            "kit source {r} is not allowed by kit.allowedSources ({}); add it with `osbx settings set kit.allowedSources '[...]'`",
            allowed.join(", ")
        );
    }
    Ok(())
}

/// Docker Hub shorthand: `org/kit:tag` → `docker.io/org/kit:tag`.
pub fn normalize_oci(r: &str) -> String {
    let first = r.split('/').next().unwrap_or("");
    if r.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost") {
        r.to_string()
    } else if r.contains('/') {
        format!("docker.io/{r}")
    } else {
        format!("docker.io/library/{r}")
    }
}

// ----------------------------------------------------------------- loading

pub struct LoadOpts<'a> {
    /// `--kit-arg` values: (Some(kit) | None, name) -> value.
    pub args: &'a [(Option<String>, String, String)],
    pub pull: Option<crate::cli::PullPolicy>,
    pub verbose: bool,
    pub offline: bool,
}

/// Resolve a kit reference to a loaded kit (building or pulling as needed).
pub fn load(reference: &str, o: &LoadOpts) -> Result<Kit> {
    let expanded = match reference.strip_prefix("~/") {
        Some(rest) => state::home().join(rest).to_string_lossy().into_owned(),
        None => reference.to_string(),
    };
    let local = Path::new(&expanded);
    if reference.starts_with("git+") {
        check_source(reference, false)?;
        let dir = fetch_git(reference, o.verbose)?;
        return load_dir(&dir, reference, o);
    }
    if local.exists() || reference.starts_with("./") || reference.starts_with("../") || reference.starts_with('/') {
        check_source(reference, true)?;
        let p = std::fs::canonicalize(local).with_context(|| format!("kit {reference}"))?;
        let name = p.to_string_lossy().to_string();
        let dir = if p.is_file() && (name.ends_with(".tar.gz") || name.ends_with(".tgz")) {
            let d = scratch("tgz")?;
            crate::oci::untar_gz(&std::fs::read(&p)?, &d)?;
            d
        } else if p.is_file() {
            extract_zip(&p)?
        } else {
            p
        };
        return load_dir(&dir, reference, o);
    }
    if o.offline {
        bail!("--offline accepts only local directory or ZIP references");
    }
    check_source(reference, false)?;
    let image = normalize_oci(reference);
    // v1/v2 kits are OCI artifacts (not images): fetch them directly.
    match crate::oci::pull_kit(&image) {
        Ok(Some((1, zip, _))) => {
            let dir = extract_zip(&zip)?;
            return load_dir(&dir, reference, o);
        }
        Ok(Some((_, dir, _))) => return load_dir(&dir, reference, o),
        Ok(None) => {}
        Err(e) => {
            if o.verbose {
                eprintln!("osbx: registry lookup of {image} failed ({e:#}); trying docker pull");
            }
        }
    }
    pull_image(&image, o.pull, o.verbose)?;
    load_image(&image, reference, None, o)
}

fn image_present(image: &str) -> bool {
    Command::new("docker").args(["image", "inspect", image]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

fn pull_image(image: &str, pull: Option<crate::cli::PullPolicy>, verbose: bool) -> Result<()> {
    use crate::cli::PullPolicy::*;
    let need = match pull {
        Some(Always) => true,
        Some(Never) => {
            if !image_present(image) {
                bail!("kit {image} is not present locally and --pull never was given");
            }
            false
        }
        Some(Missing) | None => !image_present(image),
    };
    if need {
        run(Command::new("docker").args(["pull", "--quiet", image]), &format!("docker pull {image}"), verbose)
            .with_context(|| format!("pulling kit {image}"))?;
    }
    Ok(())
}

/// The v3 descriptor file of a source directory.
fn find_descriptor(dir: &Path) -> Option<PathBuf> {
    let base = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let is_kit = |p: &Path| {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|t| t.lines().find(|l| !l.trim().is_empty()).map(|l| l.trim().starts_with("# syntax=docker/sandbox-kit:3")))
            .unwrap_or(false)
    };
    for cand in [format!("{base}.yaml"), format!("{base}.yml")] {
        let p = dir.join(cand);
        if p.is_file() && is_kit(&p) {
            return Some(p);
        }
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect();
    files.sort();
    files.into_iter().find(|p| {
        let n = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        (n.ends_with(".yaml") || n.ends_with(".yml") || n.ends_with(".dockerfile") || n == "dockerfile") && is_kit(p)
    })
}

fn load_dir(dir: &Path, reference: &str, o: &LoadOpts) -> Result<Kit> {
    if dir.join("spec.yaml").is_file() {
        return load_spec_yaml(dir, reference, o);
    }
    let desc = find_descriptor(dir).with_context(|| {
        format!("{}: no kit descriptor (a v3 `<name>.yaml` starting with `# syntax=docker/sandbox-kit:3`, or a v1/v2 spec.yaml)", dir.display())
    })?;
    if o.offline {
        // Validate the descriptor without building.
        let text = std::fs::read_to_string(&desc)?;
        let v: serde_yaml::Value = serde_yaml::from_str(&text).with_context(|| format!("parsing {}", desc.display()))?;
        let mut kit = from_descriptor(serde_json::to_value(v)?, stem_of(&desc), reference)?;
        kit.image = None;
        return Ok(kit);
    }
    let stem = stem_of(&desc);
    let image = build(dir, &desc, &stem, o)?;
    load_image(&image, reference, Some(&stem), o)
}

fn stem_of(desc: &Path) -> String {
    desc.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "kit".into())
}

/// Build a v3 kit source with the sandbox-kit frontend.
fn build(dir: &Path, desc: &Path, stem: &str, o: &LoadOpts) -> Result<String> {
    // Build-phase args: `buildArg:` declarations get --build-arg.
    let text = std::fs::read_to_string(desc)?;
    let v: serde_yaml::Value = serde_yaml::from_str(&text).unwrap_or(serde_yaml::Value::Null);
    let decls: BTreeMap<String, Value> = serde_json::to_value(&v["args"]).ok().and_then(|a| serde_json::from_value(a).ok()).unwrap_or_default();
    let mut build_args = vec![];
    for (k, d) in &decls {
        if let Some(b) = d.get("buildArg").and_then(Value::as_str) {
            if let Some(val) = arg_value(o.args, stem, k) {
                build_args.push(format!("{b}={val}"));
            }
        }
    }
    let hash = {
        let mut h = 0xcbf29ce484222325u64;
        for b in dir.to_string_lossy().bytes().chain(build_args.join("\0").bytes()) {
            h = (h ^ b as u64).wrapping_mul(0x100000001b3);
        }
        format!("{h:016x}")
    };
    let tag = format!("osbx-kit/{}:{}", sanitize(stem), &hash[..12]);
    let mut c = Command::new("docker");
    c.args(["buildx", "build", "--load", "-t", &tag, "-f"]).arg(desc);
    for b in &build_args {
        c.args(["--build-arg", b]);
    }
    c.arg(dir);
    eprintln!("osbx: building kit {stem} from {}", dir.display());
    run(&mut c, &format!("docker buildx build -f {} {}", desc.display(), dir.display()), o.verbose)?;
    Ok(tag)
}

fn sanitize(s: &str) -> String {
    let v: String = s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    v.trim_matches('-').to_string()
}

fn arg_value<'a>(args: &'a [(Option<String>, String, String)], kit: &str, name: &str) -> Option<&'a str> {
    args.iter()
        .rev()
        .find(|(k, n, _)| n == name && k.as_deref() == Some(kit))
        .or_else(|| args.iter().rev().find(|(k, n, _)| n == name && k.is_none()))
        .map(|(_, _, v)| v.as_str())
}

/// Read the staged descriptor(s) and image config of a v3 kit image.
fn load_image(image: &str, reference: &str, stem: Option<&str>, _o: &LoadOpts) -> Result<Kit> {
    let cid = run(Command::new("docker").args(["create", image, "true"]), &format!("docker create {image}"), false)?.trim().to_string();
    let dir = scratch("stage")?;
    let copied = Command::new("docker").args(["cp", &format!("{cid}:{STAGE_DIR}")]).arg(&dir).output();
    let _ = Command::new("docker").args(["rm", "-f", &cid]).output();
    match copied {
        Ok(o) if o.status.success() => {}
        _ => bail!("{reference} is not a sandbox kit (no {STAGE_DIR} in the image); use it with -t/--template instead"),
    }
    let kitdir = dir.join("kit");
    let mut stems: Vec<(std::time::SystemTime, String)> = std::fs::read_dir(&kitdir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("kit.yaml").is_file())
        .map(|e| (e.path().join("kit.yaml").metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH), e.file_name().to_string_lossy().into_owned()))
        .collect();
    stems.sort();
    let own = match stem {
        Some(s) if kitdir.join(s).is_dir() => s.to_string(),
        _ => annotation_stem(image).or_else(|| stems.last().map(|x| x.1.clone())).context("no staged kit descriptor")?,
    };
    let text = std::fs::read_to_string(kitdir.join(&own).join("kit.yaml"))?;
    let _ = std::fs::remove_dir_all(&dir);
    let v: serde_yaml::Value = serde_yaml::from_str(&text).context("parsing the kit descriptor")?;
    let mut kit = from_descriptor(serde_json::to_value(v)?, own, reference)?;
    kit.image = Some(image.to_string());
    // Image config: launch contract and env.
    let cfg: Value = serde_json::from_str(&run(Command::new("docker").args(["image", "inspect", "--format", "{{json .Config}}", image]), "docker image inspect", false)?).unwrap_or(Value::Null);
    let list = |k: &str| cfg[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>());
    kit.entrypoint = list("Entrypoint");
    kit.cmd = list("Cmd");
    kit.user = cfg["User"].as_str().filter(|s| !s.is_empty()).map(String::from);
    kit.workdir = cfg["WorkingDir"].as_str().filter(|s| !s.is_empty()).map(String::from);
    if kit.kind == Kind::Mixin {
        kit.image_env = cfg["Env"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e.as_str()?.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())))
            .collect();
    }
    if let Some(lc) = kit.caps.iter().find(|c| c.r#type == "com.docker.sandbox/lifecycle@1") {
        kit.interactive = lc.config.get("interactive").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect());
    }
    Ok(kit)
}

/// The descriptor stem from the manifest annotation (registry images only).
fn annotation_stem(image: &str) -> Option<String> {
    let raw = Command::new("docker").args(["buildx", "imagetools", "inspect", "--raw", image]).output().ok()?;
    let v: Value = serde_json::from_slice(&raw.stdout).ok()?;
    let manifest = if v.get("manifests").is_some() {
        let d = v["manifests"].as_array()?.iter().find(|m| m["annotations"]["vnd.docker.reference.type"].is_null())?["digest"].as_str()?.to_string();
        let repo = image.rsplit_once(':').map(|(r, _)| r).unwrap_or(image);
        let raw = Command::new("docker").args(["buildx", "imagetools", "inspect", "--raw", &format!("{repo}@{d}")]).output().ok()?;
        serde_json::from_slice::<Value>(&raw.stdout).ok()?
    } else {
        v
    };
    let desc = manifest["annotations"]["vnd.docker.sandbox.kit.descriptor"].as_str()?;
    let d: Value = serde_json::from_str(desc).ok()?;
    d.get("stem").and_then(Value::as_str).map(String::from)
}

/// Normalize a v3 descriptor.
fn from_descriptor(d: Value, name: String, reference: &str) -> Result<Kit> {
    if d["schemaVersion"].as_str() != Some("3") {
        bail!("{reference}: unsupported kit schemaVersion {}", d["schemaVersion"]);
    }
    let kind = match d["kind"].as_str() {
        Some("workload") => Kind::Workload,
        Some("mixin") => Kind::Mixin,
        other => bail!("{reference}: unknown kit kind {other:?}"),
    };
    let mut caps = vec![];
    for item in d["capabilities"].as_array().into_iter().flatten() {
        if let Some(g) = item.get("group") {
            let optional = g["optional"].as_bool().unwrap_or(false);
            for m in g["capabilities"].as_array().into_iter().flatten() {
                caps.push(Cap { r#type: m["type"].as_str().unwrap_or("").into(), optional, config: m["config"].clone() });
            }
        } else {
            caps.push(Cap {
                r#type: item["type"].as_str().unwrap_or("").into(),
                optional: item["optional"].as_bool().unwrap_or(false),
                config: item["config"].clone(),
            });
        }
    }
    Ok(Kit {
        name,
        reference: reference.into(),
        schema: 3,
        kind,
        image: None,
        extends: None,
        entrypoint: None,
        cmd: None,
        interactive: None,
        image_env: vec![],
        user: None,
        workdir: None,
        display_name: d["displayName"].as_str().unwrap_or("").into(),
        description: d["description"].as_str().unwrap_or("").into(),
        args: d["args"].as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default(),
        caps,
        files_dir: None,
        requires_agent: None,
        descriptor: d,
    })
}

/// Load a v1/v2 `spec.yaml` kit and translate it into v3 capabilities.
fn load_spec_yaml(dir: &Path, reference: &str, o: &LoadOpts) -> Result<Kit> {
    let raw = std::fs::read_to_string(dir.join("spec.yaml"))?;
    // Arguments substitute before decoding (v2).
    let pre: serde_yaml::Value = serde_yaml::from_str(&raw).context("parsing spec.yaml")?;
    let name = pre["name"].as_str().unwrap_or("kit").to_string();
    let decls: BTreeMap<String, Value> = serde_json::to_value(&pre["args"]).ok().and_then(|a| serde_json::from_value(a).ok()).unwrap_or_default();
    let values = resolve_args(&name, &decls, o.args)?;
    let text = substitute_text(&raw, &values)?;
    let v: Value = serde_json::to_value(serde_yaml::from_str::<serde_yaml::Value>(&text)?)?;
    let schema: u8 = v["schemaVersion"].as_str().unwrap_or("1").parse().unwrap_or(1);
    let kind = match v["kind"].as_str() {
        Some("mixin") => Kind::Mixin,
        Some("sandbox") | Some("agent") => Kind::Workload,
        other => bail!("{reference}: unknown kit kind {other:?}"),
    };
    let sb = if v.get("sandbox").is_some() { &v["sandbox"] } else { &v["agent"] };
    let strs = |x: &Value| x.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect::<Vec<_>>());
    let (entrypoint, cmd, interactive) = if schema >= 2 {
        let ep = strs(&sb["entrypoint"]);
        let (def, inter) = match &sb["command"] {
            Value::Array(_) => (strs(&sb["command"]), None),
            Value::Object(m) => (m.get("default").and_then(strs), m.get("interactive").and_then(strs)),
            _ => (None, None),
        };
        (ep, def, inter)
    } else {
        let e = &sb["entrypoint"];
        (e["run"].as_str().map(|r| vec![r.to_string()]).or_else(|| strs(&e["run"])), strs(&e["args"]), strs(&e["ttyArgs"]))
    };
    let mut caps: Vec<Cap> = vec![];
    let cap = |t: &str, config: Value| Cap { r#type: format!("com.docker.sandbox/{t}"), optional: false, config };
    // Network.
    let (allow, deny) = if schema >= 2 {
        (v["permissions"]["network"]["allow"].clone(), v["permissions"]["network"]["deny"].clone())
    } else {
        (v["network"]["allowedDomains"].clone(), v["network"]["deniedDomains"].clone())
    };
    if !allow.is_null() || !deny.is_null() {
        caps.push(cap("network-policy@1", json!({"runtime": {"allow": allow.as_array().cloned().unwrap_or_default(), "deny": deny.as_array().cloned().unwrap_or_default()}})));
    }
    // Credentials.
    for c in v["credentials"].as_array().into_iter().flatten() {
        let mut config = json!({"service": c["service"], "phase": "runtime"});
        if !c["apiKey"].is_null() {
            config["apiKey"] = c["apiKey"].clone();
        }
        if !c["oauth"].is_null() {
            config["oauth"] = c["oauth"].clone();
        }
        caps.push(Cap { r#type: "com.docker.sandbox/credential@1".into(), optional: !c["required"].as_bool().unwrap_or(false), config });
    }
    // Ports.
    for p in v["ports"].as_array().or(v["network"]["publishedPorts"].as_array()).into_iter().flatten() {
        let port = p["container"].as_u64().or_else(|| p.as_u64()).unwrap_or(0);
        if port > 0 {
            caps.push(cap("port@1", json!({"container": port, "transport": p["protocol"].as_str().filter(|x| x.starts_with("udp")).map(|_| "udp").unwrap_or("tcp"), "name": p["name"]})));
        }
    }
    // Resources.
    let r = &sb["resources"];
    if r.is_object() {
        caps.push(cap("resources@1", json!({"cpu": r["cpu"], "memory": r["memory"]})));
        if let Some(g) = r["gpu"].as_str().map(String::from).or_else(|| r["gpu"].as_u64().map(|n| n.to_string())) {
            caps.push(cap("gpu@1", json!({"driver": "nvidia.com/gpu", "devices": g})));
        }
    }
    // Setup (v2) / commands (v1).
    let setup = if schema >= 2 { &v["setup"] } else { &v["commands"] };
    let mut lc = Map::new();
    let hooks = |list: &Value, default_user: &str, argv: bool| -> Vec<Value> {
        list.as_array()
            .into_iter()
            .flatten()
            .map(|h| {
                let _ = argv;
                let cmd = h["command"].clone();
                json!({"command": cmd, "user": h["user"].as_str().unwrap_or(default_user), "background": h["background"].as_bool().unwrap_or(false), "description": h["description"]})
            })
            .collect()
    };
    let install = hooks(&setup["install"], "0", false);
    if !install.is_empty() {
        lc.insert("install".into(), Value::Array(install));
    }
    let startup = hooks(&setup["startup"], "1000", true);
    if !startup.is_empty() {
        lc.insert("startup".into(), Value::Array(startup));
    }
    let files_src = if schema >= 2 { &setup["files"] } else { &setup["initFiles"] };
    let files: Vec<Value> = files_src
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| json!({"path": f["path"], "content": f["content"], "mode": f["mode"].as_str().unwrap_or("0644"), "overwrite": !f["onlyIfMissing"].as_bool().unwrap_or(false), "v2workdir": true}))
        .collect();
    if !files.is_empty() {
        lc.insert("files".into(), Value::Array(files));
    }
    if !lc.is_empty() {
        caps.push(cap("lifecycle@1", Value::Object(lc)));
    }
    // Agent instructions.
    let ai = if schema >= 2 { v["agentInstructions"].clone() } else { json!({"content": v["memory"].as_str().or(v["agentContext"].as_str()), "filename": sb["aiFilename"]}) };
    if let Some(content) = ai["content"].as_str().filter(|c| !c.is_empty()) {
        caps.push(cap("agent-context@2", json!({"content": content, "filename": if kind == Kind::Workload { ai["filename"].clone() } else { Value::Null }})));
    }
    // Volumes.
    for vol in v["volumes"].as_array().into_iter().flatten() {
        if let Some(p) = vol["path"].as_str() {
            caps.push(cap("volume@1", json!({"path": p, "type": vol["type"], "size": vol["size"], "mode": vol["mode"]})));
        }
    }
    if v["security"]["privileged"].as_bool() == Some(true) {
        caps.push(cap("privileged@1", Value::Null));
    }
    // Environment.
    let env: Vec<(String, String)> = v["environment"]["variables"]
        .as_object()
        .or(v["environment"].as_object().filter(|m| !m.contains_key("variables")))
        .into_iter()
        .flatten()
        .filter(|(k, _)| k.as_str() != "proxyManaged")
        .map(|(k, x)| (k.clone(), x.as_str().map(String::from).unwrap_or_else(|| x.to_string())))
        .collect();
    let mut kit = Kit {
        name: name.clone(),
        reference: reference.into(),
        schema,
        kind,
        image: sb["image"].as_str().map(String::from),
        extends: v["extends"].as_str().map(String::from),
        entrypoint,
        cmd,
        interactive,
        image_env: vec![],
        user: None,
        workdir: None,
        display_name: v["displayName"].as_str().unwrap_or("").into(),
        description: v["description"].as_str().unwrap_or("").into(),
        descriptor: v.clone(),
        args: BTreeMap::new(),
        caps,
        files_dir: dir.join("files").is_dir().then(|| dir.join("files")),
        requires_agent: v["requires"]["agent"].as_str().map(String::from),
    };
    // v1/v2 env lives with the kit; carry it as create-phase args.
    for (k, x) in env {
        kit.args.insert(format!("__env_{k}"), json!({"default": x, "env": k}));
    }
    if kit.kind == Kind::Workload && kit.image.is_none() && kit.extends.is_none() {
        bail!("{reference}: a sandbox kit needs sandbox.image or extends:");
    }
    Ok(kit)
}

// ------------------------------------------------------------------- args

/// Validate and resolve a kit's create-phase args.
pub fn resolve_args(kit: &str, decls: &BTreeMap<String, Value>, given: &[(Option<String>, String, String)]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (k, d) in decls {
        let def = d.get("default").and_then(|v| v.as_str().map(String::from).or_else(|| (!v.is_null()).then(|| v.to_string())));
        let required = d.get("required").and_then(Value::as_bool).unwrap_or(false);
        let v = match (arg_value(given, kit, k), def) {
            (Some(v), _) => v.to_string(),
            (None, Some(d)) => d,
            (None, None) if required => bail!("kit {kit}: argument {k} is required (--kit-arg {k}=VALUE)"),
            (None, None) => String::new(),
        };
        if let Some(e) = d.get("enum").and_then(Value::as_array) {
            if !e.iter().any(|x| x.as_str() == Some(&v)) {
                bail!("kit {kit}: argument {k}={v:?} is not one of {}", e.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "));
            }
        }
        if let Some(p) = d.get("pattern").and_then(Value::as_str) {
            let re = regex::Regex::new(&format!("^(?:{p})$")).with_context(|| format!("kit {kit}: invalid pattern for {k}"))?;
            if !re.is_match(&v) {
                bail!("kit {kit}: argument {k}={v:?} does not match {p}");
            }
        }
        out.insert(k.clone(), v);
    }
    Ok(out)
}

/// Unscoped `--kit-arg` names must be declared by some kit; scoped ones by
/// that kit.
pub fn check_unknown_args(kits: &[Kit], given: &[(Option<String>, String, String)]) -> Result<()> {
    for (scope, name, _) in given {
        let ok = kits.iter().any(|k| scope.as_ref().is_none_or(|s| s == &k.name) && k.args.contains_key(name));
        if !ok {
            bail!("--kit-arg {}{name}: no selected kit declares it", scope.as_ref().map(|s| format!("{s}.")).unwrap_or_default());
        }
    }
    Ok(())
}

fn expand_str(s: &str, args: &BTreeMap<String, String>, env: &BTreeMap<String, String>) -> Result<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("${{") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 3..];
        let j = after.find("}}").context("unterminated ${{ ... }}")?;
        let expr = after[..j].trim();
        let val = if let Some(n) = expr.strip_prefix("kit.args.") {
            args.get(n).cloned().with_context(|| format!("undeclared kit argument {n}"))?
        } else if let Some(n) = expr.strip_prefix("kit.env.") {
            env.get(n).cloned().unwrap_or_default()
        } else {
            bail!("unknown expression ${{{{ {expr} }}}}");
        };
        out.push_str(&val);
        rest = &after[j + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn substitute_text(text: &str, args: &BTreeMap<String, String>) -> Result<String> {
    expand_str(text, args, &BTreeMap::new())
}

fn expand_value(v: &Value, args: &BTreeMap<String, String>, env: &BTreeMap<String, String>) -> Result<Value> {
    Ok(match v {
        Value::String(s) => {
            let e = expand_str(s, args, env)?;
            // A whole-value reference adopts its type when it round-trips.
            if s.trim().starts_with("${{") && s.trim().ends_with("}}") && s.matches("${{").count() == 1 {
                if let Ok(n) = e.parse::<i64>() {
                    if n.to_string() == e {
                        return Ok(json!(n));
                    }
                }
                if e == "true" || e == "false" {
                    return Ok(json!(e == "true"));
                }
            }
            Value::String(e)
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| expand_value(x, args, env)).collect::<Result<_>>()?),
        Value::Object(m) => {
            let mut o = Map::new();
            for (k, x) in m {
                let k2 = expand_str(k, args, env)?;
                if o.contains_key(&k2) {
                    bail!("two keys expand to {k2:?}");
                }
                o.insert(k2, expand_value(x, args, env)?);
            }
            Value::Object(o)
        }
        other => other.clone(),
    })
}

// -------------------------------------------------------------------- plan

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Hook {
    pub kit: String,
    /// argv; a string command becomes `sh -c <string>`.
    pub argv: Vec<String>,
    pub user: Option<String>,
    pub env: Vec<String>,
    #[serde(default)]
    pub background: bool,
}

impl Hook {
    pub fn is_root(&self) -> bool {
        matches!(self.user.as_deref(), None | Some("0") | Some("root"))
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct KitFile {
    pub kit: String,
    pub path: String,
    pub content: String,
    pub mode: Option<String>,
    pub overwrite: bool,
    /// v1/v2: `${WORKDIR}` in content is the workspace path.
    #[serde(default)]
    pub workdir_subst: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct NetEntry {
    pub hosts: Vec<String>,
    pub methods: Option<Vec<String>>,
    pub paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Credential {
    pub kit: String,
    pub service: String,
    pub env_name: Option<String>,
    pub inject: Vec<(String, String, String)>,
    pub optional: bool,
    pub oauth_only: bool,
}

/// One agent-context@1/@2 declaration.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ContextEntry {
    pub kit: String,
    pub description: String,
    pub workload: bool,
    pub version: u8,
    /// Profile file the agent reads (with `directory`: an explicit profile).
    pub filename: Option<String>,
    pub directory: Option<String>,
    /// Inline body.
    pub content: Option<String>,
    /// Staged body (an in-image path).
    pub content_file: Option<String>,
    /// Loaded into every profile (workloads, `delivery: inline`) rather than
    /// indexed for reading on demand.
    pub inline: bool,
}

/// What a composition asks osbx to do.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Plan {
    pub runtime_allow: Vec<NetEntry>,
    pub runtime_deny: Vec<NetEntry>,
    pub install_allow: Vec<NetEntry>,
    pub credentials: Vec<Credential>,
    /// Install hooks run while assembling the image (root).
    pub build_hooks: Vec<Hook>,
    /// Install hooks run in the sandbox at create (agent user).
    pub install_hooks: Vec<Hook>,
    pub startup: Vec<Hook>,
    pub files: Vec<KitFile>,
    pub context: Vec<ContextEntry>,
    pub ports: Vec<u16>,
    /// (host port, sandbox port)
    pub host_ports: Vec<(u16, u16)>,
    /// (kit, in-sandbox path) shared per kit.
    pub host_mounts: Vec<(String, String)>,
    /// private per sandbox.
    pub volumes: Vec<String>,
    pub cpus: Option<String>,
    pub memory: Option<String>,
    pub gpus: Option<String>,
    pub long_running: bool,
    pub git_identity: bool,
    /// open-url@1: Some(optional).
    pub open_url: Option<bool>,
    /// clipboard@1: (read, write, optional).
    pub clipboard: Option<(Vec<String>, Vec<String>, bool)>,
    /// display@1: Some(optional).
    pub display: Option<bool>,
    /// ssh-agent@1: (config, optional).
    pub ssh_agent: Option<(crate::bridge::SshCfg, bool)>,
    pub env: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

const SUPPORTED: &[&str] = &[
    "network-policy@1", "network-policy@2", "credential@1", "lifecycle@1", "agent-context@1", "agent-context@2",
    "host-mount@1", "volume@1", "port@1", "host-port@1", "resources@1", "gpu@1", "git-identity@1", "sbx@1",
    "long-running@1", "auto-restart@1", "agent-skills@1", "agent-skill@1", "open-url@1", "clipboard@1",
    "ssh-agent@1", "display@1",
];

fn hook_of(kit: &str, h: &Value, default_user: Option<&str>) -> Result<Hook> {
    let argv = match &h["command"] {
        Value::String(s) => vec!["sh".into(), "-c".into(), s.clone()],
        Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).context("command entries must be strings")).collect::<Result<_>>()?,
        _ => bail!("kit {kit}: a lifecycle hook needs a command"),
    };
    Ok(Hook {
        kit: kit.into(),
        argv,
        user: h["user"].as_str().map(String::from).or_else(|| h["user"].as_u64().map(|u| u.to_string())).or(default_user.map(String::from)),
        env: h["env"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect(),
        background: h["background"].as_bool().unwrap_or(false),
    })
}

fn net_entries(list: &Value) -> Vec<NetEntry> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| match e {
            Value::String(h) => Some(NetEntry { hosts: vec![h.clone()], methods: None, paths: None }),
            Value::Object(m) => Some(NetEntry {
                hosts: m.get("hosts")?.as_array()?.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                methods: m.get("methods").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()),
                paths: m.get("paths").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()),
            }),
            _ => None,
        })
        .collect()
}

/// Expand args and turn every kit's capabilities into one plan. Kits come
/// in dependency order: the workload first, then mixins in `--kit` order.
pub fn plan(kits: &[Kit], given: &[(Option<String>, String, String)], primary_agent: &str, home: &str) -> Result<Plan> {
    let mut p = Plan::default();
    let mut file_paths: Vec<String> = vec![];
    for k in kits {
        if let Some(req) = &k.requires_agent {
            if req != primary_agent {
                bail!("kit {} requires agent {req}, not {primary_agent}", k.name);
            }
        }
        let args = resolve_args(&k.name, &k.args, given)?;
        for (n, d) in &k.args {
            if let Some(e) = d.get("env").and_then(Value::as_str) {
                p.env.push((e.to_string(), args.get(n).cloned().unwrap_or_default()));
            }
        }
        let mut env_map: BTreeMap<String, String> = p.env.iter().cloned().collect();
        env_map.insert("HOME".into(), home.into());
        for c in &k.caps {
            let short = c.r#type.strip_prefix("com.docker.sandbox/").unwrap_or(&c.r#type).to_string();
            if !SUPPORTED.contains(&short.as_str()) {
                let why = match short.as_str() {
                    "privileged@1" | "dockerd@1" => "OpenShell sandboxes are never privileged and run no Docker engine",
                    "kvm@1" | "fuse@1" | "usb-device@1" => "OpenShell sandboxes get no extra devices besides GPUs",
                    "docker-auth@1" => "OpenShell sandboxes run no Docker engine to log in",
                    _ => "osbx does not implement it",
                };
                if c.optional {
                    p.warnings.push(format!("kit {}: skipped optional capability {short} ({why})", k.name));
                    continue;
                }
                bail!("kit {} requires capability {short}, which osbx cannot provide: {why}", k.name);
            }
            let cfg = expand_value(&c.config, &args, &env_map).with_context(|| format!("kit {}: {short}", k.name))?;
            match short.as_str() {
                "network-policy@1" | "network-policy@2" => {
                    p.runtime_allow.extend(net_entries(&cfg["runtime"]["allow"]));
                    p.runtime_deny.extend(net_entries(&cfg["runtime"]["deny"]));
                    p.install_allow.extend(net_entries(&cfg["install"]["allow"]));
                }
                "credential@1" => {
                    let phases: Vec<String> = match &cfg["phase"] {
                        Value::String(s) => vec![s.clone()],
                        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                        _ => vec!["runtime".into()],
                    };
                    if !phases.iter().any(|x| x == "runtime") {
                        p.warnings.push(format!("kit {}: install-phase credential {} is not provided (install hooks run while the image is assembled)", k.name, cfg["service"]));
                        continue;
                    }
                    let ak = &cfg["apiKey"];
                    p.credentials.push(Credential {
                        kit: k.name.clone(),
                        service: cfg["service"].as_str().unwrap_or("").into(),
                        env_name: ak["name"].as_str().filter(|n| !n.is_empty()).map(String::from),
                        inject: ak["inject"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|i| {
                                let domain = i["domain"].as_str().unwrap_or("").to_string();
                                let (header, format) = match (i["scheme"].as_str(), i["header"].as_str()) {
                                    (Some("bearer"), _) => ("Authorization".to_string(), "Bearer %s".to_string()),
                                    (Some("basic"), _) => ("Authorization".to_string(), "Basic".to_string()),
                                    (_, Some(h)) => (h.to_string(), i["format"].as_str().unwrap_or("%s").to_string()),
                                    _ => ("Authorization".to_string(), "Bearer %s".to_string()),
                                };
                                (domain, header, format)
                            })
                            .collect(),
                        optional: c.optional,
                        oauth_only: ak.is_null() && !cfg["oauth"].is_null(),
                    });
                }
                "lifecycle@1" => {
                    for h in cfg["install"].as_array().into_iter().flatten() {
                        let hook = hook_of(&k.name, h, None)?;
                        if hook.is_root() { p.build_hooks.push(hook) } else { p.install_hooks.push(hook) }
                    }
                    for h in cfg["startup"].as_array().into_iter().flatten() {
                        p.startup.push(hook_of(&k.name, h, Some("1000"))?);
                    }
                    for f in cfg["files"].as_array().into_iter().flatten() {
                        let path = f["path"].as_str().context("lifecycle file without a path")?.to_string();
                        if file_paths.contains(&path) {
                            bail!("two kits write {path}");
                        }
                        file_paths.push(path.clone());
                        p.files.push(KitFile {
                            kit: k.name.clone(),
                            path,
                            content: f["content"].as_str().unwrap_or("").into(),
                            mode: f["mode"].as_str().map(String::from),
                            overwrite: f["overwrite"].as_bool().unwrap_or(true),
                            workdir_subst: f["v2workdir"].as_bool().unwrap_or(false),
                        });
                    }
                }
                "agent-context@1" | "agent-context@2" => {
                    let version = if short.ends_with("@2") { 2 } else { 1 };
                    let delivery = cfg["delivery"].as_str().unwrap_or("progressive");
                    if version == 2 && !matches!(delivery, "progressive" | "inline") {
                        bail!("kit {}: agent-context@2 delivery must be progressive or inline, not {delivery:?}", k.name);
                    }
                    if version == 2 && cfg.get("contentFile").is_some() {
                        bail!("kit {}: agent-context@2 takes its body in `content`, not `contentFile`", k.name);
                    }
                    let text = |f: &str| cfg[f].as_str().map(String::from).filter(|x| !x.trim().is_empty());
                    if let Some(d) = text("directory") {
                        if !d.starts_with('/') {
                            bail!("kit {}: agent-context directory {d:?} must be absolute", k.name);
                        }
                    }
                    let e = ContextEntry {
                        kit: k.name.clone(),
                        description: k.description.clone(),
                        workload: k.kind == Kind::Workload,
                        version,
                        filename: text("filename"),
                        directory: text("directory"),
                        content: text("content"),
                        content_file: text("contentFile"),
                        inline: k.kind == Kind::Workload || delivery == "inline",
                    };
                    if e.filename.is_some() || e.content.is_some() || e.content_file.is_some() {
                        p.context.push(e);
                    }
                }
                "host-mount@1" => p.host_mounts.push((k.reference.clone(), cfg["path"].as_str().context("host-mount@1 needs a path")?.into())),
                "volume@1" => p.volumes.push(cfg["path"].as_str().context("volume@1 needs a path")?.into()),
                "port@1" => {
                    if cfg["transport"].as_str() == Some("udp") {
                        let msg = format!("kit {}: UDP port {} cannot be published by OpenShell", k.name, cfg["container"]);
                        if c.optional { p.warnings.push(msg); continue } else { bail!(msg) }
                    }
                    p.ports.push(cfg["container"].as_u64().context("port@1 needs container")? as u16);
                }
                "host-port@1" => {
                    let host = cfg["host"].as_u64().context("host-port@1 needs host")? as u16;
                    let cont = cfg["container"].as_u64().filter(|c| *c > 0).unwrap_or(host as u64) as u16;
                    p.host_ports.push((host, cont));
                }
                "resources@1" => {
                    if let Some(c) = cfg["cpu"].as_f64().filter(|c| *c > 0.0) {
                        p.cpus = Some(c.to_string());
                    }
                    if let Some(m) = cfg["memory"].as_str() {
                        p.memory = Some(crate::spec::memory(m)?);
                    }
                }
                "gpu@1" => {
                    let d = cfg["devices"].as_str().filter(|d| !d.is_empty()).unwrap_or("all");
                    if cfg["driver"].as_str().is_some_and(|d| d != "nvidia.com/gpu") {
                        let msg = format!("kit {}: GPU driver {} is not available (osbx provides nvidia.com/gpu)", k.name, cfg["driver"]);
                        if c.optional { p.warnings.push(msg); continue } else { bail!(msg) }
                    }
                    p.gpus = Some(d.to_string());
                }
                "long-running@1" => p.long_running = true,
                "open-url@1" => p.open_url = Some(p.open_url.unwrap_or(true) && c.optional),
                "display@1" => p.display = Some(p.display.unwrap_or(true) && c.optional),
                "clipboard@1" => {
                    let list = |k: &str| -> Vec<String> {
                        match cfg.get(k) {
                            Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                            _ => vec!["*/*".into()],
                        }
                    };
                    let (r, w) = (list("read"), list("write"));
                    if r.is_empty() && w.is_empty() {
                        bail!("kit {}: clipboard@1 turns both directions off", k.name);
                    }
                    p.clipboard = Some((r, w, c.optional));
                }
                "ssh-agent@1" => {
                    let phases: Vec<String> = match &cfg["phase"] {
                        Value::String(s) => vec![s.clone()],
                        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                        _ => bail!("kit {}: ssh-agent@1 needs phase", k.name),
                    };
                    let strs = |k: &str| -> Vec<String> { cfg[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect() };
                    let unrestricted = cfg["unrestricted"].as_bool().unwrap_or(true);
                    let (sign, authenticate) = (strs("sign"), strs("authenticate"));
                    if unrestricted && (!sign.is_empty() || !authenticate.is_empty()) {
                        bail!("kit {}: an unrestricted ssh-agent@1 cannot state sign or authenticate", k.name);
                    }
                    if !unrestricted && sign.is_empty() && authenticate.is_empty() {
                        bail!("kit {}: a bounded ssh-agent@1 needs sign or authenticate", k.name);
                    }
                    let s = crate::bridge::SshCfg { port: 0, unrestricted, sign, authenticate, runtime: phases.iter().any(|x| x == "runtime") };
                    p.ssh_agent = Some((s, c.optional));
                }
                "git-identity@1" => p.git_identity = true,
                "agent-skills@1" | "agent-skill@1" | "sbx@1" | "auto-restart@1" => {}
                _ => {}
            }
        }
    }
    // A kit offering both agent-context versions is read through @2 (the
    // spec's one-version runtime policy); kits on different versions compose.
    let v2: Vec<String> = p.context.iter().filter(|e| e.version == 2).map(|e| e.kit.clone()).collect();
    p.context.retain(|e| e.version == 2 || !v2.contains(&e.kit));
    Ok(p)
}

// ---------------------------------------------------------------- assembly

/// Dockerfile for a composition: base image, mixin overlays, static home
/// files, root install hooks; `None` when the base can be used as-is.
#[allow(clippy::too_many_arguments)]
pub fn assembly_dockerfile(
    base: &str,
    base_user: Option<&str>,
    osbx_base: bool,
    mixins: &[Kit],
    static_homes: &[String],
    hooks: &[Hook],
    hook_env: &[(String, String)],
    host_ids: Option<(u32, u32)>,
) -> String {
    let home = "/home/agent";
    let mut d = format!("# Generated by osbx: kit composition\nFROM {base}\nUSER root\n");
    if osbx_base {
        // Kits address the agent's home as /home/agent.
        d.push_str("RUN mkdir -p /home && { [ -e /home/agent ] || ln -s /sandbox /home/agent; }\n");
    }
    for (i, m) in mixins.iter().enumerate() {
        let Some(img) = &m.image else { continue };
        if osbx_base {
            d.push_str(&format!("COPY --from={img} / /osbx-mixin-{i}/\nRUN tar -C /osbx-mixin-{i} -cf - . | tar -C / -xpf - --keep-directory-symlink --no-overwrite-dir && rm -rf /osbx-mixin-{i}\n"));
        } else {
            d.push_str(&format!("COPY --from={img} / /\n"));
        }
        let mut path_add: Vec<String> = vec![];
        for (k, v) in &m.image_env {
            if k == "PATH" {
                path_add.extend(v.split(':').filter(|x| !x.is_empty()).map(String::from));
            } else {
                d.push_str(&format!("ENV {k}={}\n", json!(v)));
            }
        }
        path_add.retain(|p| !["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"].contains(&p.as_str()));
        if !path_add.is_empty() {
            d.push_str(&format!("ENV PATH=\"$PATH:{}\"\n", path_add.join(":")));
        }
    }
    for (i, _) in static_homes.iter().enumerate() {
        d.push_str(&format!("COPY home-{i}/ {home}/\n"));
    }
    if !static_homes.is_empty() {
        let user = base_user.unwrap_or("agent");
        d.push_str(&format!("RUN chown -R {user} {home}/ 2>/dev/null || true\n"));
    }
    for h in hooks {
        let mut argv: Vec<String> = vec!["env".into(), "-i".into(), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(), format!("HOME={}", if h.is_root() { "/root" } else { home })];
        for name in &h.env {
            if let Some((_, v)) = hook_env.iter().find(|(k, _)| k == name) {
                argv.push(format!("{name}={v}"));
            }
        }
        argv.extend(h.argv.iter().cloned());
        let user = h.user.clone().unwrap_or_else(|| "0".into());
        d.push_str(&format!("USER {user}\nRUN {}\nUSER root\n", json!(argv)));
    }
    if osbx_base {
        // /sandbox is a volume at runtime: keep a copy create restores.
        d.push_str("RUN mkdir -p /opt/osbx/home && cp -a /sandbox/. /opt/osbx/home/ 2>/dev/null || true\n");
    }
    let mut final_user = base_user.unwrap_or("agent").to_string();
    if !osbx_base {
        let user = base_user.unwrap_or("agent").split(':').next().unwrap_or("agent").to_string();
        // Run as the host user so bind-mounted workspaces keep their
        // ownership (the osbx image is built the same way).
        if let Some((uid, gid)) = host_ids.filter(|(u, _)| *u != 0) {
            d.push_str(&format!(
                "RUN set -e; u=\"$(getent passwd {user} | cut -d: -f1 || true)\"; [ -n \"$u\" ] || u=\"$(awk -F: -v x={user} '$3==x{{print $1}}' /etc/passwd)\"; \\\n    old=\"$(awk -F: -v n=\"$u\" '$1==n{{print $3\":\"$4}}' /etc/passwd)\"; ou=${{old%%:*}}; og=${{old#*:}}; \\\n    home=\"$(awk -F: -v n=\"$u\" '$1==n{{print $6}}' /etc/passwd)\"; \\\n    awk -F: -v OFS=: -v n=\"$u\" -v uid={uid} -v gid={gid} '$1==n{{$3=uid;$4=gid}}1' /etc/passwd > /tmp/p && cat /tmp/p > /etc/passwd; \\\n    awk -F: -v OFS=: -v g=\"$og\" -v gid={gid} '$3==g{{$3=gid}}1' /etc/group > /tmp/g && cat /tmp/g > /etc/group; rm -f /tmp/p /tmp/g; \\\n    [ -z \"$home\" ] || chown -R {uid}:{gid} \"$home\"\n"
            ));
            final_user = format!("{uid}:{gid}");
        }
        // OpenShell keeps the sandbox workspace at /sandbox (WORKDIR) and
        // runs processes with HOME=/sandbox: move the image's home there
        // (restored at create) and keep /home/agent as an alias.
        d.push_str(&format!(
            "RUN mkdir -p /sandbox /opt/osbx/home && chown {final_user} /sandbox && \\\n    if [ -d /home/agent ] && [ ! -L /home/agent ]; then cp -a /home/agent/. /opt/osbx/home/ && rm -rf /home/agent; fi && \\\n    mkdir -p /home && ln -sfn /sandbox /home/agent\nWORKDIR /sandbox\n"
        ));
    }
    d.push_str("RUN mkdir -p /usr/share/osbx && ls -1A / > /usr/share/osbx/rootdirs\n");
    d.push_str(&format!("USER {final_user}\n"));
    d
}

/// Build the composition image.
pub fn assemble(tag: &str, dockerfile: &str, mixins: &[Kit], extra: &[(String, String)], verbose: bool, dry_run: bool) -> Result<Vec<String>> {
    let ctx = scratch("assemble")?;
    for (name, body) in extra {
        std::fs::write(ctx.join(name), body)?;
    }
    let mut n = 0;
    for m in mixins {
        if let Some(files) = &m.files_dir {
            if files.join("home").is_dir() {
                copy_dir(&files.join("home"), &ctx.join(format!("home-{n}")))?;
                n += 1;
            }
        }
    }
    std::fs::write(ctx.join("Dockerfile"), dockerfile)?;
    if verbose || dry_run {
        eprintln!("+ docker build -t {tag} {} <<'EOF'\n{dockerfile}EOF", ctx.display());
    }
    if dry_run {
        return Ok(vec![]);
    }
    eprintln!("osbx: assembling kit composition {tag}");
    run(Command::new("docker").args(["build", "-q", "-t", tag]).arg(&ctx), "docker build (kit composition)", verbose)?;
    let _ = std::fs::remove_dir_all(&ctx);
    // Top-level directories (for the Landlock read-only list).
    let cid = run(Command::new("docker").args(["create", tag, "true"]), "docker create", false)?.trim().to_string();
    let out = Command::new("docker").args(["cp", &format!("{cid}:/usr/share/osbx/rootdirs"), "-"]).output();
    let _ = Command::new("docker").args(["rm", "-f", &cid]).output();
    let mut dirs = vec![];
    if let Ok(o) = out {
        let mut a = tar_entries(&o.stdout);
        if let Some(text) = a.pop() {
            dirs = text.lines().map(|l| format!("/{l}")).collect();
        }
    }
    Ok(dirs)
}

/// The contents of the single file in a tar stream (from `docker cp ... -`).
fn tar_entries(data: &[u8]) -> Vec<String> {
    let mut out = vec![];
    let mut off = 0;
    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|b| *b == 0) {
            break;
        }
        let size_s = String::from_utf8_lossy(&hdr[124..136]).trim_matches(|c: char| c == '\0' || c == ' ').to_string();
        let size = usize::from_str_radix(&size_s, 8).unwrap_or(0);
        let typ = hdr[156];
        off += 512;
        if (typ == b'0' || typ == 0) && off + size <= data.len() {
            out.push(String::from_utf8_lossy(&data[off..off + size]).into_owned());
        }
        off += size.div_ceil(512) * 512;
    }
    out
}

pub fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let to = dst.join(e.file_name());
        let ft = e.file_type()?;
        if ft.is_dir() {
            copy_dir(&e.path(), &to)?;
        } else if ft.is_file() {
            std::fs::copy(e.path(), &to)?;
        }
    }
    Ok(())
}

/// Directory on the host for a kit's host mount (shared by kit identity).
pub fn host_mount_dir(kit_ref: &str, path: &str) -> PathBuf {
    let h = |s: &str| s.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    state::data_dir().join("kit-mounts").join(format!("{:016x}", h(kit_ref))).join(format!("{:016x}", h(path)))
}

/// Private storage for a sandbox volume.
pub fn volume_dir(sandbox: &str, path: &str) -> PathBuf {
    let h = path.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
    state::data_dir().join("volumes").join(sandbox).join(format!("{h:016x}"))
}

/// Parse `--kit-arg` / `--kit-args-file` into (scope, name, value).
pub fn parse_kit_args(flags: &[String], files: &[PathBuf]) -> Result<Vec<(Option<String>, String, String)>> {
    let mut out = vec![];
    let mut push = |kv: &str, src: &str| -> Result<()> {
        let (k, v) = kv.split_once('=').with_context(|| format!("{src}: expected name=value or kit.name=value, got {kv:?}"))?;
        let (scope, name) = match k.split_once('.') {
            Some((s, n)) => (Some(s.to_string()), n.to_string()),
            None => (None, k.to_string()),
        };
        out.push((scope, name, v.to_string()));
        Ok(())
    };
    for f in files {
        let text = std::fs::read_to_string(f).with_context(|| format!("--kit-args-file {}", f.display()))?;
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            push(l, &f.display().to_string())?;
        }
    }
    for a in flags {
        push(a, "--kit-arg")?;
    }
    Ok(out)
}

/// Shell script (run in the sandbox) writing one file with sbx semantics.
pub fn write_file_script() -> &'static str {
    r#"set -e; p="$1"; mode="$2"; ow="$3"; ws="$4"
if [ "$ow" = "false" ] && [ -e "$p" ]; then cat >/dev/null; exit 0; fi
mkdir -p "$(dirname "$p")"
if [ -n "$ws" ]; then sed "s|\${WORKDIR}|$ws|g" > "$p"; else cat > "$p"; fi
[ -z "$mode" ] || chmod "$mode" "$p""#
}

pub fn kit_tag(sandbox_id: &str) -> String {
    format!("osbx-kit-compose/{sandbox_id}:latest")
}

pub fn summary(k: &Kit) -> Value {
    json!({
        "name": k.name,
        "reference": k.reference,
        "schemaVersion": k.schema.to_string(),
        "kind": k.kind,
        "displayName": k.display_name,
        "description": k.description,
        "image": k.image,
        "extends": k.extends,
        "entrypoint": k.entrypoint,
        "cmd": k.cmd,
        "interactive": k.interactive,
        "args": k.args.iter().filter(|(n, _)| !n.starts_with("__env_")).map(|(n, d)| (n.clone(), d.clone())).collect::<Map<String, Value>>(),
        "capabilities": k.caps.iter().map(|c| json!({"type": c.r#type, "optional": c.optional, "config": c.config})).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references() {
        for r in ["./k", "../k.zip", "/abs/k", "org/mixin:latest", "ghcr.io/x/y:1", "git+https://github.com/o/r.git#ref=v1", "k.zip"] {
            assert!(is_reference(r), "{r}");
        }
        for r in ["claude", "my-sandbox"] {
            assert!(!is_reference(r), "{r}");
        }
        assert_eq!(normalize_oci("org/kit:1"), "docker.io/org/kit:1");
        assert_eq!(normalize_oci("ghcr.io/o/k:1"), "ghcr.io/o/k:1");
    }

    #[test]
    fn args_and_expansion() {
        let decls: BTreeMap<String, Value> = serde_json::from_value(json!({
            "port": {"default": "8080", "pattern": "^[0-9]+$"},
            "level": {"default": "low", "enum": ["low", "high"], "env": "LEVEL"},
            "team": {"required": true}
        }))
        .unwrap();
        assert!(resolve_args("k", &decls, &[]).is_err());
        let given = vec![(None, "team".to_string(), "a".to_string()), (Some("k".to_string()), "level".to_string(), "high".to_string())];
        let a = resolve_args("k", &decls, &given).unwrap();
        assert_eq!(a["level"], "high");
        let v = expand_value(&json!({"container": "${{ kit.args.port }}", "s": "x-${{ kit.args.team }}"}), &a, &BTreeMap::new()).unwrap();
        assert_eq!(v["container"], json!(8080));
        assert_eq!(v["s"], "x-a");
        assert!(resolve_args("k", &decls, &[(None, "level".into(), "mid".into()), (None, "team".into(), "a".into())]).is_err());
    }

    fn kit(caps: Value) -> Kit {
        from_descriptor(json!({"schemaVersion": "3", "kind": "mixin", "capabilities": caps}), "m".into(), "./m").unwrap()
    }

    #[test]
    fn planning() {
        let k = kit(json!([
            {"type": "com.docker.sandbox/network-policy@1", "config": {"runtime": {"allow": ["a.example.com:443"], "deny": ["b.example.com"]}, "install": {"allow": ["registry.npmjs.org"]}}},
            {"type": "com.docker.sandbox/lifecycle@1", "config": {"install": [{"command": "id", "user": "0"}, {"command": ["npm", "ci"], "user": "agent"}], "startup": [{"command": ["sh", "-c", "x"], "background": true}], "files": [{"path": "/home/agent/.x", "content": "y"}]}},
            {"type": "com.docker.sandbox/port@1", "config": {"container": 3000}},
            {"type": "com.docker.sandbox/privileged@1", "optional": true},
            {"group": {"optional": true, "capabilities": [{"type": "com.docker.sandbox/display@1"}]}}
        ]));
        let p = plan(&[k], &[], "claude", "/home/agent").unwrap();
        assert_eq!(p.runtime_allow[0].hosts, ["a.example.com:443"]);
        assert_eq!(p.build_hooks.len(), 1);
        assert_eq!(p.install_hooks[0].argv, ["npm", "ci"]);
        assert!(p.startup[0].background);
        assert_eq!(p.ports, [3000]);
        assert_eq!(p.warnings.len(), 1);
        assert_eq!(p.display, Some(true));
        let req = kit(json!([{"type": "com.docker.sandbox/dockerd@1"}]));
        assert!(plan(&[req], &[], "claude", "/home/agent").is_err());
    }

    #[test]
    fn dockerfile() {
        let mut m = kit(json!([]));
        m.image = Some("osbx-kit/m:1".into());
        m.image_env = vec![("PATH".into(), "/usr/bin:/opt/m/bin".into()), ("M".into(), "1".into())];
        let hook = Hook { kit: "m".into(), argv: vec!["sh".into(), "-c".into(), "echo $WORKSPACE_DIR".into()], user: Some("0".into()), env: vec!["WORKSPACE_DIR".into()], background: false };
        let d = assembly_dockerfile("osbx/gpu-agent:latest", Some("1500:993"), true, &[m], &[], &[hook], &[("WORKSPACE_DIR".into(), "/w".into())], Some((1500, 993)));
        assert!(d.contains("COPY --from=osbx-kit/m:1 / /osbx-mixin-0/"));
        assert!(d.contains("ENV PATH=\"$PATH:/opt/m/bin\""));
        assert!(d.contains(r#""WORKSPACE_DIR=/w","sh","-c","echo $WORKSPACE_DIR""#), "{d}");
        assert!(d.trim_end().ends_with("USER 1500:993"));
    }

    #[test]
    fn spec_yaml_v2() {
        let d = std::env::temp_dir().join(format!("osbx-kitv2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("files/home")).unwrap();
        std::fs::write(
            d.join("spec.yaml"),
            "schemaVersion: \"2\"\nkind: mixin\nname: tools\nargs:\n  v:\n    default: \"1.0\"\npermissions:\n  network:\n    allow: [api.tool.dev]\nenvironment:\n  variables:\n    TOOL_V: \"${{ kit.args.v }}\"\nsetup:\n  install:\n    - command: apt-get install -y x\n  startup:\n    - command: [tool, serve]\n      background: true\n",
        )
        .unwrap();
        let o = LoadOpts { args: &[], pull: None, verbose: false, offline: false };
        let k = load(&d.to_string_lossy(), &o).unwrap();
        assert_eq!((k.schema, k.kind, k.name.as_str()), (2, Kind::Mixin, "tools"));
        assert!(k.files_dir.is_some());
        let p = plan(&[k], &[], "claude", "/home/agent").unwrap();
        assert_eq!(p.env, [("TOOL_V".to_string(), "1.0".to_string())]);
        assert_eq!(p.build_hooks.len(), 1);
        assert_eq!(p.startup[0].argv, ["tool", "serve"]);
        assert_eq!(p.runtime_allow[0].hosts, ["api.tool.dev"]);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn tar_reader() {
        let mut t = vec![0u8; 512];
        t[..4].copy_from_slice(b"file");
        t[124..135].copy_from_slice(b"00000000005");
        t[156] = b'0';
        t.extend_from_slice(b"hello");
        t.resize(1024 + 1024, 0);
        assert_eq!(tar_entries(&t), ["hello"]);
    }
}
