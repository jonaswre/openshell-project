//! sbx `env`: sandboxes declared in `sbxenv.yaml` files.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// Some fields are parsed only to validate the schema; osbx has no use for
// them (bindings: OpenShell provider profiles define credential domains).
#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvFile {
    pub schema_version: Option<String>,
    pub name: Option<String>,
    pub agent: Option<String>,
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    #[serde(default)]
    pub args: BTreeMap<String, ArgDecl>,
    #[serde(default)]
    pub kits: Vec<Value>,
    pub workspace: Option<WorkspaceDecl>,
    #[serde(default)]
    pub additional_workspaces: Vec<ExtraWorkspace>,
    #[serde(default)]
    pub mounts: BTreeMap<String, String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub sandbox_options: SandboxOptions,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSource>,
    #[serde(default)]
    pub bindings: Value,
    #[serde(default)]
    pub registries: BTreeMap<String, Registry>,
    #[serde(default)]
    pub mcp: Mcp,
    #[serde(default)]
    pub ports: Vec<PortDecl>,
    #[serde(default)]
    pub lifecycle: Lifecycle,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgDecl {
    pub default: Option<String>,
    #[serde(default)]
    pub required: bool,
    pub description: Option<String>,
    pub r#enum: Option<Vec<String>>,
    pub pattern: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum WorkspaceDecl {
    Path(String),
    Full { path: String, #[serde(default)] clone: bool },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtraWorkspace {
    pub path: String,
    pub target: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SandboxOptions {
    pub template: Option<String>,
    pub memory: Option<String>,
    pub cpus: Option<u32>,
    pub pull_policy: Option<String>,
    pub profile: Option<String>,
    pub skills: Option<String>,
    pub display: Option<bool>,
    pub fuse: Option<bool>,
    pub gpu: Option<bool>,
    pub usb: Option<Vec<String>>,
    pub writable_env_files: Option<bool>,
}

/// osbx resolves `ref`/`command` once when the environment is created (a
/// snapshot); `refresh`, `backend` and `noVerify` are accepted and ignored.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretSource {
    pub value: Option<String>,
    pub r#ref: Option<String>,
    pub command: Option<String>,
    #[serde(default)]
    pub snapshot: bool,
    pub refresh: Option<String>,
    pub backend: Option<String>,
    #[serde(default)]
    pub no_verify: bool,
}

impl SecretSource {
    pub fn describe(&self) -> String {
        match (&self.value, &self.r#ref, &self.command) {
            (Some(_), _, _) => "literal value".into(),
            (_, Some(r), _) => format!("ref {r}"),
            (_, _, Some(c)) => format!("command `{c}`"),
            _ => "nothing".into(),
        }
    }
    pub fn resolve(&self) -> Result<String> {
        let n = [self.value.is_some(), self.r#ref.is_some(), self.command.is_some()].iter().filter(|x| **x).count();
        if n != 1 {
            bail!("a secret source must set exactly one of value, ref or command");
        }
        if let Some(v) = &self.value {
            return Ok(v.clone());
        }
        crate::secrets::resolve_source(self.r#ref.as_deref(), self.command.as_deref(), false)?
            .context("secret source resolved to nothing")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub secret: SecretSource,
    pub username: Option<SecretSource>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mcp {
    #[serde(default)]
    pub servers: Vec<McpServer>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub name: String,
    pub url: Option<String>,
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortDecl {
    pub sandbox: u16,
    pub host: Option<u16>,
    pub protocol: Option<String>,
    #[serde(rename = "hostIP")]
    pub host_ip: Option<String>,
}

impl PortDecl {
    pub fn spec(&self) -> String {
        let mut s = String::new();
        if let Some(ip) = &self.host_ip {
            s.push_str(&if ip.contains(':') { format!("[{ip}]:") } else { format!("{ip}:") });
            s.push_str(&self.host.map(|h| h.to_string()).unwrap_or_default());
            s.push(':');
        } else if let Some(h) = self.host {
            s.push_str(&format!("{h}:"));
        }
        s.push_str(&self.sandbox.to_string());
        if let Some(p) = &self.protocol {
            s.push_str(&format!("/{p}"));
        }
        s
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lifecycle {
    #[serde(default)]
    pub initialize: Vec<HostCommand>,
    #[serde(default)]
    pub post_create: Vec<HostCommand>,
    #[serde(default)]
    pub pre_remove: Vec<HostCommand>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCommand {
    pub name: Option<String>,
    pub command: String,
    pub workdir: Option<String>,
    pub timeout: Option<String>,
}

/// A loaded, merged environment.
#[derive(Debug, Clone)]
pub struct Env {
    pub file: EnvFile,
    pub files: Vec<PathBuf>,
    /// Directory of the first file (`${{ env.projectDir }}`).
    pub project_dir: PathBuf,
}

/// Environment files for PATH arguments: a directory means
/// `<dir>/sbxenv.yaml`. Without PATHs: `~/.sbxenv.yaml` (if present), then
/// `./sbxenv.yaml`.
pub fn files_for(paths: &[String]) -> Result<Vec<PathBuf>> {
    let mut out = vec![];
    if paths.is_empty() {
        let user = crate::state::home().join(".sbxenv.yaml");
        if user.is_file() {
            out.push(user);
        }
        let local = PathBuf::from("sbxenv.yaml");
        if !local.is_file() {
            bail!("no sbxenv.yaml in the current directory (pass a PATH)");
        }
        out.push(std::fs::canonicalize(local)?);
        return Ok(out);
    }
    for p in paths {
        let p = PathBuf::from(p);
        let f = if p.is_dir() { p.join("sbxenv.yaml") } else { p };
        out.push(std::fs::canonicalize(&f).with_context(|| format!("environment file {}", f.display()))?);
    }
    Ok(out)
}

/// `name=value` lines or flags.
pub fn parse_args(flags: &[String], files: &[PathBuf]) -> Result<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for f in files {
        let text = std::fs::read_to_string(f).with_context(|| format!("--env-args-file {}", f.display()))?;
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (k, v) = l.split_once('=').with_context(|| format!("{}: expected name=value, got {l:?}", f.display()))?;
            m.insert(k.trim().to_string(), v.to_string());
        }
    }
    for a in flags {
        let (k, v) = a.split_once('=').with_context(|| format!("--env-arg {a:?}: expected name=value"))?;
        m.insert(k.to_string(), v.to_string());
    }
    Ok(m)
}

fn substitute(v: &mut Value, vars: &dyn Fn(&str) -> Result<Option<String>>) -> Result<()> {
    match v {
        Value::String(s) => {
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some(i) = rest.find("${{") {
                out.push_str(&rest[..i]);
                let after = &rest[i + 3..];
                let j = after.find("}}").context("unterminated ${{ ... }}")?;
                let expr = after[..j].trim();
                match vars(expr)? {
                    Some(val) => out.push_str(&val),
                    None => bail!("unknown expression ${{{{ {expr} }}}} (supported: env.args.NAME, env.projectDir, env.fileDir)"),
                }
                rest = &after[j + 2..];
            }
            out.push_str(rest);
            *s = out;
        }
        Value::Sequence(seq) => {
            for x in seq {
                substitute(x, vars)?;
            }
        }
        Value::Mapping(m) => {
            for (_, x) in m.iter_mut() {
                substitute(x, vars)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn resolve_rel(base: &Path, p: &str) -> String {
    let path = Path::new(p);
    if path.is_absolute() { p.to_string() } else { base.join(path).to_string_lossy().into_owned() }
}

/// Resolve relative paths against the declaring file's directory.
fn resolve_paths(v: &mut Value, dir: &Path) {
    let Value::Mapping(m) = v else { return };
    let key = |k: &str| Value::String(k.into());
    if let Some(ws) = m.get_mut(key("workspace")) {
        match ws {
            Value::String(s) => *s = resolve_rel(dir, s),
            Value::Mapping(w) => {
                if let Some(Value::String(s)) = w.get_mut(key("path")) {
                    *s = resolve_rel(dir, s);
                }
            }
            _ => {}
        }
    }
    if let Some(Value::Sequence(list)) = m.get_mut(key("additionalWorkspaces")) {
        for w in list {
            if let Some(Value::String(s)) = w.get_mut("path") {
                *s = resolve_rel(dir, s);
            }
        }
    }
    if let Some(Value::Sequence(list)) = m.get_mut(key("kits")) {
        for k in list {
            let rel = |s: &mut String| {
                if s.starts_with("./") || s.starts_with("../") || s == "." || s == ".." || (s.ends_with(".zip") && !s.starts_with('/')) {
                    *s = resolve_rel(dir, s);
                }
            };
            match k {
                Value::String(s) => rel(s),
                Value::Mapping(e) => {
                    if let Some(Value::String(s)) = e.get_mut(key("source")) {
                        rel(s);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(Value::Mapping(mounts)) = m.get_mut(key("mounts")) {
        for (_, h) in mounts.iter_mut() {
            if let Value::String(s) = h {
                *s = resolve_rel(dir, s);
            }
        }
    }
}

/// Deep merge (docker-compose `-f` style): maps merge, `entrypoint`/`cmd`
/// replace, other lists concatenate.
fn merge(base: &mut Value, over: Value, key: Option<&str>) {
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            for (k, v) in o {
                let ks = k.as_str().map(String::from);
                match b.get_mut(&k) {
                    Some(existing) => merge(existing, v, ks.as_deref()),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (Value::Sequence(b), Value::Sequence(o)) if !matches!(key, Some("entrypoint") | Some("cmd")) => b.extend(o),
        (b, o) => *b = o,
    }
}

/// Later entries win for ports (same sandbox port and protocol), MCP
/// servers (same name) and additional workspaces (same target).
fn dedupe(f: &mut EnvFile) {
    fn keep_last<T: Clone, K: PartialEq>(v: &mut Vec<T>, key: impl Fn(&T) -> K) {
        let mut out: Vec<T> = vec![];
        for x in v.iter().rev() {
            if !out.iter().any(|y| key(y) == key(x)) {
                out.push(x.clone());
            }
        }
        out.reverse();
        *v = out;
    }
    keep_last(&mut f.ports, |p| (p.sandbox, p.protocol.clone().unwrap_or_else(|| "tcp4".into())));
    keep_last(&mut f.mcp.servers, |s| s.name.clone());
    keep_last(&mut f.additional_workspaces, |w| w.target.clone().unwrap_or_else(|| w.path.clone()));
}

pub fn load(paths: &[String], arg_flags: &[String], arg_files: &[PathBuf]) -> Result<Env> {
    let files = files_for(paths)?;
    let project_dir = files.last().and_then(|f| f.parent()).unwrap_or(Path::new(".")).to_path_buf();
    let project_dir = if paths.is_empty() { project_dir } else { files[0].parent().unwrap_or(Path::new(".")).to_path_buf() };
    // Pass 1: argument declarations.
    let mut raws = vec![];
    let mut decls: BTreeMap<String, ArgDecl> = BTreeMap::new();
    for f in &files {
        let text = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        let v: Value = serde_yaml::from_str(&text).with_context(|| format!("parsing {}", f.display()))?;
        if let Some(args) = v.get("args") {
            let d: BTreeMap<String, ArgDecl> =
                serde_yaml::from_value(args.clone()).with_context(|| format!("{}: args", f.display()))?;
            decls.extend(d);
        }
        raws.push((f.clone(), v));
    }
    let given = parse_args(arg_flags, arg_files)?;
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for (k, d) in &decls {
        if d.default.is_some() == d.required {
            bail!("argument {k}: set exactly one of default or required: true");
        }
        let v = match (given.get(k), &d.default) {
            (Some(v), _) => v.clone(),
            (None, Some(def)) => def.clone(),
            (None, None) => bail!("argument {k} is required (pass --env-arg {k}=VALUE)"),
        };
        if let Some(e) = &d.r#enum {
            if !e.contains(&v) {
                bail!("argument {k}={v:?} must be one of {}", e.join(", "));
            }
        }
        if d.r#enum.is_some() && d.pattern.is_some() {
            bail!("argument {k}: enum and pattern can't be used together");
        }
        if let Some(p) = &d.pattern {
            let re = regex::Regex::new(&format!("^(?:{p})$")).with_context(|| format!("argument {k}: invalid pattern"))?;
            if !re.is_match(&v) {
                bail!("argument {k}={v:?} does not match {p}");
            }
        }
        values.insert(k.clone(), v);
    }
    for k in given.keys() {
        if !decls.contains_key(k) {
            bail!("--env-arg {k}: the environment declares no such argument");
        }
    }
    // Pass 2: substitute, resolve paths per file, merge.
    let mut merged = Value::Mapping(Mapping::new());
    for (f, mut v) in raws {
        let file_dir = f.parent().unwrap_or(Path::new(".")).to_path_buf();
        let vars = |expr: &str| -> Result<Option<String>> {
            Ok(match expr {
                "env.projectDir" => Some(project_dir.to_string_lossy().into_owned()),
                "env.fileDir" => Some(file_dir.to_string_lossy().into_owned()),
                e => e.strip_prefix("env.args.").and_then(|n| values.get(n).cloned()),
            })
        };
        if let Value::Mapping(m) = &mut v {
            m.remove("args");
        }
        substitute(&mut v, &vars).with_context(|| f.display().to_string())?;
        resolve_paths(&mut v, &file_dir);
        merge(&mut merged, v, None);
    }
    let mut file: EnvFile = serde_yaml::from_value(merged).context("invalid environment file")?;
    file.args = decls;
    if file.schema_version.as_deref() != Some("1") {
        bail!("schemaVersion must be \"1\"");
    }
    if file.agent.is_none() {
        bail!("the environment file must set agent");
    }
    dedupe(&mut file);
    Ok(Env { file, files, project_dir })
}

impl Env {
    pub fn agent(&self) -> &str {
        self.file.agent.as_deref().unwrap_or("")
    }

    pub fn workspace(&self) -> Option<(String, bool)> {
        self.file.workspace.as_ref().map(|w| match w {
            WorkspaceDecl::Path(p) => (p.clone(), false),
            WorkspaceDecl::Full { path, clone } => (path.clone(), *clone),
        })
    }

    pub fn name(&self, flag: Option<&str>) -> String {
        if let Some(n) = flag.or(self.file.name.as_deref()) {
            return n.to_string();
        }
        let ws = self.workspace().map(|(p, _)| PathBuf::from(p)).map(|p| std::fs::canonicalize(&p).unwrap_or(p));
        crate::spec::default_name(self.agent(), ws.as_deref())
    }

    /// Workspace specs in `PATH[:TARGET][:ro]` form.
    pub fn workspace_specs(&self) -> Vec<String> {
        let mut v = vec![];
        if let Some((p, _)) = self.workspace() {
            v.push(p);
        }
        for w in &self.file.additional_workspaces {
            let mut s = w.path.clone();
            if let Some(t) = &w.target {
                s.push(':');
                s.push_str(t);
            }
            if w.read_only {
                s.push_str(":ro");
            }
            v.push(s);
        }
        v
    }

    /// Features osbx cannot provide; fail rather than ignore them silently.
    pub fn check_supported(&self) -> Result<()> {
        let o = &self.file.sandbox_options;
        if o.display == Some(true) || o.usb.as_ref().is_some_and(|u| !u.is_empty()) {
            bail!("sandboxOptions.display and usb passthrough are not supported by OpenShell sandboxes");
        }
        Ok(())
    }

    /// Environment for lifecycle host commands.
    pub fn host_env(&self, phase: &str, name: &str) -> Vec<(String, String)> {
        let sep = ":";
        vec![
            ("SBX_LIFECYCLE_PHASE".into(), phase.into()),
            ("SBX_ENV_FILE".into(), self.files.last().map(|f| f.display().to_string()).unwrap_or_default()),
            ("SBX_ENV_FILES".into(), self.files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(sep)),
            ("SBX_ENV_DIR".into(), self.project_dir.display().to_string()),
            ("SBX_SANDBOX_NAME".into(), name.into()),
            ("SBX_AGENT".into(), self.agent().into()),
            ("SBX_WORKSPACE".into(), self.workspace().map(|(p, _)| p).unwrap_or_default()),
        ]
    }

    /// Run a lifecycle phase on the host; stops at the first failure.
    pub fn run_phase(&self, phase: &str, cmds: &[HostCommand], name: &str, dry_run: bool) -> Result<()> {
        for c in cmds {
            let label = c.name.clone().unwrap_or_else(|| c.command.clone());
            eprintln!("osbx: {phase}: {label}");
            if dry_run {
                continue;
            }
            let dir = c.workdir.as_deref().map(|w| PathBuf::from(resolve_rel(&self.project_dir, w))).unwrap_or(self.project_dir.clone());
            let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
            let mut child = std::process::Command::new(shell)
                .args(["-c", &c.command])
                .current_dir(&dir)
                .envs(self.host_env(phase, name))
                .spawn()
                .with_context(|| format!("running {label}"))?;
            let limit = c.timeout.as_deref().and_then(crate::out::parse_duration);
            let start = std::time::Instant::now();
            let status = loop {
                if let Some(st) = child.try_wait()? {
                    break st;
                }
                if limit.is_some_and(|l| start.elapsed().as_secs() >= l) {
                    let _ = child.kill();
                    bail!("{phase} command {label:?} timed out");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            };
            if !status.success() {
                bail!("{phase} command {label:?} failed ({status})");
            }
        }
        Ok(())
    }

    /// Human-readable list of host-side changes, for the approval prompt.
    pub fn plan(&self, name: &str, exists: bool, skip_host: bool) -> Vec<String> {
        let f = &self.file;
        let mut p = vec![];
        if exists {
            p.push(format!("sandbox {name} exists; it is reused (secrets and bindings need a recreate to change)"));
        } else {
            p.push(format!("create sandbox {name} for agent {}", self.agent()));
            for w in self.workspace_specs() {
                p.push(format!("mount workspace {w}"));
            }
            for (svc, src) in &f.secrets {
                p.push(format!("store {svc} secret for the sandbox from {}", src.describe()));
            }
            for (host, r) in &f.registries {
                p.push(format!("docker login {host} with {}", r.secret.describe()));
            }
            for s in &f.mcp.servers {
                p.push(format!("register MCP server {} ({})", s.name, s.url.clone().or(s.command.clone()).unwrap_or_default()));
            }
            for port in &f.ports {
                p.push(format!("publish port {}", port.spec()));
            }
        }
        if !skip_host {
            for c in &f.lifecycle.initialize {
                p.push(format!("run on the host (initialize): {}", c.command));
            }
            if !exists {
                for c in &f.lifecycle.post_create {
                    p.push(format!("run on the host (postCreate): {}", c.command));
                }
            }
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, body: &str) -> String {
        std::fs::write(dir.join(name), body).unwrap();
        dir.join(name).display().to_string()
    }

    #[test]
    fn load_merge_and_substitute() {
        let d = std::env::temp_dir().join(format!("osbx-envfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        let a = write(&d, "base.yaml", "schemaVersion: \"1\"\nagent: claude\nworkspace: .\nargs:\n  channel:\n    default: stable\n    enum: [stable, beta]\nenv:\n  CH: ${{ env.args.channel }}\n  DIR: ${{ env.fileDir }}\nports:\n  - sandbox: 3000\ncmd: [\"-c\"]\n");
        let b = write(&d.join("sub"), "local.yaml", "env:\n  EXTRA: \"1\"\nports:\n  - sandbox: 3000\n    host: 8080\nadditionalWorkspaces:\n  - path: ../data\n    readOnly: true\ncmd: [\"--resume\"]\n");
        let env = load(&[a.clone(), b], &["channel=beta".into()], &[]).unwrap();
        let f = &env.file;
        assert_eq!(f.env["CH"], "beta");
        assert_eq!(f.env["DIR"], d.display().to_string());
        assert_eq!(f.env["EXTRA"], "1");
        assert_eq!(f.ports.len(), 1);
        assert_eq!(f.ports[0].spec(), "8080:3000");
        assert_eq!(f.cmd.as_deref().unwrap(), ["--resume"]);
        assert_eq!(env.workspace().unwrap().0, format!("{}/.", d.display()));
        assert_eq!(env.workspace_specs()[1], format!("{}/sub/../data:ro", d.display()));
        assert!(load(std::slice::from_ref(&a), &["channel=nightly".into()], &[]).is_err());
        assert!(load(&[a], &["nope=1".into()], &[]).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn rejects_unknown_fields() {
        let d = std::env::temp_dir().join(format!("osbx-envfile2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let a = write(&d, "x.yaml", "schemaVersion: \"1\"\nagent: claude\nbogus: 1\n");
        assert!(load(&[a], &[], &[]).is_err());
        let k = write(&d, "k.yaml", "schemaVersion: \"1\"\nagent: claude\nkits: [./k]\nsandboxOptions: { display: true }\n");
        assert!(load(&[k], &[], &[]).unwrap().check_supported().is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
