//! Network access a project needs, kept in the project itself.
//!
//! Docker sbx has no network field in `sbxenv.yaml`, but a kit can declare
//! `permissions.network.allow/deny`, and `sbxenv.yaml` can list kits. So the
//! project gets a small mixin kit at `.sbx/network/spec.yaml`, referenced as
//! `./.sbx/network` from its `sbxenv.yaml`. `osbx env create` (and sbx) then
//! turn its entries into rules for that project's sandbox. Both files are
//! meant to be committed.

use serde_yaml::{Mapping, Value};
use std::path::{Path, PathBuf};

pub const KIT_DIR: &str = ".sbx/network";
pub const KIT_REF: &str = "./.sbx/network";
const ENV_FILE: &str = "sbxenv.yaml";
const HEADER: &str = "# Network access this project's sandboxes need: an sbx/osbx mixin kit,\n\
# listed under `kits:` in sbxenv.yaml. Edited by osbx-gui (it keeps your\n\
# changes to this file, but not comments below this header).\n";

/// One `permissions.network` entry: hosts, optionally narrowed to HTTP methods and paths.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
}

impl Entry {
    /// From the "Add rule" form. A path without methods means any method,
    /// written `ANY`, because sbx reads paths only together with methods.
    pub fn new(hosts: &str, methods: &str, path: &str) -> Result<Self, String> {
        let split = |s: &str| s.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect::<Vec<_>>();
        let hosts = split(hosts);
        if hosts.is_empty() {
            return Err("enter a host, domain, IP or CIDR".into());
        }
        let mut methods: Vec<String> = split(methods).into_iter().map(|m| m.to_ascii_uppercase()).collect();
        let path = path.trim();
        if !path.is_empty() && !path.starts_with('/') {
            return Err(format!("HTTP path {path:?} must start with /"));
        }
        if !path.is_empty() && methods.is_empty() {
            methods.push("ANY".into());
        }
        let paths = if path.is_empty() { vec![] } else { vec![path.to_string()] };
        Ok(Entry { hosts, methods, paths })
    }

    /// From a rule in the live policy (`*` is any method).
    pub fn from_rule(r: &crate::cli::PolicyRule) -> Self {
        let methods: Vec<String> =
            r.methods.iter().flatten().map(|m| if m == "*" { "ANY".to_string() } else { m.clone() }).collect();
        let paths = match &r.path {
            Some(p) if !methods.is_empty() => vec![p.clone()],
            _ => vec![],
        };
        Entry { hosts: vec![r.resource.clone()], methods, paths }
    }

    pub fn display(&self) -> String {
        let hosts = self.hosts.join(", ");
        if self.methods.is_empty() {
            return hosts;
        }
        let paths = if self.paths.is_empty() { "/**".to_string() } else { self.paths.join(" ") };
        format!("{} {hosts} {paths}", self.methods.join(","))
    }

    /// `policy allow|deny` commands that add this entry to the live policy.
    pub fn rule_args(&self, allow: bool, sandbox: Option<&str>) -> Vec<Vec<String>> {
        let base = |extra: Vec<String>| {
            let mut a: Vec<String> = vec!["policy".into(), if allow { "allow" } else { "deny" }.into(), "network".into(), self.hosts.join(",")];
            if let Some(s) = sandbox {
                a.extend(["--sandbox".into(), s.into()]);
            }
            a.extend(extra);
            a
        };
        if self.methods.is_empty() {
            return vec![base(vec![])];
        }
        let methods = self.methods.join(",");
        let paths = if self.paths.is_empty() { vec!["/**".to_string()] } else { self.paths.clone() };
        paths.into_iter().map(|p| base(vec!["--method".into(), methods.clone(), "--path".into(), p])).collect()
    }

    fn to_yaml(&self) -> Value {
        if self.methods.is_empty() && self.paths.is_empty() && self.hosts.len() == 1 {
            return Value::String(self.hosts[0].clone());
        }
        let list = |v: &[String]| Value::Sequence(v.iter().cloned().map(Value::String).collect());
        let mut m = Mapping::new();
        m.insert("hosts".into(), list(&self.hosts));
        if !self.methods.is_empty() {
            m.insert("methods".into(), list(&self.methods));
        }
        if !self.paths.is_empty() {
            m.insert("paths".into(), list(&self.paths));
        }
        Value::Mapping(m)
    }

    fn from_yaml(v: &Value) -> Option<Self> {
        let strs = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_sequence).into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect()
        };
        match v {
            Value::String(h) => Some(Entry { hosts: vec![h.clone()], ..Default::default() }),
            Value::Mapping(m) => {
                let hosts = strs(m.get("hosts"));
                (!hosts.is_empty()).then(|| Entry { hosts, methods: strs(m.get("methods")), paths: strs(m.get("paths")) })
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum EnvState {
    /// No `sbxenv.yaml` in the project.
    Missing,
    /// `sbxenv.yaml` lists the kit.
    Referenced,
    /// `sbxenv.yaml` exists but does not list the kit.
    NotReferenced,
}

#[derive(Clone, Debug)]
pub struct ProjectPolicy {
    pub allow: Vec<Entry>,
    pub deny: Vec<Entry>,
    pub kit_exists: bool,
    pub env: EnvState,
}

impl ProjectPolicy {
    /// Every entry as live `policy` commands, for one sandbox.
    pub fn rule_args(&self, sandbox: &str) -> Vec<Vec<String>> {
        let allow = self.allow.iter().flat_map(|e| e.rule_args(true, Some(sandbox)));
        let deny = self.deny.iter().flat_map(|e| e.rule_args(false, Some(sandbox)));
        allow.chain(deny).collect()
    }
}

fn spec_path(dir: &Path) -> PathBuf {
    dir.join(KIT_DIR).join("spec.yaml")
}

pub fn load(dir: &Path) -> Result<ProjectPolicy, String> {
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let spec = read_spec(dir)?;
    let entries = |key: &str| -> Vec<Entry> {
        spec.as_ref()
            .and_then(|s| s.get("permissions")?.get("network")?.get(key)?.as_sequence().cloned())
            .into_iter()
            .flatten()
            .filter_map(|v| Entry::from_yaml(&v))
            .collect()
    };
    Ok(ProjectPolicy { allow: entries("allow"), deny: entries("deny"), kit_exists: spec.is_some(), env: env_state(dir)? })
}

fn read_spec(dir: &Path) -> Result<Option<Value>, String> {
    let p = spec_path(dir);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let v: Value = serde_yaml::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    if !v.is_mapping() {
        return Err(format!("{}: not a kit spec", p.display()));
    }
    if v.get("schemaVersion").and_then(Value::as_str).unwrap_or("1") == "1" {
        return Err(format!("{}: a schema 1 kit; osbx-gui writes schema 2 (permissions.network)", p.display()));
    }
    Ok(Some(v))
}

/// Add `entry` to the project's allow or deny list (unless it is there already).
pub fn add(dir: &Path, allow: bool, entry: Entry) -> Result<bool, String> {
    edit(dir, allow, |list| {
        if list.contains(&entry) {
            return false;
        }
        list.push(entry);
        true
    })
}

pub fn remove(dir: &Path, allow: bool, entry: &Entry) -> Result<bool, String> {
    edit(dir, allow, |list| {
        let n = list.len();
        list.retain(|e| e != entry);
        list.len() != n
    })
}

fn edit(dir: &Path, allow: bool, f: impl FnOnce(&mut Vec<Entry>) -> bool) -> Result<bool, String> {
    let mut spec = read_spec(dir)?.unwrap_or_else(new_spec);
    let key = if allow { "allow" } else { "deny" };
    let net = spec
        .as_mapping_mut()
        .and_then(|m| mapping_at(m, "permissions"))
        .and_then(|m| mapping_at(m, "network"))
        .ok_or("spec.yaml: permissions.network is not a mapping")?;
    let mut list: Vec<Entry> =
        net.get(key).and_then(Value::as_sequence).into_iter().flatten().filter_map(Entry::from_yaml).collect();
    if !f(&mut list) {
        return Ok(false);
    }
    net.insert(key.into(), Value::Sequence(list.iter().map(Entry::to_yaml).collect()));
    let other = if allow { "deny" } else { "allow" };
    if !net.contains_key(other) {
        net.insert(other.into(), Value::Sequence(vec![]));
    }
    let text = serde_yaml::to_string(&spec).map_err(|e| e.to_string())?;
    let p = spec_path(dir);
    std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| format!("{}: {e}", p.display()))?;
    write_atomic(&p, &format!("{HEADER}{text}"))?;
    Ok(true)
}

fn new_spec() -> Value {
    serde_yaml::from_str(
        "schemaVersion: \"2\"\nkind: mixin\nname: project-network\ndescription: Network access this project needs\npermissions:\n  network:\n    allow: []\n    deny: []\n",
    )
    .unwrap()
}

/// The mapping at `key` in `m`, created if missing; `None` if `key` holds something else.
fn mapping_at<'a>(m: &'a mut Mapping, key: &str) -> Option<&'a mut Mapping> {
    if !m.contains_key(key) || m.get(key).is_some_and(Value::is_null) {
        m.insert(key.into(), Value::Mapping(Mapping::new()));
    }
    m.get_mut(key)?.as_mapping_mut()
}

fn env_state(dir: &Path) -> Result<EnvState, String> {
    let p = dir.join(ENV_FILE);
    match std::fs::read_to_string(&p) {
        Ok(t) => Ok(if references_kit(&t) { EnvState::Referenced } else { EnvState::NotReferenced }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(EnvState::Missing),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn references_kit(env_yaml: &str) -> bool {
    let Ok(v) = serde_yaml::from_str::<Value>(env_yaml) else { return false };
    let is_ref = |s: &str| s.trim_end_matches('/') == KIT_REF || s.trim_end_matches('/') == KIT_DIR;
    v.get("kits").and_then(Value::as_sequence).into_iter().flatten().any(|k| match k {
        Value::String(s) => is_ref(s),
        Value::Mapping(m) => m.get("source").and_then(Value::as_str).is_some_and(is_ref),
        _ => false,
    })
}

/// List the kit in the project's `sbxenv.yaml`, creating a minimal one for `agent` if missing.
pub fn reference(dir: &Path, agent: &str) -> Result<(), String> {
    let p = dir.join(ENV_FILE);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => add_kit_reference(&t)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let agent = if agent.is_empty() { "claude" } else { agent };
            format!("schemaVersion: \"1\"\nagent: {agent}\nworkspace: .\nkits:\n  - {KIT_REF}\n")
        }
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    write_atomic(&p, &text)
}

/// Add the kit to `kits:` by editing the text, so the rest of the file (and
/// its comments) stays as it is. The result is parsed again to make sure.
fn add_kit_reference(text: &str) -> Result<String, String> {
    if references_kit(text) {
        return Ok(text.to_string());
    }
    serde_yaml::from_str::<Value>(text).map_err(|e| format!("sbxenv.yaml: {e}"))?;
    let lines: Vec<&str> = text.lines().collect();
    let item = format!("- {KIT_REF}");
    let out = match lines.iter().position(|l| l.starts_with("kits:")) {
        None => {
            let sep = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
            format!("{text}{sep}kits:\n  {item}\n")
        }
        Some(i) => {
            let rest = lines[i]["kits:".len()..].trim();
            let mut lines: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            if rest.is_empty() || rest.starts_with('#') {
                // Block list: match the indent of the first item, if any.
                let indent = lines
                    .get(i + 1)
                    .filter(|l| l.trim_start().starts_with("- "))
                    .map(|l| l.len() - l.trim_start().len())
                    .unwrap_or(2);
                lines.insert(i + 1, format!("{}{item}", " ".repeat(indent)));
            } else if let Some(body) = rest.strip_prefix('[') {
                let sep = if body.trim_start().starts_with(']') { "" } else { ", " };
                lines[i] = format!("kits: [{KIT_REF}{sep}{}", body.trim_start());
            } else {
                return Err("sbxenv.yaml: can't add to this `kits:` value; add ./.sbx/network to it by hand".into());
            }
            let mut s = lines.join("\n");
            if text.ends_with('\n') {
                s.push('\n');
            }
            s
        }
    };
    if !references_kit(&out) {
        return Err("sbxenv.yaml: couldn't add the kit to `kits:`; add ./.sbx/network to it by hand".into());
    }
    Ok(out)
}

fn write_atomic(p: &Path, text: &str) -> Result<(), String> {
    let tmp = p.with_extension("yaml.tmp");
    std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, p)).map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("osbx-gui-project-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn entries() {
        let e = Entry::new("a.com, b.com", "", "").unwrap();
        assert_eq!(e.display(), "a.com, b.com");
        assert_eq!(e.rule_args(true, Some("box")), [["policy", "allow", "network", "a.com,b.com", "--sandbox", "box"]]);
        let e = Entry::new("api.x.io", "", "/v1/**").unwrap();
        assert_eq!(e.methods, ["ANY"]);
        assert_eq!(e.rule_args(false, None), [["policy", "deny", "network", "api.x.io", "--method", "ANY", "--path", "/v1/**"]]);
        assert_eq!(Entry::new("x", "get post", "").unwrap().display(), "GET,POST x /**");
        assert!(Entry::new(" ", "", "").is_err());
        assert!(Entry::new("x", "", "v1").is_err());
        let r = crate::cli::PolicyRule {
            resource: "gh.com".into(),
            methods: Some(vec!["*".into()]),
            path: Some("/r/**".into()),
            ..Default::default()
        };
        assert_eq!(Entry::from_rule(&r), Entry { hosts: vec!["gh.com".into()], methods: vec!["ANY".into()], paths: vec!["/r/**".into()] });
    }

    #[test]
    fn writes_and_reads_the_kit() {
        let d = tmp("kit");
        let p = load(&d).unwrap();
        assert!(!p.kit_exists && p.allow.is_empty() && p.env == EnvState::Missing);
        assert!(add(&d, true, Entry::new("api.example.com", "", "").unwrap()).unwrap());
        assert!(!add(&d, true, Entry::new("api.example.com", "", "").unwrap()).unwrap());
        assert!(add(&d, true, Entry::new("github.com", "GET", "/repos/**").unwrap()).unwrap());
        assert!(add(&d, false, Entry::new("evil.test", "", "").unwrap()).unwrap());
        let text = std::fs::read_to_string(d.join(".sbx/network/spec.yaml")).unwrap();
        assert!(text.starts_with("# Network access"), "{text}");
        assert!(text.contains("kind: mixin"), "{text}");
        let p = load(&d).unwrap();
        assert_eq!(p.allow.len(), 2);
        assert_eq!(p.allow[1].paths, ["/repos/**"]);
        assert_eq!(p.deny[0].hosts, ["evil.test"]);
        assert_eq!(p.rule_args("box").len(), 3);
        assert!(remove(&d, true, &p.allow[0]).unwrap());
        assert_eq!(load(&d).unwrap().allow.len(), 1);

        // Fields a person added survive an edit.
        let sp = d.join(".sbx/network/spec.yaml");
        let t = std::fs::read_to_string(&sp).unwrap().replace("name: project-network", "name: project-network\ndisplayName: Mine");
        std::fs::write(&sp, t).unwrap();
        add(&d, true, Entry::new("c.com", "", "").unwrap()).unwrap();
        assert!(std::fs::read_to_string(&sp).unwrap().contains("displayName: Mine"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rejects_v1_kits() {
        let d = tmp("v1");
        std::fs::create_dir_all(d.join(".sbx/network")).unwrap();
        std::fs::write(d.join(".sbx/network/spec.yaml"), "schemaVersion: \"1\"\nkind: mixin\nname: x\n").unwrap();
        assert!(load(&d).unwrap_err().contains("schema 1"));
        assert!(add(&d, true, Entry::new("a", "", "").unwrap()).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn references_the_kit_in_sbxenv() {
        let ok = |before: &str, after: &str| assert_eq!(add_kit_reference(before).unwrap(), after, "{before}");
        ok("agent: claude\n", "agent: claude\nkits:\n  - ./.sbx/network\n");
        ok("agent: claude", "agent: claude\nkits:\n  - ./.sbx/network\n");
        ok("agent: claude\nkits:\n    - ./k\nenv: {}\n", "agent: claude\nkits:\n    - ./.sbx/network\n    - ./k\nenv: {}\n");
        ok("kits: # mine\n- ./k\n", "kits: # mine\n- ./.sbx/network\n- ./k\n");
        ok("kits: [./k, org/x:1]\n", "kits: [./.sbx/network, ./k, org/x:1]\n");
        ok("kits: []\n", "kits: [./.sbx/network]\n");
        ok("kits:\n  - ./.sbx/network/\n", "kits:\n  - ./.sbx/network/\n");
        ok("kits:\n  - source: ./.sbx/network\n", "kits:\n  - source: ./.sbx/network\n");
        assert!(add_kit_reference("kits: {a: 1}\n").is_err());
        assert!(add_kit_reference("kits: [\n").is_err());

        let d = tmp("env");
        reference(&d, "codex").unwrap();
        let t = std::fs::read_to_string(d.join("sbxenv.yaml")).unwrap();
        assert_eq!(t, "schemaVersion: \"1\"\nagent: codex\nworkspace: .\nkits:\n  - ./.sbx/network\n");
        assert_eq!(load(&d).unwrap().env, EnvState::Referenced);
        std::fs::write(d.join("sbxenv.yaml"), "# my env\nschemaVersion: \"1\"\nagent: claude\n").unwrap();
        assert_eq!(load(&d).unwrap().env, EnvState::NotReferenced);
        reference(&d, "claude").unwrap();
        let t = std::fs::read_to_string(d.join("sbxenv.yaml")).unwrap();
        assert!(t.starts_with("# my env\n") && references_kit(&t));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
