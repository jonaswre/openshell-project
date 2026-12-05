//! Parsers for sbx flag syntax: sandbox names, memory and CPU limits,
//! environment variables, port specs and workspace specs. Everything here is
//! pure so it can be unit-tested without a gateway.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ------------------------------------------------------------------ names

/// sbx: 2–63 ASCII letters, numbers, hyphens or periods; each dot-separated
/// part starts and ends with a letter or number; `default` is reserved.
pub fn validate_name(name: &str) -> Result<()> {
    let bad = |why: &str| -> Result<()> {
        bail!("invalid sandbox name {name:?}: {why} (2–63 ASCII letters, numbers, hyphens or periods)")
    };
    if !(2..=63).contains(&name.len()) {
        return bad("length must be 2–63");
    }
    if name == "default" {
        return bad("`default` is reserved");
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return bad("unsupported character");
    }
    for part in name.split('.') {
        let ok = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        if !ok(part.chars().next()) || !ok(part.chars().last()) {
            return bad("each dot-separated part must start and end with a letter or number");
        }
    }
    Ok(())
}

/// sbx default name: `<agent>-<workdir>`, made valid.
pub fn default_name(agent: &str, workspace: Option<&Path>) -> String {
    let base = workspace
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sandbox".into());
    let mut out = String::new();
    for c in format!("{agent}-{base}").chars() {
        let c = if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' };
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    let mut out = out.trim_end_matches('-').to_string();
    out.truncate(63);
    let out = out.trim_end_matches('-').to_string();
    if out.len() < 2 { format!("{agent}-sandbox") } else { out }
}

/// OpenShell 0.1.x rejects sandbox names longer than this.
pub const OPENSHELL_MAX_NAME: usize = 19;

/// The OpenShell sandbox name for an sbx name. Names OpenShell accepts as-is
/// are kept; others are lowercased, shortened and suffixed with a stable hash
/// of the full sbx name so distinct sbx names never collide.
pub fn openshell_id(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    let out = out.trim_end_matches('-').to_string();
    if out == name && !out.is_empty() && out.len() <= OPENSHELL_MAX_NAME {
        return out;
    }
    // FNV-1a over the original name: stable across runs and platforms.
    let hash = name.bytes().fold(0x811c9dc5u32, |h, b| (h ^ b as u32).wrapping_mul(0x01000193));
    let keep = OPENSHELL_MAX_NAME - 5;
    let prefix = if out.len() > keep { &out[..keep] } else { &out[..] };
    let prefix = prefix.trim_end_matches('-');
    if prefix.is_empty() { format!("osbx-{:04x}", hash & 0xffff) } else { format!("{prefix}-{:04x}", hash & 0xffff) }
}

// ------------------------------------------------------- memory and CPUs

const MIB: u64 = 1024 * 1024;

/// sbx `--memory` (binary units: `512m`, `8g`, `1.5g`, `1024k`, plain bytes)
/// to an OpenShell quantity (`512Mi`, `8Gi`). Enforces sbx's 512 MiB minimum.
pub fn memory(s: &str) -> Result<String> {
    let t = s.trim().to_ascii_lowercase();
    let t = t.strip_suffix("ib").or_else(|| t.strip_suffix('b')).or_else(|| t.strip_suffix('i')).unwrap_or(&t);
    let (num, mult) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 1024u64),
        Some('m') => (&t[..t.len() - 1], MIB),
        Some('g') => (&t[..t.len() - 1], MIB * 1024),
        Some('t') => (&t[..t.len() - 1], MIB * 1024 * 1024),
        _ => (t, 1),
    };
    let n: f64 = num.trim().parse().with_context(|| format!("invalid memory value {s:?} (e.g. 512m, 8g)"))?;
    if !n.is_finite() || n <= 0.0 {
        bail!("invalid memory value {s:?}");
    }
    let bytes = (n * mult as f64).round() as u64;
    if bytes < 512 * MIB {
        bail!("memory {s:?} is below the 512 MiB minimum");
    }
    if bytes % (MIB * 1024) == 0 {
        Ok(format!("{}Gi", bytes / (MIB * 1024)))
    } else if bytes % MIB == 0 {
        Ok(format!("{}Mi", bytes / MIB))
    } else {
        Ok(format!("{}Ki", bytes.div_ceil(1024)))
    }
}

/// sbx `--cpus`: `0` means automatic (no limit passed).
pub fn cpus(s: &str) -> Result<Option<String>> {
    let t = s.trim();
    if let Some(milli) = t.strip_suffix('m') {
        let m: u64 = milli.parse().with_context(|| format!("invalid --cpus {s:?}"))?;
        return Ok((m > 0).then(|| format!("{m}m")));
    }
    let n: f64 = t.parse().with_context(|| format!("invalid --cpus {s:?}"))?;
    if !n.is_finite() || n < 0.0 {
        bail!("invalid --cpus {s:?}");
    }
    Ok((n > 0.0).then(|| t.to_string()))
}

// --------------------------------------------------------------- env vars

/// Parse a Docker env file: `KEY=VALUE`, or a bare `KEY` taken from `lookup`.
/// Blank lines and `#` comments are skipped.
pub fn env_file(text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    for (i, line) in text.lines().enumerate() {
        let l = line.trim_start();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(kv) = env_pair(l, lookup).with_context(|| format!("line {}", i + 1))? {
            out.push(kv);
        }
    }
    Ok(out)
}

/// `KEY=VALUE` or `KEY` (value from `lookup`; skipped when unset, like Docker).
pub fn env_pair(s: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<Option<(String, String)>> {
    let (k, v) = match s.split_once('=') {
        Some((k, v)) => (k, Some(v.to_string())),
        None => (s, None),
    };
    if k.is_empty() || k.chars().any(char::is_whitespace) {
        bail!("invalid environment variable {s:?}");
    }
    Ok(match v {
        Some(v) => Some((k.to_string(), v)),
        None => lookup(k).map(|v| (k.to_string(), v)),
    })
}

/// sbx precedence: files in order (later wins), then `-e` (wins over files).
pub fn merge_env(
    files: &[PathBuf],
    flags: &[String],
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<(String, String)>> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut order: Vec<String> = vec![];
    let mut put = |k: String, v: String| {
        if !map.contains_key(&k) {
            order.push(k.clone());
        }
        map.insert(k, v);
    };
    for f in files {
        let text = std::fs::read_to_string(f).with_context(|| format!("--env-file {}", f.display()))?;
        for (k, v) in env_file(&text, lookup).with_context(|| format!("--env-file {}", f.display()))? {
            put(k, v);
        }
    }
    for e in flags {
        if let Some((k, v)) = env_pair(e, lookup)? {
            put(k, v);
        }
    }
    Ok(order.into_iter().map(|k| { let v = map[&k].clone(); (k, v) }).collect())
}

pub fn env_lookup(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

// ------------------------------------------------------------------ ports

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Tcp4,
    Tcp6,
    Udp,
    Udp4,
    Udp6,
}

impl Proto {
    pub fn is_udp(self) -> bool {
        matches!(self, Proto::Udp | Proto::Udp4 | Proto::Udp6)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Tcp4 => "tcp4",
            Proto::Tcp6 => "tcp6",
            Proto::Udp => "udp",
            Proto::Udp4 => "udp4",
            Proto::Udp6 => "udp6",
        }
    }
}

/// `[[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTOCOL]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpec {
    pub host_ip: Option<String>,
    pub host_port: Option<u16>,
    pub sandbox_port: u16,
    pub proto: Option<Proto>,
}

impl PortSpec {
    /// Protocol after sbx defaulting: tcp4, or tcp6 for an IPv6 HOST_IP.
    pub fn effective_proto(&self) -> Proto {
        self.proto.unwrap_or(match &self.host_ip {
            Some(ip) if ip.contains(':') => Proto::Tcp6,
            _ => Proto::Tcp4,
        })
    }

    /// Host addresses to bind, expanded like sbx.
    pub fn bind_addrs(&self) -> Vec<String> {
        if let Some(ip) = &self.host_ip {
            return vec![ip.clone()];
        }
        match self.effective_proto() {
            Proto::Tcp | Proto::Udp => vec!["127.0.0.1".into(), "::1".into()],
            Proto::Tcp6 | Proto::Udp6 => vec!["::1".into()],
            _ => vec!["127.0.0.1".into()],
        }
    }
}

pub fn port_spec(s: &str) -> Result<PortSpec> {
    let err = || format!("invalid port spec {s:?} (want [[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/PROTOCOL])");
    let (body, proto) = match s.rsplit_once('/') {
        Some((b, p)) => {
            let proto = match p.to_ascii_lowercase().as_str() {
                "tcp" => Proto::Tcp,
                "tcp4" => Proto::Tcp4,
                "tcp6" => Proto::Tcp6,
                "udp" => Proto::Udp,
                "udp4" => Proto::Udp4,
                "udp6" => Proto::Udp6,
                _ => bail!("{}: unsupported protocol {p:?}", err()),
            };
            (b, Some(proto))
        }
        None => (s, None),
    };
    // A bracketed IPv6 host address: [::1]:8080:80
    let (host_ip, rest) = if let Some(r) = body.strip_prefix('[') {
        let (ip, rest) = r.split_once(']').with_context(err)?;
        let rest = rest.strip_prefix(':').with_context(err)?;
        (Some(ip.to_string()), rest)
    } else {
        (None, body)
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let port = |p: &str| -> Result<u16> {
        let n: u16 = p.parse().with_context(err)?;
        if n == 0 { bail!("{}: port 0", err()) } else { Ok(n) }
    };
    let (host_ip, host_port, sandbox_port) = match (host_ip, parts.as_slice()) {
        (None, [sp]) => (None, None, port(sp)?),
        (None, [hp, sp]) => (None, Some(port(hp)?), port(sp)?),
        (None, [ip, hp, sp]) => {
            let hp = if hp.is_empty() { None } else { Some(port(hp)?) };
            (Some(ip.to_string()), hp, port(sp)?)
        }
        (Some(ip), [hp, sp]) => {
            let hp = if hp.is_empty() { None } else { Some(port(hp)?) };
            (Some(ip), hp, port(sp)?)
        }
        _ => bail!("{}", err()),
    };
    if let Some(ip) = &host_ip {
        if ip.parse::<std::net::IpAddr>().is_err() {
            bail!("{}: {ip:?} is not an IP address", err());
        }
    }
    Ok(PortSpec { host_ip, host_port, sandbox_port, proto })
}

// ------------------------------------------------------------- workspaces

/// `PATH[:TARGET][:ro]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsSpec {
    pub host: PathBuf,
    /// Absolute path inside the sandbox; `None` = same as the host path.
    pub target: Option<String>,
    pub read_only: bool,
}

pub fn ws_spec(s: &str) -> Result<WsSpec> {
    let mut rest = s;
    let mut read_only = false;
    if let Some(r) = rest.strip_suffix(":ro") {
        rest = r;
        read_only = true;
    } else if let Some(r) = rest.strip_suffix(":rw") {
        rest = r;
    }
    let mut target = None;
    if let Some((h, t)) = rest.rsplit_once(':') {
        if t.starts_with('/') && !h.is_empty() {
            target = Some(t.trim_end_matches('/').to_string()).filter(|t| !t.is_empty()).or(Some("/".into()));
            rest = h;
        }
    }
    if rest.is_empty() {
        bail!("invalid workspace {s:?} (want PATH[:TARGET][:ro])");
    }
    Ok(WsSpec { host: PathBuf::from(rest), target, read_only })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["ab", "my-proj", "a.b-c", "A1", &"x".repeat(63)] {
            validate_name(ok).unwrap();
        }
        for bad in ["a", "default", "-ab", "ab-", "a..b", "a_b", "a.-b", &"x".repeat(64)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
        assert_eq!(default_name("claude", Some(Path::new("/x/My_Proj.v2"))), "claude-my-proj-v2");
        assert_eq!(default_name("shell", None), "shell-sandbox");
    }

    #[test]
    fn ids() {
        assert_eq!(openshell_id("claude-proj"), "claude-proj");
        let a = openshell_id("my.proj");
        let b = openshell_id("my-proj");
        assert_eq!(b, "my-proj");
        assert_ne!(a, b);
        assert!(a.starts_with("my-proj-") && a.len() <= OPENSHELL_MAX_NAME, "{a}");
        let long = openshell_id("claude-my-very-long-project-name");
        assert!(long.len() <= OPENSHELL_MAX_NAME && long.starts_with("claude-my-very"), "{long}");
        assert_ne!(openshell_id("Claude-X"), openshell_id("claude-x"));
    }

    #[test]
    fn mem() {
        assert_eq!(memory("8g").unwrap(), "8Gi");
        assert_eq!(memory("512m").unwrap(), "512Mi");
        assert_eq!(memory("1.5g").unwrap(), "1536Mi");
        assert_eq!(memory("16Gi").unwrap(), "16Gi");
        assert_eq!(memory("2GB").unwrap(), "2Gi");
        assert_eq!(memory("1048576k").unwrap(), "1Gi");
        assert!(memory("256m").is_err());
        assert!(memory("lots").is_err());
        assert_eq!(cpus("0").unwrap(), None);
        assert_eq!(cpus("2.5").unwrap().as_deref(), Some("2.5"));
        assert_eq!(cpus("500m").unwrap().as_deref(), Some("500m"));
        assert!(cpus("-1").is_err());
    }

    #[test]
    fn env() {
        let look = |k: &str| (k == "HOME_X").then(|| "/h".to_string());
        let f = env_file("# c\n\nA=1\nHOME_X\nMISSING\nB= sp \n", &look).unwrap();
        assert_eq!(f, vec![("A".into(), "1".into()), ("HOME_X".into(), "/h".into()), ("B".into(), " sp ".into())]);
        assert!(env_pair("=x", &look).is_err());
    }

    #[test]
    fn ports() {
        let p = port_spec("8080").unwrap();
        assert_eq!((p.host_port, p.sandbox_port, p.effective_proto()), (None, 8080, Proto::Tcp4));
        assert_eq!(p.bind_addrs(), ["127.0.0.1"]);
        let p = port_spec("3000:8080").unwrap();
        assert_eq!((p.host_port, p.sandbox_port), (Some(3000), 8080));
        let p = port_spec("0.0.0.0:3000:8080/tcp").unwrap();
        assert_eq!(p.host_ip.as_deref(), Some("0.0.0.0"));
        assert_eq!(p.bind_addrs(), ["0.0.0.0"]);
        let p = port_spec("[::1]:3000:80").unwrap();
        assert_eq!(p.effective_proto(), Proto::Tcp6);
        let p = port_spec("127.0.0.1::80").unwrap();
        assert_eq!(p.host_port, None);
        assert!(port_spec("9090/udp").unwrap().effective_proto().is_udp());
        assert_eq!(port_spec("80/tcp").unwrap().bind_addrs(), ["127.0.0.1", "::1"]);
        for bad in ["", "x", "1:2:3:4", "80/sctp", "nothost:1:2", "0"] {
            assert!(port_spec(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn workspaces() {
        assert_eq!(ws_spec("/a/b").unwrap(), WsSpec { host: "/a/b".into(), target: None, read_only: false });
        assert_eq!(ws_spec("/a:ro").unwrap(), WsSpec { host: "/a".into(), target: None, read_only: true });
        assert_eq!(
            ws_spec("./data:/workspace/data:ro").unwrap(),
            WsSpec { host: "./data".into(), target: Some("/workspace/data".into()), read_only: true }
        );
        assert_eq!(ws_spec("rel:/t").unwrap().target.as_deref(), Some("/t"));
    }
}
