//! sbx network policy on OpenShell.
//!
//! osbx keeps sbx's model, a global policy preset plus global and
//! sandbox-scoped allow/deny rules, in `$XDG_STATE_HOME/osbx/policy.json`,
//! and renders the effective rules of each sandbox into a complete OpenShell
//! policy (`openshell policy set`). OpenShell is allow-list based, so:
//!
//! - a deny that covers an allow removes it;
//! - a deny inside a broader allow becomes an inspected endpoint whose
//!   `deny_rules` block every request (deny rules always win in OpenShell);
//! - IP/CIDR rules become `allowed_ips` ranges, and `**` becomes every
//!   routable IPv4 range on every port.
//!
//! OpenShell has no UDP egress; UDP rules are stored for sbx compatibility
//! but render nothing.

use crate::state;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::net::Ipv4Addr;

// ------------------------------------------------------------------ model

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    AllowAll,
    Balanced,
    DenyAll,
}

impl Preset {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "allow-all" => Preset::AllowAll,
            "balanced" => Preset::Balanced,
            "deny-all" => Preset::DenyAll,
            _ => bail!("unknown policy {s:?}; use allow-all, balanced or deny-all"),
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Preset::AllowAll => "allow-all",
            Preset::Balanced => "balanced",
            Preset::DenyAll => "deny-all",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Http {
    /// Upper-case methods; `*` = any.
    pub methods: Vec<String>,
    pub path: String,
    #[serde(default)]
    pub query: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub decision: Decision,
    /// One network resource: host pattern, IP, CIDR or `**`, optional port.
    pub resource: String,
    /// sbx sandbox name; `None` = global.
    #[serde(default)]
    pub sandbox: Option<String>,
    pub protocols: Vec<String>,
    #[serde(default)]
    pub http: Option<Http>,
    /// default, added, provisioned or approval.
    pub created_via: String,
    pub created_at: u64,
}

impl Rule {
    pub fn policy_name(&self) -> &'static str {
        match (&self.sandbox, self.created_via.as_str()) {
            (None, "default") => "default",
            (None, _) => "global",
            (Some(_), _) => "local",
        }
    }
    pub fn scope(&self) -> String {
        self.sandbox.clone().unwrap_or_else(|| "all sandboxes".into())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub preset: Option<Preset>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// OpenShell rule chunks already turned into rules (see `harvest`).
    #[serde(default)]
    pub harvested: Vec<String>,
}

fn path() -> std::path::PathBuf {
    state::state_dir().join("policy.json")
}

fn marker() -> std::path::PathBuf {
    state::state_dir().join("policy.initialized")
}

impl Store {
    /// Load the store, initializing it with the balanced preset on first use.
    pub fn load() -> Result<Store> {
        let mut s: Store = match std::fs::read_to_string(path()) {
            Ok(t) => serde_json::from_str(&t).context("reading the osbx policy store")?,
            Err(_) => Store::default(),
        };
        if s.preset.is_none() {
            s.init(Preset::Balanced);
        }
        Ok(s)
    }

    pub fn save(&self) -> Result<()> {
        let p = path();
        std::fs::create_dir_all(p.parent().unwrap())?;
        std::fs::write(&p, serde_json::to_string_pretty(self)?).with_context(|| format!("writing {}", p.display()))
    }

    pub fn reset() -> Result<()> {
        let _ = std::fs::remove_file(marker());
        match std::fs::remove_file(path()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Was a preset chosen explicitly (`policy init`, `daemon start --policy`,
    /// `setup`)? Until then the balanced preset applies implicitly.
    pub fn is_initialized() -> bool {
        marker().exists()
    }

    pub fn mark_initialized() -> Result<()> {
        std::fs::create_dir_all(state::state_dir())?;
        std::fs::write(marker(), "")?;
        Ok(())
    }

    /// Replace the default rules with `preset`'s.
    pub fn init(&mut self, preset: Preset) {
        self.preset = Some(preset);
        self.rules.retain(|r| r.created_via != "default");
        let now = now();
        let defaults: Vec<&str> = match preset {
            Preset::AllowAll => vec!["**"],
            Preset::Balanced => BALANCED.to_vec(),
            Preset::DenyAll => vec![],
        };
        for (i, host) in defaults.into_iter().enumerate() {
            self.rules.push(Rule {
                id: format!("default-{:03}", i + 1),
                decision: Decision::Allow,
                resource: host.into(),
                sandbox: None,
                protocols: vec!["tcp".into()],
                http: None,
                created_via: "default".into(),
                created_at: now,
            });
        }
    }

    /// Add rules, refusing an opposite decision on the same resource in the
    /// same scope (sbx semantics). Returns the new rule IDs.
    pub fn add(
        &mut self,
        decision: Decision,
        resources: &[String],
        sandbox: Option<&str>,
        protocols: &[String],
        http: Option<Http>,
        created_via: &str,
    ) -> Result<Vec<String>> {
        let mut ids = vec![];
        for res in resources {
            parse_resource(res)?;
            if let Some(r) = self.rules.iter().find(|r| {
                r.resource == *res
                    && r.sandbox.as_deref() == sandbox
                    && r.decision != decision
                    && r.http == http
                    && r.protocols.iter().any(|p| protocols.contains(p))
            }) {
                let scope = sandbox.map(|s| format!(" --sandbox {s}")).unwrap_or_default();
                bail!(
                    "{res} already has a {} rule in this scope; remove it first: osbx policy rm network --id {}{scope}",
                    r.decision.as_str(),
                    r.id
                );
            }
            if let Some(r) = self.rules.iter().find(|r| {
                r.resource == *res && r.sandbox.as_deref() == sandbox && r.decision == decision && r.http == http
                    && r.protocols == protocols
            }) {
                ids.push(r.id.clone());
                continue;
            }
            let id = new_id();
            self.rules.push(Rule {
                id: id.clone(),
                decision,
                resource: res.clone(),
                sandbox: sandbox.map(String::from),
                protocols: protocols.to_vec(),
                http: http.clone(),
                created_via: created_via.into(),
                created_at: now(),
            });
            ids.push(id);
        }
        Ok(ids)
    }

    /// Rules that apply to sbx sandbox `name`, or to the global scope.
    pub fn effective(&self, name: Option<&str>) -> Vec<&Rule> {
        self.rules.iter().filter(|r| r.sandbox.is_none() || r.sandbox.as_deref() == name).collect()
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A random RFC 4122 v4 UUID.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    } else {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
        b = (t ^ (std::process::id() as u128) << 64).to_le_bytes();
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// sbx "balanced": AI services, package registries and source hosting.
pub const BALANCED: &[&str] = &[
    // AI services
    "api.anthropic.com", "console.anthropic.com", "statsig.anthropic.com", "mcp-proxy.anthropic.com",
    "claude.ai", "*.claude.ai", "platform.claude.com", "claude.com", "*.claude.com", "sentry.io", "*.sentry.io",
    "api.openai.com", "auth.openai.com", "openai.com", "chatgpt.com", "*.chatgpt.com", "*.oaistatic.com",
    "generativelanguage.googleapis.com", "oauth2.googleapis.com", "aiplatform.googleapis.com",
    "*.aiplatform.googleapis.com", "vertexai.googleapis.com", "cloudcode-pa.googleapis.com",
    "accounts.google.com", "play.googleapis.com", "daily-cloudcode-pa.googleapis.com",
    "api.githubcopilot.com", "*.githubcopilot.com", "copilot.github.com", "copilot-proxy.githubusercontent.com",
    "api.mistral.ai", "api.groq.com", "api.x.ai", "openrouter.ai", "api.studio.nebius.com",
    "api.tokenfactory.nebius.com", "integrate.api.nvidia.com",
    "api2.cursor.sh", "api3.cursor.sh", "repo42.cursor.sh", "*.cursor.sh", "cursor.com", "*.cursor.com",
    "api.factory.ai", "app.factory.ai", "relay.factory.ai", "*.devin.ai", "*.kiro.dev", "*.amazonaws.com",
    "models.dev",
    // Source hosting
    "github.com", "*.github.com", "*.githubusercontent.com", "codeload.github.com", "gist.github.com",
    "ghcr.io", "*.ghcr.io", "gitlab.com", "*.gitlab.com", "bitbucket.org",
    // Package registries
    "registry.npmjs.org", "*.npmjs.org", "registry.yarnpkg.com", "*.yarnpkg.com", "nodejs.org",
    "pypi.org", "files.pythonhosted.org", "*.pythonhosted.org", "download.pytorch.org", "pypi.nvidia.com",
    "conda.anaconda.org", "repo.anaconda.com", "astral.sh", "*.astral.sh",
    "crates.io", "static.crates.io", "index.crates.io", "static.rust-lang.org", "sh.rustup.rs",
    "proxy.golang.org", "sum.golang.org", "go.dev", "dl.google.com",
    "rubygems.org", "*.rubygems.org", "repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org",
    "services.gradle.org", "api.nuget.org", "packagist.org", "repo.packagist.org", "hex.pm", "*.hex.pm",
    "deb.debian.org", "security.debian.org", "archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com",
    "deb.nodesource.com", "dl-cdn.alpinelinux.org", "developer.download.nvidia.com",
    "registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com",
    "huggingface.co", "*.huggingface.co", "*.hf.co",
    // mise version lookups (the tools themselves come from the hosts above)
    "mise.jdx.dev", "mise-versions.jdx.dev",
];

// --------------------------------------------------------------- resources

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `**`: every host.
    All,
    /// Hostname or glob.
    Host(String),
    /// IPv4/IPv6 literal.
    Ip(String),
    /// IPv4 range.
    Cidr(u32, u32),
    /// IPv6 CIDR (stored, cannot be rendered: sandboxes are IPv4-only).
    Cidr6(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub target: Target,
    /// `None` = every port.
    pub port: Option<u16>,
}

/// Validate and parse an sbx network resource.
pub fn parse_resource(s: &str) -> Result<Resource> {
    let bad = |why: &str| -> Result<Resource> { bail!("invalid network resource {s:?}: {why}") };
    let s = s.trim();
    if s.is_empty() {
        return bad("empty");
    }
    if s == "*" {
        return bad("a bare `*` is not allowed; use `**` to allow all hosts");
    }
    if s.contains('\\') {
        return bad("escaped glob characters are not supported");
    }
    // [v6]:port
    if let Some(r) = s.strip_prefix('[') {
        let Some((ip, rest)) = r.split_once(']') else { return bad("unterminated `[`") };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return bad("not an IPv6 address");
        }
        let port = match rest.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p > 0).with_context(|| format!("invalid port in {s:?}"))?),
            None if rest.is_empty() => None,
            None => return bad("unexpected text after `]`"),
        };
        return Ok(Resource { target: Target::Ip(ip.into()), port });
    }
    if let Some((ip, bits)) = s.split_once('/') {
        let bits: u8 = bits.parse().with_context(|| format!("invalid prefix length in {s:?}"))?;
        if let Ok(v4) = ip.parse::<Ipv4Addr>() {
            if bits > 32 {
                return bad("prefix length above 32");
            }
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            let lo = u32::from(v4) & mask;
            return Ok(Resource { target: Target::Cidr(lo, lo | !mask), port: None });
        }
        if ip.parse::<std::net::Ipv6Addr>().is_ok() && bits <= 128 {
            return Ok(Resource { target: Target::Cidr6(s.into()), port: None });
        }
        return bad("invalid CIDR prefix");
    }
    if s.matches(':').count() > 1 {
        if s.parse::<std::net::Ipv6Addr>().is_ok() {
            return bad("an IPv6 address needs brackets with a port ([2001:db8::1]:443) or a prefix (2001:db8::1/128)");
        }
        return bad("unexpected `:`");
    }
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => {
            let p: u16 = p.parse().ok().filter(|p| *p > 0).with_context(|| format!("invalid port in {s:?}"))?;
            (h, Some(p))
        }
        None => (s, None),
    };
    if host == "**" {
        return Ok(Resource { target: Target::All, port });
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(Resource { target: Target::Ip(host.into()), port });
    }
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || "-.*?[]!_".contains(c)) {
        return bad("unsupported character");
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return bad("empty DNS label");
    }
    if labels.iter().skip(1).any(|l| l.contains("**")) || (labels[0].contains("**") && labels[0] != "**") {
        return bad("`**` must be the whole first label");
    }
    let wild = host.contains(['*', '?', '[']);
    if wild && labels.len() < 3 {
        return bad("OpenShell needs at least three DNS labels in a wildcard host (e.g. *.example.com)");
    }
    if wild && labels.last().is_some_and(|l| l.contains(['*', '?', '['])) {
        return bad("the top-level domain cannot be a wildcard");
    }
    Ok(Resource { target: Target::Host(host.to_ascii_lowercase()), port })
}

/// A drafted or approved OpenShell rule chunk (`openshell rule get`).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Chunk {
    pub id: String,
    pub status: String,
    pub rule: String,
    pub binary: String,
    pub endpoints: Vec<String>,
    pub rationale: String,
}

pub fn parse_chunks(text: &str) -> Vec<Chunk> {
    let mut out = vec![];
    let mut cur: Option<Chunk> = None;
    for l in text.lines().map(str::trim) {
        if let Some(id) = l.strip_prefix("Chunk:") {
            out.extend(cur.take());
            cur = Some(Chunk { id: id.trim().into(), ..Default::default() });
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        let field = |p: &str| l.strip_prefix(p).map(|v| v.trim().to_string());
        if let Some(v) = field("Status:") {
            c.status = v;
        } else if let Some(v) = field("Rule:") {
            c.rule = v;
        } else if let Some(v) = field("Binary:") {
            c.binary = v;
        } else if let Some(v) = field("Rationale:") {
            c.rationale = v;
        } else if let Some(v) = field("Endpoints:") {
            // "pypi.org:443 [L4, no HTTP method/path filter], x.io:443 [...]"
            let mut plain = String::new();
            let mut depth = 0i32;
            for ch in v.chars() {
                match ch {
                    '[' => depth += 1,
                    ']' => depth -= 1,
                    _ if depth == 0 => plain.push(ch),
                    _ => {}
                }
            }
            c.endpoints = plain.split(',').filter_map(|e| e.split_whitespace().next()).map(String::from).collect();
        }
    }
    out.extend(cur);
    out
}

/// `host:443` -> `host`; other ports stay.
pub fn endpoint_resource(e: &str) -> String {
    e.strip_suffix(":443").unwrap_or(e).to_string()
}

// ---------------------------------------------------------------- matching

/// Match one DNS label against a glob label (`*`, `?`, `[a-z]`, `[!x]`).
fn label_match(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => label_match(&p[1..], s) || (!s.is_empty() && label_match(p, &s[1..])),
        (Some(b'?'), Some(_)) => label_match(&p[1..], &s[1..]),
        (Some(b'['), Some(c)) => {
            let Some(end) = p.iter().position(|x| *x == b']') else { return false };
            let mut class = &p[1..end];
            let negate = class.first() == Some(&b'!');
            if negate {
                class = &class[1..];
            }
            let mut hit = false;
            let mut i = 0;
            while i < class.len() {
                if i + 2 < class.len() && class[i + 1] == b'-' {
                    hit |= class[i] <= *c && *c <= class[i + 2];
                    i += 3;
                } else {
                    hit |= class[i] == *c;
                    i += 1;
                }
            }
            hit != negate && label_match(&p[end + 1..], &s[1..])
        }
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b) && label_match(&p[1..], &s[1..]),
        _ => false,
    }
}

/// Does host glob `pattern` match `host`? `**` (first label) matches one or
/// more labels.
pub fn host_match(pattern: &str, host: &str) -> bool {
    let p: Vec<&str> = pattern.split('.').collect();
    let h: Vec<&str> = host.split('.').collect();
    if p.first() == Some(&"**") {
        let rest = &p[1..];
        return h.len() > rest.len()
            && rest.iter().rev().zip(h.iter().rev()).all(|(a, b)| label_match(a.as_bytes(), b.as_bytes()));
    }
    p.len() == h.len() && p.iter().zip(&h).all(|(a, b)| label_match(a.as_bytes(), b.as_bytes()))
}

fn host_overlap(a: &str, b: &str) -> bool {
    host_match(a, b) || host_match(b, a)
}

// --------------------------------------------------------------- rendering

/// Ports for `**` (every host, no port named). Listing all 65535 makes the
/// policy too large for the gateway's gRPC limits, so this is every
/// well-known port plus the common development and service ports; name a
/// port (`**:12345`, `host:12345`) for anything else.
fn all_ports() -> Vec<u16> {
    let mut v: Vec<u16> = (1..=1024).collect();
    v.extend([
        1080, 1194, 1433, 1521, 1883, 2049, 2181, 2222, 2375, 2376, 2377, 3000, 3001, 3002, 3003, 3004, 3005, 3306,
        3389, 3478, 4000, 4200, 4222, 4318, 4317, 4443, 4444, 5000, 5001, 5005, 5173, 5222, 5349, 5432, 5433, 5555,
        5601, 5672, 5900, 5984, 6000, 6060, 6380, 6379, 6660, 6667, 6697, 7000, 7001, 7070, 7233, 7474, 7687, 8000,
        8001, 8008, 8025, 8080, 8081, 8082, 8083, 8086, 8088, 8089, 8090, 8091, 8123, 8181, 8200, 8222, 8443, 8500,
        8529, 8761, 8787, 8800, 8880, 8883, 8888, 8983, 9000, 9001, 9042, 9043, 9090, 9091, 9092, 9093, 9100, 9200,
        9229, 9300, 9418, 9443, 9999, 10000, 11211, 11434, 15672, 16686, 18080, 19000, 25565, 27017, 27018, 28015,
        50000, 50051,
    ]);
    v.sort_unstable();
    v.dedup();
    v
}
/// Ports used for host rules that name no port.
pub const WEB_PORTS: &[u16] = &[80, 443];

/// IPv4 ranges OpenShell never allows (unspecified, loopback, link-local).
const BLOCKED_V4: &[(u32, u32)] = &[
    (0x0000_0000, 0x00ff_ffff),
    (0x7f00_0000, 0x7fff_ffff),
    (0xa9fe_0000, 0xa9fe_ffff),
];

fn subtract(ranges: &[(u32, u32)], cut: (u32, u32)) -> Vec<(u32, u32)> {
    let mut out = vec![];
    for &(lo, hi) in ranges {
        if cut.1 < lo || cut.0 > hi {
            out.push((lo, hi));
            continue;
        }
        if cut.0 > lo {
            out.push((lo, cut.0 - 1));
        }
        if cut.1 < hi {
            out.push((cut.1 + 1, hi));
        }
    }
    out
}

/// Minimal CIDR cover of an inclusive IPv4 range.
fn cidrs(lo: u32, hi: u32) -> Vec<String> {
    let mut out = vec![];
    let mut cur = lo as u64;
    let end = hi as u64;
    while cur <= end {
        let mut size = if cur == 0 { 1u64 << 32 } else { 1u64 << cur.trailing_zeros().min(32) };
        while cur + size - 1 > end {
            size >>= 1;
        }
        out.push(format!("{}/{}", Ipv4Addr::from(cur as u32), 32 - size.trailing_zeros()));
        cur += size;
    }
    out
}

fn ports_chunks(ports: Option<u16>) -> Vec<Vec<u16>> {
    match ports {
        Some(p) => vec![vec![p]],
        None => vec![WEB_PORTS.to_vec()],
    }
}

/// Effective rules flattened for rendering and checks (TCP only).
#[derive(Debug, Clone)]
struct Entry<'a> {
    rule: &'a Rule,
    res: Resource,
}

fn entries<'a>(rules: &[&'a Rule], decision: Decision) -> Vec<Entry<'a>> {
    rules
        .iter()
        .filter(|r| r.decision == decision && r.protocols.iter().any(|p| p == "tcp"))
        .filter_map(|r| parse_resource(&r.resource).ok().map(|res| Entry { rule: r, res }))
        .collect()
}

fn port_covers(outer: Option<u16>, inner: Option<u16>) -> bool {
    outer.is_none() || outer == inner
}

fn ports_overlap(a: Option<u16>, b: Option<u16>) -> bool {
    a.is_none() || b.is_none() || a == b
}

/// Does L4 deny `d` remove allow `a` entirely?
fn covers(d: &Resource, a: &Resource) -> bool {
    if !port_covers(d.port, a.port) {
        return false;
    }
    match (&d.target, &a.target) {
        (Target::All, _) => true,
        (Target::Host(dp), Target::Host(ap)) => host_match(dp, ap),
        (Target::Ip(x), Target::Ip(y)) => x == y,
        (Target::Cidr(lo, hi), Target::Cidr(l, h)) => lo <= l && h <= hi,
        (Target::Cidr(lo, hi), Target::Ip(ip)) => {
            ip.parse::<Ipv4Addr>().is_ok_and(|v| (*lo..=*hi).contains(&u32::from(v)))
        }
        _ => false,
    }
}

fn overlaps(a: &Resource, b: &Resource) -> bool {
    if !ports_overlap(a.port, b.port) {
        return false;
    }
    match (&a.target, &b.target) {
        (Target::All, _) | (_, Target::All) => true,
        (Target::Host(x), Target::Host(y)) => host_overlap(x, y),
        (Target::Ip(x), Target::Ip(y)) => x == y,
        _ => false,
    }
}

fn http_rules(h: &Http) -> Vec<Value> {
    h.methods
        .iter()
        .map(|m| {
            let mut allow = Map::new();
            allow.insert("method".into(), json!(m));
            allow.insert("path".into(), json!(h.path));
            if !h.query.is_empty() {
                let q: Map<String, Value> = h.query.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
                allow.insert("query".into(), Value::Object(q));
            }
            Value::Object(allow)
        })
        .collect()
}

/// The `network_policies` map for a set of effective rules, and notes about
/// rules OpenShell cannot express. Hosts in `credential_hosts` can receive
/// provider credentials, which OpenShell only allows over inspected (L7)
/// endpoints, so allows that reach them are rendered as `rest` endpoints.
pub fn render_network(rules: &[&Rule], credential_hosts: &[String]) -> (Map<String, Value>, Vec<String>) {
    let cred: Vec<Resource> = credential_hosts
        .iter()
        .filter_map(|h| parse_resource(h).ok())
        .map(|r| Resource { port: None, ..r })
        .collect();
    let mut notes: Vec<String> = vec![];
    for r in rules {
        if r.protocols.iter().all(|p| p == "udp") {
            notes.push(format!("rule {} ({}) is UDP-only; OpenShell sandboxes have no UDP egress", r.id, r.resource));
        }
        if let Ok(Resource { target: Target::Cidr6(c), .. }) = parse_resource(&r.resource) {
            notes.push(format!("rule {} ({c}) is IPv6; OpenShell sandboxes are IPv4-only", r.id));
        }
    }
    let allows = entries(rules, Decision::Allow);
    let denies = entries(rules, Decision::Deny);
    let l4_denies: Vec<&Entry> = denies.iter().filter(|d| d.rule.http.is_none()).collect();

    // 1. Drop allows an L4 deny covers.
    let allows: Vec<&Entry> = allows
        .iter()
        .filter(|a| !l4_denies.iter().any(|d| covers(&d.res, &a.res)))
        .collect();

    // 2. Address ranges: `**` and CIDR allows minus CIDR/IP denies.
    let mut v4: Vec<(u32, u32)> = vec![];
    for a in &allows {
        match a.res.target {
            Target::All => v4 = vec![(0, u32::MAX)],
            Target::Cidr(lo, hi) if v4 != vec![(0, u32::MAX)] => v4.push((lo, hi)),
            _ => {}
        }
    }
    let deny_cidrs: Vec<(u32, u32)> = l4_denies
        .iter()
        .filter_map(|d| match &d.res.target {
            Target::Cidr(lo, hi) => Some((*lo, *hi)),
            Target::Ip(ip) => ip.parse::<Ipv4Addr>().ok().map(|v| (u32::from(v), u32::from(v))),
            _ => None,
        })
        .collect();
    for cut in BLOCKED_V4.iter().chain(deny_cidrs.iter()) {
        v4 = subtract(&v4, *cut);
    }
    // OpenShell rejects overlapping endpoints whose `allowed_ips` differ,
    // and hostless endpoints overlap every host, including the endpoints
    // that credential providers contribute on 443. Address ranges therefore
    // cover every port except the web ports, which stay hostname-based.
    if !v4.is_empty() {
        notes.push(
            "IP-range rules (`**`, CIDRs) cover non-web ports; HTTP(S) to new hostnames is approved automatically \
             under allow-all, or needs a hostname rule"
                .into(),
        );
    }
    let with_ips = Value::Object;

    let mut out = Map::new();
    let bin = json!([{ "path": "/**" }]);
    let mut push = |name: String, endpoints: Vec<Value>| {
        if !endpoints.is_empty() {
            out.insert(name.clone(), json!({ "name": name, "endpoints": endpoints, "binaries": bin.clone() }));
        }
    };

    // Hosts that need request inspection: HTTP rules and denies inside allows.
    let inspected_deny: Vec<&Entry> = denies
        .iter()
        .filter(|d| !matches!(d.res.target, Target::Cidr(..) | Target::Cidr6(_)))
        .filter(|d| !(d.rule.http.is_none() && matches!(d.res.target, Target::Ip(_))))
        .filter(|d| allows.iter().any(|a| overlaps(&a.res, &d.res)))
        .collect();
    let http_hosts: Vec<&Resource> = allows
        .iter()
        .filter(|a| a.rule.http.is_some())
        .map(|a| &a.res)
        .chain(inspected_deny.iter().map(|d| &d.res))
        .chain(cred.iter())
        .collect();

    // 3. Allows.
    if !v4.is_empty() {
        let ranges: Vec<String> = v4.iter().flat_map(|(l, h)| cidrs(*l, *h)).collect();
        let ports: Vec<u16> = all_ports().into_iter().filter(|p| !WEB_PORTS.contains(p)).collect();
        push(
            "osbx_ranges".into(),
            vec![Value::Object(Map::from_iter([
                ("allowed_ips".to_string(), json!(ranges)),
                ("ports".to_string(), json!(ports)),
            ]))],
        );
    }
    for a in &allows {
        let host = match &a.res.target {
            Target::Host(h) | Target::Ip(h) => h.clone(),
            _ => continue,
        };
        let mut eps = vec![];
        // Credentials only travel over inspected TLS: OpenShell treats an
        // inspected port-80 endpoint as L4 and refuses to attach providers.
        let credentialed = a.res.port.is_none() && cred.iter().any(|c| overlaps(c, &a.res));
        let chunks = if credentialed { vec![vec![443]] } else { ports_chunks(a.res.port) };
        for ports in chunks {
            let mut ep = Map::new();
            ep.insert("host".into(), json!(host));
            ep.insert("ports".into(), json!(ports));
            match &a.rule.http {
                Some(h) => {
                    ep.insert("protocol".into(), json!("rest"));
                    ep.insert("enforcement".into(), json!("enforce"));
                    ep.insert("rules".into(), json!(http_rules(h).into_iter().map(|r| json!({"allow": r})).collect::<Vec<_>>()));
                }
                None if http_hosts.iter().any(|h| overlaps(h, &a.res)) => {
                    ep.insert("protocol".into(), json!("rest"));
                    ep.insert("enforcement".into(), json!("enforce"));
                    ep.insert("access".into(), json!("full"));
                }
                None => {}
            }
            if encoded_slash(&host) {
                ep.insert("allow_encoded_slash".into(), json!(true));
            }
            // Host services (kit host ports) are relayed as raw TCP: the
            // client addresses 127.0.0.1, which HTTP inspection would refuse.
            if host == "host.openshell.internal" && a.rule.http.is_none() && !ep.contains_key("protocol") {
                ep.insert("tls".into(), json!("skip"));
            }
            eps.push(with_ips(ep));
        }
        push(format!("osbx_{}", short(&a.rule.id)), eps);
    }

    // 4. Denies inside broader allows: inspected endpoints with deny_rules.
    for d in &inspected_deny {
        let host = match &d.res.target {
            Target::Host(h) | Target::Ip(h) => h.clone(),
            Target::All => continue, // an L4 `**` deny already removed every allow
            _ => continue,
        };
        let over: Vec<&&Entry> = allows.iter().filter(|a| overlaps(&a.res, &d.res)).collect();
        let deny_rules = match &d.rule.http {
            Some(h) => http_rules(h),
            None => vec![json!({ "method": "*", "path": "/**" })],
        };
        let ports = d.res.port.or_else(|| over.iter().find_map(|a| a.res.port));
        let mut eps = vec![];
        for ports in ports_chunks(ports) {
            let mut ep = Map::new();
            ep.insert("host".into(), json!(host));
            ep.insert("ports".into(), json!(ports));
            ep.insert("protocol".into(), json!("rest"));
            ep.insert("enforcement".into(), json!("enforce"));
            if over.iter().any(|a| a.rule.http.is_none()) {
                ep.insert("access".into(), json!("full"));
            } else {
                let rules: Vec<Value> = over
                    .iter()
                    .filter_map(|a| a.rule.http.as_ref())
                    .flat_map(http_rules)
                    .map(|r| json!({ "allow": r }))
                    .collect();
                ep.insert("rules".into(), json!(rules));
            }
            ep.insert("deny_rules".into(), json!(deny_rules));
            if encoded_slash(&host) {
                ep.insert("allow_encoded_slash".into(), json!(true));
            }
            eps.push(with_ips(ep));
        }
        push(format!("osbx_deny_{}", short(&d.rule.id)), eps);
    }
    (out, notes)
}

/// Package registries that use `%2F` in paths (npm scoped packages).
/// Elsewhere the flag must stay off: overlapping endpoints (including
/// provider-contributed ones) have to agree on it.
fn encoded_slash(host: &str) -> bool {
    ["registry.npmjs.org", "*.npmjs.org", "registry.yarnpkg.com", "*.yarnpkg.com", "npm.pkg.github.com"]
        .iter()
        .any(|h| host_overlap(h, host))
}

fn short(id: &str) -> String {
    id.chars().filter(|c| c.is_ascii_alphanumeric()).take(12).collect::<String>().to_ascii_lowercase()
}

/// Filesystem paths a sandbox's workspaces add to the base policy.
#[derive(Debug, Default, Clone)]
pub struct FsExtra {
    pub read_write: Vec<String>,
    pub read_only: Vec<String>,
}

/// A complete OpenShell policy: the embedded base (filesystem, Landlock,
/// process) plus workspace paths and the rendered network rules.
pub fn render_policy(
    base_yaml: &str,
    rules: &[&Rule],
    fs: &FsExtra,
    credential_hosts: &[String],
) -> Result<(String, Vec<String>)> {
    let mut base: Value = serde_yaml::from_str(base_yaml).context("parsing the base policy")?;
    let fsp = base
        .get_mut("filesystem_policy")
        .and_then(Value::as_object_mut)
        .context("base policy has no filesystem_policy")?;
    for (key, add) in [("read_write", &fs.read_write), ("read_only", &fs.read_only)] {
        let list = fsp.entry(key).or_insert_with(|| json!([])).as_array_mut().context("filesystem list")?;
        for p in add {
            if !list.iter().any(|x| x.as_str() == Some(p)) {
                list.push(json!(p));
            }
        }
    }
    let (net, notes) = render_network(rules, credential_hosts);
    base.as_object_mut().unwrap().insert("network_policies".into(), Value::Object(net));
    Ok((serde_yaml::to_string(&base)?, notes))
}

// ------------------------------------------------------------------ checks

#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub allowed: bool,
    pub action: String,
    pub resource: String,
    pub rule_id: Option<String>,
    pub rule_resource: Option<String>,
    pub policy: Option<String>,
}

fn target_matches(t: &Target, host: &str) -> bool {
    match t {
        Target::All => true,
        Target::Host(p) => host_match(p, host),
        Target::Ip(ip) => ip.eq_ignore_ascii_case(host),
        Target::Cidr(lo, hi) => host.parse::<Ipv4Addr>().is_ok_and(|v| (*lo..=*hi).contains(&u32::from(v))),
        Target::Cidr6(_) => false,
    }
}

fn port_matches(r: &Resource, port: u16, wild_all: bool) -> bool {
    match r.port {
        Some(p) => p == port,
        None => wild_all || matches!(r.target, Target::All | Target::Cidr(..)) || WEB_PORTS.contains(&port),
    }
}

fn glob(p: &str, s: &str) -> bool {
    // Path globs: `**` crosses `/`, `*` does not.
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(b'*') if p.get(1) == Some(&b'*') => (0..=s.len()).any(|i| go(&p[2..], &s[i..])),
            Some(b'*') => (0..=s.len()).take_while(|i| *i == 0 || s[i - 1] != b'/').any(|i| go(&p[1..], &s[i..])),
            Some(b'?') => !s.is_empty() && go(&p[1..], &s[1..]),
            Some(c) => s.first().is_some_and(|x| x.eq_ignore_ascii_case(c)) && go(&p[1..], &s[1..]),
        }
    }
    let p = if p == "/**" { "**" } else { p };
    go(p.as_bytes(), s.as_bytes())
}

fn http_matches(h: &Http, method: &str, path: &str, query: &[(String, String)]) -> bool {
    h.methods.iter().any(|m| m == "*" || m.eq_ignore_ascii_case(method))
        && glob(&h.path, path)
        && h.query.iter().all(|(k, v)| query.iter().any(|(qk, qv)| qk.eq_ignore_ascii_case(k) && glob(v, qv)))
}

/// An HTTP request: method, path, query.
pub type Request<'a> = (&'a str, &'a str, &'a [(String, String)]);

/// A parsed check target: host, port, path, query.
pub type Target4 = (String, u16, String, Vec<(String, String)>);

/// Evaluate a request against effective rules: deny wins over allow.
pub fn check(
    rules: &[&Rule],
    host: &str,
    port: u16,
    proto: &str,
    http: Option<Request>,
) -> Verdict {
    let host = host.to_ascii_lowercase();
    let resource = format!("{host}:{port}");
    let hit = |d: Decision| {
        rules.iter().find(|r| {
            r.decision == d
                && r.protocols.iter().any(|p| p == proto)
                && parse_resource(&r.resource).is_ok_and(|res| {
                    target_matches(&res.target, &host) && port_matches(&res, port, d == Decision::Deny)
                })
                && match (&r.http, http) {
                    (None, _) => true,
                    (Some(h), Some((m, p, q))) => http_matches(h, m, p, q),
                    // A network-level check is allowed by HTTP-scoped allows
                    // (the connection opens) but not denied by HTTP denies.
                    (Some(_), None) => d == Decision::Allow,
                }
        })
    };
    let verdict = |allowed: bool, r: Option<&&Rule>| Verdict {
        allowed,
        action: if allowed { "allow".into() } else { "deny".into() },
        resource: resource.clone(),
        rule_id: r.map(|r| r.id.clone()),
        rule_resource: r.map(|r| r.resource.clone()),
        policy: r.map(|r| r.policy_name().to_string()),
    };
    if let Some(r) = hit(Decision::Deny) {
        return verdict(false, Some(r));
    }
    match hit(Decision::Allow) {
        Some(r) if proto == "udp" => verdict(false, Some(r)),
        Some(r) => verdict(true, Some(r)),
        None => verdict(false, None),
    }
}

/// `host[:port]`, `[v6]:port` or a URL → (host, port).
pub fn split_target(t: &str) -> Result<Target4> {
    let (scheme, rest) = match t.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, t),
    };
    let (authority, path_q) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (path, q) = path_q.split_once('?').unwrap_or((path_q, ""));
    let query: Vec<(String, String)> = q
        .split('&')
        .filter(|x| !x.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_string(), v.to_string())
        })
        .collect();
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, rest) = r.split_once(']').context("unterminated `[`")?;
        (h.to_string(), rest.strip_prefix(':').map(str::to_string))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.to_string())),
            None => (authority.to_string(), None),
        }
    };
    let port = match (port, scheme.as_deref()) {
        (Some(p), _) => p.parse().with_context(|| format!("invalid port in {t:?}"))?,
        (None, Some("http")) | (None, Some("ws")) => 80,
        (None, Some("https")) | (None, Some("wss")) | (None, None) => 443,
        (None, Some(s)) => bail!("{s}:// URLs need an explicit port"),
    };
    if host.is_empty() {
        bail!("no host in {t:?}");
    }
    Ok((host, port, path.to_string(), query))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, d: Decision, res: &str, http: Option<Http>) -> Rule {
        Rule {
            id: id.into(),
            decision: d,
            resource: res.into(),
            sandbox: None,
            protocols: vec!["tcp".into()],
            http,
            created_via: "added".into(),
            created_at: 0,
        }
    }

    #[test]
    fn resources() {
        for ok in ["example.com", "*.npmjs.org", "**.example.com", "api?.example.com", "api[12].example.com",
            "example.com:443", "10.0.0.0/8", "1.2.3.4", "[2001:db8::1]:443", "2001:db8::1/128", "**"] {
            parse_resource(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in ["*", "\\*", "2001:db8::1", "*.com", "a.**.com", "ex ample.com", "x.com:0", ""] {
            assert!(parse_resource(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_resource("10.1.2.3/8").unwrap().target, Target::Cidr(0x0a00_0000, 0x0aff_ffff));
    }

    #[test]
    fn globs() {
        assert!(host_match("*.example.com", "api.example.com"));
        assert!(!host_match("*.example.com", "a.b.example.com"));
        assert!(host_match("**.example.com", "a.b.example.com"));
        assert!(!host_match("**.example.com", "example.com"));
        assert!(host_match("api?.example.com", "api1.example.com"));
        assert!(host_match("api[12].example.com", "api2.example.com"));
        assert!(!host_match("api[!1].example.com", "api1.example.com"));
        assert!(glob("/v1/**", "/v1/a/b"));
        assert!(!glob("/v1/*", "/v1/a/b"));
    }

    #[test]
    fn cidr_math() {
        assert_eq!(cidrs(0, u32::MAX), ["0.0.0.0/0"]);
        assert_eq!(cidrs(0x0a00_0000, 0x0aff_ffff), ["10.0.0.0/8"]);
        let u = subtract(&[(0, u32::MAX)], (0x7f00_0000, 0x7fff_ffff));
        let c: Vec<String> = u.iter().flat_map(|(l, h)| cidrs(*l, *h)).collect();
        assert!(c.contains(&"126.0.0.0/8".to_string()) && c.contains(&"128.0.0.0/1".to_string()), "{c:?}");
    }

    #[test]
    fn deny_wins() {
        let a = rule("a", Decision::Allow, "**.example.com", None);
        let d = rule("d", Decision::Deny, "ads.example.com", None);
        let rules = vec![&a, &d];
        assert!(check(&rules, "api.example.com", 443, "tcp", None).allowed);
        assert!(!check(&rules, "ads.example.com", 443, "tcp", None).allowed);
        assert!(!check(&rules, "other.org", 443, "tcp", None).allowed);
        let (net, _) = render_network(&rules, &[]);
        let deny = net.keys().find(|k| k.starts_with("osbx_deny_")).expect("deny endpoint");
        let ep = &net[deny]["endpoints"][0];
        assert_eq!(ep["host"], "ads.example.com");
        assert_eq!(ep["deny_rules"][0]["method"], "*");
        assert_eq!(ep["access"], "full");
    }

    #[test]
    fn credential_hosts_are_inspected() {
        let a = rule("a", Decision::Allow, "api.anthropic.com", None);
        let w = rule("w", Decision::Allow, "*.example.com", None);
        let (net, _) = render_network(&[&a, &w], &["api.anthropic.com".into()]);
        assert_eq!(net["osbx_a"]["endpoints"][0]["protocol"], "rest");
        assert_eq!(net["osbx_a"]["endpoints"][0]["access"], "full");
        assert_eq!(net["osbx_a"]["endpoints"][0]["ports"], json!([443]));
        assert!(net["osbx_w"]["endpoints"][0].get("protocol").is_none());
    }

    #[test]
    fn covering_deny_drops_allow() {
        let a = rule("a", Decision::Allow, "api.example.com", None);
        let d = rule("d", Decision::Deny, "*.example.com", None);
        let (net, _) = render_network(&[&a, &d], &[]);
        assert!(net.is_empty(), "{net:?}");
    }

    #[test]
    fn http_rules_render_and_check() {
        let h = Http { methods: vec!["GET".into(), "HEAD".into()], path: "/v1/**".into(), query: vec![] };
        let a = rule("a", Decision::Allow, "api.example.com", Some(h));
        let rules = vec![&a];
        assert!(check(&rules, "api.example.com", 443, "tcp", Some(("GET", "/v1/x", &[]))).allowed);
        assert!(!check(&rules, "api.example.com", 443, "tcp", Some(("POST", "/v1/x", &[]))).allowed);
        let (net, _) = render_network(&rules, &[]);
        let ep = &net["osbx_a"]["endpoints"][0];
        assert_eq!(ep["protocol"], "rest");
        assert_eq!(ep["rules"][1]["allow"]["method"], "HEAD");
    }

    #[test]
    fn allow_all_and_cidr_deny() {
        let a = rule("a", Decision::Allow, "**", None);
        let h = rule("h", Decision::Allow, "example.com", None);
        let d = rule("d", Decision::Deny, "10.0.0.0/8", None);
        let (net, _) = render_network(&[&a, &h, &d], &[]);
        let ranges = net["osbx_ranges"]["endpoints"].as_array().unwrap();
        assert_eq!(ranges.len(), 1);
        let ports = ranges[0]["ports"].as_array().unwrap();
        assert!(ports.len() > 1000 && !ports.contains(&json!(443)) && !ports.contains(&json!(80)));
        let ips: Vec<&str> = ranges[0]["allowed_ips"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert!(!ips.iter().any(|c| c.starts_with("10.") || c.starts_with("127.") || *c == "0.0.0.0/0"), "{ips:?}");
        // Hostname endpoints carry no allowed_ips (provider endpoints don't either).
        assert!(net["osbx_h"]["endpoints"][0].get("allowed_ips").is_none());
        assert!(check(&[&a, &d], "8.8.8.8", 53, "tcp", None).allowed);
        assert!(!check(&[&a, &d], "10.1.1.1", 443, "tcp", None).allowed);
    }

    #[test]
    fn opposite_rule_is_refused() {
        let mut s = Store::default();
        s.add(Decision::Allow, &["x.example.com".into()], None, &["tcp".into()], None, "added").unwrap();
        assert!(s.add(Decision::Deny, &["x.example.com".into()], None, &["tcp".into()], None, "added").is_err());
        // Different scope is fine.
        s.add(Decision::Deny, &["x.example.com".into()], Some("sb"), &["tcp".into()], None, "added").unwrap();
    }

    #[test]
    fn chunks() {
        let t = "Network Rules:  (version 1, 2 chunks)\n\n  Chunk: aaa\n  Status: pending\n  Rule: allow_pypi_org_443\n  Binary: /usr/bin/curl\n  Endpoints: pypi.org:443 [L4, no HTTP method/path filter], x.io:8443 [L7]\n\n  Chunk: bbb\n  Status: approved\n";
        let c = parse_chunks(t);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].endpoints, ["pypi.org:443", "x.io:8443"]);
        assert_eq!(c[1].status, "approved");
        assert_eq!(endpoint_resource("pypi.org:443"), "pypi.org");
    }

    #[test]
    fn targets() {
        assert_eq!(split_target("https://api.example.com/v1?a=b").unwrap(), ("api.example.com".into(), 443, "/v1".into(), vec![("a".into(), "b".into())]));
        assert_eq!(split_target("example.com:8443").unwrap().1, 8443);
        assert_eq!(split_target("http://x.io").unwrap().1, 80);
        assert!(split_target("ftp://x.io").is_err());
    }
}
