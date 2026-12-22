//! The sandbox CLI (`osbx`, or Docker's `sbx`) as the GUI sees it: argument
//! lists for each action and parsers for the CLI's JSON output. Every call is
//! blocking; the UI runs them on the background executor.

use crate::files::{self, Listing};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Agents osbx ships in its image, in the order the create form offers them.
pub const AGENTS: &[&str] =
    &["claude", "codex", "antigravity", "t3", "copilot", "cursor", "devin", "docker-agent", "droid", "gemini", "kiro", "opencode", "shell"];

/// One row of `ls --json`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Sandbox {
    pub name: String,
    pub agent: String,
    pub status: String,
    pub ports: Vec<String>,
    pub workspace: String,
    pub gpus: String,
}

/// `inspect --json`. Fields osbx has and sbx lacks stay at their defaults.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Details {
    pub name: String,
    pub agent: String,
    pub status: String,
    pub image: String,
    pub gpus: String,
    pub cpus: Option<String>,
    pub memory: Option<String>,
    pub workspace_mode: serde_json::Value,
    pub workspaces: Vec<Workspace>,
    pub network_policy: NetworkPolicy,
    pub secrets: Vec<Secret>,
    pub secret_requests: Vec<SecretRequest>,
    pub ports: Vec<Port>,
    pub created_at: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Workspace {
    pub path: String,
    pub target: Option<String>,
    pub read_only: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct NetworkPolicy {
    pub preset: Option<String>,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub id: String,
    pub decision: String,
    pub resource: String,
    pub scope: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Secret {
    pub service: String,
    pub scope: String,
}

/// A secret the sandbox's kits ask for (osbx only).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct SecretRequest {
    pub service: String,
    pub kits: Vec<String>,
    pub required: bool,
    pub env: Option<String>,
    pub hosts: Vec<String>,
    /// The agent signs in inside the sandbox; nothing to provide here.
    pub oauth: bool,
    /// Scope of the stored secret ("global" or the sandbox), if any.
    pub provided: Option<String>,
    /// `secret set SERVICE` accepts it.
    pub settable: bool,
}

/// `secret set` for `service`, the value on stdin. `sandbox`: only for it.
pub fn secret_set_args(service: &str, sandbox: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = ["secret", "set", service, "--force", "--password-stdin"].map(String::from).to_vec();
    if let Some(sb) = sandbox {
        a.extend(["--sandbox".to_string(), sb.to_string()]);
    }
    a
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Port {
    pub host_ip: String,
    pub host_port: u16,
    pub sandbox_port: u16,
    pub protocol: String,
    pub active: bool,
}

impl Port {
    /// The spec `port unpublish` takes for this port.
    pub fn spec(&self) -> String {
        let ip = if self.host_ip.contains(':') { format!("[{}]", self.host_ip) } else { self.host_ip.clone() };
        let ip = if ip.is_empty() { String::new() } else { format!("{ip}:") };
        let proto = if self.protocol.is_empty() { "tcp" } else { &self.protocol };
        format!("{ip}{}:{}/{proto}", self.host_port, self.sandbox_port)
    }
}

impl Details {
    pub fn workspace_mode(&self) -> String {
        match &self.workspace_mode {
            serde_json::Value::String(s) => s.to_ascii_lowercase(),
            serde_json::Value::Null => String::new(),
            v => v.to_string(),
        }
    }
}

/// Network policy presets, as `policy init` takes them.
pub const PRESETS: &[&str] = &["allow-all", "balanced", "deny-all"];

/// `policy ls --json`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct PolicyList {
    pub preset: Option<String>,
    pub rules: Vec<PolicyRule>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct PolicyRule {
    pub id: String,
    /// `default` (from the preset), `global` or `local` (one sandbox).
    pub policy: String,
    pub decision: String,
    pub resource: String,
    pub protocols: Vec<String>,
    pub methods: Option<Vec<String>>,
    pub path: Option<String>,
    pub query: Option<Vec<String>>,
    pub sandbox: Option<String>,
    pub created_via: String,
}

impl PolicyRule {
    /// `github.com`, or `GET,HEAD github.com/repos/**` for an HTTP rule.
    pub fn display(&self) -> String {
        match (&self.methods, &self.path) {
            (Some(m), Some(p)) => {
                let m = m.iter().map(|m| if m == "*" { "ANY" } else { m.as_str() }).collect::<Vec<_>>().join(",");
                let q = self.query.as_ref().filter(|q| !q.is_empty()).map(|q| format!("?{}", q.join("&"))).unwrap_or_default();
                format!("{m} {}{p}{q}", self.resource)
            }
            _ => self.resource.clone(),
        }
    }

    pub fn scope(&self) -> &str {
        self.sandbox.as_deref().unwrap_or("all sandboxes")
    }

    /// Whether the rule applies to `sandbox` (`None`: shown for every scope).
    pub fn applies_to(&self, sandbox: Option<&str>) -> bool {
        match (sandbox, &self.sandbox) {
            (None, _) | (_, None) => true,
            (Some(s), Some(r)) => s == r,
        }
    }

    /// `policy rm` arguments for this rule.
    pub fn rm_args(&self) -> Vec<String> {
        rule_rm_args(&self.id, self.sandbox.as_deref())
    }
}

/// `policy rm network --id ID [--sandbox S]`; the scope must be the rule's own.
pub fn rule_rm_args(id: &str, sandbox: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = ["policy", "rm", "network", "--id", id, "--force"].map(String::from).to_vec();
    if let Some(s) = sandbox {
        a.extend(["--sandbox".into(), s.into()]);
    }
    a
}

/// One of `policy approval ls --json`: a request the policy blocked, waiting for an answer.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Approval {
    pub id: String,
    pub sandbox: String,
    pub request: Vec<String>,
    pub binary: String,
}

/// Answers `policy approval respond` takes, with button labels.
pub const APPROVAL_OPTIONS: &[(&str, &str)] =
    &[("allow", "Allow here"), ("allow-global", "Allow everywhere"), ("deny", "Deny"), ("dismiss", "Dismiss")];

/// `policy check … --json`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Verdict {
    pub allowed: bool,
    pub resource: String,
    pub rule_id: Option<String>,
    pub rule_resource: Option<String>,
    pub policy: Option<String>,
    pub target: String,
}

/// `policy log --json`: connections seen in the sandboxes' logs.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Activity {
    pub allowed: Vec<ActivityRow>,
    pub blocked: Vec<ActivityRow>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct ActivityRow {
    pub sandbox: String,
    /// `host:port` (network), or `host:port METHOD /path` (HTTP).
    pub host: String,
    pub rule: String,
    pub proxy: String,
    pub count: u64,
}

impl ActivityRow {
    /// The rule resource that would allow this connection: `host:port`.
    pub fn resource(&self) -> &str {
        self.host.split_whitespace().next().unwrap_or("")
    }
}

/// What the "Add rule" form collected.
#[derive(Clone, Debug, Default)]
pub struct RuleRequest {
    pub allow: bool,
    pub resources: String,
    pub sandbox: Option<String>,
    pub tcp: bool,
    pub udp: bool,
    pub methods: String,
    pub path: String,
}

impl RuleRequest {
    pub fn args(&self) -> Result<Vec<String>, String> {
        let res: Vec<&str> = self.resources.split([',', ' ']).map(str::trim).filter(|r| !r.is_empty()).collect();
        if res.is_empty() {
            return Err("enter a host, domain, IP or CIDR".into());
        }
        let protos: Vec<&str> = [("tcp", self.tcp), ("udp", self.udp)].into_iter().filter(|p| p.1).map(|p| p.0).collect();
        if protos.is_empty() {
            return Err("choose tcp, udp or both".into());
        }
        let mut a: Vec<String> = vec!["policy".into(), if self.allow { "allow" } else { "deny" }.into(), "network".into(), res.join(",")];
        if let Some(s) = &self.sandbox {
            a.extend(["--sandbox".into(), s.clone()]);
        }
        a.extend(["--protocol".into(), protos.join(",")]);
        let (methods, path) = (self.methods.trim(), self.path.trim());
        if !methods.is_empty() {
            a.extend(["--method".into(), methods.split([',', ' ']).filter(|m| !m.is_empty()).collect::<Vec<_>>().join(",")]);
        }
        if !path.is_empty() {
            if !path.starts_with('/') {
                return Err(format!("HTTP path {path:?} must start with /"));
            }
            a.extend(["--path".into(), path.into()]);
        }
        Ok(a)
    }
}

/// `policy check http URL` for URLs, `policy check network HOST[:PORT]` otherwise.
pub fn check_args(target: &str, sandbox: Option<&str>) -> Result<Vec<String>, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("enter a host[:port] or URL to check".into());
    }
    let kind = if target.starts_with("http://") || target.starts_with("https://") { "http" } else { "network" };
    let mut a: Vec<String> = ["policy", "check", kind, target, "--json"].map(String::from).to_vec();
    if let Some(s) = sandbox {
        a.extend(["--sandbox".into(), s.into()]);
    }
    Ok(a)
}

/// What the "New sandbox" form collected.
#[derive(Clone, Debug, Default)]
pub struct CreateRequest {
    pub agent: String,
    pub workspace: String,
    pub name: String,
    pub gpus: String,
    pub memory: String,
    pub publish: String,
}

impl CreateRequest {
    pub fn args(&self) -> Result<Vec<String>, String> {
        let agent = self.agent.trim();
        if agent.is_empty() {
            return Err("choose an agent".into());
        }
        let mut a = vec!["create".to_string()];
        for (flag, v) in [("--name", &self.name), ("--gpus", &self.gpus), ("--memory", &self.memory)] {
            let v = v.trim();
            if !v.is_empty() {
                a.push(flag.into());
                a.push(v.into());
            }
        }
        for p in self.publish.split([',', ' ']).map(str::trim).filter(|p| !p.is_empty()) {
            a.push("--publish".into());
            a.push(p.into());
        }
        a.push(agent.into());
        let ws = self.workspace.trim();
        if !ws.is_empty() {
            a.push(expand_home(ws));
        }
        Ok(a)
    }
}

pub fn expand_home(p: &str) -> String {
    match (p.strip_prefix("~"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) if rest.is_empty() || rest.starts_with('/') => format!("{home}{rest}"),
        _ => p.to_string(),
    }
}

/// How to run the sandbox CLI.
#[derive(Clone, Debug)]
pub struct Cli {
    pub program: PathBuf,
}

impl Cli {
    /// `$OSBX_GUI_CLI`, else an `osbx` next to this binary, else `osbx` on `$PATH`.
    pub fn detect() -> Self {
        if let Some(p) = std::env::var_os("OSBX_GUI_CLI").filter(|p| !p.is_empty()) {
            return Cli { program: p.into() };
        }
        let exe = format!("osbx{}", std::env::consts::EXE_SUFFIX);
        let sibling = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(&exe)));
        let program = sibling.filter(|p| p.is_file()).unwrap_or_else(|| "osbx".into());
        Cli { program }
    }

    pub fn display_name(&self) -> String {
        self.program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| self.program.display().to_string())
    }

    /// The shell command line for `args`, for the user to paste into a terminal.
    pub fn command_line(&self, args: &[&str]) -> String {
        std::iter::once(self.program.display().to_string())
            .chain(args.iter().map(|a| a.to_string()))
            .map(|a| shell_quote(&a))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Run with `args`; stdout on success, the CLI's error message otherwise.
    pub fn run<S: AsRef<str>>(&self, args: &[S]) -> Result<String, String> {
        self.run_input(args, None)
    }

    /// Like `run`, with `input` on stdin (secrets: never in argv).
    pub fn run_input<S: AsRef<str>>(&self, args: &[S], input: Option<&str>) -> Result<String, String> {
        let (ok, stdout, err) = self.output_input(args, input)?;
        if ok { Ok(stdout) } else { Err(err) }
    }

    /// (success, stdout, error message) of a run.
    fn output<S: AsRef<str>>(&self, args: &[S]) -> Result<(bool, String, String), String> {
        self.output_input(args, None)
    }

    fn output_input<S: AsRef<str>>(&self, args: &[S], input: Option<&str>) -> Result<(bool, String, String), String> {
        let cannot = |e: std::io::Error| format!("cannot run {}: {e}", self.program.display());
        // Global flags go first, before the subcommand and its positionals.
        let mut child = Command::new(&self.program)
            .arg("--no-input")
            .args(args.iter().map(AsRef::as_ref))
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(cannot)?;
        if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
            use std::io::Write;
            // Dropping stdin closes it, so the CLI sees the end of the value.
            // A CLI that exits without reading it fails on its own.
            let _ = stdin.write_all(text.as_bytes());
        }
        let out = child.wait_with_output().map_err(cannot)?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            return Ok((true, stdout, String::new()));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err = error_message(&stderr, &stdout, out.status.code());
        Ok((false, stdout, err))
    }

    pub fn policy(&self) -> Result<PolicyList, String> {
        parse_json(&self.run(&["policy", "ls", "--json"])?, "policy ls")
    }

    pub fn approvals(&self) -> Result<Vec<Approval>, String> {
        let out = self.run(&["policy", "approval", "ls", "--json"])?;
        if out.trim().is_empty() || out.trim() == "null" {
            return Ok(vec![]);
        }
        parse_json(&out, "policy approval ls")
    }

    /// `policy check` exits 1 for "denied", with the verdict on stdout.
    pub fn check(&self, args: &[String]) -> Result<Verdict, String> {
        let (_, stdout, err) = self.output(args)?;
        serde_json::from_str(&stdout).map_err(|_| if err.is_empty() { "unexpected `policy check` output".into() } else { err })
    }

    pub fn activity(&self, sandbox: Option<&str>) -> Result<Activity, String> {
        let mut a = vec!["policy", "log", "--json"];
        a.extend(sandbox);
        parse_json(&self.run(&a)?, "policy log")
    }

    pub fn list(&self) -> Result<Vec<Sandbox>, String> {
        parse_list(&self.run(&["ls", "--json"])?)
    }

    pub fn inspect(&self, name: &str) -> Result<Details, String> {
        serde_json::from_str(&self.run(&["inspect", name, "--json"])?).map_err(|e| format!("unexpected `inspect` output: {e}"))
    }

    /// Disk usage of the entries of `dir` inside a running sandbox.
    pub fn list_dir(&self, sandbox: &str, dir: &str) -> Result<Listing, String> {
        self.run(&exec_script(sandbox, files::LIST_SCRIPT, dir)).map(|out| files::parse_listing(dir, &out))
    }

    /// Last lines of `logs`, which osbx has and sbx does not.
    pub fn logs(&self, name: &str) -> Result<String, String> {
        self.run(&["logs", name]).map(|s| tail(&s, 400))
    }
}

/// `exec SANDBOX sh -c SCRIPT sh ARG`: the script sees ARG as `$1`, unquoted.
pub fn exec_script(sandbox: &str, script: &str, arg: &str) -> Vec<String> {
    ["exec", sandbox, "sh", "-c", script, "sh", arg].map(String::from).to_vec()
}

fn parse_json<T: serde::de::DeserializeOwned>(json: &str, what: &str) -> Result<T, String> {
    serde_json::from_str(json).map_err(|e| format!("unexpected `{what} --json` output: {e}"))
}

pub fn parse_list(json: &str) -> Result<Vec<Sandbox>, String> {
    let json = json.trim();
    if json.is_empty() || json == "null" {
        return Ok(vec![]);
    }
    let mut v: Vec<Sandbox> = serde_json::from_str(json).map_err(|e| format!("unexpected `ls --json` output: {e}"))?;
    v.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(v)
}

/// The useful part of a failed run: the `osbx:` lines on stderr, else its last line.
fn error_message(stderr: &str, stdout: &str, code: Option<i32>) -> String {
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let tagged: Vec<&str> = lines.iter().copied().filter(|l| l.starts_with("osbx:") || l.starts_with("sbx:") || l.starts_with("Error")).collect();
    let msg = if !tagged.is_empty() {
        tagged.join("\n")
    } else if let Some(l) = lines.last().copied().or_else(|| stdout.lines().map(str::trim).rfind(|l| !l.is_empty())) {
        l.to_string()
    } else {
        format!("exited with status {}", code.map(|c| c.to_string()).unwrap_or_else(|| "signal".into()))
    };
    msg.strip_prefix("osbx: ").unwrap_or(&msg).to_string()
}

fn tail(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// A terminal emulator that can run a command: `$TERMINAL`, then common ones on `$PATH`.
pub fn terminal() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let on_path = |name: &str| std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file());
    if let Some(t) = std::env::var("TERMINAL").ok().filter(|t| !t.is_empty()) {
        return if Path::new(&t).is_absolute() { Some(t.into()) } else { on_path(&t) };
    }
    ["x-terminal-emulator", "kgx", "gnome-terminal", "konsole", "foot", "alacritty", "kitty", "wezterm", "xterm"]
        .into_iter()
        .find_map(on_path)
}

/// Open `argv` in `term`. Most emulators take the command after `-e`;
/// a few want it differently.
pub fn open_in_terminal(term: &Path, argv: &[String]) -> Result<(), String> {
    let name = term.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut cmd = Command::new(term);
    match name.as_str() {
        "gnome-terminal" | "kgx" => cmd.arg("--"),
        "foot" | "kitty" => &mut cmd,
        "wezterm" => cmd.arg("start").arg("--"),
        _ => cmd.arg("-e"),
    };
    cmd.args(argv).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    cmd.spawn().map(|_| ()).map_err(|e| format!("cannot start {}: {e}", term.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_osbx_ls() {
        let json = r#"[
          {"name":"zeta","id":"zeta","agent":"codex","status":"stopped","ports":[],"workspace":"","workspaces":[],"gpus":"none"},
          {"name":"claude-proj","id":"osbx-claude-proj","agent":"claude","status":"running",
           "ports":["127.0.0.1:3000->8080/tcp"],"workspace":"/home/u/proj",
           "workspaces":[{"path":"/home/u/proj","target":null,"read_only":false}],"gpus":"all"}
        ]"#;
        let v = parse_list(json).unwrap();
        assert_eq!(v.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["claude-proj", "zeta"]);
        assert_eq!(v[0].ports, ["127.0.0.1:3000->8080/tcp"]);
        assert_eq!(v[0].gpus, "all");
    }

    #[test]
    fn parses_sbx_ls_without_osbx_fields() {
        let v = parse_list(r#"[{"name":"a","agent":"claude","status":"running"}]"#).unwrap();
        assert_eq!(v[0].gpus, "");
        assert!(parse_list("").unwrap().is_empty());
        assert!(parse_list("null").unwrap().is_empty());
        assert!(parse_list("{").is_err());
    }

    #[test]
    fn parses_inspect() {
        let json = r#"{"name":"a","id":"a","agent":"claude","status":"running","image":"img","gpus":"all",
          "cpus":null,"memory":"8g","workspace_mode":"Mount","workdir":"/w",
          "workspaces":[{"path":"/w","target":null,"read_only":true}],
          "network_policy":{"preset":"balanced","rules":[{"id":"r1","decision":"allow","resource":"example.com","scope":"a"}]},
          "secrets":[{"service":"anthropic","scope":"global"}],
          "ports":[{"host_ip":"127.0.0.1","host_port":3000,"sandbox_port":8080,"protocol":"tcp","active":true}],
          "sessions":[],"skills":"readonly","mcp":[],"detached":true,"created_at":"2026-01-01T00:00:00Z"}"#;
        let d: Details = serde_json::from_str(json).unwrap();
        assert_eq!(d.workspace_mode(), "mount");
        assert_eq!(d.memory.as_deref(), Some("8g"));
        assert!(d.workspaces[0].read_only);
        assert_eq!(d.network_policy.rules[0].resource, "example.com");
        assert_eq!(d.ports[0].spec(), "127.0.0.1:3000:8080/tcp");
    }

    #[test]
    fn port_spec_brackets_ipv6() {
        let p = Port { host_ip: "::1".into(), host_port: 1, sandbox_port: 2, protocol: "udp".into(), active: true };
        assert_eq!(p.spec(), "[::1]:1:2/udp");
        let p = Port { host_ip: String::new(), host_port: 1, sandbox_port: 2, protocol: String::new(), active: true };
        assert_eq!(p.spec(), "1:2/tcp");
    }

    #[test]
    fn create_args() {
        let r = CreateRequest {
            agent: "claude".into(),
            workspace: "/src/proj".into(),
            name: " my-box ".into(),
            gpus: "all".into(),
            memory: String::new(),
            publish: "3000:8080, 5173".into(),
        };
        assert_eq!(
            r.args().unwrap(),
            ["create", "--name", "my-box", "--gpus", "all", "--publish", "3000:8080", "--publish", "5173", "claude", "/src/proj"]
        );
        assert_eq!(CreateRequest { agent: "shell".into(), ..Default::default() }.args().unwrap(), ["create", "shell"]);
        assert!(CreateRequest::default().args().is_err());
    }

    #[test]
    fn parses_policy() {
        // From `osbx policy ls --json`.
        let json = r#"{"preset":"balanced","rules":[
          {"created_at":"2026-12-07T08:10:04Z","created_via":"default","decision":"allow","id":"default-001","methods":null,"path":null,
           "policy":"default","protocols":["tcp"],"query":null,"resource":"api.anthropic.com","sandbox":null,"source":"local","status":"active","type":"network"},
          {"created_at":"2026-12-07T08:10:04Z","created_via":"added","decision":"allow","id":"1d9e","methods":["GET","HEAD"],"path":"/repos/**",
           "policy":"global","protocols":["tcp"],"query":[],"resource":"github.com","sandbox":null,"source":"local","status":"active","type":"http"},
          {"created_via":"added","decision":"deny","id":"x1","methods":["*"],"path":"/**","query":["a=b"],"policy":"local","protocols":["tcp","udp"],
           "resource":"evil.test","sandbox":"box"}]}"#;
        let p: PolicyList = serde_json::from_str(json).unwrap();
        assert_eq!(p.preset.as_deref(), Some("balanced"));
        assert_eq!(p.rules[0].display(), "api.anthropic.com");
        assert_eq!(p.rules[1].display(), "GET,HEAD github.com/repos/**");
        assert_eq!(p.rules[2].display(), "ANY evil.test/**?a=b");
        assert_eq!(p.rules[2].scope(), "box");
        assert!(p.rules[2].applies_to(Some("box")) && !p.rules[2].applies_to(Some("other")) && p.rules[0].applies_to(Some("other")));
        assert_eq!(p.rules[0].rm_args(), ["policy", "rm", "network", "--id", "default-001", "--force"]);
        assert_eq!(p.rules[2].rm_args()[6..], ["--sandbox", "box"]);
    }

    #[test]
    fn parses_verdict_and_activity() {
        let v: Verdict = serde_json::from_str(r#"{"action":"allow","allowed":true,"policy":"global","resource":"api.example.com:443",
            "rule_id":"b3ab","rule_resource":"api.example.com","target":"api.example.com:443"}"#).unwrap();
        assert!(v.allowed);
        assert_eq!(v.rule_resource.as_deref(), Some("api.example.com"));
        let a: Activity = serde_json::from_str(r#"{"allowed":[],"blocked":[
            {"sandbox":"box","host":"evil.test:443","rule":"","proxy":"network","count":3},
            {"sandbox":"box","host":"api.x.io:443 POST /v1","rule":"","proxy":"http","count":1}]}"#).unwrap();
        assert_eq!(a.blocked[0].resource(), "evil.test:443");
        assert_eq!(a.blocked[1].resource(), "api.x.io:443");
    }

    #[test]
    fn rule_and_check_args() {
        let r = RuleRequest { allow: true, resources: "a.com, b.com".into(), tcp: true, ..Default::default() };
        assert_eq!(r.args().unwrap(), ["policy", "allow", "network", "a.com,b.com", "--protocol", "tcp"]);
        let r = RuleRequest {
            allow: false,
            resources: "10.0.0.0/8".into(),
            sandbox: Some("box".into()),
            tcp: true,
            udp: true,
            methods: "get post".into(),
            path: "/api/**".into(),
        };
        assert_eq!(
            r.args().unwrap(),
            ["policy", "deny", "network", "10.0.0.0/8", "--sandbox", "box", "--protocol", "tcp,udp", "--method", "get,post", "--path", "/api/**"]
        );
        assert!(RuleRequest { tcp: true, ..Default::default() }.args().is_err());
        assert!(RuleRequest { resources: "a".into(), ..Default::default() }.args().is_err());
        assert!(RuleRequest { resources: "a".into(), tcp: true, path: "api".into(), ..Default::default() }.args().is_err());
        assert_eq!(check_args("https://x.io/a", None).unwrap(), ["policy", "check", "http", "https://x.io/a", "--json"]);
        assert_eq!(check_args(" x.io:22 ", Some("b")).unwrap()[2..], ["network", "x.io:22", "--json", "--sandbox", "b"]);
        assert!(check_args(" ", None).is_err());
    }

    #[test]
    fn error_message_prefers_tagged_lines() {
        assert_eq!(error_message("progress\nosbx: sandbox \"x\" not found\n", "", Some(1)), "sandbox \"x\" not found");
        assert_eq!(error_message("something broke\n", "", Some(2)), "something broke");
        assert_eq!(error_message("", "", Some(3)), "exited with status 3");
    }

    #[test]
    fn quotes_command_lines() {
        let c = Cli { program: "/usr/bin/osbx".into() };
        assert_eq!(c.command_line(&["shell", "my box"]), "/usr/bin/osbx shell 'my box'");
    }

    #[test]
    fn secret_requests_and_set_args() {
        let d: Details = serde_json::from_str(
            r#"{"name":"a","secret_requests":[{"service":"acme","kits":["k"],"required":true,"env":"ACME_TOKEN",
                "hosts":["api.acme.dev"],"oauth":false,"provided":null,"settable":true}]}"#,
        )
        .unwrap();
        let r = &d.secret_requests[0];
        assert!(r.required && r.settable && r.provided.is_none());
        assert_eq!(r.env.as_deref(), Some("ACME_TOKEN"));
        assert_eq!(secret_set_args("acme", None), ["secret", "set", "acme", "--force", "--password-stdin"]);
        assert_eq!(secret_set_args("acme", Some("a")).last().unwrap(), "a");
        // sbx's inspect has no requests.
        let d: Details = serde_json::from_str(r#"{"name":"a"}"#).unwrap();
        assert!(d.secret_requests.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn runs_the_cli() {
        let dir = std::env::temp_dir().join(format!("osbx-gui-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("osbx");
        std::fs::write(&fake, "#!/bin/sh\nif [ \"$2\" = fail ]; then echo progress >&2; echo 'osbx: nope' >&2; exit 1; fi\nif [ \"$2\" = stdin ]; then cat; exit; fi\necho \"$@\"\n").unwrap();
        std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let c = Cli { program: fake };
        assert_eq!(c.run(&["ls", "--json"]).unwrap(), "--no-input ls --json\n");
        assert_eq!(c.run(&["fail"]).unwrap_err(), "nope");
        assert_eq!(c.run_input(&["stdin"], Some("s3cret")).unwrap(), "s3cret");
        assert_eq!(c.run(&["stdin"]).unwrap(), "", "stdin is closed without input");
        std::fs::remove_dir_all(&dir).ok();
        let missing = Cli { program: "/nonexistent/osbx".into() };
        assert!(missing.run(&["ls"]).unwrap_err().starts_with("cannot run"));
    }
}
