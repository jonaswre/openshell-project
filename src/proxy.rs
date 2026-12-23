//! CLIProxyAPI over Tailcat. Tailcat starts a fixed handler
//! per connection, so there is no unauthenticated listener on the server.

use crate::cli::ProxyCmd;
use crate::{agents, http, out, plan, ports, sandbox, state};
use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const ROUTER_PORT: u16 = 3774;

/// A detached Tailcat process outlives the command that started it. Never
/// store the address. Check the process start time before trusting a PID.
#[derive(serde::Serialize, serde::Deserialize)]
struct Tunnel {
    pid: u32,
    started: u64,
    port: u16,
}

fn started(pid: u32) -> Option<u64> {
    if pid <= 1 || pid > i32::MAX as u32 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 22, counting from the state after the parenthesized process name.
    let mut fields = stat.rsplit_once(") ")?.1.split_whitespace();
    // Detached children are session leaders (field 6).
    if fields.next()? == "Z" || fields.nth(2)?.parse::<u32>().ok()? != pid {
        return None;
    }
    fields.nth(15)?.parse().ok()
}

fn detached(dir: &Path) -> Option<Tunnel> {
    let bytes = std::fs::read(dir.join("tailcat")).ok()?;
    let tunnel: Tunnel = serde_json::from_slice(&bytes).ok()?;
    (started(tunnel.pid) == Some(tunnel.started)).then_some(tunnel)
}

pub fn detached_port(name: &str) -> Option<u16> {
    detached(&state::sessions_dir(name)).map(|t| t.port)
}

pub fn stop(name: &str) -> Result<()> {
    stop_in(&state::sessions_dir(name))
}

fn stop_in(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let _lock = state::lock(dir)?;
    if let Some(tunnel) = detached(dir) {
        // SAFETY: this is the specific Tailcat process recorded at startup.
        if unsafe { libc::kill(tunnel.pid as i32, libc::SIGTERM) } == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error).context("stopping Tailcat");
            }
        }
    }
    match std::fs::remove_file(dir.join("tailcat.log")) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.into()),
        _ => {}
    }
    match std::fs::remove_file(dir.join("tailcat")) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

/// Keep responsibility for reaping the child until a detached launch succeeds.
struct Tailcat {
    child: Child,
    keep: bool,
}

impl Tailcat {
    fn spawn(mut cmd: Command) -> Result<Self> {
        let child = cmd.spawn().context("starting tailcat (requires Tailcat 0.8 or newer)")?;
        Ok(Self { child, keep: false })
    }

    /// Called under the directory lock, after the listener is ready.
    fn persist(&mut self, dir: &Path, port: u16) -> Result<()> {
        let pid = self.child.id();
        let started = started(pid).context("Tailcat exited during startup")?;
        let tunnel = Tunnel { pid, started, port };
        let tmp = dir.join("tailcat.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&tunnel)?)?;
        std::fs::rename(tmp, dir.join("tailcat"))?;
        self.keep = true;
        Ok(())
    }
}

impl Drop for Tailcat {
    fn drop(&mut self) {
        if !self.keep {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn background(cmd: &mut Command) {
    // SAFETY: setsid is async-signal-safe. Neither the tunnel nor the T3
    // exec session should receive a hangup from the launching terminal.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
}

fn forward(name: &str, no_input: bool, detach: bool) -> Result<(Tailcat, u16)> {
    let address = out::read_secret("Temporary Tailcat address", no_input)?;
    if !address.starts_with("tc") || address.len() < 32 || !address.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) {
        bail!("expected the temporary tc… address printed by osbx proxy serve --tailcat");
    }
    let dir = state::sessions_dir(name);
    std::fs::create_dir_all(&dir)?;
    let log_path = dir.join("tailcat.log");
    // Avoid a stderr pipe whose closed read end would kill detached Go tailcat
    // processes with SIGPIPE on the first later log write.
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&log_path)?;
    let mut cmd = Command::new("tailcat");
    if detach {
        background(&mut cmd);
    }
    cmd.args(["--key=new", "forward", &address, "0:3774"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_file));
    #[cfg(target_os = "linux")]
    if !detach {
        // SAFETY: only the prctl syscall runs between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut forward = Tailcat::spawn(cmd)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let parse_port = |text: &str| {
        text.lines().find_map(|line| {
            line.strip_prefix("# forwarding 127.0.0.1:")
                .and_then(|s| s.split_once(" -> "))
                .and_then(|(port, _)| port.parse::<u16>().ok())
        })
    };
    loop {
        if let Ok(text) = std::fs::read_to_string(&log_path) {
            if let Some(port) = parse_port(&text) {
                return Ok((forward, port));
            }
        }
        if forward.child.try_wait()?.is_some() {
            let text = std::fs::read_to_string(&log_path).unwrap_or_default();
            if let Some(port) = parse_port(&text) {
                return Ok((forward, port));
            }
            bail!("Tailcat failed to bind; check the temporary address and Tailcat version");
        }
        if Instant::now() >= deadline {
            bail!("Tailcat timed out while binding; check the temporary address and Tailcat version");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub struct T3Launch<'a> {
    pub workdir: &'a str,
    pub env: &'a [(String, String)],
    pub args: &'a [String],
    pub detach: bool,
    pub tailcat: bool,
}

fn launcher(options: serde_json::Value) -> Vec<String> {
    vec!["/usr/bin/node".into(), "-e".into(), include_str!("../assets/tailcat.cjs").into(), options.to_string()]
}

pub fn run(
    ctx: &sandbox::Ctx,
    rec: &state::Record,
    session: state::Session,
    launch: T3Launch<'_>,
) -> Result<i32> {
    let T3Launch { workdir, env, args, detach, tailcat } = launch;
    if ctx.os.dry_run {
        eprintln!("osbx: would start T3{}", if tailcat { " with CLIProxyAPI through Tailcat" } else { "" });
        return Ok(0);
    }
    let _startup = detach.then(|| state::lock(&state::sessions_dir(&rec.name).join("t3-start"))).transpose()?;
    let mut new_tunnel = None;
    let port = if !tailcat {
        if !state::tailcat_ports(&rec.name).is_empty() {
            bail!("{} uses a Tailcat tunnel; resume it with --tailcat", rec.name);
        }
        None
    } else if let Some(port) = detached_port(&rec.name) {
        Some(port)
    } else {
        if !state::tailcat_ports(&rec.name).is_empty() {
            bail!("a Tailcat session is already running in {}", rec.name);
        }
        // A running T3 cannot adopt a new relay or credential profile.
        // Check before consuming a temporary address or changing policy.
        let probe = launcher(serde_json::json!({"probe": true}));
        let check = ctx.os.capture(&plan::exec_args(&rec.id, workdir, plan::Tty::Off, env, &probe))?;
        if !check.status.success() {
            bail!("checking T3 in {}: {}", rec.name, String::from_utf8_lossy(&check.stderr).trim());
        }
        match String::from_utf8_lossy(&check.stdout).trim() {
            "free" => {}
            "running" => bail!(
                "T3 is already running in {}. To switch to Tailcat, save active work, run `osbx stop {}` and retry. Stopping ends all sandbox processes and keeps files.",
                rec.name, rec.name
            ),
            _ => bail!("could not determine whether T3 is running in {}", rec.name),
        }
        let (forward, port) = forward(&rec.name, ctx.no_input, detach)?;
        session.set_tailcat_port(&rec.name, port)?;
        new_tunnel = Some((forward, port));
        Some(port)
    };
    let resume = new_tunnel.is_none();
    let mut options = serde_json::json!({"port": port, "detached": detach, "resume": resume, "direct": !tailcat});
    if detach || resume {
        options["baseUrl"] = ports::local_url(rec, rec.t3_port())?.into();
    }
    let mut argv = launcher(options);
    if tailcat {
        argv.extend(agents::find("t3").unwrap().argv(false, args));
    } else {
        argv.extend(sandbox::launch_argv(rec, true, args));
    }
    let result = (|| {
        if new_tunnel.is_some() {
            sandbox::apply_policy(ctx, rec)?;
        }
        if detach {
            let cmd = ctx.os.command(&plan::exec_args(&rec.id, workdir, plan::Tty::Off, env, &argv));
            let url = start_background(cmd)?;
            if let Some((forward, port)) = &mut new_tunnel {
                let dir = state::sessions_dir(&rec.name);
                let _lock = state::lock(&dir)?;
                forward.persist(&dir, *port)?;
            }
            eprintln!("T3 Code: {url}");
            for link in ports::network_links(rec, rec.t3_port(), &url) {
                eprintln!("From another device (unencrypted HTTP): {link}");
            }
            Ok(0)
        } else {
            ctx.os.run(&plan::exec_args(&rec.id, workdir, plan::Tty::Auto, env, &argv))
        }
    })();
    let cleanup = new_tunnel.as_ref().is_some_and(|(forward, _)| !forward.keep);
    drop(new_tunnel);
    drop(session);
    if cleanup && ctx.os.phase(&rec.id).is_some_and(|phase| crate::openshell::status_of(&phase) == "running") {
        if let Err(e) = sandbox::apply_policy(ctx, rec) {
            eprintln!("osbx: could not refresh policy after closing Tailcat: {e:#}");
        }
    }
    result
}

/// The sandbox launcher sends one ready line after its HTTP check. Keep the
/// pairing link in the terminal, never in a background process log.
fn start_background(mut cmd: Command) -> Result<String> {
    let (reader, writer) = UnixStream::pair()?;
    reader.set_read_timeout(Some(Duration::from_secs(120)))?;
    background(&mut cmd);
    cmd.stdout(OwnedFd::from(writer.try_clone()?)).stderr(OwnedFd::from(writer));
    let mut child = cmd.spawn().context("starting T3 in the background")?;
    drop(cmd);
    let startup = (|| {
        for line in BufReader::new(reader).lines() {
            let line = line.context("waiting for T3 to start")?;
            if let Some(url) = line.strip_prefix("OSBX_T3_READY ") {
                return Ok(url.to_string());
            }
            eprintln!("{line}");
        }
        bail!("sandbox session exited before T3 was ready")
    })();
    if startup.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    startup
}

fn serve_background(mut cmd: Command, port: u16) -> Result<i32> {
    let dir = state::state_dir().join("proxy");
    let _lock = state::lock(&dir)?;
    if detached(&dir).is_some() {
        bail!("a detached proxy is already running; use osbx proxy stop before starting a new one");
    }
    // Receive the ephemeral address over loopback TCP instead of a stderr pipe:
    // keeping stderr on /dev/null never writes the secret address to disk and
    // prevents Go tailcat from dying on SIGPIPE after this process exits.
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr_port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    background(&mut cmd);
    cmd.env("TAILCAT_ADDR_FILE", format!("tcp:127.0.0.1:{addr_port}"));
    let mut server = Tailcat::spawn(cmd)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let address = loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut text = String::new();
                stream.read_to_string(&mut text)?;
                let address = text.trim().to_owned();
                if !address.is_empty() {
                    break address;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if server.child.try_wait()?.is_some() {
                    bail!("Tailcat exited before publishing the temporary address (requires Tailcat 0.8 or newer)");
                }
                if Instant::now() >= deadline {
                    bail!("Tailcat timed out before publishing the temporary address");
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(e.into()),
        }
    };
    server.persist(&dir, port)?;
    println!("{address}");
    Ok(0)
}

fn token() -> Result<String> {
    let path = state::config_dir().join("cliproxy.token");
    let value = match std::fs::read_to_string(path) {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let path = state::config_home().join("t3code-cliproxy-credential.json");
            let data = std::fs::read(path).context("missing CLIProxyAPI token; run python3 setup.py on the trusted server")?;
            let config: serde_json::Value = serde_json::from_slice(&data)?;
            config["token"].as_str().context("missing CLIProxyAPI token")?.to_owned()
        }
        Err(e) => return Err(e.into()),
    };
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("invalid CLIProxyAPI token; run python3 setup.py on the trusted server");
    }
    Ok(value.into())
}

pub fn command(cmd: ProxyCmd, dry_run: bool) -> Result<i32> {
    if dry_run {
        return Ok(0);
    }
    match cmd {
        ProxyCmd::Stop => {
            stop_in(&state::state_dir().join("proxy"))?;
            Ok(0)
        }
        ProxyCmd::Serve { direct_port, detach, .. } => {
            token()?;
            let port = direct_port.unwrap_or(ROUTER_PORT);
            TcpStream::connect(("127.0.0.1", port)).with_context(|| format!("connecting to the trusted proxy on 127.0.0.1:{port}"))?;
            let mut child = Command::new("tailcat");
            child.args(["serve", "--key=new", "exec", "--"]).arg(std::env::current_exe()?).args(["proxy", "request"]);
            if let Some(port) = direct_port {
                child.arg("--direct-port").arg(port.to_string());
            }
            if detach {
                return serve_background(child, port);
            }
            eprintln!("osbx: use the temporary address with 'osbx run t3 --tailcat'. Stop this process to revoke access.");
            Err(child.exec()).context("starting tailcat (requires Tailcat 0.8 or newer)")
        }
        ProxyCmd::Request { direct_port } => {
            let mut output = io::stdout().lock();
            let key = token()?;
            relay(&mut io::stdin().lock(), &mut output, &key, direct_port)?;
            Ok(0)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Harness {
    Claude,
    Codex,
    Antigravity,
}

#[derive(Debug, Eq, PartialEq)]
struct Route {
    harness: Harness,
    upstream_first: String,
    is_models: bool,
    gemini_model: Option<String>,
}

/// Separate provider views across Claude, Codex and Antigravity. Both the T3
/// router (3774) and stock CLIProxyAPI (--direct-port) are filtered so each
/// harness only sees and uses its native models.
fn route(first: &str, direct: bool) -> Option<Route> {
    let mut parts = first.split_ascii_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if parts.next().is_none() || parts.next().is_some() {
        return None;
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (base, query) = match path.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (path, None),
    };
    let (harness, is_models, gemini_model) = match (method, base) {
        ("GET", "/claude/v1/models") => (Harness::Claude, true, None),
        ("GET", "/codex/v1/models") => (Harness::Codex, true, None),
        ("GET", "/antigravity/v1/models") => (Harness::Antigravity, true, None),
        ("POST", "/claude/v1/messages" | "/claude/v1/messages/count_tokens") if matches!(query, None | Some("beta=true")) => {
            (Harness::Claude, false, None)
        }
        ("POST", "/codex/v1/responses" | "/codex/v1/responses/compact") if query.is_none() => {
            (Harness::Codex, false, None)
        }
        ("POST", "/antigravity/v1/chat/completions" | "/antigravity/v1/responses") if query.is_none() => {
            (Harness::Antigravity, false, None)
        }
        ("POST", _) => {
            let model = gemini_request(path)?;
            (Harness::Antigravity, false, Some(model.to_string()))
        }
        _ => return None,
    };
    let upstream_path = if direct {
        if is_models {
            "/v1/models"
        } else {
            &path[path.find("/v1")?..]
        }
    } else {
        path
    };
    Some(Route {
        harness,
        upstream_first: format!("{method} {upstream_path} HTTP/1.1"),
        is_models,
        gemini_model,
    })
}

fn gemini_request(path: &str) -> Option<&str> {
    let (model, operation) = path.strip_prefix("/antigravity/v1beta/models/")?.split_once(':')?;
    if !model.is_empty()
        && model.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && matches!(operation, "streamGenerateContent?alt=sse" | "streamGenerateContent" | "generateContent" | "countTokens")
    {
        Some(model)
    } else {
        None
    }
}

fn is_allowed_codex_slug(id: &str) -> bool {
    id.starts_with("gpt-") && !id.starts_with("gpt-image") && !id.contains('/')
}

fn is_antigravity_excluded(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    if lower.starts_with("tab_")
        || lower.contains("nano-banana")
        || lower.contains("nano_banana")
        || lower.contains("orchestrator")
    {
        return true;
    }
    let bytes = lower.as_bytes();
    for (idx, _) in lower.match_indices("image") {
        if idx > 0 && matches!(bytes[idx - 1], b'-' | b'_') {
            let after = idx + "image".len();
            if after == bytes.len() || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_') {
                return true;
            }
        }
    }
    false
}

fn version_desc_key(id: &str) -> (Vec<i128>, &str) {
    let mut nums = Vec::new();
    let mut current: Option<i128> = None;
    for b in id.bytes() {
        if b.is_ascii_digit() {
            let d = (b - b'0') as i128;
            current = Some(current.unwrap_or(0).saturating_mul(10).saturating_add(d));
        } else if let Some(n) = current.take() {
            nums.push(-n);
        }
    }
    if let Some(n) = current {
        nums.push(-n);
    }
    while nums.len() < 4 {
        nums.push(0);
    }
    (nums, id)
}

fn filter_harness_models(harness: Harness, raw: &[serde_json::Value], sort_by_version: bool) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut selected = Vec::new();
    for entry in raw {
        let Some(obj) = entry.as_object() else { continue };
        let Some(id) = obj.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else { continue };
        let owner = obj.get("owned_by").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        let keep = match harness {
            Harness::Claude => owner == "anthropic" || (owner.is_empty() && id.starts_with("claude-")),
            Harness::Codex => is_allowed_codex_slug(id) && (owner == "openai" || owner.is_empty()),
            Harness::Antigravity => {
                !is_antigravity_excluded(id) && (owner == "antigravity" || (owner.is_empty() && id.starts_with("gemini-")))
            }
        };
        if keep && seen.insert(id.to_string()) {
            selected.push(id.to_string());
        }
    }
    if sort_by_version {
        selected.sort_by(|a, b| version_desc_key(a).cmp(&version_desc_key(b)));
    }
    selected
}

fn format_models_response(harness: Harness, models: &[String]) -> serde_json::Value {
    match harness {
        Harness::Claude => serde_json::json!({
            "data": models.iter().map(|id| serde_json::json!({
                "id": id,
                "type": "model",
                "display_name": id,
                "owned_by": "anthropic",
            })).collect::<Vec<_>>(),
            "has_more": false,
        }),
        Harness::Codex => serde_json::json!({
            "object": "list",
            "data": models.iter().map(|id| serde_json::json!({
                "id": id,
                "object": "model",
                "owned_by": "openai",
            })).collect::<Vec<_>>(),
        }),
        Harness::Antigravity => serde_json::json!({
            "object": "list",
            "data": models.iter().map(|id| serde_json::json!({
                "id": id,
                "object": "model",
                "owned_by": "antigravity",
            })).collect::<Vec<_>>(),
        }),
    }
}

struct UniqueValue(serde_json::Value);

impl<'de> serde::Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = UniqueValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("valid JSON without duplicate object keys")
            }
            fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| UniqueValue(serde_json::Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite float"))
            }
            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(serde_json::Value::Null))
            }
            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(UniqueValue(serde_json::Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<UniqueValue>()? {
                    out.push(item.0);
                }
                Ok(UniqueValue(serde_json::Value::Array(out)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((k, v)) = map.next_entry::<String, UniqueValue>()? {
                    if out.insert(k, v.0).is_some() {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(UniqueValue(serde_json::Value::Object(out)))
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn check_request_model(route: &Route, body: &[u8]) -> std::result::Result<(), (u16, &'static str)> {
    if route.is_models {
        return Ok(());
    }
    if let Some(model) = &route.gemini_model {
        if is_antigravity_excluded(model) || model.to_ascii_lowercase().starts_with("gpt-") {
            return Err((403, "model_not_allowed_for_antigravity"));
        }
        return Ok(());
    }
    let parsed: UniqueValue = serde_json::from_slice(body).map_err(|_| (400, "invalid_json"))?;
    let model = parsed.0.as_object().and_then(|o| o.get("model")).and_then(|m| m.as_str());
    match route.harness {
        Harness::Codex => {
            if model.is_some_and(is_allowed_codex_slug) {
                Ok(())
            } else {
                Err((403, "model_not_allowed_for_codex"))
            }
        }
        Harness::Claude => {
            let Some(m) = model.filter(|s| !s.is_empty()) else {
                return Err((403, "model_not_allowed_for_claude"));
            };
            let lower = m.to_ascii_lowercase();
            if lower.starts_with("gpt-") || lower.starts_with("gemini-") || lower.starts_with("tab_") {
                Err((403, "model_not_allowed_for_claude"))
            } else {
                Ok(())
            }
        }
        Harness::Antigravity => {
            let Some(m) = model.filter(|s| !s.is_empty()) else {
                return Err((403, "model_not_allowed_for_antigravity"));
            };
            if is_antigravity_excluded(m) || m.to_ascii_lowercase().starts_with("gpt-") {
                Err((403, "model_not_allowed_for_antigravity"))
            } else {
                Ok(())
            }
        }
    }
}

fn write_json_error(output: &mut impl Write, status: u16, code: &str) -> Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        _ => "Error",
    };
    let body = serde_json::json!({"error": {"code": code, "message": code}}).to_string();
    write!(
        output,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    output.flush()?;
    Ok(())
}

fn read_response_body(response: &mut impl BufRead, head: &http::Head) -> Result<Vec<u8>> {
    if head.chunked() || head.length().is_some() {
        return http::read_body(response, head);
    }
    const MAX: u64 = 16 << 20;
    let mut body = Vec::new();
    response.take(MAX + 1).read_to_end(&mut body)?;
    if body.len() as u64 > MAX {
        bail!("response body too large");
    }
    Ok(body)
}

fn is_http_200(first: &str) -> bool {
    first.split_ascii_whitespace().nth(1) == Some("200")
}

fn relay(input: &mut impl BufRead, output: &mut impl Write, key: &str, direct_port: Option<u16>) -> Result<()> {
    let Some(req) = http::read_head(input)? else { return Ok(()) };
    let direct = direct_port.is_some();
    let Some(matched) = route(&req.first, direct) else {
        output.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")?;
        output.flush()?;
        return Ok(());
    };
    if req.get("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        output.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        output.flush()?;
    }
    let body = http::read_body(input, &req)?;
    if let Err((status, code)) = check_request_model(&matched, &body) {
        return write_json_error(output, status, code);
    }
    let port = direct_port.unwrap_or(ROUTER_PORT);
    let mut upstream = TcpStream::connect(("127.0.0.1", port))?;
    upstream.set_read_timeout(Some(Duration::from_secs(900)))?;
    // Rebuild the request. Client credentials, routing headers and framing
    // must never override the server's own values.
    let mut headers = vec![
        ("Host", format!("127.0.0.1:{port}")),
        ("Authorization", format!("Bearer {key}")),
        ("Accept-Encoding", "identity".into()),
        ("Content-Type", "application/json".into()),
        ("Content-Length", body.len().to_string()),
        ("Connection", "close".into()),
    ];
    for name in [
        "accept",
        "user-agent",
        "anthropic-version",
        "anthropic-beta",
        "openai-beta",
        "originator",
        "session_id",
        "session-id",
        "x-app",
        "x-goog-api-client",
    ] {
        if let Some(value) = req.get(name).filter(|v| !v.contains(['\r', '\n'])) {
            headers.push((name, value.into()));
        }
    }
    http::write_head(&mut upstream, &matched.upstream_first, &[], &headers)?;
    upstream.write_all(&body)?;
    // Preserve framing verbatim while ensuring Connection: close so clients
    // never pool a single-request Tailcat stream, and flush every chunk so
    // piped stdout never buffers small SSE events.
    let mut response = BufReader::new(upstream);
    let Some(head) = http::read_head(&mut response)? else { return Ok(()) };
    if matched.is_models && is_http_200(&head.first) {
        let raw_body = read_response_body(&mut response, &head)?;
        let out_body = serde_json::from_slice::<serde_json::Value>(&raw_body)
            .ok()
            .and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned())
            .map(|entries| {
                let filtered = filter_harness_models(matched.harness, &entries, direct);
                format_models_response(matched.harness, &filtered).to_string().into_bytes()
            })
            .unwrap_or(raw_body);
        write!(
            output,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            out_body.len()
        )?;
        output.write_all(&out_body)?;
        output.flush()?;
        return Ok(());
    }
    let mut out_head = format!("{}\r\n", head.first);
    for (k, v) in &head.headers {
        if !k.eq_ignore_ascii_case("connection") {
            out_head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out_head.push_str("Connection: close\r\n\r\n");
    output.write_all(out_head.as_bytes())?;
    output.flush()?;
    let mut buf = [0u8; 8192];
    loop {
        let n = response.read(&mut buf)?;
        if n == 0 {
            break;
        }
        output.write_all(&buf[..n])?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_replaces_credentials_and_preserves_streams() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: example\n\n";
        let payload = br#"{"model":"gpt-6.2-sol"}"#;
        let server = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&client);
            let req = http::read_head(&mut reader).unwrap().unwrap();
            assert_eq!(req.first, "POST /v1/responses HTTP/1.1");
            assert_eq!(req.get("authorization"), Some("Bearer trusted"));
            assert_eq!(req.get("x-api-key"), None);
            assert_eq!(req.get("cookie"), None);
            assert_eq!(http::read_body(&mut reader, &req).unwrap(), payload);
            client.write_all(response).unwrap();
        });
        let request = format!(
            "POST /codex/v1/responses HTTP/1.1\r\nAuthorization: Bearer placeholder\r\n\
             X-Api-Key: placeholder\r\nCookie: client\r\nTransfer-Encoding: chunked\r\n\r\n\
             {:x}\r\n{}\r\n0\r\n\r\n",
            payload.len(),
            std::str::from_utf8(payload).unwrap()
        );
        let mut output = vec![];
        relay(&mut request.as_bytes(), &mut output, "trusted", Some(port)).unwrap();
        server.join().unwrap();
        assert_eq!(output, b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: example\n\n");
    }

    #[test]
    fn only_model_routes_are_forwarded() {
        let request = "POST /claude/v1/messages?beta=true HTTP/1.1";
        assert_eq!(route(request, false).unwrap().upstream_first, request);
        assert_eq!(route(request, true).unwrap().upstream_first, "POST /v1/messages?beta=true HTTP/1.1");
        let claude_models = "GET /claude/v1/models?limit=1000 HTTP/1.1";
        assert_eq!(route(claude_models, false).unwrap().upstream_first, claude_models);
        assert_eq!(route(claude_models, true).unwrap().upstream_first, "GET /v1/models HTTP/1.1");
        assert!(route("POST /codex/v1/responses?foo=bar HTTP/1.1", false).is_none());
        let stream = "POST /antigravity/v1beta/models/gemini-3.1-pro:streamGenerateContent?alt=sse HTTP/1.1";
        assert_eq!(
            route(stream, true).unwrap().upstream_first,
            "POST /v1beta/models/gemini-3.1-pro:streamGenerateContent?alt=sse HTTP/1.1"
        );
        assert!(route("POST /antigravity/v1beta/models/../../admin:generateContent HTTP/1.1", true).is_none());
        for path in ["/v8/management/config", "/codex/v1/../management", "/claude/v1/models%0d", "http://example.org/v1/models"] {
            assert!(route(&format!("GET {path} HTTP/1.1"), true).is_none());
        }
    }

    #[test]
    fn models_endpoint_filters_each_harness_to_native_models() {
        let catalog = serde_json::json!({
            "object": "list",
            "data": [
                {"id": "claude-sonnet-5-5", "owned_by": "anthropic"},
                {"id": "claude-opus-5-5", "owned_by": "anthropic"},
                {"id": "gpt-6.1-sol", "owned_by": "openai"},
                {"id": "gpt-6.3-sol", "owned_by": "openai"},
                {"id": "gpt-image-2.6", "owned_by": "openai"},
                {"id": "codex-auto-review", "owned_by": "openai"},
                {"id": "gemini-3.8-flash-tiered", "owned_by": "antigravity"},
                {"id": "gemini-4-neon-xhigh", "owned_by": "antigravity"},
                {"id": "gemini-3.1-flash-image", "owned_by": "antigravity"},
                {"id": "gemini-nano-banana-3", "owned_by": "antigravity"},
                {"id": "gemini-pro-orchestrator-neon", "owned_by": "antigravity"},
                {"id": "tab_flash_lite_preview", "owned_by": "antigravity"}
            ]
        })
        .to_string();

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let body_clone = catalog.clone();
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut client, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&client);
                let req = http::read_head(&mut reader).unwrap().unwrap();
                assert_eq!(req.first, "GET /v1/models HTTP/1.1");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body_clone.len(),
                    body_clone
                );
                client.write_all(resp.as_bytes()).unwrap();
            }
        });

        let fetch = |path: &str| -> serde_json::Value {
            let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let mut out = vec![];
            relay(&mut req.as_bytes(), &mut out, "trusted", Some(port)).unwrap();
            let text = String::from_utf8(out).unwrap();
            let (_, json) = text.split_once("\r\n\r\n").unwrap();
            serde_json::from_str(json).unwrap()
        };

        let claude = fetch("/claude/v1/models?limit=1000");
        assert_eq!(claude["has_more"], false);
        assert_eq!(
            claude["data"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect::<Vec<_>>(),
            vec!["claude-opus-5-5", "claude-sonnet-5-5"]
        );
        assert_eq!(claude["data"][0]["type"], "model");
        assert_eq!(claude["data"][0]["display_name"], "claude-opus-5-5");

        let codex = fetch("/codex/v1/models");
        assert_eq!(
            codex["data"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect::<Vec<_>>(),
            vec!["gpt-6.3-sol", "gpt-6.1-sol"]
        );

        let agy = fetch("/antigravity/v1/models");
        assert_eq!(
            agy["data"].as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect::<Vec<_>>(),
            vec!["gemini-4-neon-xhigh", "gemini-3.8-flash-tiered"]
        );

        server.join().unwrap();
    }

    #[test]
    fn post_guards_reject_cross_harness_and_duplicate_key_models() {
        let cases = [
            ("/codex/v1/responses", r#"{"model":"claude-opus-5-5"}"#, "403 Forbidden", "model_not_allowed_for_codex"),
            ("/codex/v1/responses", r#"{"model":"gemini-4-neon-xhigh"}"#, "403 Forbidden", "model_not_allowed_for_codex"),
            ("/codex/v1/responses", r#"{"model":"gpt-image-2.6"}"#, "403 Forbidden", "model_not_allowed_for_codex"),
            ("/codex/v1/responses", r#"{"model":"gpt-6.2-sol","model":"claude-opus-5-5"}"#, "400 Bad Request", "invalid_json"),
            ("/claude/v1/messages", r#"{"model":"gpt-6.2-sol"}"#, "403 Forbidden", "model_not_allowed_for_claude"),
            ("/claude/v1/messages", r#"{"model":"gemini-4-neon"}"#, "403 Forbidden", "model_not_allowed_for_claude"),
            ("/antigravity/v1/chat/completions", r#"{"model":"gpt-6.2-sol"}"#, "403 Forbidden", "model_not_allowed_for_antigravity"),
            ("/antigravity/v1/chat/completions", r#"{"model":"gemini-3.1-flash-image"}"#, "403 Forbidden", "model_not_allowed_for_antigravity"),
            ("/antigravity/v1beta/models/gpt-6.2-sol:streamGenerateContent?alt=sse", r#"{}"#, "403 Forbidden", "model_not_allowed_for_antigravity"),
            ("/antigravity/v1beta/models/tab_flash_lite_preview:generateContent", r#"{}"#, "403 Forbidden", "model_not_allowed_for_antigravity"),
        ];
        for (path, body, status, code) in cases {
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let mut out = vec![];
            // Port 1 is never contacted because the guard rejects before dialing upstream.
            relay(&mut req.as_bytes(), &mut out, "trusted", Some(1)).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.starts_with(&format!("HTTP/1.1 {status}\r\n")), "{path} {body}: {text}");
            assert!(text.contains(code), "{path} {body}: {text}");
        }
    }
}
