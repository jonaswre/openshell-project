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

/// The T3 router separates provider model lists. Stock CLIProxyAPI serves
/// one /v1 API, so remove only the known provider prefix in direct mode.
fn route(first: &str, direct: bool) -> Option<String> {
    let mut parts = first.split_ascii_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let endpoint = path.strip_suffix("?beta=true").unwrap_or(path);
    match (method, endpoint) {
        ("GET", "/claude/v1/models" | "/codex/v1/models" | "/antigravity/v1/models") => {}
        ("POST", "/claude/v1/messages" | "/claude/v1/messages/count_tokens") => {}
        ("POST", "/codex/v1/responses" | "/codex/v1/responses/compact") => {}
        ("POST", "/antigravity/v1/chat/completions" | "/antigravity/v1/responses") => {}
        ("POST", path) if gemini_request(path) => {}
        _ => return None,
    }
    let path = if direct { &path[path.find("/v1")?..] } else { path };
    Some(format!("{method} {path} HTTP/1.1"))
}

fn gemini_request(path: &str) -> bool {
    let Some((model, operation)) = path.strip_prefix("/antigravity/v1beta/models/").and_then(|s| s.split_once(':')) else {
        return false;
    };
    !model.is_empty()
        && model.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && matches!(operation, "streamGenerateContent?alt=sse" | "streamGenerateContent" | "generateContent" | "countTokens")
}

fn relay(input: &mut impl BufRead, output: &mut impl Write, key: &str, direct_port: Option<u16>) -> Result<()> {
    let Some(req) = http::read_head(input)? else { return Ok(()) };
    let Some(first) = route(&req.first, direct_port.is_some()) else {
        output.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")?;
        output.flush()?;
        return Ok(());
    };
    if req.get("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        output.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        output.flush()?;
    }
    let body = http::read_body(input, &req)?;
    let port = direct_port.unwrap_or(ROUTER_PORT);
    let mut upstream = TcpStream::connect(("127.0.0.1", port))?;
    upstream.set_read_timeout(Some(Duration::from_secs(900)))?;
    // Rebuild the request. Client credentials, routing headers and framing
    // must never override the server's own values.
    let mut headers = vec![
        ("Host", format!("127.0.0.1:{port}")),
        ("Authorization", format!("Bearer {key}")),
        ("Content-Type", "application/json".into()),
        ("Content-Length", body.len().to_string()),
        ("Connection", "close".into()),
    ];
    for name in ["accept", "user-agent", "anthropic-version", "anthropic-beta", "openai-beta", "originator", "session_id", "session-id"] {
        if let Some(value) = req.get(name).filter(|v| !v.contains(['\r', '\n'])) {
            headers.push((name, value.into()));
        }
    }
    http::write_head(&mut upstream, &first, &[], &headers)?;
    upstream.write_all(&body)?;
    // Preserve framing verbatim while ensuring Connection: close so clients
    // never pool a single-request Tailcat stream, and flush every chunk so
    // piped stdout never buffers small SSE events.
    let mut response = BufReader::new(upstream);
    let Some(head) = http::read_head(&mut response)? else { return Ok(()) };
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
        let server = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&client);
            let req = http::read_head(&mut reader).unwrap().unwrap();
            assert_eq!(req.first, "POST /v1/responses HTTP/1.1");
            assert_eq!(req.get("authorization"), Some("Bearer trusted"));
            assert_eq!(req.get("x-api-key"), None);
            assert_eq!(req.get("cookie"), None);
            assert_eq!(http::read_body(&mut reader, &req).unwrap(), b"{}");
            client.write_all(response).unwrap();
        });
        let request = b"POST /codex/v1/responses HTTP/1.1\r\nAuthorization: Bearer placeholder\r\n\
                        X-Api-Key: placeholder\r\nCookie: client\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        let mut output = vec![];
        relay(&mut &request[..], &mut output, "trusted", Some(port)).unwrap();
        server.join().unwrap();
        assert_eq!(output, b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: example\n\n");
    }

    #[test]
    fn only_model_routes_are_forwarded() {
        let request = "POST /claude/v1/messages?beta=true HTTP/1.1";
        assert_eq!(route(request, false).unwrap(), request);
        assert_eq!(route(request, true).unwrap(), "POST /v1/messages?beta=true HTTP/1.1");
        let stream = "POST /antigravity/v1beta/models/gemini-3.1-pro:streamGenerateContent?alt=sse HTTP/1.1";
        assert_eq!(route(stream, true).unwrap(), "POST /v1beta/models/gemini-3.1-pro:streamGenerateContent?alt=sse HTTP/1.1");
        assert!(route("POST /antigravity/v1beta/models/../../admin:generateContent HTTP/1.1", true).is_none());
        for path in ["/v8/management/config", "/codex/v1/../management", "/claude/v1/models%0d", "http://example.org/v1/models"] {
            assert!(route(&format!("GET {path} HTTP/1.1"), true).is_none());
        }
    }
}
