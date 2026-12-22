//! CLIProxyAPI over Tailcat. Tailcat starts a fixed handler
//! per connection, so there is no unauthenticated listener on the server.

use crate::{agents, cli::ProxyCmd, http, out, plan, sandbox, state};
use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const ROUTER_PORT: u16 = 3774;

/// GPU side. The address is passed only to the local Tailcat process.
struct Forward(Child);

impl Drop for Forward {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn forward(no_input: bool) -> Result<(Forward, u16)> {
    let address = out::read_secret("Temporary Tailcat address", no_input)?;
    if !address.starts_with("tc") || address.len() < 32 || !address.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) {
        bail!("expected the temporary tc… address printed by osbx proxy serve --tailcat");
    }
    let mut cmd = Command::new("tailcat");
    cmd.args(["--key=new", "forward", &address, "0:3774"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(target_os = "linux")]
    // SAFETY: only the prctl syscall runs between fork and exec. Close the
    // forwarding process even if osbx is killed without dropping its guard.
    unsafe {
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = Forward(cmd.spawn().context("starting tailcat (requires Tailcat 0.8 or newer)")?);
    // Tailcat reports the OS-assigned loopback port once bind succeeds.
    let mut line = String::new();
    BufReader::new(child.0.stderr.as_mut().unwrap()).read_line(&mut line)?;
    let port = line.strip_prefix("# forwarding 127.0.0.1:")
        .and_then(|s| s.split_once(" -> "))
        .and_then(|(port, _)| port.parse().ok())
        .context("Tailcat failed to bind; check the temporary address and Tailcat version")?;
    Ok((child, port))
}

pub fn run(
    ctx: &sandbox::Ctx,
    rec: &state::Record,
    session: state::Session,
    workdir: &str,
    env: &[(String, String)],
    extra: &[String],
) -> Result<i32> {
    if ctx.os.dry_run {
        eprintln!("osbx: would forward CLIProxyAPI through Tailcat and start T3");
        return Ok(0);
    }
    let (tunnel, port) = forward(ctx.no_input)?;
    session.set_tailcat_port(&rec.name, port)?;
    let mut argv = vec!["/usr/bin/node".into(), "-e".into(), include_str!("../assets/tailcat.cjs").into(), port.to_string()];
    argv.extend(agents::find("t3").unwrap().argv(false, extra));
    let result = sandbox::apply_policy(ctx, rec).and_then(|()| {
        ctx.os.run(&plan::exec_args(&rec.id, workdir, plan::Tty::Auto, env, &argv))
    });
    drop(session);
    drop(tunnel);
    if ctx.os.phase(&rec.id).is_some_and(|phase| crate::openshell::status_of(&phase) == "running") {
        if let Err(e) = sandbox::apply_policy(ctx, rec) {
            eprintln!("osbx: could not refresh policy after closing Tailcat: {e:#}");
        }
    }
    result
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
        ProxyCmd::Serve { direct_port, .. } => {
            token()?;
            let port = direct_port.unwrap_or(ROUTER_PORT);
            TcpStream::connect(("127.0.0.1", port)).with_context(|| format!("connecting to the trusted proxy on 127.0.0.1:{port}"))?;
            let mut child = Command::new("tailcat");
            child.args(["serve", "--key=new", "exec", "--"]).arg(std::env::current_exe()?).args(["proxy", "request"]);
            if let Some(port) = direct_port {
                child.arg("--direct-port").arg(port.to_string());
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
        return Ok(());
    };
    if req.get("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        output.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        output.flush()?;
    }
    let body = http::read_body(input, &req)?;
    let port = direct_port.unwrap_or(ROUTER_PORT);
    let mut upstream = TcpStream::connect(("127.0.0.1", port))?;
    upstream.set_read_timeout(Some(Duration::from_secs(600)))?;
    // Rebuild the request. Client credentials, routing headers and framing
    // must never override the server's own values.
    let mut headers = vec![
        ("Host", format!("127.0.0.1:{port}")),
        ("Authorization", format!("Bearer {key}")),
        ("Content-Type", "application/json".into()),
        ("Content-Length", body.len().to_string()),
        ("Connection", "close".into()),
    ];
    for name in ["accept", "user-agent", "anthropic-version", "anthropic-beta", "openai-beta", "originator", "session_id"] {
        if let Some(value) = req.get(name).filter(|v| !v.contains(['\r', '\n'])) {
            headers.push((name, value.into()));
        }
    }
    http::write_head(&mut upstream, &first, &[], &headers)?;
    upstream.write_all(&body)?;
    // Keep SSE responses streaming, including their original framing.
    io::copy(&mut upstream, output)?;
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
        assert_eq!(output, response);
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
