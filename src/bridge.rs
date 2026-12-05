//! Host bridge for kit capabilities that reach the host:
//! `open-url@1`, `clipboard@1` and `ssh-agent@1`.
//!
//! One `osbx bridge SANDBOX` process per sandbox listens on loopback; the
//! sandbox reaches it through `host.openshell.internal` (allowed for that
//! sandbox only). Guest helpers (`xdg-open`, `wl-paste`, `xclip`, ...) are
//! baked into the composed image; SSH_AUTH_SOCK is a relayed Unix socket.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshCfg {
    pub port: u16,
    pub unrestricted: bool,
    pub sign: Vec<String>,
    pub authenticate: Vec<String>,
    /// Runtime phase granted (otherwise install only).
    pub runtime: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisplayCfg {
    /// Bridge port relaying to the nested X server.
    pub port: u16,
    /// Display number of the nested Xephyr server on the host.
    pub number: u32,
    /// MIT-MAGIC-COOKIE-1, hex.
    pub cookie: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cfg {
    pub port: u16,
    pub token: String,
    pub open_url: bool,
    /// (read filter, write filter); `None` = no clipboard grant.
    pub clipboard: Option<(Vec<String>, Vec<String>)>,
    pub ssh: Option<SshCfg>,
    #[serde(default)]
    pub display: Option<DisplayCfg>,
    #[serde(default)]
    pub pid: Option<u32>,
    /// Host session variables the bridge needs (recorded at create, used
    /// when a later start runs without them).
    #[serde(default)]
    pub host_env: Vec<(String, String)>,
}

pub const HOST_VARS: &[&str] = &["SSH_AUTH_SOCK", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "PATH"];

pub fn capture_host_env() -> Vec<(String, String)> {
    HOST_VARS.iter().filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v))).collect()
}

const MAX: usize = 16 << 20;

// -------------------------------------------------------------- availability

fn have(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
        .unwrap_or(false)
}

pub fn opener() -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        return Some("open");
    }
    let desktop = std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    (desktop && have("xdg-open")).then_some("xdg-open")
}

#[derive(Clone, Copy)]
enum Clip {
    Wayland,
    X11,
    Mac,
}

fn clip_backend() -> Option<Clip> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some() && have("wl-paste") && have("wl-copy") {
        Some(Clip::Wayland)
    } else if std::env::var_os("DISPLAY").is_some() && have("xclip") {
        Some(Clip::X11)
    } else if have("pbpaste") && have("pbcopy") {
        Some(Clip::Mac)
    } else {
        None
    }
}

/// Can this host provide the clipboard grant (both admitted directions)?
pub fn clipboard_available() -> bool {
    clip_backend().is_some()
}

/// display@1: a nested X server (Xephyr) on the host display, so the
/// sandbox gets windows but no shared selections or clipboard.
pub fn display_available() -> bool {
    std::env::var_os("DISPLAY").is_some() && have("Xephyr") && have("xauth")
}

pub fn free_display() -> u32 {
    (100..1000).find(|n| !std::path::Path::new(&format!("/tmp/.X11-unix/X{n}")).exists() && !std::path::Path::new(&format!("/tmp/.X{n}-lock")).exists()).unwrap_or(999)
}

/// An Xauthority file (FamilyWild) holding `cookie` for display `number`.
pub fn xauthority(number: u32, cookie_hex: &str) -> Vec<u8> {
    let cookie: Vec<u8> = (0..cookie_hex.len() / 2).filter_map(|i| u8::from_str_radix(&cookie_hex[2 * i..2 * i + 2], 16).ok()).collect();
    let field = |b: &[u8]| -> Vec<u8> {
        let mut v = (b.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    };
    let mut out = 0xffffu16.to_be_bytes().to_vec();
    out.extend(field(b""));
    out.extend(field(number.to_string().as_bytes()));
    out.extend(field(b"MIT-MAGIC-COOKIE-1"));
    out.extend(field(&cookie));
    out
}

pub fn ssh_agent_available() -> bool {
    std::env::var_os("SSH_AUTH_SOCK").is_some_and(|s| std::path::Path::new(&s).exists())
}

// ---------------------------------------------------------------- media types

pub fn canonical(t: &str) -> String {
    let t = t.split(';').next().unwrap_or("").trim();
    match t {
        "UTF8_STRING" | "STRING" | "TEXT" | "COMPOUND_TEXT" | "text/plain;charset=utf-8" => "text/plain".into(),
        "image/x-png" => "image/png".into(),
        other => other.to_ascii_lowercase(),
    }
}

pub fn admitted(filter: &[String], t: &str) -> bool {
    let t = canonical(t);
    let top = t.split('/').next().unwrap_or("");
    filter.iter().any(|f| f == "*/*" || *f == t || f.strip_suffix("/*").is_some_and(|p| p == top))
}

fn run_capture(cmd: &str, args: &[&str]) -> Option<Vec<u8>> {
    let mut c = std::process::Command::new(cmd);
    c.args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    let o = c.output().ok()?;
    o.status.success().then_some(o.stdout).filter(|b| b.len() <= MAX)
}

fn host_types() -> Vec<String> {
    let raw = match clip_backend() {
        Some(Clip::Wayland) => run_capture("wl-paste", &["--list-types"]),
        Some(Clip::X11) => run_capture("xclip", &["-selection", "clipboard", "-t", "TARGETS", "-o"]),
        Some(Clip::Mac) => run_capture("pbpaste", &[]).map(|b| if b.is_empty() { vec![] } else { b"text/plain".to_vec() }),
        None => None,
    };
    let mut v: Vec<String> = String::from_utf8_lossy(&raw.unwrap_or_default())
        .lines()
        .map(str::trim)
        .filter(|l| l.contains('/') || matches!(*l, "UTF8_STRING" | "STRING" | "TEXT" | "COMPOUND_TEXT"))
        .map(canonical)
        .collect();
    v.sort();
    v.dedup();
    v
}

fn host_read(t: &str) -> Option<Vec<u8>> {
    let t = canonical(t);
    if !host_types().contains(&t) {
        return None;
    }
    match clip_backend()? {
        Clip::Wayland => run_capture("wl-paste", &["--no-newline", "--type", if t == "text/plain" { "text/plain" } else { &t }]),
        Clip::X11 => run_capture("xclip", &["-selection", "clipboard", "-t", if t == "text/plain" { "UTF8_STRING" } else { &t }, "-o"]),
        Clip::Mac => (t == "text/plain").then(|| run_capture("pbpaste", &[])).flatten(),
    }
}

fn host_write(t: &str, data: &[u8]) -> bool {
    let t = canonical(t);
    let (cmd, args): (&str, Vec<String>) = match clip_backend() {
        Some(Clip::Wayland) => ("wl-copy", vec!["--type".into(), t.clone()]),
        Some(Clip::X11) => ("xclip", vec!["-selection".into(), "clipboard".into(), "-t".into(), if t == "text/plain" { "UTF8_STRING".into() } else { t.clone() }]),
        Some(Clip::Mac) if t == "text/plain" => ("pbcopy", vec![]),
        _ => return false,
    };
    let Ok(mut child) = std::process::Command::new(cmd).args(&args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() else {
        return false;
    };
    if child.stdin.take().map(|mut s| s.write_all(data)).is_none() {
        return false;
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

// -------------------------------------------------------------------- URLs

/// Host-side validation of `open-url@1` requests.
pub fn valid_url(u: &str) -> bool {
    if u.len() > 8192 || u.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return false;
    }
    let Some((scheme, rest)) = u.split_once("://") else { return false };
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(r) = authority.strip_prefix('[') { r.split(']').next().unwrap_or("") } else { authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority) };
    !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
}

// ----------------------------------------------------------------- service

fn read_line(r: &mut BufReader<TcpStream>) -> Result<String> {
    let mut l = String::new();
    r.by_ref().take(16 << 10).read_line(&mut l)?;
    Ok(l.trim_end_matches(['\r', '\n']).to_string())
}

fn reply(s: &mut TcpStream, ok: Result<Vec<u8>, String>) {
    let _ = match ok {
        Ok(b) => s.write_all(format!("OK {}\n", b.len()).as_bytes()).and_then(|_| s.write_all(&b)),
        Err(e) => s.write_all(format!("ERR {e}\n").as_bytes()),
    };
}

fn serve(cfg: &Cfg, stream: TcpStream, last_open: &std::sync::Mutex<Instant>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut w = stream.try_clone()?;
    let mut r = BufReader::new(stream);
    let head = read_line(&mut r)?;
    let mut parts = head.splitn(3, ' ');
    let (token, verb, arg) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if token != cfg.token {
        reply(&mut w, Err("denied".into()));
        return Ok(());
    }
    match verb {
        "OPEN" if cfg.open_url => {
            if !valid_url(arg) {
                { reply(&mut w, Err("invalid URL (absolute http/https only)".into())); return Ok(()); }
            }
            let mut last = last_open.lock().unwrap();
            if last.elapsed() < Duration::from_millis(500) {
                { reply(&mut w, Err("rate limited".into())); return Ok(()); }
            }
            *last = Instant::now();
            let Some(cmd) = opener() else { reply(&mut w, Err("no host browser".into())); return Ok(()); };
            let ok = std::process::Command::new(cmd)
                .arg(arg)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            reply(&mut w, if ok { Ok(vec![]) } else { Err("the host opener failed".into()) });
        }
        "LIST" => {
            let Some((read, _)) = &cfg.clipboard else { reply(&mut w, Err("no clipboard grant".into())); return Ok(()); };
            let types: Vec<String> = host_types().into_iter().filter(|t| admitted(read, t)).collect();
            reply(&mut w, Ok(types.join("\n").into_bytes()));
        }
        "READ" => {
            let Some((read, _)) = &cfg.clipboard else { reply(&mut w, Err("no clipboard grant".into())); return Ok(()); };
            let t = canonical(arg);
            let data = if admitted(read, &t) { host_read(&t).unwrap_or_default() } else { vec![] };
            reply(&mut w, Ok(data));
        }
        "WRITE" => {
            let Some((_, write)) = &cfg.clipboard else { reply(&mut w, Err("no clipboard grant".into())); return Ok(()); };
            let (t, len) = arg.split_once(' ').unwrap_or((arg, "0"));
            let len: usize = len.parse().unwrap_or(usize::MAX);
            if len > MAX {
                { reply(&mut w, Err("too large".into())); return Ok(()); }
            }
            let mut data = vec![0u8; len];
            r.read_exact(&mut data)?;
            if !admitted(write, t) {
                { reply(&mut w, Err(format!("writing {} is not granted", canonical(t)))); return Ok(()); }
            }
            reply(&mut w, if host_write(t, &data) { Ok(vec![]) } else { Err("the host clipboard refused".into()) });
        }
        _ => reply(&mut w, Err("not granted".into())),
    }
    Ok(())
}

/// `osbx bridge SANDBOX`: serve the sandbox's host capabilities.
pub fn run(name: &str) -> Result<i32> {
    let rec = crate::state::load(name).with_context(|| format!("no record for {name}"))?;
    let cfg = rec.bridge.clone().context("the sandbox has no host bridge")?;
    if let Some(ssh) = cfg.ssh.clone() {
        let l = TcpListener::bind(("127.0.0.1", ssh.port))?;
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let ssh = ssh.clone();
                std::thread::spawn(move || {
                    let _ = agent::serve(s, &ssh);
                });
            }
        });
    }
    if let Some(d) = cfg.display.clone() {
        let auth = crate::state::state_dir().join("ssh").join(format!("{}-xauth", rec.id));
        std::fs::write(&auth, xauthority(d.number, &d.cookie))?;
        let mut x = std::process::Command::new("Xephyr")
            .args([&format!(":{}", d.number), "-auth", &auth.to_string_lossy(), "-nolisten", "tcp", "-screen", "1280x800", "-resizeable", "-title", &format!("osbx: {name}")])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("starting Xephyr")?;
        let sock = format!("/tmp/.X11-unix/X{}", d.number);
        for _ in 0..50 {
            if std::path::Path::new(&sock).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let l = TcpListener::bind(("127.0.0.1", d.port))?;
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let sock = sock.clone();
                std::thread::spawn(move || {
                    let Ok(u) = std::os::unix::net::UnixStream::connect(&sock) else {
                        let _ = c.shutdown(std::net::Shutdown::Both);
                        return;
                    };
                    let (mut c2, mut u2) = (c.try_clone().unwrap(), u.try_clone().unwrap());
                    let t = std::thread::spawn(move || {
                        let _ = std::io::copy(&mut c2, &mut u2);
                        let _ = u2.shutdown(std::net::Shutdown::Write);
                    });
                    let (mut c3, mut u3) = (c, u);
                    let _ = std::io::copy(&mut u3, &mut c3);
                    let _ = c3.shutdown(std::net::Shutdown::Write);
                    let _ = t.join();
                });
            }
        });
        std::thread::spawn(move || {
            let _ = x.wait();
        });
    }
    let l = TcpListener::bind(("127.0.0.1", cfg.port))?;
    let last = std::sync::Arc::new(std::sync::Mutex::new(Instant::now() - Duration::from_secs(5)));
    let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for s in l.incoming().flatten() {
        if active.load(std::sync::atomic::Ordering::SeqCst) >= 16 {
            continue;
        }
        let (cfg, last, active) = (cfg.clone(), last.clone(), active.clone());
        active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::spawn(move || {
            let _ = serve(&cfg, s, &last);
            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        });
    }
    Ok(0)
}

pub fn alive(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline")).map(|c| String::from_utf8_lossy(&c).contains("bridge")).unwrap_or(false)
}

/// Start the bridge for a sandbox (idempotent).
pub fn start(rec: &mut crate::state::Record, dry_run: bool) -> Result<()> {
    let Some(cfg) = rec.bridge.as_mut() else { return Ok(()) };
    if cfg.pid.is_some_and(alive) || dry_run {
        return Ok(());
    }
    use std::os::unix::process::CommandExt;
    let log = crate::state::state_dir().join("ssh").join(format!("{}-bridge.log", rec.id));
    std::fs::create_dir_all(log.parent().unwrap())?;
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    for (k, v) in &cfg.host_env {
        if k == "PATH" {
            // Keep the current PATH and add directories it lacks.
            let cur = std::env::var("PATH").unwrap_or_default();
            let mut dirs: Vec<&str> = cur.split(':').filter(|d| !d.is_empty()).collect();
            for d in v.split(':') {
                if !d.is_empty() && !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
            cmd.env("PATH", dirs.join(":"));
        } else if std::env::var_os(k).is_none_or(|x| x.is_empty()) || (k == "SSH_AUTH_SOCK" && !std::path::Path::new(&std::env::var_os(k).unwrap()).exists()) {
            cmd.env(k, v);
        }
    }
    let child = cmd
        .args(["bridge", &rec.name])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log)?)
        .process_group(0)
        .spawn()
        .context("starting the host bridge")?;
    cfg.pid = Some(child.id());
    std::thread::sleep(Duration::from_millis(300));
    Ok(())
}

pub fn stop(rec: &mut crate::state::Record) {
    if let Some(cfg) = rec.bridge.as_mut() {
        if let Some(pid) = cfg.pid.take() {
            if alive(pid) {
                // The bridge leads its own process group (Xephyr included).
                // SAFETY: plain kill(2) on the bridge's own process group.
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGTERM);
                }
            }
        }
    }
}

/// Guest helpers baked into the composed image (bash, no other tools).
pub fn helper_script(port: u16, token: &str) -> String {
    format!(
        r##"#!/bin/bash
# osbx host bridge client: open-url@1 and clipboard@1 helpers.
PORT={port}; TOKEN={token}
req() {{ # VERB ARG [payload-file]
  exec 3<>/dev/tcp/host.openshell.internal/$PORT || {{ echo "osbx: host bridge unreachable" >&2; return 1; }}
  if [ -n "$3" ]; then printf '%s %s %s %s\n' "$TOKEN" "$1" "$2" "$(wc -c <"$3")" >&3; cat "$3" >&3
  else printf '%s %s %s\n' "$TOKEN" "$1" "$2" >&3; fi
  IFS= read -r head <&3
  case "$head" in
    "OK "*) n=${{head#OK }}; [ "$n" -gt 0 ] && head -c "$n" <&3; exec 3>&-; return 0 ;;
    *) echo "osbx: ${{head#ERR }}" >&2; exec 3>&-; return 1 ;;
  esac
}}
canon() {{ case "$1" in UTF8_STRING|STRING|TEXT|COMPOUND_TEXT|"") echo text/plain ;; image/x-png) echo image/png ;; *) echo "${{1%%;*}}" ;; esac; }}
write_stdin() {{ f=$(mktemp); cat > "$f"; [ "$2" = trim ] && [ "$(tail -c1 "$f" | od -An -c | tr -d ' ')" = '\n' ] && truncate -s -1 "$f"; req WRITE "$(canon "$1")" "$f"; rc=$?; rm -f "$f"; return $rc; }}
me=$(basename "$0")
case "$me" in
  xdg-open|osbx-open|sensible-browser|www-browser)
    [ $# -eq 1 ] || {{ echo "usage: $me URL" >&2; exit 2; }}
    req OPEN "$1" ;;
  pbpaste) req READ text/plain ;;
  pbcopy|clip.exe) write_stdin text/plain ;;
  wl-paste)
    t=text/plain; nl=1; list=
    while [ $# -gt 0 ]; do case "$1" in -n|--no-newline) nl= ;; -l|--list-types) list=1 ;; -t|--type) t=$2; shift ;; --type=*) t=${{1#*=}} ;; esac; shift; done
    if [ -n "$list" ]; then req LIST x; echo; exit; fi
    t=$(canon "$t"); req READ "$t"; rc=$?; [ $rc -eq 0 ] && [ -n "$nl" ] && [ "${{t%%/*}}" = text ] && echo; exit $rc ;;
  wl-copy)
    t=text/plain; trim=; args=()
    while [ $# -gt 0 ]; do case "$1" in -n|--trim-newline) trim=trim ;; -t|--type) t=$2; shift ;; --type=*) t=${{1#*=}} ;; -*) ;; *) args+=("$1") ;; esac; shift; done
    if [ ${{#args[@]}} -gt 0 ]; then printf '%s' "${{args[*]}}" | write_stdin "$t" "$trim"; else write_stdin "$t" "$trim"; fi ;;
  xclip)
    out=; t=UTF8_STRING
    while [ $# -gt 0 ]; do case "$1" in -o|-out) out=1 ;; -t|-target) t=$2; shift ;; -selection|-sel) shift ;; esac; shift; done
    if [ -n "$out" ]; then if [ "$t" = TARGETS ]; then req LIST x; echo; else req READ "$(canon "$t")"; fi; else write_stdin "$t"; fi ;;
  xsel)
    out=; for a in "$@"; do case "$a" in -o|--output) out=1 ;; esac; done
    if [ -n "$out" ]; then req READ text/plain; else write_stdin text/plain; fi ;;
  *) echo "osbx bridge helper: unknown name $me" >&2; exit 2 ;;
esac
"##
    )
}

// --------------------------------------------------------------- ssh agent

pub mod agent {
    use super::SshCfg;
    use anyhow::{Context, Result};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::os::unix::net::UnixStream;

    const FAILURE: u8 = 5;
    const REQUEST_IDENTITIES: u8 = 11;
    const SIGN_REQUEST: u8 = 13;
    const EXTENSION: u8 = 27;

    fn read_msg(r: &mut impl Read) -> Result<Vec<u8>> {
        let mut l = [0u8; 4];
        r.read_exact(&mut l)?;
        let n = u32::from_be_bytes(l) as usize;
        anyhow::ensure!(n > 0 && n <= 256 << 10, "bad agent message length");
        let mut b = vec![0u8; n];
        r.read_exact(&mut b)?;
        Ok(b)
    }

    fn write_msg(w: &mut impl Write, b: &[u8]) -> Result<()> {
        w.write_all(&(b.len() as u32).to_be_bytes())?;
        w.write_all(b)?;
        Ok(())
    }

    /// SSH wire-format reader.
    pub struct Rd<'a>(pub &'a [u8]);
    impl<'a> Rd<'a> {
        pub fn u8(&mut self) -> Option<u8> {
            let (b, r) = self.0.split_first()?;
            self.0 = r;
            Some(*b)
        }
        pub fn u32(&mut self) -> Option<u32> {
            let b = self.0.get(..4)?;
            self.0 = &self.0[4..];
            Some(u32::from_be_bytes(b.try_into().ok()?))
        }
        pub fn string(&mut self) -> Option<&'a [u8]> {
            let n = self.u32()? as usize;
            let s = self.0.get(..n)?;
            self.0 = &self.0[n..];
            Some(s)
        }
    }

    /// Verify a host key's signature over the session id.
    pub fn verify(hostkey: &[u8], sig: &[u8], data: &[u8]) -> bool {
        let mut k = Rd(hostkey);
        let mut s = Rd(sig);
        let (Some(kt), Some(st)) = (k.string(), s.string()) else { return false };
        let Some(sigbytes) = s.string() else { return false };
        match (kt, st) {
            (b"ssh-ed25519", b"ssh-ed25519") => {
                let (Some(pk), true) = (k.string(), sigbytes.len() == 64) else { return false };
                let Ok(pk) = <[u8; 32]>::try_from(pk) else { return false };
                let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else { return false };
                let sig = ed25519_dalek::Signature::from_bytes(&<[u8; 64]>::try_from(sigbytes).unwrap());
                vk.verify_strict(data, &sig).is_ok()
            }
            (b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp256") => {
                use p256::ecdsa::signature::Verifier;
                let (Some(_curve), Some(q)) = (k.string(), k.string()) else { return false };
                let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(q) else { return false };
                let mut rs = Rd(sigbytes);
                let (Some(r), Some(s)) = (rs.string(), rs.string()) else { return false };
                let pad = |m: &[u8]| -> Option<[u8; 32]> {
                    let m = if m.len() == 33 && m[0] == 0 { &m[1..] } else { m };
                    if m.len() > 32 {
                        return None;
                    }
                    let mut o = [0u8; 32];
                    o[32 - m.len()..].copy_from_slice(m);
                    Some(o)
                };
                let (Some(r), Some(s)) = (pad(r), pad(s)) else { return false };
                let Ok(sig) = p256::ecdsa::Signature::from_scalars(r, s) else { return false };
                vk.verify(data, &sig).is_ok()
            }
            // Other host key types cannot be verified here: fail closed.
            _ => false,
        }
    }

    /// Host keys for a name from the user's and system known_hosts.
    pub fn known_keys(host: &str) -> Vec<Vec<u8>> {
        use hmac::Mac;
        let mut files = vec![crate::state::home().join(".ssh/known_hosts")];
        files.push("/etc/ssh/ssh_known_hosts".into());
        let mut out = vec![];
        for f in files {
            let Ok(text) = std::fs::read_to_string(f) else { continue };
            for line in text.lines() {
                let mut it = line.split_whitespace();
                let Some(mut hosts) = it.next() else { continue };
                if hosts.starts_with('@') {
                    // @revoked / @cert-authority markers are not plain host keys.
                    continue;
                }
                if hosts.starts_with('#') {
                    continue;
                }
                let (Some(_t), Some(b64)) = (it.next(), it.next()) else { continue };
                let matches = if let Some(h) = hosts.strip_prefix("|1|") {
                    let Some((salt, hash)) = h.split_once('|') else { continue };
                    let (Some(salt), Some(hash)) = (crate::oci::unb64(salt), crate::oci::unb64(hash)) else { continue };
                    let Ok(mut m) = <hmac::Hmac<sha1::Sha1>>::new_from_slice(&salt) else { continue };
                    m.update(host.as_bytes());
                    m.finalize().into_bytes().as_slice() == hash.as_slice()
                } else {
                    hosts = hosts.trim();
                    hosts.split(',').any(|h| h.eq_ignore_ascii_case(host))
                };
                if matches {
                    if let Some(k) = crate::oci::unb64(b64) {
                        out.push(k);
                    }
                }
            }
        }
        out
    }

    struct Binding {
        hostkey: Vec<u8>,
        session: Vec<u8>,
    }

    fn admit_login(cfg: &SshCfg, data: &[u8], bindings: &[Binding]) -> bool {
        let mut r = Rd(data);
        let Some(session) = r.string() else { return false };
        if r.u8() != Some(50) {
            return false;
        }
        let (Some(user), Some(_service), Some(method)) = (r.string(), r.string(), r.string()) else { return false };
        let _ = r.u8();
        let (Some(_alg), Some(_key)) = (r.string(), r.string()) else { return false };
        let hostbound = method == b"publickey-hostbound-v00@openssh.com";
        let signed_hostkey = if hostbound { r.string() } else { None };
        let Some(b) = bindings.iter().find(|b| b.session == session) else { return false };
        if hostbound && signed_hostkey != Some(b.hostkey.as_slice()) {
            return false;
        }
        let user = String::from_utf8_lossy(user);
        cfg.authenticate.iter().any(|entry| {
            let (u, host) = match entry.split_once('@') {
                Some((u, h)) => (Some(u), h),
                None => (None, entry.as_str()),
            };
            u.is_none_or(|u| u == user) && known_keys(host).contains(&b.hostkey)
        })
    }

    fn admit(cfg: &SshCfg, msg: &[u8], bindings: &mut Vec<Binding>) -> bool {
        match msg[0] {
            REQUEST_IDENTITIES => true,
            SIGN_REQUEST => {
                if cfg.unrestricted {
                    return true;
                }
                let mut r = Rd(&msg[1..]);
                let (Some(_key), Some(data)) = (r.string(), r.string()) else { return false };
                if let Some(rest) = data.strip_prefix(b"SSHSIG") {
                    let ns = Rd(rest).string().map(|n| String::from_utf8_lossy(n).into_owned());
                    return ns.is_some_and(|n| cfg.sign.contains(&n));
                }
                admit_login(cfg, data, bindings)
            }
            EXTENSION => {
                let mut r = Rd(&msg[1..]);
                if r.string() != Some(b"session-bind@openssh.com".as_slice()) {
                    return false;
                }
                let (Some(hostkey), Some(session), Some(sig)) = (r.string(), r.string(), r.string()) else { return false };
                let forwarding = r.u8().unwrap_or(1) != 0;
                if !verify(hostkey, sig, session) {
                    return false;
                }
                if !forwarding {
                    bindings.push(Binding { hostkey: hostkey.to_vec(), session: session.to_vec() });
                }
                true
            }
            _ => false,
        }
    }

    pub fn serve(mut client: TcpStream, cfg: &SshCfg) -> Result<()> {
        let sock = std::env::var_os("SSH_AUTH_SOCK").context("no SSH agent on the host")?;
        let mut agent = UnixStream::connect(sock)?;
        let mut bindings = vec![];
        loop {
            let msg = read_msg(&mut client)?;
            if admit(cfg, &msg, &mut bindings) {
                write_msg(&mut agent, &msg)?;
                let r = read_msg(&mut agent)?;
                write_msg(&mut client, &r)?;
            } else {
                write_msg(&mut client, &[FAILURE])?;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn s(b: &[u8]) -> Vec<u8> {
            let mut v = (b.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(b);
            v
        }

        #[test]
        fn sshsig_namespace_filter() {
            let cfg = SshCfg { sign: vec!["git".into()], ..Default::default() };
            let mk = |ns: &[u8]| {
                let mut data = b"SSHSIG".to_vec();
                data.extend(s(ns));
                let mut m = vec![SIGN_REQUEST];
                m.extend(s(b"key"));
                m.extend(s(&data));
                m.extend(0u32.to_be_bytes());
                m
            };
            let mut b = vec![];
            assert!(admit(&cfg, &mk(b"git"), &mut b));
            assert!(!admit(&cfg, &mk(b"file"), &mut b));
            assert!(admit(&cfg, &[REQUEST_IDENTITIES], &mut b));
            assert!(!admit(&cfg, &[17], &mut b)); // ADD_IDENTITY
        }

        #[test]
        fn ed25519_binding() {
            use ed25519_dalek::Signer;
            let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
            let mut hk = s(b"ssh-ed25519");
            hk.extend(s(sk.verifying_key().as_bytes()));
            let session = b"session-id-123";
            let mut sig = s(b"ssh-ed25519");
            sig.extend(s(&sk.sign(session).to_bytes()));
            assert!(verify(&hk, &sig, session));
            assert!(!verify(&hk, &sig, b"other"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types() {
        assert_eq!(canonical("UTF8_STRING"), "text/plain");
        assert_eq!(canonical("image/x-png"), "image/png");
        assert!(admitted(&["text/*".into()], "UTF8_STRING"));
        assert!(!admitted(&["text/*".into()], "image/png"));
        assert!(admitted(&["*/*".into()], "image/png"));
    }

    #[test]
    fn urls() {
        assert!(valid_url("https://example.com/a?b=c#d"));
        assert!(valid_url("http://localhost:3000/"));
        for bad in ["file:///etc/passwd", "https://u:p@x.com/", "https://x.com/a b", "javascript:alert(1)", "https:///x", "https://x.com\\y"] {
            assert!(!valid_url(bad), "{bad}");
        }
    }
}
