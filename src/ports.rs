//! sbx port publishing over OpenShell's SSH access plane.
//!
//! OpenShell's own `forward` binds the same port number on the host. sbx
//! allows `HOST_IP:HOST_PORT:SANDBOX_PORT`, so osbx runs one `ssh -N -L`
//! forwarder per host address, using the config from
//! `openshell sandbox ssh-config`. Forwarders are recorded with their PIDs;
//! published ports survive stop/start and are bound again on the next start.

use crate::openshell::{Openshell, s};
use crate::spec::PortSpec;
use crate::state::{self, Port, Record};
use anyhow::{Context, Result, bail};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn ssh_dir() -> PathBuf {
    state::state_dir().join("ssh")
}

/// Write the SSH config for a sandbox and return (path, host alias).
pub fn ssh_config(os: &Openshell, id: &str) -> Result<(PathBuf, String)> {
    let text = os.stdout(&s(&["sandbox", "ssh-config", id]))?;
    let alias = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Host ").map(|h| h.trim().to_string()))
        .context("`openshell sandbox ssh-config` printed no Host entry")?;
    std::fs::create_dir_all(ssh_dir())?;
    let path = ssh_dir().join(format!("{id}.config"));
    std::fs::write(&path, text)?;
    Ok((path, alias))
}

pub fn alive(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|c| String::from_utf8_lossy(&c).contains("ssh"))
        .unwrap_or(false)
}

pub fn is_active(p: &Port) -> bool {
    p.pid.is_some_and(alive)
}

fn kill(pid: u32) {
    if alive(pid) {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
}

fn free_port(addr: &str) -> Result<u16> {
    let l = std::net::TcpListener::bind((addr, 0)).with_context(|| format!("allocating a port on {addr}"))?;
    Ok(l.local_addr()?.port())
}

fn bracket(addr: &str) -> String {
    if addr.contains(':') { format!("[{addr}]") } else { addr.to_string() }
}

fn spawn(os: &Openshell, id: &str, addr: &str, host_port: u16, sandbox_port: u16) -> Result<u32> {
    let (cfg, alias) = ssh_config(os, id)?;
    let fwd = format!("{}:{host_port}:127.0.0.1:{sandbox_port}", bracket(addr));
    let log = ssh_dir().join(format!("{id}-{host_port}.log"));
    let args: Vec<String> = vec![
        "-F".into(), cfg.to_string_lossy().into(), "-N".into(),
        "-o".into(), "ExitOnForwardFailure=yes".into(),
        "-o".into(), "ServerAliveInterval=15".into(),
        "-L".into(), fwd, alias,
    ];
    if os.dry_run || os.verbose {
        eprintln!("+ {}", crate::openshell::render("ssh", &args));
    }
    if os.dry_run {
        return Ok(0);
    }
    let child = Command::new("ssh")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log)?)
        .process_group(0)
        .spawn()
        .context("running ssh (install an OpenSSH client)")?;
    let pid = child.id();
    // Give ssh time to bind or fail.
    for _ in 0..30 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if !alive(pid) {
            break;
        }
        if std::net::TcpStream::connect_timeout(
            &format!("{}:{host_port}", bracket(addr)).parse().unwrap_or_else(|_| ([127, 0, 0, 1], host_port).into()),
            std::time::Duration::from_millis(100),
        )
        .is_ok()
        {
            return Ok(pid);
        }
    }
    if !alive(pid) {
        let err = std::fs::read_to_string(&log).unwrap_or_default();
        bail!("binding {}:{host_port} failed: {}", bracket(addr), err.trim());
    }
    Ok(pid)
}

/// Publish `spec` on a running sandbox; updates `rec.ports`.
pub fn publish(os: &Openshell, rec: &mut Record, spec: &PortSpec) -> Result<Vec<Port>> {
    let proto = spec.effective_proto();
    if proto.is_udp() {
        bail!("{}/{}: OpenShell sandboxes can only publish TCP ports", spec.sandbox_port, proto.as_str());
    }
    let addrs = spec.bind_addrs();
    let host_port = match spec.host_port {
        Some(p) => p,
        None => free_port(&addrs[0])?,
    };
    let mut out = vec![];
    for addr in &addrs {
        if let Some(p) = rec.ports.iter().find(|p| &p.host_ip == addr && p.host_port == host_port && is_active(p)) {
            bail!("{}:{host_port} is already published (sandbox port {})", bracket(addr), p.sandbox_port);
        }
        let pid = match spawn(os, &rec.id, addr, host_port, spec.sandbox_port) {
            Ok(pid) => pid,
            // Dual-stack: a host without IPv6 loopback still gets IPv4.
            Err(_) if addrs.len() > 1 && addr.contains(':') => continue,
            Err(e) => return Err(e),
        };
        let port = Port {
            host_ip: addr.clone(),
            host_port,
            sandbox_port: spec.sandbox_port,
            proto: proto.as_str().into(),
            pid: (pid != 0).then_some(pid),
        };
        rec.ports.retain(|p| !(p.host_ip == port.host_ip && p.host_port == port.host_port));
        rec.ports.push(port.clone());
        out.push(port);
    }
    Ok(out)
}

/// Remove mappings matching `spec`; returns the removed ports.
pub fn unpublish(rec: &mut Record, spec: &PortSpec) -> Vec<Port> {
    let addrs: Option<Vec<String>> = spec.host_ip.clone().map(|ip| vec![ip]);
    let wanted_proto = spec.proto;
    let (gone, keep): (Vec<Port>, Vec<Port>) = rec.ports.drain(..).partition(|p| {
        p.sandbox_port == spec.sandbox_port
            && spec.host_port.is_none_or(|hp| hp == p.host_port)
            && addrs.as_ref().is_none_or(|a| a.contains(&p.host_ip))
            && wanted_proto.is_none_or(|w| w.as_str() == p.proto || (w.as_str() == "tcp" && p.proto.starts_with("tcp")))
    });
    rec.ports = keep;
    for p in &gone {
        if let Some(pid) = p.pid {
            kill(pid);
        }
    }
    gone
}

/// Stop every forwarder of a sandbox (ports stay published, inactive).
pub fn deactivate(rec: &mut Record) {
    for p in &mut rec.ports {
        if let Some(pid) = p.pid.take() {
            kill(pid);
        }
    }
}

/// Bind every published-but-inactive port again (after a start).
pub fn reactivate(os: &Openshell, rec: &mut Record) {
    let id = rec.id.clone();
    for p in &mut rec.ports {
        if is_active(p) {
            continue;
        }
        match spawn(os, &id, &p.host_ip, p.host_port, p.sandbox_port) {
            Ok(pid) => p.pid = (pid != 0).then_some(pid),
            Err(e) => eprintln!("osbx: port {}:{} not bound: {e:#}", bracket(&p.host_ip), p.host_port),
        }
    }
}

pub fn display(p: &Port) -> String {
    format!("{}:{}->{}/{}", bracket(&p.host_ip), p.host_port, p.sandbox_port, p.proto)
}
