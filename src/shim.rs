//! Agent shims: osbx started as `claude` or `codex` (through a symlink) runs
//! that agent in the sandbox for the current directory.
//!
//! Tools that start an agent CLI themselves (T3 Code, editors, the Claude
//! Agent SDK) can point their "binary path" at a shim. The shim finds or
//! creates the sandbox for the working directory, mounts the extra
//! directories the caller passes with `--add-dir`, stores the caller's API
//! credentials as sandbox-scoped secrets (the agent sees placeholders),
//! forwards an allowlist of environment variables, and then replaces itself
//! with `openshell sandbox exec`, so stdin, stdout, signals and the exit code
//! pass straight through.

use crate::openshell::Openshell;
use crate::plan::{self, Tty, WorkspaceMode};
use crate::sandbox::{self, Ctx};
use crate::state::{self, Record};
use crate::{agents, secrets, settings, setup, spec};
use anyhow::{Context, Result, bail};
use sha2::Digest;
use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Agents osbx can stand in for.
pub const AGENTS: &[&str] = &["claude", "codex"];

/// How an agent receives its credentials and where it sends them.
struct Creds {
    /// (env var, header the credential travels in)
    vars: &'static [(&'static str, &'static str)],
    /// Env var holding a custom API base URL.
    base_url: &'static str,
    /// osbx secret service with the default API hosts.
    service: &'static str,
}

fn creds(agent: &str) -> Creds {
    match agent {
        "codex" => Creds {
            vars: &[("OPENAI_API_KEY", "Authorization"), ("CODEX_API_KEY", "Authorization")],
            base_url: "OPENAI_BASE_URL",
            service: "openai",
        },
        _ => Creds {
            vars: &[
                ("ANTHROPIC_API_KEY", "x-api-key"),
                ("ANTHROPIC_AUTH_TOKEN", "Authorization"),
                ("CLAUDE_CODE_OAUTH_TOKEN", "Authorization"),
            ],
            base_url: "ANTHROPIC_BASE_URL",
            service: "anthropic",
        },
    }
}

/// The agent a shim stands in for, from the name osbx was started as.
pub fn invoked_as() -> Option<&'static str> {
    let argv0 = std::env::args_os().next()?;
    let base = Path::new(&argv0).file_name()?.to_str()?.to_string();
    AGENTS.iter().copied().find(|a| *a == base)
}

pub fn default_dir() -> PathBuf {
    state::data_dir().join("shims")
}

// ------------------------------------------------------------ osbx shim ...

pub struct InstallOpts {
    pub dir: Option<PathBuf>,
    pub agents: Vec<String>,
    pub openshell: String,
    pub gateway: Option<String>,
    pub create_args: Vec<String>,
    pub host_ports: Vec<u16>,
    pub t3: bool,
    pub t3_port: Option<u16>,
    pub t3_instances: Vec<String>,
    pub t3_allow_tools: Vec<String>,
}

pub fn install(o: InstallOpts) -> Result<i32> {
    let dir = o.dir.clone().unwrap_or_else(default_dir);
    let agents = &o.agents;
    let bin = absolute_bin(&o.openshell).with_context(|| format!("cannot find the openshell binary {:?}; pass --openshell PATH", o.openshell))?;
    let t3 = if o.t3 {
        let port = o.t3_port.or_else(|| std::env::var("T3CODE_PORT").ok().and_then(|p| p.parse().ok())).unwrap_or(3773);
        if o.host_ports.contains(&port) {
            bail!("--host-port {port} would give the sandbox T3's port unfiltered; drop it when using --t3");
        }
        // Keep the proxy's port across reinstalls.
        let listen = config().t3.map(|t| t.listen).filter(|l| *l != 0).unwrap_or(free_port()?);
        let host = std::env::var("T3CODE_HOST").ok().filter(|h| !h.is_empty() && h != "0.0.0.0").unwrap_or_else(|| "127.0.0.1".into());
        if o.t3_instances.is_empty() {
            eprintln!("osbx: note: no --t3-instance given, so sandboxed agents cannot start other agents through T3");
        }
        Some(T3 { host, port, listen, instances: o.t3_instances.clone(), allow_tools: o.t3_allow_tools.clone() })
    } else {
        None
    };
    let cfg = Config {
        openshell: Some(bin.to_string_lossy().into_owned()),
        gateway: o.gateway.clone(),
        create_args: o.create_args.clone(),
        host_ports: o.host_ports.clone(),
        t3,
    };
    std::fs::create_dir_all(config_path().parent().unwrap())?;
    std::fs::write(config_path(), serde_json::to_string_pretty(&cfg)?)?;
    let exe = std::env::current_exe().context("locating the osbx binary")?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let list: Vec<&str> = if agents.is_empty() { AGENTS.to_vec() } else { agents.iter().map(|a| a.as_str()).collect() };
    for a in list {
        if !AGENTS.contains(&a) {
            bail!("no shim for {a:?} (available: {})", AGENTS.join(", "));
        }
        let link = dir.join(a);
        match std::fs::symlink_metadata(&link) {
            Ok(m) if m.file_type().is_symlink() => std::fs::remove_file(&link)?,
            Ok(_) => bail!("{} exists and is not a symlink; remove it first", link.display()),
            Err(_) => {}
        }
        std::os::unix::fs::symlink(&exe, &link).with_context(|| format!("creating {}", link.display()))?;
        println!("{}", link.display());
    }
    eprintln!("osbx: shims use {} (recorded in {})", bin.display(), config_path().display());
    eprintln!("osbx: set this path as the agent's binary path (in T3 Code: Settings → Providers → binary path)");
    Ok(0)
}

pub fn ls(dir: Option<PathBuf>) -> Result<i32> {
    let dir = dir.unwrap_or_else(default_dir);
    let cfg = config();
    if let Some(t3) = &cfg.t3 {
        println!(
            "T3 Code tools: {}:{} through 127.0.0.1:{}; sandboxed instances: {}; extra tools: {}",
            t3.host,
            t3.port,
            t3.listen,
            if t3.instances.is_empty() { "none".into() } else { t3.instances.join(", ") },
            if t3.allow_tools.is_empty() { "none".into() } else { t3.allow_tools.join(", ") }
        );
    }
    for a in AGENTS {
        let link = dir.join(a);
        let target = std::fs::read_link(&link).ok();
        match target {
            Some(t) => println!("{}\t-> {}", link.display(), t.display()),
            None => println!("{}\t(not installed: osbx shim install {a})", link.display()),
        }
    }
    Ok(0)
}

pub fn rm(dir: Option<PathBuf>) -> Result<i32> {
    let dir = dir.unwrap_or_else(default_dir);
    for a in AGENTS {
        let link = dir.join(a);
        if std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()) {
            std::fs::remove_file(&link)?;
            println!("{}", link.display());
        }
    }
    Ok(0)
}

// ------------------------------------------------------------------ running

/// Entry point when osbx runs as `agent`. Never returns on success.
pub fn main(agent: &'static str) -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(agent, &args) {
        Ok(code) => std::process::ExitCode::from(code.clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("osbx ({agent} shim): {e:#}");
            log(&format!("error: {e:#}"));
            std::process::ExitCode::from(125)
        }
    }
}

/// Settings recorded by `osbx shim install`, for callers (like a service)
/// whose environment has no `openshell` on PATH. Env vars override them.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Config {
    pub openshell: Option<String>,
    pub gateway: Option<String>,
    #[serde(default)]
    pub create_args: Vec<String>,
    /// Host loopback ports the agent reaches at the same port on the
    /// sandbox's 127.0.0.1 (e.g. T3 Code's MCP server).
    #[serde(default)]
    pub host_ports: Vec<u16>,
    /// Filtered access to T3 Code's MCP server (see `t3filter`).
    #[serde(default)]
    pub t3: Option<T3>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct T3 {
    /// T3 Code's server.
    pub host: String,
    pub port: u16,
    /// Host loopback port of the filtering proxy.
    pub listen: u16,
    /// Provider instances that run sandboxed (may start agents).
    #[serde(default)]
    pub instances: Vec<String>,
    /// Extra T3 tools to allow.
    #[serde(default)]
    pub allow_tools: Vec<String>,
}

impl T3 {
    fn policy(&self) -> crate::t3filter::Policy {
        crate::t3filter::Policy { instances: self.instances.clone(), allow: self.allow_tools.clone() }
    }
}

/// `osbx shim-filter`: the T3 filtering proxy (started by the shims).
pub fn filter_main() -> Result<i32> {
    let t3 = config().t3.context("no T3 settings; run `osbx shim install --t3`")?;
    let up = crate::t3filter::Upstream { host: t3.host.clone(), port: t3.port };
    crate::t3filter::serve(t3.listen, up, || config().t3.map(|t| t.policy()).unwrap_or_default())
}

/// Start the filtering proxy unless it is already listening.
fn ensure_filter(t3: &T3) -> Result<()> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], t3.listen));
    let up = || std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok();
    if up() {
        return Ok(());
    }
    let logf = std::fs::OpenOptions::new().create(true).append(true).open(state::state_dir().join("shim").join("filter.log"))?;
    let mut c = Command::new(std::env::current_exe()?);
    c.arg("shim-filter").stdin(Stdio::null()).stdout(logf.try_clone()?).stderr(logf);
    // SAFETY: setsid in the child before exec, so the proxy outlives the shim.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    c.spawn().context("starting the T3 filter")?;
    for _ in 0..50 {
        if up() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    bail!("the T3 filter did not start (see {})", state::state_dir().join("shim").join("filter.log").display())
}

fn config_path() -> PathBuf {
    state::state_dir().join("shim").join("config.json")
}

pub fn config() -> Config {
    let mut c: Config = std::fs::read_to_string(config_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    if let Some(v) = var("OSBX_OPENSHELL") {
        c.openshell = Some(v);
    }
    if let Some(v) = var("OSBX_GATEWAY") {
        c.gateway = Some(v);
    }
    if let Some(v) = var("OSBX_SHIM_CREATE_ARGS") {
        c.create_args = v.split_whitespace().map(String::from).collect();
    }
    c
}

/// `bin` as an absolute path, looked up on PATH when it has no slash.
fn absolute_bin(bin: &str) -> Option<PathBuf> {
    if bin.contains('/') {
        return std::fs::canonicalize(bin).ok();
    }
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(bin)).find(|p| p.is_file())
}

fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port())
}

fn ctx(c: &Config) -> Ctx {
    let mut global = vec![];
    if let Some(g) = &c.gateway {
        global.extend(["-g".to_string(), g.clone()]);
    }
    let bin = c.openshell.clone().unwrap_or_else(|| "openshell".into());
    Ctx { os: Openshell { bin, global, dry_run: false, verbose: std::env::var_os("OSBX_DEBUG").is_some() }, no_input: true }
}

fn run(agent: &'static str, args: &[String]) -> Result<i32> {
    let cwd = std::env::current_dir().context("reading the working directory")?;
    let cwd = std::fs::canonicalize(&cwd).unwrap_or(cwd);
    let mut line = args.join(" ");
    if line.len() > 400 {
        let cut = (0..=400).rev().find(|i| line.is_char_boundary(*i)).unwrap_or(0);
        line.truncate(cut);
        line.push('…');
    }
    log(&format!("{agent} {line} (in {})", cwd.display()));
    let a = agents::find(agent).expect("shim agents are known agents");

    if is_probe(args) {
        return probe(agent, a.entry, args);
    }

    // Setup output must not reach the agent's stdout stream.
    let saved = StdoutToStderr::new();
    let cfg = config();
    let ctx = ctx(&cfg);
    let env = caller_env(agent);
    let (rec, args, workdir) = {
        let _lock = Lock::take()?;
        prepare(&ctx, &cfg, agent, &cwd, args, &env)?
    };
    let mut cmd: Vec<String> = a.entry.iter().map(|x| x.to_string()).collect();
    cmd.extend(args);
    let exec = plan::exec_args(&rec.id, &workdir, Tty::Off, &forwarded_env(agent, &env), &cmd);
    drop(saved);
    let err = ctx.os.command(&exec).exec();
    Err(anyhow::Error::new(err).context(format!("running {}", ctx.os.bin)))
}

/// Find or create the sandbox, make sure it runs, store credentials, and
/// return it with the agent arguments to pass on.
fn prepare(ctx: &Ctx, cfg: &Config, agent: &str, cwd: &Path, args: &[String], env: &BTreeMap<String, String>) -> Result<(Record, Vec<String>, String)> {
    let add_dirs = add_dirs(args);
    let found = find(agent, cwd);
    // Throwaway runs (a caller checking the agent's login or models) and
    // runs outside a project share one sandbox without a workspace.
    let shared = found.is_none() && (args.iter().any(|a| a == "--no-session-persistence") || cwd == Path::new("/") || cwd == state::home());
    let rec = match found {
        Some(r) => r,
        None if shared => shared_sandbox(cfg, agent)?,
        None => create(cfg, agent, cwd, &add_dirs)?,
    };
    if !shared && rec.mode != WorkspaceMode::Mount {
        bail!(
            "sandbox {} does not mount {} live (workspace mode {:?}); the shim needs live mounts so the caller sees the agent's edits",
            rec.name,
            cwd.display(),
            rec.mode
        );
    }
    let mut rec = rec;
    sandbox::ensure_running(ctx, &mut rec)?;
    store_credentials(ctx, agent, &rec, env)?;
    let mut relays: Vec<(u16, u16)> = cfg.host_ports.iter().map(|p| (*p, *p)).collect();
    if let Some(t3) = &cfg.t3 {
        ensure_filter(t3)?;
        relays.push((t3.listen, t3.port));
    }
    forward_host_ports(ctx, &mut rec, &relays)?;
    let missing: Vec<&PathBuf> = add_dirs.iter().filter(|d| !visible(&rec, d)).collect();
    for d in &missing {
        eprintln!(
            "osbx ({agent} shim): {} is not mounted in sandbox {}; ignoring it (recreate the sandbox to mount it)",
            d.display(),
            rec.name
        );
    }
    let args = drop_add_dirs(args, &missing);
    let workdir = if shared { rec.workdir.clone() } else { cwd.to_string_lossy().into_owned() };
    Ok((rec, args, workdir))
}

/// The sandbox for `agent` whose primary workspace is `cwd`; an explicit
/// `OSBX_SHIM_SANDBOX` wins.
fn find(agent: &str, cwd: &Path) -> Option<Record> {
    if let Ok(n) = std::env::var("OSBX_SHIM_SANDBOX") {
        if !n.is_empty() {
            return state::find(&n);
        }
    }
    state::all().into_iter().find(|r| r.agent == agent && r.primary_host().as_deref() == Some(cwd))
}

fn shared_sandbox(cfg: &Config, agent: &str) -> Result<Record> {
    let name = format!("{agent}-shim");
    if let Some(r) = state::find(&name) {
        return Ok(r);
    }
    run_create(cfg, agent, &name, &[])
}

fn create(cfg: &Config, agent: &str, cwd: &Path, add_dirs: &[PathBuf]) -> Result<Record> {
    let name = match std::env::var("OSBX_SHIM_SANDBOX") {
        Ok(n) if !n.is_empty() => n,
        _ => unique_name(agent, cwd),
    };
    let mut ws = vec![cwd.to_string_lossy().into_owned()];
    // A git worktree keeps its objects in the main repository's git dir.
    if let Some(common) = git_common_dir(cwd) {
        if !common.starts_with(cwd) {
            ws.push(common.to_string_lossy().into_owned());
        }
    }
    for d in add_dirs {
        if d.exists() && !d.starts_with(cwd) && !ws.iter().any(|w| d.starts_with(w)) {
            ws.push(format!("{}:ro", d.display()));
        }
    }
    eprintln!("osbx ({agent} shim): creating sandbox {name} for {}", cwd.display());
    run_create(cfg, agent, &name, &ws)
}

fn run_create(cfg: &Config, agent: &str, name: &str, ws: &[String]) -> Result<Record> {
    let mut c = Command::new(std::env::current_exe()?);
    c.args(["create", agent]).args(ws).args(["--name", name, "--no-input"]);
    if !ws.is_empty() {
        c.args(["--workspace-mode", "mount"]);
    }
    c.args(&cfg.create_args);
    if let Some(b) = &cfg.openshell {
        c.env("OSBX_OPENSHELL", b);
    }
    if let Some(g) = &cfg.gateway {
        c.env("OSBX_GATEWAY", g);
    }
    log(&format!("create {name}: {}", ws.join(" ")));
    // fd 1 already points at stderr (see `StdoutToStderr`).
    let st = c.status().context("running osbx create")?;
    if !st.success() {
        bail!("`osbx create {agent} ...` failed (exit {})", st.code().unwrap_or(1));
    }
    state::find(name).with_context(|| format!("sandbox {name} was created but has no osbx record"))
}

fn unique_name(agent: &str, cwd: &Path) -> String {
    let base = spec::default_name(agent, Some(cwd));
    if state::find(&base).is_none() {
        return base;
    }
    let h = hex(&sha2::Sha256::digest(cwd.to_string_lossy().as_bytes()))[..6].to_string();
    let mut b = base;
    b.truncate(56);
    format!("{}-{h}", b.trim_end_matches('-'))
}

fn git_common_dir(cwd: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    std::fs::canonicalize(&p).ok()
}

/// Whether host path `d` is visible at the same path in the sandbox.
fn visible(rec: &Record, d: &Path) -> bool {
    rec.workspaces.iter().any(|w| d.starts_with(&w.host) && Path::new(&w.target) == w.host)
}

/// `--add-dir X` / `--add-dir=X` values (claude), canonicalized.
fn add_dirs(args: &[String]) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = if a == "--add-dir" {
            it.next().cloned()
        } else {
            a.strip_prefix("--add-dir=").map(String::from)
        };
        if let Some(v) = v {
            let p = PathBuf::from(&v);
            out.push(std::fs::canonicalize(&p).unwrap_or(p));
        }
    }
    out
}

fn drop_add_dirs(args: &[String], drop: &[&PathBuf]) -> Vec<String> {
    let gone = |v: &str| {
        let p = PathBuf::from(v);
        let p = std::fs::canonicalize(&p).unwrap_or(p);
        drop.iter().any(|d| **d == p)
    };
    let mut out = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--add-dir" && i + 1 < args.len() {
            if !gone(&args[i + 1]) {
                out.extend([a.clone(), args[i + 1].clone()]);
            }
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--add-dir=") {
            if !gone(v) {
                out.push(a.clone());
            }
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

/// Make each host loopback port `h` reachable at port `c` on the sandbox's
/// 127.0.0.1 for every `(h, c)`: a network rule for this sandbox and an
/// in-sandbox relay. A relay for `c` to another host port is replaced.
fn forward_host_ports(ctx: &Ctx, rec: &mut Record, want: &[(u16, u16)]) -> Result<()> {
    let missing: Vec<(u16, u16)> = want.iter().copied().filter(|(h, c)| !rec.host_ports.iter().any(|(rh, rc, _)| rh == h && rc == c)).collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut store = crate::netpolicy::Store::load()?;
    let mut stale = vec![];
    for (h, c) in &missing {
        rec.host_ports.retain(|(rh, rc, _)| {
            let old = rc == c;
            if old {
                stale.push((*rh, *rc));
            }
            !old
        });
        let _ = store.add(
            crate::netpolicy::Decision::Allow,
            &[format!("host.openshell.internal:{h}")],
            Some(&rec.name),
            &["tcp".into()],
            None,
            "shim",
        );
        rec.host_ports.push((*h, *c, None));
    }
    for (h, c) in &stale {
        let res = format!("host.openshell.internal:{h}");
        store.rules.retain(|r| !(r.resource == res && r.sandbox.as_deref() == Some(rec.name.as_str()) && r.created_via == "shim"));
        let kill = format!("pkill -f 'TCP-LISTEN:{c},' ; pkill -f 'relay 127.0.0.1:{c} ' ; true");
        let _ = ctx.os.run_quiet(&crate::openshell::s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--", "sh", "-c", &kill]));
    }
    store.save()?;
    sandbox::apply_policy(ctx, rec)?;
    state::save(rec)?;
    crate::kitrun::start_relays(ctx, rec);
    Ok(())
}

// ------------------------------------------------------------- credentials

/// Store the caller's credentials as secrets scoped to `rec`: the agent sees
/// a placeholder that the proxy replaces for the API hosts only.
fn store_credentials(ctx: &Ctx, agent: &str, rec: &Record, env: &BTreeMap<String, String>) -> Result<()> {
    let c = creds(agent);
    let hosts = match env.get(c.base_url) {
        Some(u) => vec![url_host(u).with_context(|| format!("${}: cannot read a host from {u:?}", c.base_url))?],
        None => secrets::find(c.service).map(|s| s.hosts.iter().map(|h| h.to_string()).collect()).unwrap_or_default(),
    };
    let path = state::state_dir().join("shim").join(format!("{}.json", rec.name));
    let mut known: BTreeMap<String, String> =
        std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let mut changed = false;
    for (var, header) in c.vars {
        let Some(value) = env.get(*var) else { continue };
        let fp = hex(&sha2::Sha256::digest(format!("{}\0{}\0{value}\0{header}\0{}", rec.id, rec.created_at, hosts.join(",")).as_bytes()));
        if known.get(*var) == Some(&fp) {
            continue;
        }
        let tag = hex(&sha2::Sha256::digest(hosts.join(",").as_bytes()))[..6].to_string();
        let name = format!("shim-{}-{tag}", var.to_ascii_lowercase().replace('_', "-"));
        let profile = secrets::ensure_custom_profile(&ctx.os, &name, var, &hosts, header)?;
        let pname = secrets::custom_name(&name, Some(&rec.id));
        let exists = ctx.os.provider_names().contains(&pname);
        secrets::upsert(&ctx.os, &pname, &profile, var, value, exists)?;
        secrets::attach(&ctx.os, &rec.id, &pname)?;
        eprintln!("osbx ({agent} shim): ${var} is a placeholder in {}; the proxy adds the real value for {}", rec.name, hosts.join(", "));
        known.insert(var.to_string(), fp);
        changed = true;
    }
    if changed {
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, serde_json::to_string_pretty(&known)?)?;
    }
    Ok(())
}

fn url_host(u: &str) -> Option<String> {
    let rest = u.split_once("://").map(|(_, r)| r).unwrap_or(u);
    let hostport = rest.split(['/', '?', '#']).next()?;
    let hostport = hostport.rsplit_once('@').map(|(_, h)| h).unwrap_or(hostport);
    let host = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => {
            if p != "443" {
                eprintln!("osbx: note: credentials are only injected on port 443; {u} uses port {p}");
            }
            h
        }
        _ => hostport,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

// ------------------------------------------------------------- environment

/// The environment the agent would see on the host: variables from its own
/// config (Claude's `settings.json` `env`, Codex's `auth.json` API key),
/// overridden by the process environment.
fn caller_env(agent: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let read = |p: PathBuf| std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    match agent {
        "codex" => {
            let dir = std::env::var_os("CODEX_HOME").map(PathBuf::from).unwrap_or_else(|| state::home().join(".codex"));
            if let Some(k) = read(dir.join("auth.json")).and_then(|v| v["OPENAI_API_KEY"].as_str().map(String::from)) {
                m.insert("OPENAI_API_KEY".to_string(), k);
            }
        }
        _ => {
            let dir = std::env::var_os("CLAUDE_CONFIG_DIR").map(PathBuf::from).unwrap_or_else(|| state::home().join(".claude"));
            if let Some(serde_json::Value::Object(env)) = read(dir.join("settings.json")).map(|v| v["env"].clone()) {
                for (k, v) in env {
                    if let Some(v) = v.as_str() {
                        m.insert(k, v.to_string());
                    }
                }
            }
        }
    }
    m.extend(std::env::vars());
    m.retain(|_, v| !v.is_empty());
    m
}

const DENY: &[&str] = &[
    "CLAUDE_CODE_MESSAGING_SOCKET",
    "CLAUDE_CODE_EXECPATH",
    "CLAUDE_CODE_GIT_BASH_PATH",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "CLAUDE_CODE_TMPDIR",
];

fn secret_name(k: &str) -> bool {
    ["KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "COOKIE"].iter().any(|w| k.contains(w))
}

/// Variables the caller sets for the agent that are safe and meaningful
/// inside the sandbox; `OSBX_SHIM_ENV` (comma-separated names) adds more.
fn forwarded_env(agent: &str, env: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let prefixes: &[&str] = match agent {
        "codex" => &["CODEX_", "OPENAI_", "RUST_LOG"],
        _ => &["CLAUDE_CODE_", "CLAUDE_AGENT_SDK_", "CLAUDE_EFFORT", "ANTHROPIC_", "DISABLE_", "MAX_THINKING_TOKENS", "MCP_"],
    };
    let extra: Vec<String> =
        std::env::var("OSBX_SHIM_ENV").unwrap_or_default().split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    env.iter()
        .filter(|(k, _)| {
            extra.contains(k)
                || (prefixes.iter().any(|p| k.starts_with(p)) && !DENY.contains(&k.as_str()) && !secret_name(k))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

// ------------------------------------------------------------------ probes

/// `--version` / `--help`: answered without creating a sandbox.
fn is_probe(args: &[String]) -> bool {
    matches!(args, [a] if matches!(a.as_str(), "--version" | "-v" | "-V" | "--help" | "-h"))
}

fn probe(agent: &str, entry: &[&str], args: &[String]) -> Result<i32> {
    let image = settings::get_str("sandbox.image");
    let engine = setup::engine_for(&settings::get_str("sandbox.driver"));
    let st = Command::new(engine)
        .args(["run", "--rm", "--network", "none", "--entrypoint", entry[0], &image])
        .args(&entry[1..])
        .args(args)
        .stdin(Stdio::null())
        .status()
        .with_context(|| format!("running {engine} to ask {agent} in {image}"))?;
    Ok(st.code().unwrap_or(1))
}

// ------------------------------------------------------------------- utils

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn log(line: &str) {
    use std::io::Write;
    let dir = state::state_dir().join("shim");
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("shim.log")) {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let _ = writeln!(f, "{t} [{}] {line}", std::process::id());
    }
}

/// Points fd 1 at stderr until dropped.
struct StdoutToStderr(i32);

impl StdoutToStderr {
    fn new() -> Self {
        // SAFETY: plain fd duplication on the process's own descriptors.
        unsafe {
            let saved = libc::dup(1);
            libc::dup2(2, 1);
            StdoutToStderr(saved)
        }
    }
}

impl Drop for StdoutToStderr {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: restores the descriptor saved in `new`.
            unsafe {
                libc::dup2(self.0, 1);
                libc::close(self.0);
            }
        }
    }
}

/// Serializes sandbox creation between shims started at the same time.
struct Lock(#[allow(dead_code)] std::fs::File);

impl Lock {
    fn take() -> Result<Self> {
        let dir = state::state_dir().join("shim");
        std::fs::create_dir_all(&dir)?;
        let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("lock"))?;
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a descriptor this function owns.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).context("locking the shim state");
        }
        Ok(Lock(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn add_dir_parsing() {
        let a = v(&["--model", "x", "--add-dir", "/nonexistent/a", "--add-dir=/nonexistent/b", "-p"]);
        assert_eq!(add_dirs(&a), [PathBuf::from("/nonexistent/a"), PathBuf::from("/nonexistent/b")]);
        let gone = PathBuf::from("/nonexistent/a");
        assert_eq!(drop_add_dirs(&a, &[&gone]), v(&["--model", "x", "--add-dir=/nonexistent/b", "-p"]));
    }

    #[test]
    fn hosts_from_urls() {
        assert_eq!(url_host("https://proxy.example.ts.net").as_deref(), Some("proxy.example.ts.net"));
        assert_eq!(url_host("https://u:p@API.example.com:443/v1?x").as_deref(), Some("api.example.com"));
        assert_eq!(url_host("http://10.0.0.1:8080").as_deref(), Some("10.0.0.1"));
    }

    #[test]
    fn probes() {
        assert!(is_probe(&v(&["--version"])));
        assert!(!is_probe(&v(&["--version", "x"])));
        assert!(!is_probe(&v(&["--output-format", "stream-json"])));
    }

    #[test]
    fn secrets_are_not_forwarded() {
        assert!(secret_name("ANTHROPIC_AUTH_TOKEN") && secret_name("ANTHROPIC_API_KEY") && secret_name("CLAUDE_CODE_MESSAGING_TOKEN"));
        assert!(!secret_name("ANTHROPIC_BASE_URL") && !secret_name("CLAUDE_CODE_ENTRYPOINT"));
    }
}
