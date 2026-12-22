//! Sandbox lifecycle with sbx semantics on OpenShell.

use crate::agents::{self, Agent};
use crate::cli::{ExecArgs, ModeArg, PullPolicy, RunArgs, SandboxOpts, SkillsMode};
use crate::netpolicy::{self, Decision, FsExtra, Store};
use crate::openshell::{Openshell, s};
use crate::out::{self, FmtArgs};
use crate::plan::{self, CreateSpec, Tty, WorkspaceMode};
use crate::spec::{self, WsSpec};
use crate::state::{self, Record, Workspace};
use crate::{assets, gateway, gpu, mcp, ports, secrets, settings, skills};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Where the shared skills store is mounted read-only.
const SKILLS_MOUNT: &str = "/opt/osbx/skills";

pub struct Ctx {
    pub os: Openshell,
    pub no_input: bool,
}

/// An error carrying an sbx exit status (125: could not run, 127: no such command).
#[derive(Debug)]
pub struct Fail {
    pub code: i32,
    pub msg: String,
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Fail {}

pub fn fail(code: i32, msg: impl Into<String>) -> anyhow::Error {
    Fail { code, msg: msg.into() }.into()
}

pub fn cloud_only(what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{what} is a Docker Cloud Sandboxes feature; osbx runs local OpenShell sandboxes and has no cloud backend"
    )
}

// ------------------------------------------------------------- resolution

/// Find a sandbox by sbx name (or OpenShell name). Sandboxes created outside
/// osbx get a minimal record.
pub fn resolve(ctx: &Ctx, name: &str) -> Result<Record> {
    if let Some(r) = state::find(name) {
        return Ok(r);
    }
    if ctx.os.sandbox_exists(name) {
        return Ok(Record {
            name: name.into(),
            id: name.into(),
            agent: "shell".into(),
            workspaces: vec![],
            workdir: plan::SANDBOX_ROOT.into(),
            mode: WorkspaceMode::None,
            image: String::new(),
            gpus: String::new(),
            cpus: None,
            memory: None,
            env: vec![],
            ports: vec![],
            detached: true,
            clone: None,
            skills: String::new(),
            static_mcp: vec![],
            created_at: 0,
            stopped_at: None,
            workspace: None,
            ..Default::default()
        });
    }
    bail!("sandbox {name:?} not found (see `osbx ls`)")
}

fn save(ctx: &Ctx, rec: &Record) -> Result<()> {
    if ctx.os.dry_run || rec.created_at == 0 && state::load(&rec.name).is_none() {
        return Ok(());
    }
    state::save(rec)
}

pub fn wait_ready(os: &Openshell, id: &str) -> Result<()> {
    if os.dry_run {
        return Ok(());
    }
    for _ in 0..360 {
        match os.phase(id).as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("ready") => return Ok(()),
            Some("error") | Some("failed") => bail!("sandbox {id} failed to start (see `osbx logs {id}`)"),
            None => bail!("sandbox {id} disappeared"),
            _ => std::thread::sleep(std::time::Duration::from_millis(500)),
        }
    }
    bail!("timed out waiting for sandbox {id} to become ready")
}

/// Start a stopped sandbox (sbx starts stopped sandboxes on run/exec/port
/// publish), then re-apply policy, secrets and published ports.
pub fn ensure_running(ctx: &Ctx, rec: &mut Record) -> Result<()> {
    let started = gateway::lifecycle(&ctx.os, || {
        let phase = ctx.os.phase(&rec.id).with_context(|| format!("sandbox {:?} not found", rec.name))?;
        if crate::openshell::status_of(&phase) == "running" {
            return Ok(false);
        }
        ctx.os.run_quiet(&s(&["sandbox", "start", &rec.id]))?;
        Ok(true)
    })?;
    if !started {
        return Ok(());
    }
    wait_ready(&ctx.os, &rec.id)?;
    rec.stopped_at = None;
    if state::load(&rec.name).is_some() {
        if let Err(e) = apply_policy(ctx, rec) {
            eprintln!("osbx: warning: re-applying policy: {e:#}");
        }
        for p in secrets::global_providers(&ctx.os) {
            let _ = secrets::attach(&ctx.os, &rec.id, &p);
        }
        ports::reactivate(&ctx.os, rec);
        crate::kitrun::start_relays(ctx, rec);
        let _ = crate::bridge::start(rec, ctx.os.dry_run);
        crate::kitrun::start_ssh_relay(ctx, rec);
        crate::kitrun::start_display_relay(ctx, rec);
        crate::kitrun::run_startup(ctx, rec);
        save(ctx, rec)?;
    }
    Ok(())
}

/// Stop after the last session ends, unless created detached (sbx).
fn auto_stop(ctx: &Ctx, rec: &mut Record) {
    if rec.detached || state::other_sessions(&rec.name) > 0 || state::load(&rec.name).is_none() {
        return;
    }
    let _ = stop_one(ctx, rec);
}

// ---------------------------------------------------------------- policy

fn fs_extra(rec: &Record) -> FsExtra {
    let mut fs = FsExtra { read_write: vec![plan::SANDBOX_ROOT.into()], read_only: rec.fs_ro.clone() };
    fs.read_write.extend(rec.fs_rw.iter().cloned());
    for w in &rec.workspaces {
        if w.read_only {
            fs.read_only.push(w.target.clone());
        } else {
            fs.read_write.push(w.target.clone());
        }
    }
    fs
}

/// Render the sandbox's effective OpenShell policy to a file.
pub fn policy_file(rec: &Record) -> Result<(PathBuf, Vec<String>)> {
    let mut store = Store::load()?;
    for port in state::tailcat_ports(&rec.name) {
        store.add(Decision::Allow, &[format!("host.openshell.internal:{port}")], Some(&rec.name), &["tcp".into()], None, "tailcat")?;
    }
    let rules = store.effective(Some(&rec.name));
    let (yaml, notes) = netpolicy::render_policy(assets::POLICY, &rules, &fs_extra(rec), &secrets::credential_hosts())?;
    let path = assets::materialize(&state::state_dir().join("policies"), &format!("{}.yaml", rec.id), &yaml)?;
    Ok((path, notes))
}

/// Turn rule chunks OpenShell approved (automatically under allow-all, or in
/// `openshell term`) into sandbox-scoped rules, so re-rendering the policy
/// keeps them.
fn harvest(ctx: &Ctx, rec: &Record) -> Result<()> {
    let Ok(text) = ctx.os.stdout(&s(&["rule", "get", &rec.id, "--status", "approved"])) else { return Ok(()) };
    let chunks = netpolicy::parse_chunks(&text);
    if chunks.is_empty() {
        return Ok(());
    }
    let mut store = Store::load()?;
    let mut changed = false;
    for c in chunks {
        if store.harvested.contains(&c.id) {
            continue;
        }
        let res: Vec<String> = c.endpoints.iter().map(|e| netpolicy::endpoint_resource(e)).collect();
        if store.add(Decision::Allow, &res, Some(&rec.name), &["tcp".into()], None, "approval").is_ok() {
            store.harvested.push(c.id);
            changed = true;
        }
    }
    if changed && !ctx.os.dry_run {
        store.save()?;
    }
    Ok(())
}

/// sbx allow-all (`**`) maps to OpenShell's automatic approval of drafted
/// rules for public hosts.
pub fn approval_mode(rec: &Record) -> &'static str {
    let allow_all = Store::load()
        .map(|st| {
            st.effective(Some(&rec.name)).iter().any(|r| {
                r.decision == Decision::Allow && r.http.is_none() && r.resource.split(':').next() == Some("**")
            })
        })
        .unwrap_or(false);
    if allow_all { "auto" } else { "manual" }
}

/// Push the current rules to a running sandbox.
pub fn apply_policy(ctx: &Ctx, rec: &Record) -> Result<()> {
    harvest(ctx, rec)?;
    let (path, _) = policy_file(rec)?;
    ctx.os.run_quiet(&s(&["policy", "set", &rec.id, "--policy", &path.to_string_lossy(), "--wait"]))?;
    ctx.os.run_quiet(&s(&["settings", "set", &rec.id, "--key", "proposal_approval_mode", "--value", approval_mode(rec)]))
}

/// Re-apply rules to every running osbx sandbox in scope.
pub fn apply_policy_all(ctx: &Ctx, only: Option<&str>) -> Result<usize> {
    let running: Vec<String> = ctx
        .os
        .sandboxes()
        .map(|v| v.into_iter().filter(|x| x.status() == "running").map(|x| x.name).collect())
        .unwrap_or_default();
    let mut n = 0;
    for rec in state::all() {
        if only.is_some_and(|o| o != rec.name) || !running.contains(&rec.id) {
            continue;
        }
        match apply_policy(ctx, &rec) {
            Ok(()) => n += 1,
            Err(e) => eprintln!("osbx: warning: applying policy to {}: {e:#}", rec.name),
        }
    }
    Ok(n)
}

// ---------------------------------------------------------------- create

fn reject_unsupported(o: &SandboxOpts) -> Result<()> {
    for (set, flag) in [
        (!o.allow_network.is_empty(), "--allow-network"),
        (o.image_ref.is_some(), "--image-ref"),
        (o.on_timeout.is_some(), "--on-timeout"),
        (o.platform.is_some(), "--platform"),
        (o.ttl.is_some(), "--ttl"),
        (!o.volume.is_empty(), "--volume"),
    ] {
        if set {
            return Err(cloud_only(flag));
        }
    }
    Ok(())
}

fn resolve_workspaces(specs: &[WsSpec], mode: WorkspaceMode) -> Result<Vec<Workspace>> {
    let mut out: Vec<Workspace> = vec![];
    for (i, w) in specs.iter().enumerate() {
        let host = std::fs::canonicalize(&w.host).with_context(|| format!("workspace {}", w.host.display()))?;
        if !host.is_dir() && !(w.read_only && i > 0) {
            bail!("workspace {} is not a directory (only a read-only extra workspace may be a file)", host.display());
        }
        let target = match (&w.target, mode) {
            (Some(t), WorkspaceMode::Copy) if !t.starts_with("/sandbox/") && !t.starts_with("/tmp/") => {
                bail!("copy-mode workspaces must target /sandbox/...; enable live mounts with `osbx daemon start` to mount at {t}")
            }
            (Some(t), _) => t.clone(),
            (None, WorkspaceMode::Copy) => plan::copy_target(&host),
            (None, _) => host.to_string_lossy().into_owned(),
        };
        if out.iter().any(|o| o.target == target) {
            bail!("two workspaces map to {target}");
        }
        out.push(Workspace { host, target, read_only: w.read_only });
    }
    Ok(out)
}

pub struct CreateReq<'a> {
    pub agent: &'static Agent,
    pub name: String,
    pub workspaces: Vec<WsSpec>,
    pub opts: &'a SandboxOpts,
    pub detached: bool,
    /// Kits (workload first), their args, and `--mount` bindings.
    pub kits: Vec<crate::kits::Kit>,
    pub kit_args: Vec<(Option<String>, String, String)>,
    pub mounts: Vec<(PathBuf, String)>,
    /// Tar of a previous `/sandbox` to restore before the kits are applied
    /// (`kit add` recreating a sandbox).
    pub restore_home: Option<Vec<u8>>,
}

pub fn ensure_image(image: &str, pull: Option<PullPolicy>, dry_run: bool) -> Result<()> {
    let present = || {
        std::process::Command::new("docker")
            .args(["image", "inspect", image])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let pull_now = match pull {
        Some(PullPolicy::Always) => true,
        Some(PullPolicy::Missing) => !present(),
        Some(PullPolicy::Never) | None => false,
    };
    if pull_now {
        crate::templates::docker_status(&["pull", image], dry_run)?;
    }
    if pull == Some(PullPolicy::Never) && !dry_run && !present() {
        bail!("image {image} is not present locally and --pull never was given");
    }
    Ok(())
}

pub fn create(ctx: &Ctx, req: CreateReq) -> Result<Record> {
    let o = req.opts;
    reject_unsupported(o)?;
    spec::validate_name(&req.name)?;
    let id = spec::openshell_id(&req.name);
    if state::load(&req.name).is_some() || ctx.os.sandbox_exists(&id) {
        bail!("sandbox {:?} already exists (`osbx run --name {}` attaches to it)", req.name, req.name);
    }
    if let Some(other) = state::all().into_iter().find(|r| r.id == id) {
        bail!("sandbox name {:?} maps to the same OpenShell name as {:?}", req.name, other.name);
    }

    let mode = if req.workspaces.is_empty() {
        WorkspaceMode::None
    } else {
        match o.workspace_mode {
            ModeArg::None => WorkspaceMode::None,
            ModeArg::Mount => WorkspaceMode::Mount,
            ModeArg::Copy => WorkspaceMode::Copy,
            ModeArg::Auto if state::bind_mounts_enabled() => WorkspaceMode::Mount,
            ModeArg::Auto => WorkspaceMode::Copy,
        }
    };
    let mut wss = if mode == WorkspaceMode::None { vec![] } else { resolve_workspaces(&req.workspaces, mode)? };

    // --clone: the agent works on a private clone; the host repo is read-only.
    let mut clone_target = None;
    if o.clone {
        let primary = wss.first_mut().context("--clone needs a workspace")?;
        if !primary.host.join(".git").exists() {
            bail!("--clone needs a Git repository; {} is not one", primary.host.display());
        }
        if mode == WorkspaceMode::Mount {
            primary.read_only = true;
        }
        let base = primary.host.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or("repo".into());
        clone_target = Some(format!("{}/{base}", plan::SANDBOX_ROOT));
    }
    if mode == WorkspaceMode::Copy && !wss.is_empty() {
        eprintln!(
            "osbx: note: the gateway does not allow bind mounts, so workspaces are copied to {} \
             (`osbx sync pull {}` brings changes back; `osbx daemon start` enables live mounts)",
            wss[0].target, req.name
        );
    }
    let workdir = clone_target
        .clone()
        .or_else(|| wss.first().filter(|w| w.host.is_dir()).map(|w| w.target.clone()))
        .unwrap_or_else(|| plan::SANDBOX_ROOT.into());

    let kit = crate::kitrun::prepare(ctx, req.kits.clone(), &req.kit_args, req.agent.name, &req.name, &id, &workdir, o, &req.mounts)?;
    let kp = &kit.plan;
    let image = match &kit.image {
        Some(i) => i.clone(),
        None => {
            let i = o.template.clone().unwrap_or_else(|| settings::get_str("sandbox.image"));
            ensure_image(&i, o.pull, ctx.os.dry_run)?;
            i
        }
    };
    let gpus_s = o.gpus.clone().or(kp.gpus.clone()).unwrap_or_else(|| settings::get_str("sandbox.gpus"));
    let gpus: gpu::GpuSpec = gpus_s.parse()?;
    let driver = o.driver.clone().unwrap_or_else(|| settings::get_str("sandbox.driver"));
    // Image ENV first (OpenShell ignores it), then kit env, then -e/--env-file.
    let mut env = if ctx.os.dry_run { vec![] } else { crate::templates::image_env(&image) };
    // As in sbx: the agent learns its sandbox's name (the agent context tells
    // it to name the sandbox in every osbx command it suggests).
    env.retain(|(k, _)| k != "SANDBOX_NAME");
    env.push(("SANDBOX_NAME".into(), req.name.clone()));
    for (k, v) in kp.env.clone() {
        env.retain(|(x, _)| *x != k);
        env.push((k, v));
    }
    for (k, v) in spec::merge_env(&o.env_file, &o.env, &spec::env_lookup)? {
        env.retain(|(x, _)| *x != k);
        env.push((k, v));
    }
    let cpus = spec::cpus(&o.cpus)?.or(kp.cpus.clone());
    let memory = o.memory.as_deref().map(spec::memory).transpose()?.or(kp.memory.clone());
    let mut port_specs: Vec<spec::PortSpec> = o.publish.iter().map(|p| spec::port_spec(p)).collect::<Result<_>>()?;
    if req.agent.name == "t3" && kit.launch.is_none() {
        ports::t3_port(&mut env, &mut port_specs)?;
    }
    for p in &port_specs {
        if p.effective_proto().is_udp() {
            bail!("-p {}: OpenShell sandboxes can only publish TCP ports", p.sandbox_port);
        }
    }

    // Skills store.
    let skills_mode = match o.skills {
        Some(m) => m,
        None => match settings::get_str("skills.defaultMode").as_str() {
            "off" => SkillsMode::Off,
            "readwrite" => SkillsMode::Readwrite,
            _ => SkillsMode::Readonly,
        },
    };
    let mut extra_mounts = kit.mounts.clone();
    let skill_dir = skills::agent_dir(req.agent.name);
    let installed = skills::list();
    if let (Some(dir), true) = (skill_dir, mode == WorkspaceMode::Mount || state::bind_mounts_enabled()) {
        match skills_mode {
            SkillsMode::Off => {}
            // The store is mounted read-only outside the home and linked
            // into the agent's skills directory, which stays writable.
            SkillsMode::Readonly if !installed.is_empty() => {
                extra_mounts.push((skills::store(), SKILLS_MOUNT.into(), true));
            }
            SkillsMode::Readonly => {}
            SkillsMode::Readwrite => {
                std::fs::create_dir_all(skills::store())?;
                extra_mounts.push((skills::store(), dir.to_string(), false));
            }
        }
    }

    let mut rec = Record {
        name: req.name.clone(),
        id: id.clone(),
        agent: match (&kit.launch, kit.kits.first()) {
            (Some(_), Some(k)) if k.kind == crate::kits::Kind::Workload && k.extends.is_none() => k.name.clone(),
            _ => req.agent.name.into(),
        },
        workspaces: wss.clone(),
        workdir,
        mode,
        image: image.clone(),
        gpus: gpus_s.clone(),
        cpus: cpus.clone(),
        memory: memory.clone(),
        env: env.clone(),
        ports: vec![],
        detached: req.detached || kp.long_running,
        clone: None,
        skills: format!("{skills_mode:?}").to_ascii_lowercase(),
        static_mcp: o.static_mcp.iter().filter(|m| *m != "none").cloned().collect(),
        created_at: netpolicy::now(),
        stopped_at: None,
        workspace: None,
        template: o.template.clone(),
        launch: kit.launch.clone(),
        kits: kit.kits.iter().map(|k| crate::kits::stable_reference(&k.reference)).collect(),
        kit_args: req.kit_args.clone(),
        secret_requests: state::secret_requests(&kp.credentials),
        startup: kp.startup.clone(),
        fs_ro: kit.fs_ro.clone(),
        fs_rw: kit.fs_rw.clone(),
        bridge: kit.bridge.clone(),
        ..Default::default()
    };

    // Per-sandbox deny rules (--deny-network), then the rendered policy.
    if !o.deny_network.is_empty() {
        let mut store = Store::load()?;
        let res: Vec<String> = o.deny_network.iter().flat_map(|r| r.split(',')).map(|r| r.trim().to_string()).collect();
        store.add(Decision::Deny, &res, Some(&req.name), &["tcp".into(), "udp".into()], None, "provisioned")?;
        if !ctx.os.dry_run {
            store.save()?;
        }
    }
    let (policy, notes) = policy_file(&rec)?;
    for n in notes {
        eprintln!("osbx: note: {n}");
    }

    let gpu_req = gpus.resolve(gpu::local_gpu_count());
    if gpu_req.flag.is_some() && gpu::cdi_specs().is_empty() && gpu::local_gpu_count().is_some() {
        eprintln!("osbx: warning: no nvidia.com/gpu CDI spec found; run `osbx diagnose`");
    }
    let mut providers = secrets::global_providers(&ctx.os);
    providers.extend(o.providers.iter().cloned());
    providers.dedup();

    let cs = CreateSpec {
        id: id.clone(),
        agent: req.agent.name.into(),
        image,
        driver,
        mode,
        workspaces: wss.clone(),
        extra_mounts,
        gpu: gpu_req,
        cpus,
        memory,
        policy: Some(policy),
        providers,
        env,
        labels: o.labels.clone(),
    };
    let args = plan::create_args(&cs);
    gateway::lifecycle(&ctx.os, || {
        let created = if o.no_progress { ctx.os.run_quiet(&args) } else { ctx.os.run_ok(&args) };
        if created.is_err() && !ctx.os.dry_run && ctx.os.sandbox_exists(&id) {
            let _ = ctx.os.capture(&s(&["sandbox", "delete", &id]));
        }
        created
    })?;
    wait_ready(&ctx.os, &id)?;
    if !ctx.os.dry_run {
        state::save(&rec)?;
    }
    if approval_mode(&rec) == "auto" {
        ctx.os.run_quiet(&s(&["settings", "set", &id, "--key", "proposal_approval_mode", "--value", "auto"]))?;
    }

    let post = (|| -> Result<()> {
        // Templates saved with `osbx template save` carry the sandbox home.
        let _ = ctx.os.run_quiet(&s(&[
            "sandbox", "exec", "--name", &id, "--no-tty", "--no-login-shell", "--workdir", "/", "--",
            "sh", "-c", "[ ! -d /opt/osbx/home ] || cp -a -n /opt/osbx/home/. /sandbox/",
        ]));
        if mode == WorkspaceMode::Copy {
            for (i, w) in wss.iter().enumerate() {
                let mut a = s(&["sandbox", "upload"]);
                if o.no_git_ignore || i > 0 {
                    a.push("--no-git-ignore".into());
                }
                a.extend([id.clone(), w.host.to_string_lossy().into_owned(), w.target.clone()]);
                ctx.os.run_quiet(&a)?;
                if i == 0 {
                    crate::sync::push_git_dir(&ctx.os, &id, &w.host, &w.target)?;
                }
            }
        }
        if let (Some(dir), SkillsMode::Readonly, true) =
            (skill_dir, skills_mode, mode == WorkspaceMode::Mount || state::bind_mounts_enabled())
        {
            if !installed.is_empty() {
                let mut script = format!("mkdir -p '{dir}'");
                for sk in &installed {
                    script.push_str(&format!(" && ln -sfn '{SKILLS_MOUNT}/{0}' '{dir}/{0}'", sk.name));
                }
                ctx.os.run_quiet(&s(&["sandbox", "exec", "--name", &id, "--no-tty", "--no-login-shell", "--", "sh", "-c", &script]))?;
            }
        }
        if let (Some(dir), false) = (skill_dir, mode == WorkspaceMode::Mount || state::bind_mounts_enabled()) {
            if skills_mode != SkillsMode::Off && !installed.is_empty() {
                ctx.os.run_quiet(&s(&["sandbox", "exec", "--name", &id, "--no-tty", "--", "mkdir", "-p", dir]))?;
                for sk in &installed {
                    ctx.os.run_quiet(&[
                        s(&["sandbox", "upload", "--no-git-ignore", &id]),
                        vec![sk.path.to_string_lossy().into_owned(), format!("{dir}/{}", sk.name)],
                    ]
                    .concat())?;
                }
            }
        }
        if let Some(target) = &clone_target {
            setup_clone(ctx, &mut rec, target)?;
        }
        for m in rec.static_mcp.clone() {
            load_mcp(ctx, &rec, &m)?;
        }
        for p in &port_specs {
            ports::publish(&ctx.os, &mut rec, p)?;
        }
        if let Some(data) = &req.restore_home {
            crate::kitrun::exec_stdin(ctx, &id, &s(&["tar", "-C", "/sandbox", "-xf", "-"]), &[], data)?;
        }
        if let Some(host) = wss.first().map(|w| &w.host).filter(|h| crate::context::has_mise(&rec) && has_mise_config(h)) {
            mise_bootstrap(ctx, &rec, host, o.no_progress);
            mise_mcp(ctx, &rec);
        }
        crate::kitrun::post_create(ctx, &mut rec, &kit)?;
        Ok(())
    })();
    save(ctx, &rec)?;
    post?;
    Ok(rec)
}

/// Project tool files mise reads from a directory (https://mise.jdx.dev/configuration.html).
const MISE_CONFIGS: &[&str] = &[
    "mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml", "mise/config.toml", ".mise/config.toml",
    ".config/mise.toml", ".config/mise/config.toml", ".tool-versions",
];

fn has_mise_config(dir: &Path) -> bool {
    dir.is_dir() && MISE_CONFIGS.iter().any(|f| dir.join(f).is_file())
}

/// Provision the workspace's mise config in the sandbox home: its pinned tools
/// (mise.toml, .tool-versions), with `--locked` when it has a lockfile, then
/// its `bootstrap` task. The other `mise bootstrap` parts (packages, accounts,
/// services, ...) need root. A failure (a tool host outside the policy, say)
/// is only a warning, since the agent can retry.
fn mise_bootstrap(ctx: &Ctx, rec: &Record, host: &Path, quiet: bool) {
    if !quiet {
        eprintln!("osbx: provisioning {} with mise (tools and the bootstrap task)", host.display());
    }
    let args = s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--workdir", &rec.workdir, "--", "sh", "-c", MISE_PROVISION]);
    let r = if quiet { ctx.os.run_quiet(&args) } else { ctx.os.run_ok(&args) };
    if let Err(e) = r {
        eprintln!(
            "osbx: warning: mise provisioning failed ({e:#}); the agent can rerun `mise install` in {} \
             (blocked downloads: `osbx policy log {}`)",
            rec.workdir, rec.name
        );
    }
}

/// Runs in the workspace. stdout goes to stderr (`osbx create --json` keeps
/// its stdout). The locked install hides the image's system config, whose
/// tools are installed already and are not in the project's lockfile. A
/// lockfile written on another OS may lack this platform's downloads, so a
/// locked install that fails is retried without the lock, which must leave
/// the user's lockfile alone (MISE_LOCKFILE=0).
const MISE_PROVISION: &str = r#"command -v mise >/dev/null 2>&1 || exit 0
exec </dev/null 1>&2
if [ -f mise.lock ] || [ -f .mise.lock ]; then
  MISE_SYSTEM_CONFIG_DIR=/nonexistent MISE_TRUSTED_CONFIG_PATHS=/ mise install --locked \
    || { echo "osbx: mise install --locked failed; installing without the lockfile"; MISE_LOCKFILE=0 mise install; } || exit 1
else
  mise install || exit 1
fi
if mise bootstrap --help >/dev/null 2>&1; then exec mise bootstrap --yes --only task; fi"#;

/// mise's MCP server for the workspace (https://mise.jdx.dev/mcp.html): the
/// agent can read the project's tools, tasks and environment and run its
/// tasks. Only for agents osbx configures MCP servers for, and not over a
/// server named `mise` from `osbx mcp`.
fn mise_mcp(ctx: &Ctx, rec: &Record) {
    if rec.static_mcp.iter().any(|m| m == "mise") {
        return;
    }
    let srv = mcp::Server { name: "mise".into(), command: Some("mise".into()), args: s(&["--cd", &rec.workdir, "mcp"]), ..Default::default() };
    let (Ok(rm), Ok(add)) = (mcp::remove_command(&rec.agent, &srv.name), mcp::add_command(&rec.agent, &srv, None)) else {
        return;
    };
    let exec = s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--"]);
    let _ = ctx.os.capture(&[exec.clone(), rm].concat());
    if let Err(e) = ctx.os.run_quiet(&[exec, add].concat()) {
        eprintln!("osbx: warning: could not add mise's MCP server to {}: {e:#}", rec.agent);
    }
}

fn setup_clone(ctx: &Ctx, rec: &mut Record, target: &str) -> Result<()> {
    let primary = rec.workspaces.first().context("clone without workspace")?.clone();
    let src = primary.target.clone();
    if src != target {
        ctx.os.run_quiet(&s(&[
            "sandbox", "exec", "--name", &rec.id, "--no-tty", "--workdir", "/sandbox", "--",
            "git", "clone", "--quiet", "--no-hardlinks", &src, target,
        ]))?;
    }
    let remote = format!("sandbox-{}", rec.name);
    let exe = std::env::current_exe().context("locating the osbx binary")?;
    let url = format!(
        "ext::{} git-transport {} %S {}",
        exe.to_string_lossy().replace(' ', "% "),
        rec.name,
        target
    );
    let git = |args: &[&str]| -> Result<()> {
        if ctx.os.dry_run {
            eprintln!("+ git -C {} {}", primary.host.display(), args.join(" "));
            return Ok(());
        }
        let st = std::process::Command::new("git").arg("-C").arg(&primary.host).args(args).status()?;
        if !st.success() {
            bail!("git {} failed", args.join(" "));
        }
        Ok(())
    };
    let _ = std::process::Command::new("git").arg("-C").arg(&primary.host).args(["remote", "remove", &remote]).output();
    git(&["remote", "add", &remote, &url])?;
    // Allow the ext:: transport for user-typed commands only (never submodules).
    git(&["config", "protocol.ext.allow", "user"])?;
    rec.clone = Some(state::CloneInfo { repo: primary.host.clone(), remote: remote.clone() });
    eprintln!("osbx: the agent works on a clone; fetch its commits with `git fetch {remote}`");
    Ok(())
}

pub fn load_mcp(ctx: &Ctx, rec: &Record, name: &str) -> Result<()> {
    let mut all = mcp::load_all();
    let srv = all.get(name).cloned().with_context(|| format!("no MCP server {name:?} (register it with `osbx mcp add`)"))?;
    if let Some(host) = srv.host() {
        let mut store = Store::load()?;
        store.add(Decision::Allow, &[host], Some(&rec.name), &["tcp".into()], None, "provisioned")?;
        if !ctx.os.dry_run {
            store.save()?;
        }
        apply_policy(ctx, rec)?;
    }
    let bearer = if srv.oauth {
        secrets::attach(&ctx.os, &rec.id, &srv.provider())?;
        let ph = ctx.os.stdout(&s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--no-login-shell", "--", "printenv", &srv.token_env()]))?;
        Some(ph.trim().to_string()).filter(|p| !p.is_empty())
    } else {
        None
    };
    let _ = ctx.os.run_quiet(&[s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--"]), mcp::remove_command(&rec.agent, &srv.name).unwrap_or_default()].concat());
    let cmd = mcp::add_command(&rec.agent, &srv, bearer.as_deref())?;
    ctx.os.run_quiet(&[s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--"]), cmd].concat())?;
    if let Some(e) = all.get_mut(name) {
        if !e.loaded.contains(&rec.name) {
            e.loaded.push(rec.name.clone());
        }
    }
    if !ctx.os.dry_run {
        mcp::save_all(&all)?;
    }
    Ok(())
}

// ------------------------------------------------------------- run/create

fn split_workspaces(paths: &[String]) -> Result<Vec<WsSpec>> {
    paths.iter().map(|p| spec::ws_spec(p)).collect()
}

/// The agent (or kit workload) named by the first positional argument,
/// the mixins from `--kit`, and the kit args.
struct Selection {
    agent: &'static Agent,
    kits: Vec<crate::kits::Kit>,
    kit_args: Vec<(Option<String>, String, String)>,
    mounts: Vec<(PathBuf, String)>,
    /// Name used for the default sandbox name.
    label: String,
}

fn select(ctx: &Ctx, first: &str, o: &SandboxOpts) -> Result<Selection> {
    let kit_args = crate::kits::parse_kit_args(&o.kit_arg, &o.kit_args_file)?;
    let mounts = o
        .mount
        .iter()
        .map(|m| {
            let (h, p) = m.rsplit_once(':').with_context(|| format!("--mount {m:?}: want HOST:SANDBOX_PATH"))?;
            if !p.starts_with('/') {
                bail!("--mount {m:?}: the sandbox path must be absolute");
            }
            Ok((PathBuf::from(h), p.to_string()))
        })
        .collect::<Result<Vec<_>>>()?;
    let shortcut = agents::find(first).and_then(|_| settings::shortcut(first));
    let workload_ref = if crate::kits::is_reference(first) { Some(first.to_string()) } else { shortcut };
    let kits = if workload_ref.is_some() || !o.kit.is_empty() {
        crate::kitrun::load_all(workload_ref.as_deref(), &o.kit, &kit_args, o.pull, ctx.os.verbose)?
    } else {
        if !kit_args.is_empty() {
            bail!("--kit-arg needs a kit (--kit or a kit reference)");
        }
        vec![]
    };
    let (agent, label) = match kits.first().filter(|k| k.kind == crate::kits::Kind::Workload) {
        Some(w) => match &w.extends {
            Some(e) => (agents::find(e).with_context(|| format!("kit {} extends unknown agent {e}", w.name))?, w.name.clone()),
            None => (agents::find("shell").unwrap(), w.name.clone()),
        },
        None => {
            let a = agents::find(first).with_context(|| format!("unknown agent {first:?} (available: {}) or kit reference", agents::names()))?;
            (a, a.name.to_string())
        }
    };
    Ok(Selection { agent, kits, kit_args, mounts, label })
}

pub fn create_cmd(ctx: &Ctx, positional: &[String], opts: &SandboxOpts) -> Result<i32> {
    reject_unsupported(opts)?;
    let sel = select(ctx, &positional[0], opts)?;
    // sbx create: no PATH means no workspace.
    let wss = split_workspaces(&positional[1..])?;
    let name = match &opts.name {
        Some(n) => n.clone(),
        None => spec::default_name(&sel.label, wss.first().and_then(|w| std::fs::canonicalize(&w.host).ok()).as_deref()),
    };
    let rec = create(
        ctx,
        CreateReq { agent: sel.agent, name, workspaces: wss, opts, detached: true, kits: sel.kits, kit_args: sel.kit_args, mounts: sel.mounts, restore_home: None },
    )?;
    println!("{}", rec.name);
    Ok(0)
}

pub fn run_cmd(ctx: &Ctx, a: &RunArgs) -> Result<i32> {
    if a.tailcat && a.detach && a.rm {
        bail!("--rm requires a foreground Tailcat session");
    }
    if a.new || a.detach_keys.is_some() {
        return Err(cloud_only(if a.new { "--new" } else { "--detach-keys" }));
    }
    let o = &a.opts;
    reject_unsupported(o)?;
    let pos = &a.positional;

    // Re-attach by --name, or by a positional that names a sandbox.
    let existing: Option<Record> = if let Some(n) = &o.name {
        state::find(n).or_else(|| ctx.os.sandbox_exists(n).then(|| resolve(ctx, n).ok()).flatten())
    } else if let Some(first) = pos.first().filter(|p| agents::find(p).is_none() && !crate::kits::is_reference(p)) {
        Some(resolve(ctx, first).map_err(|_| anyhow::anyhow!("unknown agent, kit or sandbox {first:?} (agents: {})", agents::names()))?)
    } else {
        None
    };

    let mut rec = match existing {
        Some(rec) => {
            if let Some(first) = pos.first() {
                if agents::find(first).is_some() && first != &rec.agent {
                    bail!("sandbox {:?} runs {}, not {first}", rec.name, rec.agent);
                }
            }
            rec
        }
        None => {
            let first = pos.first().context("no agent given (e.g. `osbx run claude`), and no --name of an existing sandbox")?;
            let sel = select(ctx, first, o)?;
            if a.tailcat && sel.agent.name != "t3" {
                bail!("--tailcat requires the t3 agent");
            }
            let paths: Vec<String> = if pos.len() > 1 { pos[1..].to_vec() } else { vec![".".into()] };
            let wss = split_workspaces(&paths)?;
            let primary = std::fs::canonicalize(&wss[0].host).ok();
            let name = o.name.clone().unwrap_or_else(|| spec::default_name(&sel.label, primary.as_deref()));
            match state::find(&name) {
                Some(r) => r,
                None => create(
                    ctx,
                    CreateReq {
                        agent: sel.agent,
                        name,
                        workspaces: wss,
                        opts: o,
                        detached: a.detach && !a.tailcat,
                        kits: sel.kits,
                        kit_args: sel.kit_args,
                        mounts: sel.mounts,
                        restore_home: None,
                    },
                )?,
            }
        }
    };

    if a.tailcat && (rec.agent != "t3" || rec.launch.is_some()) {
        bail!("--tailcat requires a T3 sandbox");
    }
    // Keep an overlapping exec from auto-stopping T3 during startup or
    // while the user is entering the temporary address.
    let tailcat_session = if a.tailcat {
        Some(state::attach(&rec.name).context("recording Tailcat session")?)
    } else {
        None
    };
    ensure_running(ctx, &mut rec)?;
    if a.detach && !a.tailcat {
        return mark_detached(ctx, &mut rec);
    }

    let env = spec::merge_env(&o.env_file, &o.env, &spec::env_lookup)?;
    let workdir = match &a.workdir {
        Some(w) if w.starts_with('/') => w.clone(),
        Some(w) => format!("{}/{w}", rec.workdir.trim_end_matches('/')),
        None => rec.workdir.clone(),
    };
    let code = if let Some(session) = tailcat_session {
        crate::proxy::run(ctx, &rec, session, &workdir, &env, a)
    } else {
        let argv = launch_argv(&rec, !a.no_yolo, &a.agent_args);
        let _session = state::attach(&rec.name);
        ctx.os.run(&plan::exec_args(&rec.id, &workdir, Tty::Auto, &env, &argv))
    };
    if a.detach && matches!(code, Ok(0)) {
        return mark_detached(ctx, &mut rec);
    }
    if a.rm && code.is_ok() {
        rm_one(ctx, &mut rec)?;
    } else {
        auto_stop(ctx, &mut rec);
    }
    code
}

fn mark_detached(ctx: &Ctx, rec: &mut Record) -> Result<i32> {
    if !rec.detached {
        rec.detached = true;
        save(ctx, rec)?;
    }
    println!("{}", rec.name);
    Ok(0)
}

/// The agent command for a session: a kit workload's launch contract, or
/// the built-in agent's.
pub fn launch_argv(rec: &Record, yolo: bool, extra: &[String]) -> Vec<String> {
    use std::io::IsTerminal;
    match &rec.launch {
        Some(l) => l.argv(std::io::stdin().is_terminal() && std::io::stdout().is_terminal(), extra),
        None => {
            let argv = agents::find(&rec.agent).unwrap_or_else(|| agents::find("shell").unwrap()).argv(yolo, extra);
            if matches!(rec.agent.as_str(), "codex" | "t3") {
                // A stored ChatGPT sign-in reaches Codex as placeholder
                // handles, including when T3 launches Codex as a child.
                let mut v = vec!["sh".to_string(), "-c".into(), crate::oauth::CODEX_AUTH_PREFIX.into(), "sh".into(), crate::oauth::placeholder_id_token()];
                v.extend(argv);
                v
            } else {
                argv
            }
        }
    }
}

// -------------------------------------------------------------------- exec

pub fn exec_cmd(ctx: &Ctx, a: &ExecArgs) -> Result<i32> {
    if a.detach_keys.is_some() {
        return Err(fail(125, "exec sessions cannot detach; --detach-keys is not supported"));
    }
    let mut rec = resolve(ctx, &a.sandbox).map_err(|e| fail(125, format!("{e:#}")))?;
    if let Some(u) = &a.user {
        let user = u.split(':').next().unwrap_or(u);
        if !matches!(user, "agent" | "sandbox") && user.parse::<u32>().is_err() {
            return Err(fail(
                125,
                format!("cannot run as {u:?}: OpenShell runs sandbox commands as the unprivileged sandbox user (no root)"),
            ));
        }
    }
    ensure_running(ctx, &mut rec).map_err(|e| fail(125, format!("{e:#}")))?;
    let env = spec::merge_env(&a.env_file, &a.env, &spec::env_lookup).map_err(|e| fail(125, format!("{e:#}")))?;
    let workdir = match &a.workdir {
        Some(w) if w.starts_with('/') => w.clone(),
        Some(w) => format!("{}/{w}", rec.workdir.trim_end_matches('/')),
        None => rec.workdir.clone(),
    };
    let tty = if a.tty { Tty::Force } else { Tty::Off };
    let code = {
        let _session = state::attach(&rec.name);
        ctx.os.run(&plan::exec_args(&rec.id, &workdir, tty, &env, &a.command)).map_err(|e| fail(125, format!("{e:#}")))?
    };
    auto_stop(ctx, &mut rec);
    Ok(code)
}

// ---------------------------------------------------------------------- ls

fn row_json(rec: Option<&Record>, name: &str, status: &str) -> Value {
    json!({
        "name": rec.map(|r| r.name.as_str()).unwrap_or(name),
        "id": name,
        "agent": rec.map(|r| r.agent.as_str()).unwrap_or(""),
        "status": status,
        "ports": rec.map(|r| r.ports.iter().filter(|p| ports::is_active(p)).map(ports::display).collect::<Vec<_>>()).unwrap_or_default(),
        "workspace": rec.and_then(|r| r.primary_host()).map(|p| p.display().to_string()).unwrap_or_default(),
        "workspaces": rec.map(|r| r.workspaces.iter().map(|w| json!({"path": w.host, "target": w.target, "read_only": w.read_only})).collect::<Vec<_>>()).unwrap_or_default(),
        "gpus": rec.map(|r| r.gpus.as_str()).unwrap_or(""),
    })
}

/// (record, OpenShell name, status) for every osbx sandbox.
pub fn list(ctx: &Ctx) -> Result<Vec<(Option<Record>, String, String)>> {
    let infos = ctx.os.sandboxes()?;
    let recs = state::all();
    let mut out = vec![];
    for i in &infos {
        let rec = recs.iter().find(|r| r.id == i.name).cloned();
        let managed = i.labels.iter().any(|(k, v)| k == "osbx.managed" && v == "true");
        if rec.is_none() && !managed {
            continue;
        }
        out.push((rec, i.name.clone(), i.status()));
    }
    // Records whose sandbox vanished (e.g. gateway reset).
    for r in recs {
        if !infos.iter().any(|i| i.name == r.id) {
            out.push((Some(r.clone()), r.id.clone(), "missing".into()));
        }
    }
    out.sort_by(|a, b| a.0.as_ref().map(|r| &r.name).unwrap_or(&a.1).cmp(b.0.as_ref().map(|r| &r.name).unwrap_or(&b.1)));
    Ok(out)
}

pub fn ls_cmd(ctx: &Ctx, fmt: &FmtArgs, quiet: bool) -> Result<i32> {
    let rows = list(ctx)?;
    if quiet {
        for (r, id, _) in &rows {
            println!("{}", r.as_ref().map(|r| r.name.as_str()).unwrap_or(id));
        }
        return Ok(0);
    }
    let v: Vec<Value> = rows.iter().map(|(r, id, st)| row_json(r.as_ref(), id, st)).collect();
    if out::structured(fmt.get(), &Value::Array(v.clone()))? {
        return Ok(0);
    }
    let table: Vec<Vec<String>> = v
        .iter()
        .map(|x| {
            vec![
                x["name"].as_str().unwrap_or("").into(),
                x["agent"].as_str().unwrap_or("").into(),
                x["status"].as_str().unwrap_or("").into(),
                x["ports"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
                x["workspace"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    out::table(&["SANDBOX", "AGENT", "STATUS", "PORTS", "WORKSPACE"], &table);
    Ok(0)
}

// ------------------------------------------------------------ stop/rm/prune

pub fn stop_one(ctx: &Ctx, rec: &mut Record) -> Result<()> {
    ports::deactivate(rec);
    crate::bridge::stop(rec);
    gateway::lifecycle(&ctx.os, || ctx.os.run_quiet(&s(&["sandbox", "stop", &rec.id])))?;
    if !ctx.os.dry_run {
        crate::proxy::stop(&rec.name)?;
    }
    rec.stopped_at = Some(netpolicy::now());
    save(ctx, rec)
}

pub fn stop_cmd(ctx: &Ctx, names: &[String], fmt: &FmtArgs) -> Result<i32> {
    let mut results = vec![];
    let mut worst = 0;
    for n in names {
        match resolve(ctx, n).and_then(|mut r| stop_one(ctx, &mut r).map(|_| r)) {
            Ok(r) => {
                results.push(json!({"name": r.name, "status": "stopped"}));
                if !fmt.structured() {
                    println!("{}", r.name);
                }
            }
            Err(e) => {
                eprintln!("osbx: {n}: {e:#}");
                results.push(json!({"name": n, "error": format!("{e:#}")}));
                worst = 1;
            }
        }
    }
    out::structured(fmt.get(), &Value::Array(results))?;
    Ok(worst)
}

/// Remove a sandbox and everything osbx created for it.
pub fn rm_one(ctx: &Ctx, rec: &mut Record) -> Result<()> {
    if !ctx.os.dry_run {
        crate::proxy::stop(&rec.name)?;
    }
    ports::deactivate(rec);
    crate::bridge::stop(rec);
    if let Some(c) = &rec.clone {
        let _ = std::process::Command::new("git").arg("-C").arg(&c.repo).args(["remote", "remove", &c.remote]).output();
    }
    for sec in secrets::stored(&ctx.os).into_iter().filter(|s| s.sandbox.as_deref() == Some(&rec.name)) {
        secrets::detach(&ctx.os, &rec.id, &sec.provider);
        let _ = ctx.os.run_quiet(&s(&["provider", "delete", &sec.provider]));
    }
    if ctx.os.sandbox_exists(&rec.id) {
        gateway::lifecycle(&ctx.os, || ctx.os.run_quiet(&s(&["sandbox", "delete", &rec.id])))?;
    }
    if !ctx.os.dry_run {
        let mut store = Store::load()?;
        let before = store.rules.len();
        store.rules.retain(|r| r.sandbox.as_deref() != Some(&rec.name));
        if store.rules.len() != before {
            store.save()?;
        }
        let mut m = mcp::load_all();
        let mut changed = false;
        for srv in m.values_mut() {
            let n = srv.loaded.len();
            srv.loaded.retain(|x| x != &rec.name);
            changed |= n != srv.loaded.len();
        }
        if changed {
            mcp::save_all(&m)?;
        }
        state::remove(&rec.name);
        let _ = std::fs::remove_file(state::state_dir().join("policies").join(format!("{}.yaml", rec.id)));
        if !rec.kits.is_empty() {
            let _ = std::process::Command::new("docker").args(["rmi", &crate::kits::kit_tag(&rec.id)]).output();
        }
    }
    Ok(())
}

pub fn rm_cmd(ctx: &Ctx, names: &[String], all: bool, force: bool, fmt: &FmtArgs) -> Result<i32> {
    let targets: Vec<String> = if all {
        list(ctx)?.into_iter().map(|(r, id, _)| r.map(|r| r.name).unwrap_or(id)).collect()
    } else {
        names.to_vec()
    };
    if targets.is_empty() {
        if !all {
            bail!("name a sandbox to remove, or pass --all");
        }
        if !fmt.structured() {
            eprintln!("No sandboxes to remove.");
        }
        out::structured(fmt.get(), &json!([]))?;
        return Ok(0);
    }
    let prompt = format!("Remove {} sandbox(es) ({})? This cannot be undone", targets.len(), targets.join(", "));
    if !out::confirm(&prompt, force, ctx.no_input, "--force")? {
        bail!("aborted");
    }
    let mut results = vec![];
    let mut worst = 0;
    for n in &targets {
        match resolve(ctx, n).and_then(|mut r| rm_one(ctx, &mut r).map(|_| r)) {
            Ok(r) => {
                if !fmt.structured() {
                    println!("{}", r.name);
                }
                results.push(json!({"name": r.name, "removed": true}));
            }
            Err(e) => {
                eprintln!("osbx: {n}: {e:#}");
                results.push(json!({"name": n, "removed": false, "error": format!("{e:#}")}));
                worst = 1;
            }
        }
    }
    out::structured(fmt.get(), &Value::Array(results))?;
    Ok(worst)
}

pub fn prune_cmd(ctx: &Ctx, dry_run: bool, filters: &[String], force: bool, fmt: &FmtArgs) -> Result<i32> {
    let mut until = None;
    for f in filters {
        match f.split_once('=') {
            Some(("until", v)) => until = Some(out::parse_until(v)?),
            _ => bail!("unsupported filter {f:?} (supported: until=TIMESTAMP)"),
        }
    }
    let candidates: Vec<Record> = list(ctx)?
        .into_iter()
        .filter(|(_, _, st)| st == "stopped" || st == "missing")
        .filter_map(|(r, id, _)| r.or_else(|| resolve(ctx, &id).ok()))
        .filter(|r| match until {
            Some(t) => r.stopped_at.is_some_and(|s| s < t),
            None => true,
        })
        .collect();
    let names: Vec<String> = candidates.iter().map(|r| r.name.clone()).collect();
    if dry_run || candidates.is_empty() {
        if !out::structured(fmt.get(), &json!(names.iter().map(|n| json!({"name": n, "status": "stopped"})).collect::<Vec<_>>()))? {
            if names.is_empty() {
                eprintln!("No stopped sandboxes to remove.");
            } else {
                println!("Would remove:");
                for n in &names {
                    println!("  {n}");
                }
            }
        }
        return Ok(0);
    }
    if !out::confirm(&format!("Remove {} stopped sandbox(es) ({})?", names.len(), names.join(", ")), force, ctx.no_input, "--force")? {
        bail!("aborted");
    }
    let mut removed = vec![];
    for mut r in candidates {
        match rm_one(ctx, &mut r) {
            Ok(()) => removed.push(r.name),
            Err(e) => eprintln!("osbx: {}: {e:#}", r.name),
        }
    }
    if !out::structured(fmt.get(), &json!(removed))? {
        for n in &removed {
            println!("{n}");
        }
        eprintln!("Removed {} sandbox(es).", removed.len());
    }
    Ok(0)
}

// ----------------------------------------------------------------- inspect

pub fn inspect_cmd(ctx: &Ctx, name: &str, fmt: &FmtArgs) -> Result<i32> {
    let rec = resolve(ctx, name)?;
    let phase = ctx.os.phase(&rec.id).unwrap_or_else(|| "missing".into());
    let store = Store::load()?;
    let rules: Vec<Value> = store
        .effective(Some(&rec.name))
        .iter()
        .filter(|r| r.created_via != "default")
        .map(|r| json!({"id": r.id, "decision": r.decision.as_str(), "resource": r.resource, "scope": r.scope()}))
        .collect();
    let stored: Vec<secrets::Stored> =
        secrets::stored(&ctx.os).into_iter().filter(|s| s.sandbox.is_none() || s.sandbox.as_deref() == Some(&rec.name)).collect();
    let secs: Vec<Value> =
        stored.iter().map(|s| json!({"service": s.service, "scope": s.sandbox.clone().unwrap_or("global".into())})).collect();
    let requests: Vec<Value> = rec
        .secret_requests
        .iter()
        .map(|r| {
            // The sandbox's own secret wins over the global one.
            let provided = stored
                .iter()
                .filter(|s| s.service == r.service)
                .min_by_key(|s| s.sandbox.is_none())
                .map(|s| s.sandbox.clone().unwrap_or("global".into()));
            json!({
                "service": r.service,
                "kits": r.kits,
                "required": r.required,
                "env": r.env,
                "hosts": r.hosts,
                "oauth": r.oauth,
                "provided": provided,
                "settable": !r.oauth && secrets::find(&r.service).is_some(),
            })
        })
        .collect();
    let v = json!({
        "name": rec.name,
        "id": rec.id,
        "agent": rec.agent,
        "status": crate::openshell::status_of(&phase),
        "image": rec.image,
        "gpus": rec.gpus,
        "cpus": rec.cpus,
        "memory": rec.memory,
        "workspace_mode": rec.mode,
        "workdir": rec.workdir,
        "workspaces": rec.workspaces.iter().map(|w| json!({"path": w.host, "target": w.target, "read_only": w.read_only})).collect::<Vec<_>>(),
        "clone": rec.clone.as_ref().map(|c| json!({"repository": c.repo, "remote": c.remote})),
        "environment": rec.env.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        "network_policy": { "preset": store.preset.map(|p| p.as_str()), "rules": rules },
        "secrets": secs,
        "secret_requests": requests,
        "ports": rec.ports.iter().map(|p| json!({"host_ip": p.host_ip, "host_port": p.host_port, "sandbox_port": p.sandbox_port, "protocol": p.proto, "active": ports::is_active(p)})).collect::<Vec<_>>(),
        "sessions": state::other_sessions(&rec.name),
        "skills": rec.skills,
        "mcp": rec.static_mcp,
        "detached": rec.detached,
        "tailcat_port": crate::proxy::detached_port(&rec.name),
        "created_at": (rec.created_at > 0).then(|| out::rfc3339(rec.created_at)),
    });
    if out::structured(fmt.get(), &v)? {
        return Ok(0);
    }
    let join = |a: &Value, f: &dyn Fn(&Value) -> String| a.as_array().map(|x| x.iter().map(f).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    out::kv(&[
        ("Name", rec.name.clone()),
        ("Agent", rec.agent.clone()),
        ("Status", v["status"].as_str().unwrap_or("").into()),
        ("Image", rec.image.clone()),
        ("GPUs", rec.gpus.clone()),
        ("CPUs", rec.cpus.clone().unwrap_or("auto".into())),
        ("Memory", rec.memory.clone().unwrap_or("default".into())),
        ("Workspace mode", format!("{:?}", rec.mode).to_ascii_lowercase()),
        ("Workspaces", join(&v["workspaces"], &|w| format!("{} -> {}{}", w["path"].as_str().unwrap_or(""), w["target"].as_str().unwrap_or(""), if w["read_only"] == true { " (ro)" } else { "" }))),
        ("Working dir", rec.workdir.clone()),
        ("Clone remote", rec.clone.as_ref().map(|c| c.remote.clone()).unwrap_or_default()),
        ("Network policy", format!("{} + {} custom rule(s)", store.preset.map(|p| p.as_str()).unwrap_or("balanced"), rules.len())),
        ("Secrets", join(&v["secrets"], &|s| format!("{} ({})", s["service"].as_str().unwrap_or(""), s["scope"].as_str().unwrap_or("")))),
        ("Kit secrets", join(&v["secret_requests"], &|r| {
            let state = match (r["oauth"] == true, r["provided"].as_str(), r["required"] == true) {
                (true, _, _) => "sign in inside the sandbox".to_string(),
                (_, Some(scope), _) => format!("provided, {scope}"),
                (_, None, true) => "missing, required".into(),
                (_, None, false) => "not provided, optional".into(),
            };
            format!("{} ({state})", r["service"].as_str().unwrap_or(""))
        })),
        ("Ports", rec.ports.iter().map(|p| format!("{}{}", ports::display(p), if ports::is_active(p) { "" } else { " (inactive)" })).collect::<Vec<_>>().join(", ")),
        ("Sessions", v["sessions"].to_string()),
        ("Created", v["created_at"].as_str().unwrap_or("").into()),
    ]);
    Ok(0)
}

// ---------------------------------------------------------------------- cp

fn sandbox_path(arg: &str) -> Option<(&str, &str)> {
    let (sb, p) = arg.split_once(':')?;
    if sb.is_empty() || sb.contains('/') || sb.starts_with('.') || !p.starts_with('/') {
        return None;
    }
    Some((sb, p))
}

/// Extract a tar stream at DEST with cp semantics: into an existing
/// directory (or one named with a trailing slash), otherwise as DEST itself.
const UNPACK: &str = r#"set -e; d="$1"; b="$2"
case "$d" in */) mkdir -p "$d"; exec tar -xf - -C "$d";; esac
if [ -d "$d" ]; then exec tar -xf - -C "$d"; fi
p=$(dirname "$d"); mkdir -p "$p"; t=$(mktemp -d "$p/.osbx-cp.XXXXXX")
tar -xf - -C "$t"; rm -rf "$d"; mv "$t/$b" "$d"; rmdir "$t""#;

const PACK: &str = r#"set -e; cd "$(dirname "$1")"; exec tar -c${2}f - "$(basename "$1")""#;

fn exec_sh(id: &str, script: &str, args: &[&str]) -> Vec<String> {
    let mut a = s(&["sandbox", "exec", "--name", id, "--no-tty", "--no-login-shell", "--workdir", "/", "--", "sh", "-c", script, "sh"]);
    a.extend(args.iter().map(|x| x.to_string()));
    a
}

pub fn cp_cmd(ctx: &Ctx, src: &str, dst: &str, follow: bool) -> Result<i32> {
    use std::process::{Command, Stdio};
    let h = if follow { "h" } else { "" };
    match (sandbox_path(src), sandbox_path(dst)) {
        (Some(_), Some(_)) => bail!("copying between two sandboxes is not supported"),
        (None, None) => bail!("either SRC or DST must be SANDBOX:/absolute/path"),
        (None, Some((sb, path))) => {
            let mut rec = resolve(ctx, sb)?;
            ensure_running(ctx, &mut rec)?;
            let local = std::fs::canonicalize(Path::new(src).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))
                .with_context(|| src.to_string())?
                .join(Path::new(src.trim_end_matches('/')).file_name().context("SRC has no file name")?);
            std::fs::symlink_metadata(&local).with_context(|| src.to_string())?;
            let base = local.file_name().unwrap().to_string_lossy().into_owned();
            let parent = local.parent().unwrap_or(Path::new("/"));
            let args = exec_sh(&rec.id, UNPACK, &[path, &base]);
            if ctx.os.dry_run || ctx.os.verbose {
                eprintln!("+ tar -C {} -c{h}f - {base} | {}", parent.display(), crate::openshell::render(&ctx.os.bin, &args));
            }
            if ctx.os.dry_run {
                return Ok(0);
            }
            let mut tar = Command::new("tar")
                .arg("-C").arg(parent).arg(format!("-c{h}f")).arg("-").arg(&base)
                .stdout(Stdio::piped())
                .spawn()
                .context("running tar")?;
            let st = ctx.os.command(&args).stdin(tar.stdout.take().unwrap()).status().with_context(|| format!("running {}", ctx.os.bin))?;
            let tst = tar.wait()?;
            if !tst.success() || !st.success() {
                bail!("copying {src} to {sb}:{path} failed");
            }
        }
        (Some((sb, path)), None) => {
            let mut rec = resolve(ctx, sb)?;
            ensure_running(ctx, &mut rec)?;
            let base = Path::new(path.trim_end_matches('/')).file_name().context("SRC has no file name")?.to_owned();
            let dst_path = PathBuf::from(dst);
            let final_dst = if dst.ends_with('/') || dst_path.is_dir() { dst_path.join(&base) } else { dst_path };
            let args = exec_sh(&rec.id, PACK, &[path.trim_end_matches('/'), h]);
            if ctx.os.dry_run || ctx.os.verbose {
                eprintln!("+ {} | tar -x", crate::openshell::render(&ctx.os.bin, &args));
            }
            if ctx.os.dry_run {
                return Ok(0);
            }
            let scratch = std::env::temp_dir().join(format!("osbx-cp-{}-{}", std::process::id(), netpolicy::now()));
            std::fs::create_dir_all(&scratch)?;
            let r = (|| -> Result<()> {
                let mut ex = ctx.os.command(&args).stdout(Stdio::piped()).spawn().with_context(|| format!("running {}", ctx.os.bin))?;
                let tst = Command::new("tar").arg("-C").arg(&scratch).arg("-xf").arg("-").stdin(ex.stdout.take().unwrap()).status()?;
                let st = ex.wait()?;
                if !st.success() || !tst.success() {
                    bail!("copying {sb}:{path} failed (does it exist?)");
                }
                let got = scratch.join(&base);
                if let Some(parent) = final_dst.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                let meta = std::fs::symlink_metadata(&got)?;
                if meta.is_dir() {
                    crate::sync::copy_tree(&got, &final_dst, true)?;
                } else {
                    if final_dst.symlink_metadata().is_ok() {
                        std::fs::remove_file(&final_dst)?;
                    }
                    if meta.file_type().is_symlink() {
                        std::os::unix::fs::symlink(std::fs::read_link(&got)?, &final_dst)?;
                    } else {
                        std::fs::copy(&got, &final_dst).with_context(|| format!("writing {}", final_dst.display()))?;
                    }
                }
                Ok(())
            })();
            let _ = std::fs::remove_dir_all(&scratch);
            r?;
        }
    }
    Ok(0)
}

// -------------------------------------------------------------------- port

fn port_rows(rec: &Record) -> (Vec<Value>, Vec<Vec<String>>) {
    let v: Vec<Value> = rec
        .ports
        .iter()
        .map(|p| json!({"host_ip": p.host_ip, "host_port": p.host_port, "sandbox_port": p.sandbox_port, "protocol": p.proto, "active": ports::is_active(p)}))
        .collect();
    let t = rec
        .ports
        .iter()
        .map(|p| {
            let active = ports::is_active(p);
            vec![
                if active { p.host_ip.clone() } else { format!("{} (inactive)", p.host_ip) },
                p.host_port.to_string(),
                p.sandbox_port.to_string(),
                p.proto.clone(),
            ]
        })
        .collect();
    (v, t)
}

pub fn port_ls(ctx: &Ctx, name: &str, fmt: &FmtArgs) -> Result<i32> {
    let rec = resolve(ctx, name)?;
    let (v, t) = port_rows(&rec);
    if !out::structured(fmt.get(), &Value::Array(v))? {
        out::table(&["HOST IP", "HOST PORT", "SANDBOX PORT", "PROTOCOL"], &t);
    }
    Ok(0)
}

pub fn port_publish(ctx: &Ctx, name: &str, specs: &[String], fmt: &FmtArgs) -> Result<i32> {
    let parsed: Vec<spec::PortSpec> = specs.iter().map(|p| spec::port_spec(p)).collect::<Result<_>>()?;
    let mut rec = state::find(name).with_context(|| format!("sandbox {name:?} not found or not created by osbx"))?;
    ensure_running(ctx, &mut rec)?;
    let mut added = vec![];
    let mut err = None;
    for p in &parsed {
        match ports::publish(&ctx.os, &mut rec, p) {
            Ok(v) => added.extend(v),
            Err(e) => {
                err = Some(e);
                break;
            }
        }
    }
    save(ctx, &rec)?;
    if let Some(e) = err {
        return Err(e);
    }
    let v: Vec<Value> = added.iter().map(|p| json!({"host_ip": p.host_ip, "host_port": p.host_port, "sandbox_port": p.sandbox_port, "protocol": p.proto})).collect();
    if !out::structured(fmt.get(), &Value::Array(v))? {
        for p in &added {
            println!("{}", ports::display(p));
        }
    }
    Ok(0)
}

pub fn port_unpublish(ctx: &Ctx, name: &str, specs: &[String], fmt: &FmtArgs) -> Result<i32> {
    let parsed: Vec<spec::PortSpec> = specs.iter().map(|p| spec::port_spec(p)).collect::<Result<_>>()?;
    let mut rec = state::find(name).with_context(|| format!("sandbox {name:?} not found or not created by osbx"))?;
    let mut gone = vec![];
    for p in &parsed {
        let g = ports::unpublish(&mut rec, p);
        if g.is_empty() {
            eprintln!("osbx: no published port matches {}", specs.iter().find(|s| spec::port_spec(s).ok().as_ref() == Some(p)).unwrap());
        }
        gone.extend(g);
    }
    save(ctx, &rec)?;
    let v: Vec<Value> = gone.iter().map(|p| json!({"host_ip": p.host_ip, "host_port": p.host_port, "sandbox_port": p.sandbox_port, "protocol": p.proto})).collect();
    if !out::structured(fmt.get(), &Value::Array(v))? {
        for p in &gone {
            println!("{}", ports::display(p));
        }
    }
    Ok(if gone.is_empty() { 1 } else { 0 })
}

/// `osbx git-transport SANDBOX SERVICE PATH`: run git-upload-pack /
/// git-receive-pack in the sandbox for an `ext::` remote.
pub fn git_transport(ctx: &Ctx, name: &str, service: &str, path: &str) -> Result<i32> {
    if !matches!(service, "git-upload-pack" | "git-receive-pack" | "git-upload-archive") {
        bail!("unsupported git service {service:?}");
    }
    let mut rec = resolve(ctx, name)?;
    ensure_running(ctx, &mut rec)?;
    let _session = state::attach(&rec.name);
    ctx.os.run(&s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--no-login-shell", "--workdir", "/", "--", service, path]))
}
