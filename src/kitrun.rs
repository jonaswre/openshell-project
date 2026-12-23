//! Applying kit compositions to OpenShell sandboxes.

use crate::cli::{PullPolicy, SandboxOpts};
use crate::kits::{self, Kind, Kit, Plan};
use crate::netpolicy::{Decision, Http, Store};
use crate::openshell::s;
use crate::sandbox::{self, Ctx};
use crate::state::{self, Launch, Record};
use crate::{ports, secrets, spec};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;

/// What `create` needs from a kit composition.
#[derive(Debug, Default)]
pub struct Setup {
    pub kits: Vec<Kit>,
    pub plan: Plan,
    /// Image to create the sandbox from (assembled or the workload's).
    pub image: Option<String>,
    pub launch: Option<Launch>,
    pub osbx_base: bool,
    pub home: String,
    /// (host dir, sandbox path, read-only)
    pub mounts: Vec<(PathBuf, String, bool)>,
    pub fs_ro: Vec<String>,
    pub fs_rw: Vec<String>,
    pub bridge: Option<crate::bridge::Cfg>,
}

fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port())
}

/// Host-side grants (open-url, clipboard, ssh-agent): availability checks
/// and the bridge configuration.
fn plan_bridge(p: &mut Plan) -> Result<Option<crate::bridge::Cfg>> {
    use crate::bridge;
    let mut cfg = bridge::Cfg::default();
    let mut any = false;
    let gate = |ok: bool, optional: bool, what: &str, why: &str| -> Result<bool> {
        if ok {
            return Ok(true);
        }
        if optional {
            eprintln!("osbx: warning: skipped optional capability {what} ({why})");
            return Ok(false);
        }
        bail!("a kit requires capability {what}, which this host cannot provide: {why}");
    };
    if let Some(optional) = p.open_url {
        if gate(bridge::opener().is_some(), optional, "open-url@1", "no desktop browser opener (xdg-open with a display, or macOS open)")? {
            cfg.open_url = true;
            any = true;
        }
    }
    if let Some((r, w, optional)) = p.clipboard.clone() {
        if gate(bridge::clipboard_available(), optional, "clipboard@1", "no host clipboard (wl-paste/wl-copy, xclip with a display, or pbpaste/pbcopy)")? {
            cfg.clipboard = Some((r, w));
            any = true;
        }
    }
    if let Some(optional) = p.display {
        let ok = gate(bridge::display_available(), optional, "display@1", "needs a host X display (DISPLAY) with Xephyr and xauth installed")?;
        // display@1 needs explicit authorization for this sandbox.
        let approved = ok
            && (crate::settings::get_bool("display.autoApprove")
                || crate::out::confirm("A kit asks to show windows from this sandbox on your display. Allow?", false, false, "")
                    .unwrap_or(false));
        if ok && !approved {
            gate(false, optional, "display@1", "not authorized (answer yes, or `osbx settings set display.autoApprove true`)")?;
        }
        if approved {
            let mut cookie = [0u8; 16];
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                use std::io::Read;
                let _ = f.read_exact(&mut cookie);
            }
            cfg.display = Some(bridge::DisplayCfg { port: free_port()?, number: bridge::free_display(), cookie: cookie.iter().map(|b| format!("{b:02x}")).collect() });
            p.env.extend([("DISPLAY".into(), ":0".into()), ("XDG_SESSION_TYPE".into(), "x11".into()), ("XAUTHORITY".into(), "/sandbox/.Xauthority".into())]);
            any = true;
        }
    }
    if let Some((mut s, optional)) = p.ssh_agent.clone() {
        if gate(bridge::ssh_agent_available(), optional, "ssh-agent@1", "no SSH agent (SSH_AUTH_SOCK) on the host")? {
            s.port = free_port()?;
            cfg.ssh = Some(s);
            p.env.push(("SSH_AUTH_SOCK".into(), SSH_SOCK.into()));
            any = true;
        }
    }
    if !any {
        return Ok(None);
    }
    cfg.port = free_port()?;
    cfg.host_env = bridge::capture_host_env();
    cfg.token = crate::oauth::b64url(&{
        let mut b = [0u8; 18];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut b);
        }
        b
    });
    Ok(Some(cfg))
}

pub const SSH_SOCK: &str = "/tmp/osbx-ssh-agent.sock";

/// Load the kits a command line or env file selected.
pub fn load_all(
    workload: Option<&str>,
    mixins: &[String],
    args: &[(Option<String>, String, String)],
    pull: Option<PullPolicy>,
    verbose: bool,
) -> Result<Vec<Kit>> {
    let o = kits::LoadOpts { args, pull, verbose, offline: false };
    let mut out = vec![];
    if let Some(w) = workload {
        let k = kits::load(w, &o)?;
        if k.kind != Kind::Workload {
            bail!("{w} is a mixin; add it with --kit to an agent or workload");
        }
        if crate::settings::get_bool("kit.requireSignature") && !std::path::Path::new(w).exists() {
            verify_signature(w)?;
        }
        out.push(k);
    }
    for m in mixins {
        let k = kits::load(m, &o)?;
        if k.kind != Kind::Mixin {
            bail!("{m} is a workload kit; pass it as the first argument instead of --kit");
        }
        if crate::settings::get_bool("kit.requireSignature") && !std::path::Path::new(m).exists() {
            verify_signature(m)?;
        }
        out.push(k);
    }
    Ok(out)
}

fn verify_signature(r: &str) -> Result<()> {
    let st = std::process::Command::new("cosign")
        .args(["verify", "--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*", &kits::normalize_oci(r)])
        .stdout(Stdio::null())
        .status()
        .context("kit.requireSignature needs cosign on PATH")?;
    if !st.success() {
        bail!("kit {r} has no valid signature (kit.requireSignature is on)");
    }
    Ok(())
}

fn net_rules(store: &mut Store, entries: &[kits::NetEntry], decision: Decision, sandbox: &str, via: &str) -> Result<()> {
    for e in entries {
        let hosts: Vec<String> = e
            .hosts
            .iter()
            .map(|h| if h == "*" || h == "**" { "**".to_string() } else { h.clone() })
            .filter(|h| crate::netpolicy::parse_resource(h).is_ok())
            .collect();
        if hosts.is_empty() {
            continue;
        }
        let protos = if decision == Decision::Deny { vec!["tcp".into(), "udp".into()] } else { vec!["tcp".into()] };
        match &e.methods {
            None => {
                let _ = store.add(decision, &hosts, Some(sandbox), &protos, None, via);
            }
            Some(methods) => {
                let methods: Vec<String> = methods.iter().map(|m| if m == "ANY" { "*".into() } else { m.clone() }).collect();
                for path in e.paths.clone().unwrap_or_else(|| vec!["/**".into()]) {
                    let http = Http { methods: methods.clone(), path, query: vec![] };
                    let _ = store.add(decision, &hosts, Some(sandbox), &protos, Some(http), via);
                }
            }
        }
    }
    Ok(())
}

/// Resolve, assemble and record everything a composition needs before the
/// sandbox is created. `agent` is the built-in agent (or `shell` for kit
/// workloads).
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    ctx: &Ctx,
    kits_in: Vec<Kit>,
    args: &[(Option<String>, String, String)],
    agent: &str,
    name: &str,
    id: &str,
    workdir: &str,
    o: &SandboxOpts,
    mounts_flag: &[(PathBuf, String)],
) -> Result<Setup> {
    let mut st = Setup { kits: kits_in, ..Default::default() };
    if st.kits.is_empty() {
        if !mounts_flag.is_empty() {
            bail!("--mount binds kit host-mount paths; no selected kit declares one");
        }
        return Ok(st);
    }
    kits::check_unknown_args(&st.kits, args)?;
    let workload = st.kits.iter().find(|k| k.kind == Kind::Workload).cloned();
    st.osbx_base = workload.as_ref().is_none_or(|w| w.image.is_none() && w.extends.is_some());
    // OpenShell runs sandbox processes with HOME=/sandbox.
    st.home = crate::plan::SANDBOX_ROOT.into();
    st.plan = kits::plan(&st.kits, args, agent, &st.home)?;
    for w in &st.plan.warnings {
        eprintln!("osbx: warning: {w}");
    }
    st.bridge = plan_bridge(&mut st.plan)?;

    // Base image and launch contract.
    let base = match &workload {
        Some(w) if w.image.is_some() => {
            let img = w.image.clone().unwrap();
            if w.schema < 3 {
                sandbox::ensure_image(&img, o.pull.or(Some(PullPolicy::Missing)), ctx.os.dry_run)?;
            }
            st.launch = Some(Launch {
                entrypoint: w.entrypoint.clone().unwrap_or_default(),
                cmd: w.cmd.clone().unwrap_or_default(),
                interactive: w.interactive.clone(),
            });
            img
        }
        Some(w) => {
            // v1/v2 `extends: <agent>`: the built-in agent's image, with the
            // kit's command replacing the inherited tail.
            if w.entrypoint.is_some() || w.cmd.is_some() {
                let a = crate::agents::find(agent).context("extends: names an unknown agent")?;
                st.launch = Some(Launch {
                    entrypoint: w.entrypoint.clone().unwrap_or_else(|| a.entry.iter().map(|x| x.to_string()).collect()),
                    cmd: w.cmd.clone().unwrap_or_default(),
                    interactive: w.interactive.clone(),
                });
            }
            o.template.clone().unwrap_or_else(|| crate::settings::get_str("sandbox.image"))
        }
        None => o.template.clone().unwrap_or_else(|| crate::settings::get_str("sandbox.image")),
    };
    let (base_user, _) = crate::templates::image_config(&base);
    let mixins: Vec<Kit> = st.kits.iter().filter(|k| k.kind == Kind::Mixin && k.image.is_some()).cloned().collect();
    let home_kits: Vec<Kit> = st.kits.iter().filter(|k| k.files_dir.as_ref().is_some_and(|f| f.join("home").is_dir())).cloned().collect();
    let mut hook_env: Vec<(String, String)> = vec![
        ("WORKSPACE_DIR".into(), workdir.into()),
        ("SANDBOX_NAME".into(), name.into()),
        ("SANDBOX_ID".into(), id.into()),
        ("IS_SANDBOX".into(), "1".into()),
    ];
    hook_env.extend(st.plan.env.iter().cloned());
    // Every kit workload is assembled so osbx learns its top-level
    // directories (Landlock) and gets the kit's static files and hooks.
    let helpers = st.bridge.as_ref().is_some_and(|b| b.open_url || b.clipboard.is_some());
    let need = !mixins.is_empty() || !home_kits.is_empty() || !st.plan.build_hooks.is_empty() || !st.osbx_base || helpers;
    if need {
        let mut df = kits::assembly_dockerfile(
            &base,
            Some(base_user.as_str()).filter(|u| !u.is_empty()),
            st.osbx_base,
            &mixins,
            &home_kits.iter().map(|k| k.name.clone()).collect::<Vec<_>>(),
            &st.plan.build_hooks,
            &hook_env,
            crate::setup::id_of("-u").zip(crate::setup::id_of("-g")),
        );
        let mut extra = vec![];
        if let (true, Some(b)) = (helpers, &st.bridge) {
            let mut names: Vec<&str> = vec![];
            if b.open_url {
                names.extend(["xdg-open", "sensible-browser", "www-browser"]);
            }
            if b.clipboard.is_some() {
                names.extend(["wl-paste", "wl-copy", "xclip", "xsel", "pbpaste", "pbcopy", "clip.exe"]);
            }
            let mut lines = "COPY --chmod=755 osbx-bridge /usr/local/bin/osbx-bridge\n".to_string();
            lines.push_str(&format!(
                "RUN for n in {}; do ln -sf /usr/local/bin/osbx-bridge /usr/local/bin/$n; done\n",
                names.join(" ")
            ));
            if b.open_url {
                lines.push_str("ENV BROWSER=/usr/local/bin/xdg-open\n");
            }
            let at = df.rfind("\nUSER ").map(|i| i + 1).unwrap_or(df.len());
            df.insert_str(at, &lines);
            extra.push(("osbx-bridge".to_string(), crate::bridge::helper_script(b.port, &b.token)));
        }
        let tag = kits::kit_tag(id);
        let dirs = kits::assemble(&tag, &df, &home_kits, &extra, ctx.os.verbose, ctx.os.dry_run)?;
        st.fs_ro = dirs
            .into_iter()
            .filter(|d| !matches!(d.as_str(), "/sandbox" | "/tmp" | "/proc" | "/dev" | "/sys" | "/home" | "/run" | "/root" | "/.dockerenv" | "/lost+found"))
            .collect();
        st.image = Some(tag);
    }

    // Storage.
    for (path, dir) in mounts_flag.iter().map(|(h, p)| (p.clone(), h.clone())) {
        if !st.plan.host_mounts.iter().any(|(_, p)| *p == path) {
            bail!("--mount {}:{path}: no selected kit declares a host mount at {path}", dir.display());
        }
    }
    let live = state::bind_mounts_enabled();
    for (kit_ref, path) in &st.plan.host_mounts {
        let dir = match mounts_flag.iter().find(|(_, p)| p == path) {
            Some((h, _)) => std::fs::canonicalize(h).with_context(|| format!("--mount {}", h.display()))?,
            None => kits::host_mount_dir(kit_ref, path),
        };
        if !live {
            bail!("kit host mount {path} needs live bind mounts (`osbx daemon start`)");
        }
        std::fs::create_dir_all(&dir)?;
        st.mounts.push((dir, path.clone(), false));
        st.fs_rw.push(path.clone());
    }
    for path in &st.plan.volumes {
        if !live {
            bail!("kit volume {path} needs live bind mounts (`osbx daemon start`)");
        }
        let dir = kits::volume_dir(name, path);
        std::fs::create_dir_all(&dir)?;
        st.mounts.push((dir, path.clone(), false));
        st.fs_rw.push(path.clone());
    }

    // Network rules (runtime phase), scoped to the sandbox.
    let mut store = Store::load()?;
    for (host, _) in &st.plan.host_ports {
        let _ = store.add(Decision::Allow, &[format!("host.openshell.internal:{host}")], Some(name), &["tcp".into()], None, "kit");
    }
    if let Some(b) = &st.bridge {
        let mut ports = vec![b.port];
        ports.extend(b.ssh.as_ref().map(|s| s.port));
        ports.extend(b.display.as_ref().map(|d| d.port));
        for p in ports {
            let _ = store.add(Decision::Allow, &[format!("host.openshell.internal:{p}")], Some(name), &["tcp".into()], None, "kit");
        }
    }
    net_rules(&mut store, &st.plan.runtime_allow, Decision::Allow, name, "kit")?;
    net_rules(&mut store, &st.plan.runtime_deny, Decision::Deny, name, "kit")?;

    // Credentials: map onto stored secrets; remember kit-declared services.
    for c in &st.plan.credentials {
        if c.oauth_only {
            eprintln!("osbx: note: kit {}: OAuth credential {} is handled by the agent's own login inside the sandbox", c.kit, c.service);
            continue;
        }
        if !c.inject.is_empty() {
            let hosts: Vec<String> = c.inject.iter().map(|(d, _, _)| d.clone()).collect();
            let _ = store.add(Decision::Allow, &hosts, Some(name), &["tcp".into()], None, "kit");
            let header = c.inject.first().map(|(_, h, _)| h.clone()).filter(|h| !h.eq_ignore_ascii_case("authorization"));
            secrets::register_kit_service(
                &c.service,
                secrets::KitService { env: vec![c.env_name.clone().unwrap_or_else(|| secrets::default_env(&c.service))], hosts, header },
            )?;
        }
        let stored = secrets::stored(&ctx.os).iter().any(|x| x.service == c.service);
        if !stored {
            eprintln!(
                "osbx: {}: kit {} uses the {} credential, which is not stored (osbx secret set {})",
                if c.optional { "note" } else { "warning" },
                c.kit,
                c.service,
                c.service
            );
        }
    }
    if !ctx.os.dry_run {
        store.save()?;
    }
    Ok(st)
}

/// The agent context is guidance: a sandbox that cannot take it still works.
fn agent_context(ctx: &Ctx, rec: &Record, st: &Setup) -> Result<()> {
    if let Err(e) = write_agent_context(ctx, rec, st) {
        eprintln!("osbx: warning: agent instructions not written: {e:#}");
    }
    Ok(())
}

/// sbx's agent context: every profile the agent reads gets the runtime
/// guidance, the inline kit bodies and an index of the on-demand kit guides
/// (agent-context@1/@2). Text outside the managed sections is kept.
fn write_agent_context(ctx: &Ctx, rec: &Record, st: &Setup) -> Result<()> {
    use crate::context::{self, Indexed, Inline};
    let entries = &st.plan.context;
    let home = if st.home.is_empty() { crate::plan::SANDBOX_ROOT } else { st.home.as_str() };
    let profiles = context::profiles(entries, &rec.agent, home, st.osbx_base || st.kits.is_empty());
    let read = |path: &str| -> Option<String> {
        if ctx.os.dry_run {
            return None;
        }
        ctx.os.stdout(&s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--workdir", "/", "--", "cat", path])).ok()
    };
    let write = |path: &str, text: &str| -> Result<()> {
        exec_stdin(ctx, &rec.id, &s(&["sh", "-c", "mkdir -p \"$(dirname \"$1\")\" && cat > \"$1\"", "sh", path]), &[], text.as_bytes())
            .with_context(|| format!("writing the agent context {path}"))
    };
    let mut inline = vec![];
    for e in entries.iter().filter(|e| e.inline) {
        let body = match (&e.content, &e.content_file) {
            (Some(c), _) => Some(c.clone()),
            (None, Some(f)) => read(f),
            _ => None,
        };
        if let Some(body) = body.filter(|b| !b.trim().is_empty()) {
            inline.push(Inline { kit: e.kit.clone(), body });
        }
    }
    let guidance = context::guidance(&context::Facts::of(rec));
    for profile in &profiles {
        let dir = profile.rsplit_once('/').map(|(d, _)| d).unwrap_or("/");
        let mut index = vec![];
        for e in entries.iter().filter(|e| !e.inline) {
            let path = match (&e.content, &e.content_file) {
                (Some(c), _) => {
                    let p = format!("{dir}/{}/{}.md", context::KITS_DIR, e.kit);
                    write(&p, &format!("{}\n", c.trim_end()))?;
                    p
                }
                // A staged body is read where the kit image put it.
                (None, Some(f)) => f.clone(),
                _ => continue,
            };
            index.push(Indexed { kit: e.kit.clone(), description: e.description.clone(), path });
        }
        let existing = read(profile).unwrap_or_default();
        write(profile, &context::render(&existing, &guidance, &inline, &index))?;
    }
    Ok(())
}

pub(crate) fn exec_stdin(ctx: &Ctx, id: &str, argv: &[String], env: &[(String, String)], input: &[u8]) -> Result<()> {
    let mut a = s(&["sandbox", "exec", "--name", id, "--no-tty", "--workdir", "/"]);
    for (k, v) in env {
        a.extend(["--env".into(), format!("{k}={v}")]);
    }
    a.push("--".into());
    a.extend(argv.iter().cloned());
    if ctx.os.dry_run || ctx.os.verbose {
        eprintln!("+ {}", crate::openshell::render(&ctx.os.bin, &a));
    }
    if ctx.os.dry_run {
        return Ok(());
    }
    let mut child = ctx.os.command(&a).stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
    child.stdin.take().unwrap().write_all(input)?;
    let st = child.wait()?;
    if !st.success() {
        bail!("`{}` failed ({st})", argv.join(" "));
    }
    Ok(())
}

fn hook_env(rec: &Record, h: &kits::Hook) -> Vec<(String, String)> {
    let base = [
        ("WORKSPACE_DIR", rec.workspaces.first().map(|_| rec.workdir.clone())),
        ("SANDBOX_NAME", Some(rec.name.clone())),
        ("SANDBOX_ID", Some(rec.id.clone())),
        ("IS_SANDBOX", Some("1".into())),
    ];
    h.env
        .iter()
        .filter_map(|n| {
            base.iter().find(|(k, _)| k == n).and_then(|(_, v)| v.clone()).or_else(|| rec.env.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone())).map(|v| (n.clone(), v))
        })
        .collect()
}

fn run_hook(ctx: &Ctx, rec: &Record, h: &kits::Hook) -> Result<()> {
    if h.background {
        let cmd = h.argv.iter().map(|a| crate::openshell::shell_quote(a)).collect::<Vec<_>>().join(" ");
        let script = format!("nohup {cmd} >/tmp/osbx-kit-{}.log 2>&1 &", h.kit);
        return exec_stdin(ctx, &rec.id, &s(&["sh", "-c", &script]), &hook_env(rec, h), b"");
    }
    exec_stdin(ctx, &rec.id, &h.argv, &hook_env(rec, h), b"").with_context(|| format!("kit {} hook", h.kit))
}

/// Startup hooks: at create and on every start.
pub fn run_startup(ctx: &Ctx, rec: &Record) {
    for h in &rec.startup {
        if h.is_root() && h.user.is_some() {
            eprintln!("osbx: note: kit {} startup hook runs as the sandbox user (OpenShell sandboxes have no root)", h.kit);
        }
        if let Err(e) = run_hook(ctx, rec, h) {
            eprintln!("osbx: warning: {e:#}");
        }
    }
}

fn push_tree(ctx: &Ctx, id: &str, src: &std::path::Path, dest: &str) -> Result<()> {
    let tar = std::process::Command::new("tar").arg("-C").arg(src).args(["-cf", "-", "."]).output()?;
    if !tar.status.success() {
        bail!("tar {} failed", src.display());
    }
    exec_stdin(ctx, id, &s(&["sh", "-c", "mkdir -p \"$1\" && tar -xf - -C \"$1\"", "sh", dest]), &[], &tar.stdout)
}

/// Kit steps inside the new sandbox.
pub fn post_create(ctx: &Ctx, rec: &mut Record, st: &Setup) -> Result<()> {
    if st.kits.is_empty() {
        return agent_context(ctx, rec, st);
    }
    let p = &st.plan;
    // Host bridge (open-url, clipboard, ssh-agent) before any hook runs.
    crate::bridge::start(rec, ctx.os.dry_run)?;
    start_ssh_relay(ctx, rec);
    start_display_relay(ctx, rec);
    // v1/v2 static workspace files.
    if let Some(w) = rec.workspaces.first().cloned() {
        for k in &st.kits {
            if let Some(f) = k.files_dir.as_ref().map(|f| f.join("workspace")).filter(|f| f.is_dir()) {
                push_tree(ctx, &rec.id, &f, &w.target)?;
            }
        }
    }
    // Agent-user install hooks, with the install-phase network open.
    if !p.install_hooks.is_empty() {
        let mut store = Store::load()?;
        let before = store.rules.len();
        net_rules(&mut store, &p.install_allow, Decision::Allow, &rec.name, "kit-install")?;
        let opened = store.rules.len() != before;
        if opened && !ctx.os.dry_run {
            store.save()?;
            sandbox::apply_policy(ctx, rec)?;
        }
        let r = p.install_hooks.iter().try_for_each(|h| run_hook(ctx, rec, h));
        // An install-only SSH agent grant ends with the install phase.
        if rec.bridge.as_ref().and_then(|b| b.ssh.as_ref()).is_some_and(|s| !s.runtime) {
            let _ = exec_stdin(ctx, &rec.id, &s(&["sh", "-c", "pkill -f osbx-ssh-agent.sock; rm -f /tmp/osbx-ssh-agent.sock"]), &[], b"");
            if let Some(b) = rec.bridge.as_mut() {
                b.ssh = None;
            }
        }
        if opened && !ctx.os.dry_run {
            let mut store = Store::load()?;
            store.rules.retain(|r| !(r.created_via == "kit-install" && r.sandbox.as_deref() == Some(&rec.name)));
            store.save()?;
            sandbox::apply_policy(ctx, rec)?;
        }
        r?;
    } else if !p.install_allow.is_empty() && !p.build_hooks.is_empty() {
        eprintln!("osbx: note: kit install hooks ran while assembling the image, with the host's network");
    }
    // Files.
    for f in &p.files {
        let path = f.path.replacen("~/", &format!("{}/", st.home), 1);
        let ws = if f.workdir_subst { rec.workdir.clone() } else { String::new() };
        exec_stdin(
            ctx,
            &rec.id,
            &s(&["sh", "-c", kits::write_file_script(), "sh", &path, f.mode.as_deref().unwrap_or(""), if f.overwrite { "true" } else { "false" }, &ws]),
            &[],
            f.content.as_bytes(),
        )
        .with_context(|| format!("kit {}: writing {path}", f.kit))?;
    }
    agent_context(ctx, rec, st)?;
    // Git identity from the host.
    if p.git_identity {
        let get = |k: &str| {
            std::process::Command::new("git").args(["config", "--global", k]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|v| !v.is_empty())
        };
        for (k, v) in [("user.name", get("user.name")), ("user.email", get("user.email"))] {
            if let Some(v) = v {
                exec_stdin(ctx, &rec.id, &s(&["git", "config", "--global", k, &v]), &[], b"")?;
            }
        }
    }
    run_startup(ctx, rec);
    // Host ports reachable from the sandbox at 127.0.0.1:<port>.
    for (host, cont) in &p.host_ports {
        rec.host_ports.push((*host, *cont, None));
    }
    start_relays(ctx, rec);
    // Ports the kits publish.
    for port in &p.ports {
        let spec = spec::port_spec(&port.to_string())?;
        if !rec.ports.iter().any(|x| x.sandbox_port == *port) {
            ports::publish(&ctx.os, rec, &spec)?;
        }
    }
    Ok(())
}

/// `osbx kit add SANDBOX REF`: recreate the sandbox with the mixin added,
/// keeping its home directory and workspaces.
pub fn add(ctx: &Ctx, name: &str, reference: &str, args: Vec<(Option<String>, String, String)>) -> Result<()> {
    let mut rec = sandbox::resolve(ctx, name)?;
    if state::load(&rec.name).is_none() {
        bail!("{name} was not created by osbx; `kit add` needs its creation record");
    }
    let k = kits::load(reference, &kits::LoadOpts { args: &args, pull: None, verbose: ctx.os.verbose, offline: false })?;
    if k.kind != Kind::Mixin {
        bail!("{reference} is not a mixin; `kit add` adds mixins");
    }
    sandbox::ensure_running(ctx, &mut rec)?;
    // Keep the home directory (agent history, clone) across the recreate.
    let home = std::env::temp_dir().join(format!("osbx-kitadd-{}.tar", rec.id));
    if !ctx.os.dry_run {
        let mut child = ctx
            .os
            .command(&s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--no-login-shell", "--", "tar", "-C", "/sandbox", "-cf", "-", "."]))
            .stdout(Stdio::piped())
            .spawn()?;
        let mut out = std::fs::File::create(&home)?;
        std::io::copy(child.stdout.as_mut().unwrap(), &mut out)?;
        if !child.wait()?.success() {
            bail!("saving the sandbox home failed; the sandbox is unchanged");
        }
    }
    let mut kit_refs = rec.kits.clone();
    kit_refs.push(reference.to_string());
    let mut kit_args = rec.kit_args.clone();
    kit_args.extend(args);
    let opts = SandboxOpts {
        name: Some(rec.name.clone()),
        cpus: rec.cpus.clone().unwrap_or_else(|| "0".into()),
        memory: rec.memory.as_ref().map(|m| m.replace("Gi", "g").replace("Mi", "m").replace("Ki", "k")),
        env: rec.env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        gpus: Some(rec.gpus.clone()).filter(|g| !g.is_empty()),
        template: rec.template.clone(),
        skills: crate::skills::mode(&rec.skills),
        publish: rec
            .ports
            .iter()
            .filter(|p| p.proto.starts_with("tcp"))
            .map(|p| format!("{}:{}:{}/{}", if p.host_ip.contains(':') { format!("[{}]", p.host_ip) } else { p.host_ip.clone() }, p.host_port, p.sandbox_port, p.proto))
            .collect(),
        kit_arg: kit_args.iter().map(|(sc, n, v)| format!("{}{n}={v}", sc.as_ref().map(|x| format!("{x}.")).unwrap_or_default())).collect(),
        ..Default::default()
    };
    let workspaces: Vec<spec::WsSpec> = rec
        .workspaces
        .iter()
        .map(|w| spec::WsSpec { host: w.host.clone(), target: Some(w.target.clone()), read_only: w.read_only })
        .collect();
    let (workload, mixins): (Vec<String>, Vec<String>) = kit_refs.iter().cloned().partition(|r| rec.launch.is_some() && Some(r) == rec.kits.first());
    let kits = load_all(workload.first().map(String::as_str), &mixins, &kit_args, None, ctx.os.verbose)?;
    let agent = crate::agents::find(&rec.agent).or_else(|| crate::agents::find("shell")).unwrap();
    // Recreate: remove the old container but keep records, secrets and rules.
    crate::ports::deactivate(&mut rec);
    crate::bridge::stop(&mut rec);
    crate::gateway::lifecycle(&ctx.os, || ctx.os.run_quiet(&s(&["sandbox", "delete", &rec.id])))?;
    if !ctx.os.dry_run {
        crate::proxy::stop(&rec.name)?;
        state::remove(&rec.name);
    }
    let detached = rec.detached;
    let saved = if ctx.os.dry_run { None } else { Some(std::fs::read(&home)?) };
    let _ = std::fs::remove_file(&home);
    let mut new = sandbox::create(
        ctx,
        sandbox::CreateReq {
            agent,
            name: rec.name.clone(),
            workspaces,
            opts: &opts,
            detached,
            kits,
            kit_args: opts.kit_arg.iter().filter_map(|a| kits::parse_kit_args(std::slice::from_ref(a), &[]).ok()).flatten().collect(),
            mounts: vec![],
            restore_home: saved,
        },
    )?;
    new.clone = rec.clone.clone();
    if !ctx.os.dry_run {
        state::save(&new)?;
    }
    Ok(())
}

/// Relay inside the sandbox for kit host ports: 127.0.0.1:<sandbox port>
/// to host.openshell.internal:<host port> (OpenShell's route to host
/// services; the sandbox policy allows exactly that port).
const RELAY: &str = r#"c="$1"; h="$2"
if command -v socat >/dev/null 2>&1; then
  nohup socat TCP-LISTEN:$c,bind=127.0.0.1,fork,reuseaddr TCP:host.openshell.internal:$h >/tmp/osbx-relay-$c.log 2>&1 &
elif [ -x /tmp/osbx-relay ]; then
  nohup /tmp/osbx-relay relay 127.0.0.1:$c host.openshell.internal:$h >/tmp/osbx-relay-$c.log 2>&1 &
elif command -v python3 >/dev/null 2>&1; then
  nohup python3 -c '
import socket,sys,threading
def pipe(a,b):
    try:
        while True:
            d=a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a,b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
l.bind(("127.0.0.1",int(sys.argv[1]))); l.listen(64)
while True:
    c,_=l.accept()
    try: u=socket.create_connection(("host.openshell.internal",int(sys.argv[2])))
    except OSError: c.close(); continue
    for x,y in ((c,u),(u,c)): threading.Thread(target=pipe,args=(x,y),daemon=True).start()
' "$c" "$h" >/tmp/osbx-relay-$c.log 2>&1 &
else
  echo "no relay tool (socat or python3) in the image" >&2; exit 3
fi"#;

/// Is the running osbx statically linked (so it can run in any image)?
fn self_static() -> Option<Vec<u8>> {
    let exe = std::fs::read(std::env::current_exe().ok()?).ok()?;
    let head = &exe[..exe.len().min(4096)];
    let dynamic = head.windows(8).any(|w| w == b"/lib64/l" || w == b"/lib/ld-");
    (!dynamic).then_some(exe)
}

pub fn start_relays(ctx: &Ctx, rec: &Record) {
    let ssh = rec.bridge.as_ref().is_some_and(|b| b.ssh.is_some() || b.display.is_some());
    if rec.host_ports.is_empty() && !ssh {
        return;
    }
    let has_tool = ctx
        .os
        .capture(&s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--no-login-shell", "--", "sh", "-c", "command -v socat || command -v python3"]))
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_tool {
        if let Some(bin) = self_static() {
            let _ = exec_stdin(ctx, &rec.id, &s(&["sh", "-c", "cat > /tmp/osbx-relay && chmod 755 /tmp/osbx-relay"]), &[], &bin);
        }
    }
    for (host, cont, _) in &rec.host_ports {
        if let Err(e) = exec_stdin(ctx, &rec.id, &s(&["sh", "-c", RELAY, "sh", &cont.to_string(), &host.to_string()]), &[], b"") {
            eprintln!("osbx: warning: host port {host} -> sandbox {cont}: {e:#}");
        }
    }
}

/// In-sandbox Unix socket for SSH_AUTH_SOCK, relayed to the host bridge.
const SSH_RELAY: &str = r#"s="$1"; h="$2"; rm -f "$s"
if command -v socat >/dev/null 2>&1; then
  nohup socat UNIX-LISTEN:$s,fork,mode=600 TCP:host.openshell.internal:$h >/tmp/osbx-ssh-relay.log 2>&1 &
elif [ -x /tmp/osbx-relay ]; then
  nohup /tmp/osbx-relay relay unix:$s host.openshell.internal:$h >/tmp/osbx-ssh-relay.log 2>&1 &
elif command -v python3 >/dev/null 2>&1; then
  nohup python3 -c '
import os,socket,sys,threading
def pipe(a,b):
    try:
        while True:
            d=a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for x in (a,b):
            try: x.shutdown(socket.SHUT_RDWR)
            except OSError: pass
l=socket.socket(socket.AF_UNIX); l.bind(sys.argv[1]); os.chmod(sys.argv[1],0o600); l.listen(16)
while True:
    c,_=l.accept()
    try: u=socket.create_connection(("host.openshell.internal",int(sys.argv[2])))
    except OSError: c.close(); continue
    for x,y in ((c,u),(u,c)): threading.Thread(target=pipe,args=(x,y),daemon=True).start()
' "$s" "$h" >/tmp/osbx-ssh-relay.log 2>&1 &
else
  echo "no relay tool (socat or python3) in the image" >&2; exit 3
fi
sleep 0.3"#;

/// Display: the sandbox's X socket :0 relayed to the nested server.
pub fn start_display_relay(ctx: &Ctx, rec: &Record) {
    let Some(d) = rec.bridge.as_ref().and_then(|b| b.display.as_ref()) else { return };
    let script = SSH_RELAY.replace("/tmp/osbx-ssh-relay.log", "/tmp/osbx-x11-relay.log").replace("mode=600", "mode=666").replace("0o600", "0o666");
    let _ = exec_stdin(ctx, &rec.id, &s(&["sh", "-c", "mkdir -p /tmp/.X11-unix"]), &[], b"");
    if let Err(e) = exec_stdin(ctx, &rec.id, &s(&["sh", "-c", &script, "sh", "/tmp/.X11-unix/X0", &d.port.to_string()]), &[], b"") {
        eprintln!("osbx: warning: display relay: {e:#}");
    }
    let auth = crate::bridge::xauthority(0, &d.cookie);
    let _ = exec_stdin(ctx, &rec.id, &s(&["sh", "-c", "umask 077; cat > /sandbox/.Xauthority"]), &[], &auth);
}

pub fn start_ssh_relay(ctx: &Ctx, rec: &Record) {
    let Some(port) = rec.bridge.as_ref().and_then(|b| b.ssh.as_ref()).map(|s| s.port) else { return };
    if let Err(e) = exec_stdin(ctx, &rec.id, &s(&["sh", "-c", SSH_RELAY, "sh", SSH_SOCK, &port.to_string()]), &[], b"") {
        eprintln!("osbx: warning: SSH agent relay: {e:#}");
    }
}

/// `osbx relay LISTEN TARGET` (inside a sandbox). LISTEN is host:port or
/// unix:/path.
pub fn relay(listen: &str, target: &str) -> Result<i32> {
    if let Some(path) = listen.strip_prefix("unix:") {
        let _ = std::fs::remove_file(path);
        let l = std::os::unix::net::UnixListener::bind(path).with_context(|| format!("listening on {path}"))?;
        for c in l.incoming() {
            let Ok(c) = c else { continue };
            let target = target.to_string();
            std::thread::spawn(move || {
                let Ok(u) = std::net::TcpStream::connect(&target) else { return };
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
        return Ok(0);
    }
    let l = std::net::TcpListener::bind(listen).with_context(|| format!("listening on {listen}"))?;
    for c in l.incoming() {
        let Ok(c) = c else { continue };
        let target = target.to_string();
        std::thread::spawn(move || {
            let Ok(u) = std::net::TcpStream::connect(&target) else { return };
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
    Ok(0)
}
