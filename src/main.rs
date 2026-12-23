//! osbx: a drop-in replacement for Docker's `sbx` on NVIDIA OpenShell, with
//! GPU access in the sandbox.

mod agents;
mod assets;
mod bridge;
mod cli;
mod commands;
mod context;
mod envfile;
mod gateway;
mod gpu;
mod http;
mod kitrun;
mod kits;
mod mcp;
mod netpolicy;
mod oci;
mod oauth;
mod openshell;
mod out;
mod plan;
mod ports;
mod proxy;
mod sandbox;
mod secrets;
mod settings;
mod setup;
mod shim;
mod t3filter;
mod skills;
mod spec;
mod state;
mod sync;
mod templates;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser};
use cli::*;
use openshell::{Openshell, s};
use plan::WorkspaceMode;
use sandbox::{Ctx, cloud_only};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    if let Some(agent) = shim::invoked_as() {
        return shim::main(agent);
    }
    let cli = Cli::parse();
    match real_main(cli) {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(e) => {
            let code = e.downcast_ref::<sandbox::Fail>().map(|f| f.code).unwrap_or(1);
            eprintln!("osbx: {e:#}");
            ExitCode::from(code.clamp(1, 255) as u8)
        }
    }
}

fn real_main(cli: Cli) -> Result<i32> {
    let cli_gateway = cli.gateway.clone();
    let mut global = vec![];
    if let Some(g) = &cli.gateway {
        global.extend(["-g".to_string(), g.clone()]);
    }
    let ctx = Ctx {
        os: Openshell { bin: cli.openshell.clone(), global, dry_run: cli.dry_run, verbose: cli.debug },
        no_input: cli.no_input,
    };
    if cli.cloud {
        return Err(cloud_only("--cloud"));
    }
    let Some(cmd) = cli.cmd else {
        return tui(&ctx);
    };

    match cmd {
        Cmd::Attach(_) => Err(cloud_only("sbx attach")),
        Cmd::Move(_) => Err(cloud_only("sbx move")),
        Cmd::Schedule(_) => Err(cloud_only("sbx schedule")),
        Cmd::Ttl(_) => Err(cloud_only("sbx ttl")),
        Cmd::Volume(_) => Err(cloud_only("sbx volume")),
        Cmd::Kit { cmd } => commands::kit_cmd(&ctx, cmd),
        Cmd::Env { cmd } => commands::env_cmd(&ctx, cmd),
        Cmd::Proxy { cmd } => proxy::command(cmd, ctx.os.dry_run),

        Cmd::Completion { shell } => {
            let mut c = Cli::command();
            let shell = match shell {
                CompletionShell::Bash => clap_complete::Shell::Bash,
                CompletionShell::Zsh => clap_complete::Shell::Zsh,
                CompletionShell::Fish => clap_complete::Shell::Fish,
                CompletionShell::Powershell => clap_complete::Shell::PowerShell,
            };
            clap_complete::generate(shell, &mut c, "osbx", &mut std::io::stdout());
            Ok(0)
        }
        Cmd::Cp { src, dst, follow_link } => sandbox::cp_cmd(&ctx, &src, &dst, follow_link),
        Cmd::Create(a) => sandbox::create_cmd(&ctx, &a.positional, &a.opts),
        Cmd::Daemon { cmd } => commands::daemon(&ctx, cmd),
        Cmd::Df { fmt, verbose } => commands::df(&fmt, verbose),
        Cmd::Diagnose { format, json, upload } => commands::diagnose(&ctx, format, json, upload),
        Cmd::Exec(a) => sandbox::exec_cmd(&ctx, &a),
        Cmd::Inspect { sandbox, fmt } => sandbox::inspect_cmd(&ctx, &sandbox, &fmt),
        Cmd::Login { username: _, password_stdin } => {
            if password_stdin {
                let mut sink = String::new();
                let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut sink);
            }
            eprintln!("osbx: no sign-in is needed; osbx uses your local OpenShell gateway (`osbx daemon start`)");
            Ok(0)
        }
        Cmd::Logout { yes } => commands::logout(&ctx, yes),
        Cmd::Ls { fmt, quiet } => sandbox::ls_cmd(&ctx, &fmt, quiet),
        Cmd::Mcp { cmd } => commands::mcp_cmd(&ctx, cmd),
        Cmd::Policy { cmd } => commands::policy(&ctx, cmd),
        Cmd::Port { cmd } => match cmd {
            PortCmd::Ls { sandbox, fmt } => sandbox::port_ls(&ctx, &sandbox, &fmt),
            PortCmd::Publish { sandbox, specs, fmt } => sandbox::port_publish(&ctx, &sandbox, &specs, &fmt),
            PortCmd::Unpublish { sandbox, specs, fmt } => sandbox::port_unpublish(&ctx, &sandbox, &specs, &fmt),
        },
        Cmd::Prune { dry_run, filter, force, fmt } => sandbox::prune_cmd(&ctx, dry_run, &filter, force, &fmt),
        Cmd::Reset { force, preserve_secrets } => commands::reset(&ctx, force, preserve_secrets),
        Cmd::Rm { sandboxes, all, force, fmt } => sandbox::rm_cmd(&ctx, &sandboxes, all, force, &fmt),
        Cmd::Run(a) => sandbox::run_cmd(&ctx, &a),
        Cmd::Secret { cmd } => commands::secret(&ctx, cmd),
        Cmd::Settings { cmd } => commands::settings_cmd(cmd),
        Cmd::Setup { cmd, no_bind_mounts, skip_image, package_gateway } => match cmd {
            Some(SetupCmd::Ssh { cmd, alias, auto_create }) => {
                if auto_create {
                    bail!("--auto-create (desktop app profiles) is not supported by osbx");
                }
                commands::setup_ssh(&ctx, &alias, matches!(cmd, Some(SshCmd::Remove)))
            }
            None => setup(&ctx, no_bind_mounts, skip_image, package_gateway),
        },
        Cmd::Skills { cmd } => commands::skills_cmd(&ctx, cmd),
        Cmd::Stop { sandboxes, fmt } => sandbox::stop_cmd(&ctx, &sandboxes, &fmt),
        Cmd::Template { cmd } => commands::template(&ctx, cmd),
        Cmd::Tui => tui(&ctx),
        Cmd::Version { fmt } => commands::version(&ctx, &fmt),

        // ------------------------------------------------------ osbx extras
        Cmd::Start { sandboxes } => {
            let mut worst = 0;
            for n in &sandboxes {
                let r = sandbox::resolve(&ctx, n).and_then(|mut r| {
                    sandbox::ensure_running(&ctx, &mut r)?;
                    r.detached = true;
                    if state::load(&r.name).is_some() && !ctx.os.dry_run {
                        state::save(&r)?;
                    }
                    Ok(r)
                });
                match r {
                    Ok(r) => println!("{}", r.name),
                    Err(e) => {
                        eprintln!("osbx: {n}: {e:#}");
                        worst = 1;
                    }
                }
            }
            Ok(worst)
        }
        Cmd::Shell { sandbox } => {
            let a = ExecArgs {
                env: vec![],
                env_file: vec![],
                interactive: true,
                no_progress: false,
                tty: true,
                user: None,
                workdir: None,
                detach_keys: None,
                sandbox,
                command: s(&["bash", "-l"]),
            };
            sandbox::exec_cmd(&ctx, &a)
        }
        Cmd::Logs { sandbox, follow } => {
            let rec = sandbox::resolve(&ctx, &sandbox)?;
            let mut a = s(&["logs", &rec.id]);
            if follow {
                a.push("--tail".into());
            }
            ctx.os.run(&a)
        }
        Cmd::Sync { dir } => {
            let name = match &dir {
                SyncDir::Pull { sandbox, .. } | SyncDir::Push { sandbox, .. } => sandbox.clone(),
            };
            let rec = state::find(&name).with_context(|| format!("no osbx record for {name:?}"))?;
            match rec.mode {
                WorkspaceMode::Copy => {}
                WorkspaceMode::Mount => bail!("{name} bind-mounts its workspace; files are already live"),
                WorkspaceMode::None => bail!("{name} has no workspace"),
            }
            match dir {
                SyncDir::Pull { destination, with_git, no_git_ignore, exclude, .. } => {
                    sync::pull(&ctx.os, &rec, destination.as_deref(), with_git, no_git_ignore, &exclude)?;
                }
                SyncDir::Push { no_git_ignore, no_git, .. } => sync::push(&ctx.os, &rec, no_git_ignore, !no_git)?,
            }
            Ok(0)
        }
        Cmd::Gpu { cmd } => match cmd.unwrap_or(GpuCmd::Ls) {
            GpuCmd::Ls => gpu_ls(),
            GpuCmd::Test { gpus, template } => {
                let gpus: gpu::GpuSpec = gpus.unwrap_or_else(|| settings::get_str("sandbox.gpus")).parse()?;
                let req = gpus.resolve(gpu::local_gpu_count());
                if req.flag.is_none() {
                    bail!("--gpus none requests no GPU");
                }
                let id = format!("gpu-test-{:04x}", std::process::id() & 0xffff);
                let rec = state::Record {
                    name: id.clone(),
                    id: id.clone(),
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
                    detached: false,
                    clone: None,
                    skills: String::new(),
                    static_mcp: vec![],
                    created_at: 0,
                    stopped_at: None,
                    workspace: None,
                    ..Default::default()
                };
                let spec = plan::CreateSpec {
                    id: id.clone(),
                    agent: "shell".into(),
                    image: template.unwrap_or_else(|| settings::get_str("sandbox.image")),
                    driver: settings::get_str("sandbox.driver"),
                    mode: WorkspaceMode::None,
                    workspaces: vec![],
                    extra_mounts: vec![],
                    gpu: req,
                    cpus: None,
                    memory: None,
                    policy: Some(sandbox::policy_file(&rec)?.0),
                    providers: vec![],
                    env: vec![],
                    labels: vec![],
                };
                let mut a = plan::create_args(&spec);
                a.retain(|x| x != "--detach");
                a.extend(s(&["--no-keep", "--", "nvidia-smi"]));
                ctx.os.run(&a)
            }
        },
        Cmd::Image { cmd: ImageCmd::Build { opts } } => {
            build_image(&opts, ctx.os.dry_run)?;
            Ok(0)
        }
        Cmd::Gateway { cmd } => match cmd {
            GatewayCmd::Up { image, port, no_bind_mounts, bind_mounts: _, share } => {
                let share = if share.is_empty() {
                    std::env::var_os("HOME").map(PathBuf::from).into_iter().collect()
                } else {
                    share
                        .iter()
                        .map(|p| std::fs::canonicalize(p).with_context(|| format!("--share {}", p.display())))
                        .collect::<Result<Vec<_>>>()?
                };
                let up = gateway::Up {
                    image,
                    port: port.unwrap_or(settings::get_int("daemon.port").clamp(1, 65535) as u16),
                    bind_mounts: !no_bind_mounts && settings::get_bool("daemon.bindMounts"),
                    share,
                    log_level: settings::get_str("daemon.logLevel"),
                };
                gateway::up(&ctx.os, &up, ctx.os.dry_run)?;
                Ok(0)
            }
            GatewayCmd::Down => {
                gateway::down(&ctx.os, ctx.os.dry_run)?;
                Ok(0)
            }
            GatewayCmd::Status => {
                let _ = std::process::Command::new("docker")
                    .args(["ps", "-a", "--filter", &format!("name=^{}$", gateway::CONTAINER)])
                    .status();
                ctx.os.run(&s(&["status"]))
            }
        },
        Cmd::GatewayConfig { bind_mounts, dir, print, restart } => {
            if print {
                print!("{}", assets::gateway_dropin(bind_mounts));
                return Ok(0);
            }
            setup::write_gateway_dropin(&dir.unwrap_or_else(state::gateway_dropin_dir), bind_mounts, ctx.os.dry_run)?;
            if restart {
                setup::restart_gateway(ctx.os.dry_run)?;
            } else {
                eprintln!("osbx: restart the gateway to apply it: systemctl --user restart openshell-gateway");
            }
            Ok(0)
        }
        Cmd::Provider { cmd: ProviderCmd::Setup { agent } } => {
            let a = agents::find(&agent).with_context(|| format!("unknown agent {agent:?} (known: {})", agents::names()))?;
            if a.services.is_empty() {
                bail!("{} has no API-key service; sign in inside the sandbox", a.name);
            }
            for svc in a.services {
                commands::import_secrets(&ctx, Some(svc), true, false, true)?;
            }
            Ok(0)
        }
        Cmd::Assets { name } => match name {
            None => {
                for n in assets::names() {
                    println!("{n}");
                }
                Ok(0)
            }
            Some(n) => {
                let body = assets::get(&n)
                    .with_context(|| format!("unknown asset {n:?}; one of: {}", assets::names().join(", ")))?;
                print!("{body}");
                Ok(0)
            }
        },
        Cmd::Shim { cmd } => match cmd {
            ShimCmd::Install { dir, agents, create_args, host_port, t3, t3_port, t3_instance, t3_allow_tool } => shim::install(shim::InstallOpts {
                dir,
                agents,
                openshell: ctx.os.bin.clone(),
                gateway: cli_gateway.clone(),
                create_args,
                host_ports: host_port,
                t3,
                t3_port,
                t3_instances: t3_instance,
                t3_allow_tools: t3_allow_tool,
            }),
            ShimCmd::Ls { dir } => shim::ls(dir),
            ShimCmd::Rm { dir } => shim::rm(dir),
        },
        Cmd::ShimFilter => shim::filter_main(),
        Cmd::Relay { listen, target } => kitrun::relay(&listen, &target),
        Cmd::Bridge { sandbox } => bridge::run(&sandbox),
        Cmd::GitTransport { sandbox, service, path } => sandbox::git_transport(&ctx, &sandbox, &service, &path),
    }
}

fn tui(ctx: &Ctx) -> Result<i32> {
    ctx.os.run(&s(&["term"]))
}

/// `osbx setup`: gateway, image, and secrets from the environment.
fn setup(ctx: &Ctx, no_bind_mounts: bool, skip_image: bool, package_gateway: bool) -> Result<i32> {
    if package_gateway {
        setup::write_gateway_dropin(&state::gateway_dropin_dir(), !no_bind_mounts, ctx.os.dry_run)?;
        setup::restart_gateway(ctx.os.dry_run)?;
    } else if !ctx.os.probe_ok(&s(&["status"])) || no_bind_mounts {
        if no_bind_mounts && !ctx.os.dry_run {
            settings::set("daemon.bindMounts", "false")?;
        }
        commands::daemon_up(ctx)?;
    } else if !gateway::recover_socket(&ctx.os)? {
        eprintln!("osbx: gateway already running");
    }
    let image = settings::get_str("sandbox.image");
    let driver = settings::get_str("sandbox.driver");
    if !skip_image && !setup::image_exists(setup::engine_for(&driver), &image) {
        build_image(
            &ImageOpts { tag: None, driver: None, uid: None, gid: None, cuda_image: None, no_cache: false, pull: false, mise_config: vec![] },
            ctx.os.dry_run,
        )?;
    }
    if !netpolicy::Store::is_initialized() && !ctx.os.dry_run {
        let mut st = netpolicy::Store::load()?;
        st.init(netpolicy::Preset::Balanced);
        st.save()?;
        netpolicy::Store::mark_initialized()?;
        eprintln!("osbx: global network policy: balanced (change with `osbx policy reset` + `osbx policy init`)");
    }
    commands::import_secrets(ctx, None, false, false, false)?;
    eprintln!("\nNext: osbx diagnose\n      osbx run claude");
    Ok(0)
}

fn build_image(o: &ImageOpts, dry_run: bool) -> Result<()> {
    let tag = o.tag.clone().unwrap_or_else(|| settings::get_str("sandbox.image"));
    let driver = o.driver.clone().unwrap_or_else(|| settings::get_str("sandbox.driver"));
    setup::image_build(
        &setup::ImageBuild {
            tag: &tag,
            engine: setup::engine_for(&driver),
            uid: o.uid.or_else(|| setup::id_of("-u")),
            gid: o.gid.or_else(|| setup::id_of("-g")),
            cuda_image: o.cuda_image.as_deref(),
            no_cache: o.no_cache,
            pull: o.pull,
            mise_configs: setup::image_mise_configs(&o.mise_config)?,
        },
        dry_run,
    )
}

fn gpu_ls() -> Result<i32> {
    match gpu::host_gpus() {
        Some(g) if !g.is_empty() => {
            println!("Host GPUs (nvidia-smi):");
            for x in g {
                println!("  {}  {}  {}", x.index, x.name, x.uuid);
            }
        }
        _ => println!(
            "Host GPUs: none found (nvidia-smi unavailable; {} /dev/nvidiaN nodes)",
            gpu::device_node_count()
        ),
    }
    let specs = gpu::cdi_specs();
    if specs.is_empty() {
        println!("CDI: no nvidia.com/gpu spec (sudo nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml)");
    }
    for sp in specs {
        println!("CDI {}:", sp.path.display());
        for d in sp.devices {
            println!("  {d}");
        }
    }
    println!("\nPin devices with: osbx run claude --gpus device=0,1");
    Ok(0)
}
