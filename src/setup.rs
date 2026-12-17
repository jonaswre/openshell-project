//! Host setup: gateway drop-in, image build, diagnostics.

use crate::openshell::{Openshell, render, s};
use crate::{assets, gpu, secrets, state};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn id_of(flag: &str) -> Option<u32> {
    let o = Command::new("id").arg(flag).output().ok()?;
    String::from_utf8_lossy(&o.stdout).trim().parse().ok()
}

pub fn engine_for(driver: &str) -> &'static str {
    if driver == "podman" { "podman" } else { "docker" }
}

pub struct ImageBuild<'a> {
    pub tag: &'a str,
    pub engine: &'a str,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub cuda_image: Option<&'a str>,
    pub no_cache: bool,
    pub pull: bool,
    /// mise config files layered into /etc/mise/conf.d (see `image_mise_configs`).
    pub mise_configs: Vec<PathBuf>,
}

/// Where `osbx image build` picks up mise config files without `--mise-config`.
pub fn image_mise_dir() -> PathBuf {
    state::config_dir().join("image/mise")
}

/// The image's extra mise configs: `*.toml` in `image_mise_dir()` (sorted),
/// then the `--mise-config` files in the order given.
pub fn image_mise_configs(extra: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = match std::fs::read_dir(image_mise_dir()) {
        Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "toml")).collect(),
        Err(_) => vec![],
    };
    v.sort();
    for p in extra {
        if !p.is_file() {
            bail!("--mise-config {}: no such file", p.display());
        }
        v.push(p.clone());
    }
    Ok(v)
}

const MISE_MARKER: &str = "# osbx:mise-conf.d\n";
const HEREDOC_END: &str = "OSBX_MISE_CONFIG_EOF";

/// The embedded Dockerfile with each mise config copied to
/// /etc/mise/conf.d/NN-<name>.toml before the image is provisioned. The
/// heredocs are quoted, so Docker copies the files verbatim. A file that is
/// not valid TOML is an error here: mise would only warn and skip it.
pub fn render_dockerfile(configs: &[(String, String)]) -> Result<String> {
    let mut copies = String::new();
    for (i, (name, body)) in configs.iter().enumerate() {
        toml::from_str::<toml::Table>(body).map_err(|e| anyhow::anyhow!("mise config {name} is not valid TOML: {e}"))?;
        if body.lines().any(|l| l.trim() == HEREDOC_END) {
            bail!("mise config {name} contains the line {HEREDOC_END}");
        }
        let stem: String = Path::new(name)
            .file_stem()
            .map(|s| s.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect())
            .unwrap_or_else(|| "config".into());
        let nl = if body.ends_with('\n') { "" } else { "\n" };
        copies.push_str(&format!(
            "# {name}\nCOPY <<'{HEREDOC_END}' /etc/mise/conf.d/{:02}-{stem}.toml\n{body}{nl}{HEREDOC_END}\n\n",
            50 + i
        ));
    }
    let df = assets::DOCKERFILE;
    if !df.contains(MISE_MARKER) {
        bail!("the embedded Dockerfile has no {:?} marker", MISE_MARKER.trim());
    }
    Ok(df.replacen(MISE_MARKER, &copies, 1))
}

pub fn image_build_args(b: &ImageBuild) -> Vec<String> {
    // Root cannot be the workload identity; fall back to 1000.
    let uid = b.uid.filter(|u| *u != 0).unwrap_or(1000);
    let gid = b.gid.filter(|g| *g != 0).unwrap_or(1000);
    let mut a = s(&["build", "-t", b.tag]);
    a.extend(["--build-arg".into(), format!("UID={uid}")]);
    a.extend(["--build-arg".into(), format!("GID={gid}")]);
    if let Some(c) = b.cuda_image {
        a.extend(["--build-arg".into(), format!("CUDA_IMAGE={c}")]);
    }
    if b.no_cache {
        a.push("--no-cache".into());
    }
    if b.pull {
        a.push("--pull".into());
    }
    a.push("-".into());
    a
}

/// Build the embedded Dockerfile, fed on stdin (no build context needed).
pub fn image_build(b: &ImageBuild, dry_run: bool) -> Result<()> {
    let args = image_build_args(b);
    let mut configs = vec![];
    for p in &b.mise_configs {
        let body = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        configs.push((p.display().to_string(), body));
    }
    let dockerfile = render_dockerfile(&configs)?;
    eprintln!("+ {} < <embedded Dockerfile>", render(b.engine, &args));
    for p in &b.mise_configs {
        eprintln!("  with mise config {}", p.display());
    }
    if dry_run {
        return Ok(());
    }
    let mut child = Command::new(b.engine)
        .args(&args)
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", b.engine))?;
    child.stdin.take().unwrap().write_all(dockerfile.as_bytes())?;
    let status = child.wait()?;
    if !status.success() {
        bail!("{} build failed ({status})", b.engine);
    }
    Ok(())
}

pub fn image_exists(engine: &str, image: &str) -> bool {
    Command::new(engine)
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn write_gateway_dropin(dir: &Path, bind_mounts: bool, dry_run: bool) -> Result<PathBuf> {
    let path = dir.join(state::DROPIN_NAME);
    let body = assets::gateway_dropin(bind_mounts);
    if dry_run {
        eprintln!("would write {}:\n{body}", path.display());
        return Ok(path);
    }
    assets::materialize(dir, state::DROPIN_NAME, &body)?;
    eprintln!("osbx: wrote {}", path.display());
    Ok(path)
}

pub fn restart_gateway(dry_run: bool) -> Result<()> {
    let args = ["--user", "restart", "openshell-gateway"];
    eprintln!("+ systemctl {}", args.join(" "));
    if dry_run {
        return Ok(());
    }
    let st = Command::new("systemctl").args(args).status().context("running systemctl")?;
    if !st.success() {
        bail!(
            "could not restart the gateway; restart it yourself (snap: \
             `systemctl --user restart snap.openshell.user-gateway`)"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- diagnose

#[derive(Debug, Clone, serde::Serialize)]
pub struct Check {
    pub group: String,
    pub status: String,
    pub message: String,
    pub fix: String,
}

pub fn doctor_checks(os: &Openshell, image: &str, driver: &str) -> Vec<Check> {
    let mut v: Vec<Check> = vec![];
    let mut add = |group: &str, status: &str, message: String, fix: &str| {
        v.push(Check { group: group.into(), status: status.into(), message, fix: fix.into() });
    };
    let engine = engine_for(driver);

    match os.capture(&s(&["--version"])) {
        Ok(o) if o.status.success() => add("OpenShell", "ok", String::from_utf8_lossy(&o.stdout).trim().into(), ""),
        _ => add(
            "OpenShell",
            "fail",
            format!("`{}` not found", os.bin),
            "curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | sh",
        ),
    }
    let crate::gateway::Status { reachable, socket, .. } = crate::gateway::status(os);
    if reachable {
        add("OpenShell", "ok", "gateway (daemon) reachable".into(), "");
    } else {
        add("OpenShell", "fail", "no reachable gateway".into(), "osbx daemon start");
    }
    if let Some((message, fix)) = socket.failure() {
        add("OpenShell", "fail", message.into(), fix);
    } else if socket == crate::gateway::DockerSocket::Current {
        add("OpenShell", "ok", "gateway Docker socket mount is current".into(), "");
    } else if reachable && socket == crate::gateway::DockerSocket::Unknown {
        add("OpenShell", "warn", "cannot verify the gateway Docker socket mount".into(), "osbx daemon logs");
    }
    let container_cfg = crate::gateway::config_path();
    let dropin = state::gateway_dropin_dir().join(state::DROPIN_NAME);
    let mounts = if state::bind_mounts_enabled() { "live workspace mounts" } else { "workspaces are copied" };
    if container_cfg.exists() {
        add("OpenShell", "ok", format!("osbx gateway config {} ({mounts})", container_cfg.display()), "");
    } else if dropin.exists() {
        add("OpenShell", "ok", format!("{} ({mounts})", dropin.display()), "");
    } else {
        add(
            "OpenShell",
            "warn",
            "no osbx gateway configuration: pinned GPUs, live mounts and workspace persistence are unavailable".into(),
            "osbx daemon start   (package installs: osbx setup --package-gateway)",
        );
    }

    let info = Command::new(engine).args(["info", "--format", "{{json .CDISpecDirs}}"]).output();
    match info {
        Ok(o) if o.status.success() => {
            let dirs = String::from_utf8_lossy(&o.stdout).trim().to_string();
            add("Container engine", "ok", format!("{engine} daemon reachable"), "");
            if engine == "docker" {
                if dirs.is_empty() || dirs == "null" || dirs == "[]" {
                    add(
                        "Container engine",
                        "fail",
                        "Docker CDI is disabled".into(),
                        "add {\"features\":{\"cdi\":true}} to /etc/docker/daemon.json, restart docker, then `osbx daemon restart`",
                    );
                } else {
                    add("Container engine", "ok", format!("Docker CDI enabled, spec dirs {dirs}"), "");
                }
            }
        }
        _ => add("Container engine", "fail", format!("{engine} daemon not reachable"), &format!("check `{engine} info`")),
    }
    if image_exists(engine, image) {
        add("Container engine", "ok", format!("image {image} present"), "");
    } else {
        add("Container engine", "warn", format!("image {image} not built"), "osbx image build");
    }

    match gpu::host_gpus() {
        Some(g) if !g.is_empty() => {
            for x in &g {
                add("GPU", "ok", format!("GPU {}: {} {}", x.index, x.name, x.uuid), "");
            }
        }
        _ => match gpu::device_node_count() {
            0 => add(
                "GPU",
                "fail",
                "no NVIDIA GPU or driver found on this host".into(),
                "install the NVIDIA driver (ignore if the gateway is remote, or use --gpus none)",
            ),
            n => add("GPU", "warn", format!("{n} /dev/nvidia* device(s), nvidia-smi not on PATH"), "add nvidia-smi to PATH"),
        },
    }
    let specs = gpu::cdi_specs();
    if specs.is_empty() {
        add(
            "GPU",
            "fail",
            "no nvidia.com/gpu CDI spec in /etc/cdi or /var/run/cdi".into(),
            "sudo nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml (NixOS: hardware.nvidia-container-toolkit.enable = true)",
        );
    } else {
        for sp in specs {
            add("GPU", "ok", format!("CDI {}: {}", sp.path.display(), sp.devices.join(", ")), "");
        }
    }

    if reachable {
        let stored = secrets::stored(os);
        if stored.is_empty() {
            add("Secrets", "warn", "no stored secrets; agents must sign in inside the sandbox".into(), "osbx secret set anthropic   (or: osbx secret import)");
        } else {
            for sec in stored {
                add("Secrets", "ok", format!("{} ({})", sec.service, sec.sandbox.unwrap_or("global".into())), "");
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_args() {
        let a = image_build_args(&ImageBuild {
            tag: "t:1",
            engine: "docker",
            uid: Some(0),
            gid: Some(100),
            cuda_image: Some("nvidia/cuda:12.6.3-runtime-ubuntu24.04"),
            no_cache: true,
            pull: false,
            mise_configs: vec![],
        });
        assert_eq!(
            a.join(" "),
            "build -t t:1 --build-arg UID=1000 --build-arg GID=100 \
             --build-arg CUDA_IMAGE=nvidia/cuda:12.6.3-runtime-ubuntu24.04 --no-cache -"
        );
    }

    #[test]
    fn mise_configs_are_copied_before_provisioning() {
        let plain = render_dockerfile(&[]).unwrap();
        assert!(!plain.contains("osbx:mise-conf.d") && !plain.contains("COPY <<'OSBX_MISE_CONFIG_EOF'"));
        let df = render_dockerfile(&[
            ("/h/ml.toml".into(), "[tools]\npython = \"3.12\"\n".into()),
            ("/h/my pkgs.toml".into(), "[bootstrap.packages]\n\"apt:tree\" = \"latest\"".into()),
        ])
        .unwrap();
        let a = df
            .find("COPY <<'OSBX_MISE_CONFIG_EOF' /etc/mise/conf.d/50-ml.toml\n[tools]\npython = \"3.12\"\nOSBX_MISE_CONFIG_EOF\n")
            .unwrap();
        let b = df
            .find("/etc/mise/conf.d/51-my-pkgs.toml\n[bootstrap.packages]\n\"apt:tree\" = \"latest\"\nOSBX_MISE_CONFIG_EOF\n")
            .unwrap();
        let provision = df.find("mise bootstrap --yes --skip tools").unwrap();
        assert!(df.find("COPY <<EOF /etc/mise/config.toml").unwrap() < a && a < b && b < provision);
        let bad = render_dockerfile(&[("bad.toml".into(), "[tools\n".into())]).unwrap_err();
        assert!(bad.to_string().contains("bad.toml is not valid TOML"));
        let clash = "a = '''\nOSBX_MISE_CONFIG_EOF\n'''\n";
        assert!(render_dockerfile(&[("x.toml".into(), clash.into())]).is_err());
    }
}
