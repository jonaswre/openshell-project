//! Pure translation from osbx intent to `openshell` argv.

use crate::gpu::GpuRequest;
use crate::state::Workspace;
use serde_json::{Map, Value, json};
use std::path::PathBuf;

pub const LABEL_MANAGED: &str = "osbx.managed=true";
pub const SANDBOX_ROOT: &str = "/sandbox";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceMode {
    /// Live bind mounts at the host paths (sbx behavior; needs gateway bind mounts).
    Mount,
    /// Upload copies at create time; `osbx sync` moves changes.
    Copy,
    /// No workspace: the agent works in /sandbox.
    #[default]
    None,
}

#[derive(Debug, Clone)]
pub struct CreateSpec {
    /// OpenShell sandbox name.
    pub id: String,
    pub agent: String,
    pub image: String,
    pub driver: String,
    pub mode: WorkspaceMode,
    pub workspaces: Vec<Workspace>,
    /// Extra bind mounts (skills store, ...): (source, target, read_only).
    pub extra_mounts: Vec<(PathBuf, String, bool)>,
    pub gpu: GpuRequest,
    pub cpus: Option<String>,
    pub memory: Option<String>,
    pub policy: Option<PathBuf>,
    pub providers: Vec<String>,
    pub env: Vec<(String, String)>,
    pub labels: Vec<String>,
}

/// Copy-mode target for a host workspace: `/sandbox/<basename>`.
pub fn copy_target(host: &std::path::Path) -> String {
    match host.file_name().map(|n| n.to_string_lossy()) {
        Some(base) if !base.is_empty() => format!("{SANDBOX_ROOT}/{base}"),
        _ => format!("{SANDBOX_ROOT}/workspace"),
    }
}

/// `{"<driver>": {"cdi_devices": [...], "mounts": [...]}}`, or `None` when
/// nothing driver-specific is needed (so stock gateways keep working).
pub fn driver_config(spec: &CreateSpec) -> Option<Value> {
    let mut block = Map::new();
    if !spec.gpu.cdi_devices.is_empty() {
        block.insert("cdi_devices".into(), json!(spec.gpu.cdi_devices));
    }
    let mut mounts: Vec<Value> = vec![];
    if spec.mode == WorkspaceMode::Mount {
        for w in &spec.workspaces {
            mounts.push(json!({
                "type": "bind",
                "source": w.host.to_string_lossy(),
                "target": w.target,
                "read_only": w.read_only,
            }));
        }
    }
    for (src, target, ro) in &spec.extra_mounts {
        mounts.push(json!({ "type": "bind", "source": src.to_string_lossy(), "target": target, "read_only": ro }));
    }
    if !mounts.is_empty() {
        block.insert("mounts".into(), Value::Array(mounts));
    }
    if block.is_empty() {
        return None;
    }
    let mut root = Map::new();
    root.insert(spec.driver.clone(), Value::Object(block));
    Some(Value::Object(root))
}

pub fn create_args(spec: &CreateSpec) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "sandbox".into(),
        "create".into(),
        "--name".into(),
        spec.id.clone(),
        "--from".into(),
        spec.image.clone(),
        "--detach".into(),
        "--label".into(),
        LABEL_MANAGED.into(),
        "--label".into(),
        format!("osbx.agent={}", spec.agent),
    ];
    for l in &spec.labels {
        a.extend(["--label".into(), l.clone()]);
    }
    match spec.gpu.flag {
        None => {}
        Some(None) => a.push("--gpu".into()),
        Some(Some(n)) => a.extend(["--gpu".into(), n.to_string()]),
    }
    if let Some(c) = &spec.cpus {
        a.extend(["--cpu".into(), c.clone()]);
    }
    if let Some(m) = &spec.memory {
        a.extend(["--memory".into(), m.clone()]);
    }
    if let Some(p) = &spec.policy {
        a.extend(["--policy".into(), p.to_string_lossy().into_owned()]);
    }
    for p in &spec.providers {
        a.extend(["--provider".into(), p.clone()]);
    }
    for (k, v) in &spec.env {
        a.extend(["--env".into(), format!("{k}={v}")]);
    }
    if let Some(dc) = driver_config(spec) {
        a.extend(["--driver-config-json".into(), dc.to_string()]);
    }
    a
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tty {
    Auto,
    Force,
    Off,
}

pub fn exec_args(id: &str, workdir: &str, tty: Tty, env: &[(String, String)], cmd: &[String]) -> Vec<String> {
    let mut a: Vec<String> =
        vec!["sandbox".into(), "exec".into(), "--name".into(), id.into(), "--workdir".into(), workdir.into()];
    match tty {
        Tty::Auto => {}
        Tty::Force => a.push("--tty".into()),
        Tty::Off => a.push("--no-tty".into()),
    }
    for (k, v) in env {
        a.extend(["--env".into(), format!("{k}={v}")]);
    }
    a.push("--".into());
    a.extend(cmd.iter().cloned());
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::GpuSpec;

    fn spec() -> CreateSpec {
        CreateSpec {
            id: "claude-proj".into(),
            agent: "claude".into(),
            image: "osbx/gpu-agent:latest".into(),
            driver: "docker".into(),
            mode: WorkspaceMode::Mount,
            workspaces: vec![
                Workspace { host: "/home/me/proj".into(), target: "/home/me/proj".into(), read_only: false },
                Workspace { host: "/home/me/docs".into(), target: "/docs".into(), read_only: true },
            ],
            extra_mounts: vec![],
            gpu: GpuSpec::Default.resolve(None),
            cpus: Some("4".into()),
            memory: Some("8Gi".into()),
            policy: None,
            providers: vec!["osbx-anthropic".into()],
            env: vec![("A".into(), "1".into())],
            labels: vec![],
        }
    }

    #[test]
    fn mounts_at_host_path() {
        let a = create_args(&spec());
        let s = a.join(" ");
        assert!(s.starts_with("sandbox create --name claude-proj --from osbx/gpu-agent:latest --detach"), "{s}");
        assert!(s.contains("--gpu --cpu 4 --memory 8Gi --provider osbx-anthropic --env A=1"), "{s}");
        let j = a.iter().position(|x| x == "--driver-config-json").unwrap();
        let v: Value = serde_json::from_str(&a[j + 1]).unwrap();
        assert_eq!(v["docker"]["mounts"][0]["target"], "/home/me/proj");
        assert_eq!(v["docker"]["mounts"][1]["read_only"], true);
    }

    #[test]
    fn copy_mode_has_no_mounts() {
        let mut sp = spec();
        sp.mode = WorkspaceMode::Copy;
        sp.gpu = GpuSpec::Devices(vec!["nvidia.com/gpu=0".into()]).resolve(None);
        let a = create_args(&sp);
        let j = a.iter().position(|x| x == "--driver-config-json").unwrap();
        let v: Value = serde_json::from_str(&a[j + 1]).unwrap();
        assert!(v["docker"].get("mounts").is_none());
        assert_eq!(v["docker"]["cdi_devices"], json!(["nvidia.com/gpu=0"]));
        assert_eq!(copy_target(std::path::Path::new("/x/proj")), "/sandbox/proj");
    }

    #[test]
    fn exec() {
        let a = exec_args("s", "/w", Tty::Force, &[("A".into(), "1".into())], &["nvidia-smi".into()]);
        assert_eq!(a.join(" "), "sandbox exec --name s --workdir /w --tty --env A=1 -- nvidia-smi");
    }
}
