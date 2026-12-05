//! GPU request parsing (Docker `--gpus` syntax) and host GPU discovery.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

/// What the user asked for with `--gpus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuSpec {
    /// `none`: no GPU.
    None,
    /// `all`: every GPU the local host exposes through CDI.
    All,
    /// `default`: one GPU chosen by the OpenShell driver (`--gpu`).
    Default,
    /// `N`: N GPUs chosen round-robin by the driver (`--gpu N`).
    Count(u32),
    /// `device=0,1` or `device=nvidia.com/gpu=0`: exact CDI devices.
    Devices(Vec<String>),
}

impl std::str::FromStr for GpuSpec {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim().trim_matches('"');
        match s {
            "none" | "0" => return Ok(GpuSpec::None),
            "all" => return Ok(GpuSpec::All),
            "default" => return Ok(GpuSpec::Default),
            _ => {}
        }
        if let Some(list) = s.strip_prefix("device=") {
            let ids: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(cdi_name)
                .collect();
            if ids.is_empty() {
                bail!("--gpus device= needs at least one device id");
            }
            let mut seen = std::collections::HashSet::new();
            for id in &ids {
                if !seen.insert(id) {
                    bail!("--gpus lists device {id} twice");
                }
            }
            return Ok(GpuSpec::Devices(ids));
        }
        match s.parse::<u32>() {
            Ok(n) => Ok(GpuSpec::Count(n)),
            Err(_) => bail!(
                "invalid --gpus value {s:?}: use all, none, default, a count, or device=ID[,ID...]"
            ),
        }
    }
}

/// `0` -> `nvidia.com/gpu=0`; fully qualified CDI names pass through.
pub fn cdi_name(id: &str) -> String {
    if id.contains('=') {
        id.to_string()
    } else {
        format!("nvidia.com/gpu={id}")
    }
}

/// The OpenShell request a spec resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuRequest {
    /// `None` = no `--gpu`; `Some(None)` = bare `--gpu`; `Some(Some(n))` = `--gpu n`.
    pub flag: Option<Option<u32>>,
    /// CDI device names for `driver_config.<driver>.cdi_devices`.
    pub cdi_devices: Vec<String>,
}

impl GpuSpec {
    /// Resolve against the number of GPUs found on the local host (`None`
    /// when unknown, for example with a remote gateway).
    pub fn resolve(&self, local_gpus: Option<usize>) -> GpuRequest {
        let flag = match self {
            GpuSpec::None => None,
            GpuSpec::Default => Some(None),
            GpuSpec::Count(n) => Some(Some(*n)),
            GpuSpec::All => match local_gpus {
                Some(n) if n > 1 => Some(Some(n as u32)),
                _ => Some(None),
            },
            GpuSpec::Devices(ids) => Some(Some(ids.len() as u32)),
        };
        let cdi_devices = match self {
            GpuSpec::Devices(ids) => ids.clone(),
            _ => vec![],
        };
        GpuRequest { flag, cdi_devices }
    }
}

/// A GPU reported by `nvidia-smi -L`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostGpu {
    pub index: u32,
    pub name: String,
    pub uuid: String,
}

/// Parse `nvidia-smi -L` output:
/// `GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-1234...)`
pub fn parse_nvidia_smi_l(out: &str) -> Vec<HostGpu> {
    out.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("GPU ")?;
            let (idx, rest) = rest.split_once(':')?;
            let index = idx.trim().parse().ok()?;
            let (name, uuid) = match rest.rsplit_once("(UUID:") {
                Some((n, u)) => (n.trim(), u.trim().trim_end_matches(')').trim()),
                None => (rest.trim(), ""),
            };
            Some(HostGpu { index, name: name.to_string(), uuid: uuid.to_string() })
        })
        .collect()
}

pub fn host_gpus() -> Option<Vec<HostGpu>> {
    let out = Command::new("nvidia-smi").arg("-L").output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_nvidia_smi_l(&String::from_utf8_lossy(&out.stdout)))
}

/// Count `/dev/nvidia<N>` device nodes (works without nvidia-smi on PATH).
pub fn device_node_count() -> usize {
    std::fs::read_dir("/dev")
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| {
                    let n = e.file_name();
                    let n = n.to_string_lossy();
                    n.strip_prefix("nvidia")
                        .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
                })
                .count()
        })
        .unwrap_or(0)
}

pub fn local_gpu_count() -> Option<usize> {
    if let Some(g) = host_gpus() {
        return Some(g.len());
    }
    match device_node_count() {
        0 => None,
        n => Some(n),
    }
}

/// A CDI spec file that declares `nvidia.com/gpu` devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdiSpec {
    pub path: PathBuf,
    pub devices: Vec<String>,
}

pub const CDI_DIRS: &[&str] = &["/etc/cdi", "/var/run/cdi", "/run/cdi"];

/// Extract fully-qualified `nvidia.com/gpu=<name>` device names from a CDI
/// spec in JSON or YAML (the two formats nvidia-ctk writes).
pub fn parse_cdi_spec(text: &str) -> Option<Vec<String>> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        if v.get("kind")?.as_str()? != "nvidia.com/gpu" {
            return None;
        }
        let devs = v.get("devices")?.as_array()?;
        return Some(
            devs.iter()
                .filter_map(|d| d.get("name")?.as_str())
                .map(|n| format!("nvidia.com/gpu={n}"))
                .collect(),
        );
    }
    // Minimal YAML scan: top-level `kind:` and `- name:` entries directly
    // under top-level `devices:`.
    let unquote = |s: &str| s.trim().trim_matches('"').trim_matches('\'').to_string();
    let mut kind = None;
    let mut in_devices = false;
    let mut devices = vec![];
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let top_level = !line.starts_with(' ') && !line.starts_with('-');
        if top_level {
            in_devices = line.starts_with("devices:");
            if let Some(k) = line.strip_prefix("kind:") {
                kind = Some(unquote(k));
            }
            continue;
        }
        if in_devices {
            let t = line.trim_start();
            let indent = line.len() - t.len();
            if indent <= 2 {
                if let Some(n) = t.strip_prefix("- name:") {
                    devices.push(format!("nvidia.com/gpu={}", unquote(n)));
                }
            }
        }
    }
    (kind.as_deref() == Some("nvidia.com/gpu")).then_some(devices)
}

pub fn cdi_specs_in(dirs: &[&Path]) -> Vec<CdiSpec> {
    let mut specs = vec![];
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "json" | "yaml" | "yml") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            if let Some(devices) = parse_cdi_spec(&text) {
                specs.push(CdiSpec { path, devices });
            }
        }
    }
    specs
}

pub fn cdi_specs() -> Vec<CdiSpec> {
    let dirs: Vec<&Path> = CDI_DIRS.iter().map(Path::new).collect();
    cdi_specs_in(&dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_specs() {
        assert_eq!("all".parse::<GpuSpec>().unwrap(), GpuSpec::All);
        assert_eq!("none".parse::<GpuSpec>().unwrap(), GpuSpec::None);
        assert_eq!("2".parse::<GpuSpec>().unwrap(), GpuSpec::Count(2));
        assert_eq!(
            "\"device=0,nvidia.com/gpu=GPU-abc\"".parse::<GpuSpec>().unwrap(),
            GpuSpec::Devices(vec!["nvidia.com/gpu=0".into(), "nvidia.com/gpu=GPU-abc".into()])
        );
        assert!("device=0,0".parse::<GpuSpec>().is_err());
        assert!("device=".parse::<GpuSpec>().is_err());
        assert!("lots".parse::<GpuSpec>().is_err());
    }

    #[test]
    fn resolve() {
        assert_eq!(GpuSpec::None.resolve(Some(4)).flag, None);
        assert_eq!(GpuSpec::All.resolve(Some(4)).flag, Some(Some(4)));
        assert_eq!(GpuSpec::All.resolve(Some(1)).flag, Some(None));
        assert_eq!(GpuSpec::All.resolve(None).flag, Some(None));
        let r = GpuSpec::Devices(vec!["nvidia.com/gpu=1".into()]).resolve(None);
        assert_eq!(r.flag, Some(Some(1)));
        assert_eq!(r.cdi_devices, ["nvidia.com/gpu=1"]);
    }

    #[test]
    fn nvidia_smi() {
        let g = parse_nvidia_smi_l(
            "GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-aaaa)\nGPU 1: NVIDIA L4 (UUID: GPU-bbbb)\n",
        );
        assert_eq!(g.len(), 2);
        assert_eq!(g[1], HostGpu { index: 1, name: "NVIDIA L4".into(), uuid: "GPU-bbbb".into() });
    }

    #[test]
    fn cdi_yaml() {
        let y = "---\ncdiVersion: 0.5.0\nkind: nvidia.com/gpu\ndevices:\n- name: \"0\"\n  containerEdits:\n    deviceNodes:\n    - path: /dev/nvidia0\n- name: all\n  containerEdits: {}\ncontainerEdits:\n  env:\n  - name: X\n";
        assert_eq!(parse_cdi_spec(y).unwrap(), ["nvidia.com/gpu=0", "nvidia.com/gpu=all"]);
        assert!(parse_cdi_spec("kind: vendor.com/x\ndevices:\n- name: a\n").is_none());
    }

    #[test]
    fn cdi_json() {
        let j = r#"{"cdiVersion":"0.5.0","kind":"nvidia.com/gpu","devices":[{"name":"0"},{"name":"GPU-x"}]}"#;
        assert_eq!(parse_cdi_spec(j).unwrap(), ["nvidia.com/gpu=0", "nvidia.com/gpu=GPU-x"]);
    }
}
