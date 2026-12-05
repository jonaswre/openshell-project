//! Files compiled into the binary so `osbx` needs nothing next to it.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub const DOCKERFILE: &str = include_str!("../assets/Dockerfile");
/// Base sandbox policy: filesystem, Landlock and process settings. Network
/// rules are rendered from the osbx policy store.
pub const POLICY: &str = include_str!("../assets/policy.yaml");
pub const GATEWAY_BASE: &str = include_str!("../assets/gateway.toml");
pub const GATEWAY_BIND_MOUNTS: &str = include_str!("../assets/gateway-bind-mounts.toml");

pub fn gateway_dropin(bind_mounts: bool) -> String {
    if bind_mounts { format!("{GATEWAY_BASE}{GATEWAY_BIND_MOUNTS}") } else { GATEWAY_BASE.to_string() }
}

/// Write `contents` to `dir/name` if it differs, returning the path.
pub fn materialize(dir: &Path, name: &str, contents: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(name);
    if std::fs::read_to_string(&path).ok().as_deref() != Some(contents) {
        std::fs::write(&path, contents).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(path)
}

pub fn get(name: &str) -> Option<&'static str> {
    match name {
        "dockerfile" => Some(DOCKERFILE),
        "policy" => Some(POLICY),
        "gateway" => Some(GATEWAY_BASE),
        "gateway-bind-mounts" => Some(GATEWAY_BIND_MOUNTS),
        _ => None,
    }
}

pub fn names() -> Vec<String> {
    ["dockerfile", "policy", "gateway", "gateway-bind-mounts"].iter().map(|s| s.to_string()).collect()
}
