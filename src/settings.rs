//! sbx `settings`: known keys evaluated from environment variables, user
//! overrides (`~/.config/osbx/settings.json`) and built-in defaults.

use crate::state;
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Bool,
    Int,
    Str,
    Json,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Bool => "bool",
            Kind::Int => "int",
            Kind::Str => "string",
            Kind::Json => "json",
        }
    }
}

pub struct Setting {
    pub key: &'static str,
    pub kind: Kind,
    pub default: fn() -> Value,
    pub env: Option<&'static str>,
    pub restart: bool,
    pub description: &'static str,
}

pub const SETTINGS: &[Setting] = &[
    Setting {
        key: "sandbox.image",
        kind: Kind::Str,
        default: || json!("osbx/gpu-agent:latest"),
        env: Some("OSBX_IMAGE"),
        restart: false,
        description: "Default sandbox image when -t/--template is not given",
    },
    Setting {
        key: "sandbox.gpus",
        kind: Kind::Str,
        default: || json!("all"),
        env: Some("OSBX_GPUS"),
        restart: false,
        description: "Default GPUs for new sandboxes: all, none, default, N, or device=0,1",
    },
    Setting {
        key: "sandbox.driver",
        kind: Kind::Str,
        default: || json!("docker"),
        env: Some("OSBX_DRIVER"),
        restart: false,
        description: "OpenShell compute driver of the gateway (docker or podman)",
    },
    Setting {
        key: "skills.defaultMode",
        kind: Kind::Str,
        default: || json!("readonly"),
        env: Some("OSBX_SKILLS_DEFAULT_MODE"),
        restart: false,
        description: "Default --skills mode for new sandboxes: off, readonly or readwrite",
    },
    Setting {
        key: "secret.custom.defaultHeaders",
        kind: Kind::Json,
        default: || json!(["Authorization", "X-Api-Key", "Api-Key", "X-Auth-Token", "Private-Token", "X-Goog-Api-Key", "DD-API-KEY"]),
        env: None,
        restart: false,
        description: "Headers a custom secret is placed in when --header is omitted",
    },
    Setting {
        key: "daemon.logLevel",
        kind: Kind::Str,
        default: || json!("info"),
        env: Some("OSBX_DAEMON_LOG_LEVEL"),
        restart: true,
        description: "Gateway log level (error, warn, info, debug, trace)",
    },
    Setting {
        key: "daemon.port",
        kind: Kind::Int,
        default: || json!(17680),
        env: Some("OSBX_DAEMON_PORT"),
        restart: true,
        description: "Port of the local gateway started by `osbx daemon start`",
    },
    Setting {
        key: "daemon.bindMounts",
        kind: Kind::Bool,
        default: || json!(true),
        env: None,
        restart: true,
        description: "Let the local gateway bind-mount workspaces live (sbx behavior); off copies them",
    },
    Setting {
        key: "kit.allowLocalKits",
        kind: Kind::Bool,
        default: || json!(true),
        env: None,
        restart: false,
        description: "Allow kits from local directories and ZIP files",
    },
    Setting {
        key: "kit.allowedSources",
        kind: Kind::Json,
        default: || json!(["docker.io/"]),
        env: None,
        restart: false,
        description: "Prefixes remote kit references (OCI, git) must match",
    },
    Setting {
        key: "kit.requireSignature",
        kind: Kind::Bool,
        default: || json!(false),
        env: None,
        restart: false,
        description: "Require a valid cosign signature on remote kits (needs cosign)",
    },
    Setting {
        key: "display.autoApprove",
        kind: Kind::Bool,
        default: || json!(false),
        env: None,
        restart: false,
        description: "Authorize kit display@1 requests without asking",
    },
    Setting {
        key: "ports.defaultHostIP",
        kind: Kind::Str,
        default: || json!(""),
        env: None,
        restart: false,
        description: "Host address for published ports without HOST_IP (empty: loopback)",
    },
];

fn path() -> std::path::PathBuf {
    state::config_dir().join("settings.json")
}

fn overrides() -> Map<String, Value> {
    std::fs::read_to_string(path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save(m: &Map<String, Value>) -> Result<()> {
    let p = path();
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, serde_json::to_string_pretty(m)?).with_context(|| format!("writing {}", p.display()))
}

/// `kit.shortcuts.<agent>`: an agent name that resolves to a kit reference.
pub const SHORTCUT_PREFIX: &str = "kit.shortcuts.";

pub fn find(key: &str) -> Result<&'static Setting> {
    if let Some(agent) = key.strip_prefix(SHORTCUT_PREFIX).filter(|a| !a.is_empty()) {
        let key: &'static str = Box::leak(key.to_string().into_boxed_str());
        let _ = agent;
        return Ok(Box::leak(Box::new(Setting {
            key,
            kind: Kind::Str,
            default: || json!(""),
            env: None,
            restart: false,
            description: "Kit reference an agent name resolves to for local sandboxes",
        })));
    }
    SETTINGS.iter().find(|s| s.key == key).with_context(|| {
        format!("unknown setting {key:?}; known: {}", SETTINGS.iter().map(|s| s.key).collect::<Vec<_>>().join(", "))
    })
}

fn parse(kind: Kind, raw: &str) -> Result<Value> {
    Ok(match kind {
        Kind::Bool => match raw {
            "true" | "1" => json!(true),
            "false" | "0" => json!(false),
            _ => bail!("expected true or false, got {raw:?}"),
        },
        Kind::Int => json!(raw.parse::<i64>().with_context(|| format!("expected an integer, got {raw:?}"))?),
        Kind::Str => json!(raw),
        Kind::Json => serde_json::from_str(raw).with_context(|| format!("expected JSON, got {raw:?}"))?,
    })
}

/// (value, source) for a setting.
pub fn eval(s: &Setting) -> (Value, &'static str) {
    if let Some(var) = s.env {
        if let Ok(v) = std::env::var(var) {
            if let Ok(v) = parse(s.kind, &v) {
                return (v, "env");
            }
        }
    }
    if let Some(v) = overrides().get(s.key) {
        return (v.clone(), "user");
    }
    ((s.default)(), "default")
}

/// Configured shortcut keys.
pub fn shortcut_keys() -> Vec<String> {
    overrides().keys().filter(|k| k.starts_with(SHORTCUT_PREFIX)).cloned().collect()
}

/// The kit an agent name is a shortcut for.
pub fn shortcut(agent: &str) -> Option<String> {
    Some(get_str(&format!("{SHORTCUT_PREFIX}{agent}"))).filter(|v| !v.is_empty())
}

pub fn get_str(key: &str) -> String {
    match find(key).map(eval) {
        Ok((Value::String(s), _)) => s,
        Ok((v, _)) => v.to_string(),
        Err(_) => String::new(),
    }
}

pub fn get_bool(key: &str) -> bool {
    find(key).map(eval).map(|(v, _)| v.as_bool().unwrap_or(false)).unwrap_or(false)
}

pub fn get_int(key: &str) -> i64 {
    find(key).map(eval).ok().and_then(|(v, _)| v.as_i64()).unwrap_or(0)
}

pub fn record(s: &Setting) -> Value {
    let (v, src) = eval(s);
    json!({
        "key": s.key,
        "value": v,
        "type": s.kind.as_str(),
        "source": src,
        "default": (s.default)(),
        "env": s.env,
        "restart": s.restart,
        "description": s.description,
    })
}

pub fn set(key: &str, raw: &str) -> Result<&'static Setting> {
    let s = find(key)?;
    let v = parse(s.kind, raw)?;
    let mut m = overrides();
    m.insert(key.into(), v);
    save(&m)?;
    Ok(s)
}

pub fn unset(key: &str) -> Result<&'static Setting> {
    let s = find(key)?;
    let mut m = overrides();
    m.remove(key);
    save(&m)?;
    Ok(s)
}

pub fn reset() {
    let _ = std::fs::remove_file(path());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        assert_eq!(parse(Kind::Bool, "true").unwrap(), json!(true));
        assert!(parse(Kind::Bool, "yes").is_err());
        assert_eq!(parse(Kind::Int, "5").unwrap(), json!(5));
        assert_eq!(parse(Kind::Json, "[1]").unwrap(), json!([1]));
        assert!(find("nope").is_err());
    }
}
