//! Per-sandbox records osbx keeps on the host, plus paths.

use crate::plan::WorkspaceMode;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Workspace {
    pub host: PathBuf,
    /// Directory inside the sandbox.
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Port {
    pub host_ip: String,
    pub host_port: u16,
    pub sandbox_port: u16,
    pub proto: String,
    /// Forwarder process while the port is bound.
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Launch {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub interactive: Option<Vec<String>>,
}

impl Launch {
    /// sbx forwarding: no args → defaults; a leading flag keeps the
    /// defaults; otherwise the args replace the default tail.
    pub fn argv(&self, tty: bool, extra: &[String]) -> Vec<String> {
        let tail = if tty { self.interactive.clone().unwrap_or_else(|| self.cmd.clone()) } else { self.cmd.clone() };
        let mut v = self.entrypoint.clone();
        if extra.first().is_none_or(|a| a.starts_with('-')) {
            v.extend(tail);
        }
        v.extend(extra.iter().cloned());
        if v.is_empty() {
            v = vec!["bash".into(), "-l".into()];
        }
        v
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloneInfo {
    /// Host repository the clone came from.
    pub repo: PathBuf,
    /// Git remote added to the host repository.
    pub remote: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Record {
    /// sbx name.
    pub name: String,
    /// OpenShell sandbox name.
    #[serde(default)]
    pub id: String,
    pub agent: String,
    /// Workspaces, primary first.
    #[serde(default)]
    pub workspaces: Vec<Workspace>,
    /// Where agent sessions start.
    #[serde(default = "default_workdir", alias = "target")]
    pub workdir: String,
    pub mode: WorkspaceMode,
    pub image: String,
    #[serde(default)]
    pub gpus: String,
    #[serde(default)]
    pub cpus: Option<String>,
    #[serde(default)]
    pub memory: Option<String>,
    /// Environment baked in at creation.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub ports: Vec<Port>,
    /// Created with `run -d` or `create`: keep running without a session.
    #[serde(default)]
    pub detached: bool,
    #[serde(default)]
    pub clone: Option<CloneInfo>,
    #[serde(default)]
    pub skills: String,
    #[serde(default)]
    pub static_mcp: Vec<String>,
    /// `-t/--template` given at creation (base image under kits).
    #[serde(default)]
    pub template: Option<String>,
    /// Launch contract of a kit workload (replaces the built-in agent's).
    #[serde(default)]
    pub launch: Option<Launch>,
    /// Kits the sandbox was composed from (workload first), with args.
    #[serde(default)]
    pub kits: Vec<String>,
    #[serde(default)]
    pub kit_args: Vec<(Option<String>, String, String)>,
    /// Kit startup hooks, run on every start.
    #[serde(default)]
    pub startup: Vec<crate::kits::Hook>,
    /// Kit host ports: (host port, sandbox port), with tunnel PIDs.
    #[serde(default)]
    pub host_ports: Vec<(u16, u16, Option<u32>)>,
    /// Host bridge for open-url@1, clipboard@1 and ssh-agent@1.
    #[serde(default)]
    pub bridge: Option<crate::bridge::Cfg>,
    /// Extra Landlock paths: (read-only, read-write).
    #[serde(default)]
    pub fs_ro: Vec<String>,
    #[serde(default)]
    pub fs_rw: Vec<String>,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub stopped_at: Option<u64>,
    /// Legacy single-workspace field.
    #[serde(default, skip_serializing)]
    pub workspace: Option<PathBuf>,
}

fn default_workdir() -> String {
    crate::plan::SANDBOX_ROOT.into()
}

impl Record {
    pub fn primary(&self) -> Option<&Workspace> {
        self.workspaces.first()
    }
    pub fn primary_host(&self) -> Option<PathBuf> {
        self.primary().map(|w| w.host.clone()).or_else(|| self.workspace.clone())
    }
    fn fix_legacy(mut self) -> Record {
        if self.id.is_empty() {
            self.id = self.name.clone();
        }
        if self.workspaces.is_empty() {
            if let Some(ws) = self.workspace.take() {
                self.workspaces.push(Workspace { host: ws, target: self.workdir.clone(), read_only: false });
            }
        }
        self
    }
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn xdg(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home().join(fallback))
}

pub fn state_dir() -> PathBuf {
    xdg("XDG_STATE_HOME", ".local/state").join("osbx")
}

pub fn data_dir() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share").join("osbx")
}

pub fn config_home() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config")
}

pub fn config_dir() -> PathBuf {
    config_home().join("osbx")
}

/// Default OpenShell gateway drop-in directory for package installs.
pub fn gateway_dropin_dir() -> PathBuf {
    config_home().join("openshell/gateway.d")
}

pub const DROPIN_NAME: &str = "50-osbx.toml";

/// Does the osbx gateway drop-in or the `osbx daemon start` config enable
/// bind mounts?
pub fn bind_mounts_enabled() -> bool {
    [gateway_dropin_dir().join(DROPIN_NAME), state_dir().join("gateway/gateway.toml")].iter().any(|p| {
        std::fs::read_to_string(p)
            .map(|t| t.lines().any(|l| l.trim().replace(' ', "") == "enable_bind_mounts=true"))
            .unwrap_or(false)
    })
}

fn records_dir() -> PathBuf {
    state_dir().join("sandboxes")
}

fn record_path(name: &str) -> PathBuf {
    records_dir().join(format!("{name}.json"))
}

pub fn load(name: &str) -> Option<Record> {
    let text = std::fs::read_to_string(record_path(name)).ok()?;
    serde_json::from_str::<Record>(&text).ok().map(Record::fix_legacy)
}

pub fn all() -> Vec<Record> {
    let mut v: Vec<Record> = std::fs::read_dir(records_dir())
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|t| serde_json::from_str::<Record>(&t).ok())
        .map(Record::fix_legacy)
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// Find a record by sbx name or OpenShell name.
pub fn find(name_or_id: &str) -> Option<Record> {
    load(name_or_id).or_else(|| all().into_iter().find(|r| r.id == name_or_id))
}

pub fn save(r: &Record) -> Result<()> {
    let p = record_path(&r.name);
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, serde_json::to_string_pretty(r)?).with_context(|| format!("writing {}", p.display()))
}

pub fn remove(name: &str) {
    let _ = std::fs::remove_file(record_path(name));
    let _ = std::fs::remove_dir_all(sessions_dir(name));
}

// ----------------------------------------------------------------- sessions

fn sessions_dir(name: &str) -> PathBuf {
    state_dir().join("sessions").join(name)
}

fn alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Mark this process as attached to `name` until the guard drops.
pub struct Session {
    path: PathBuf,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn attach(name: &str) -> Option<Session> {
    let dir = sessions_dir(name);
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join(std::process::id().to_string());
    std::fs::write(&path, "").ok()?;
    Some(Session { path })
}

/// Other live osbx sessions attached to `name`.
pub fn other_sessions(name: &str) -> usize {
    std::fs::read_dir(sessions_dir(name))
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
        .filter(|pid| *pid != std::process::id() && alive(*pid))
        .count()
}
