//! Thin wrapper around the `openshell` CLI.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output, Stdio};

pub struct Openshell {
    pub bin: String,
    /// Global flags placed before the subcommand (e.g. `-g NAME`).
    pub global: Vec<String>,
    pub dry_run: bool,
    pub verbose: bool,
}

pub fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=,@%+".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

pub fn render(bin: &str, args: &[String]) -> String {
    std::iter::once(bin.to_string()).chain(args.iter().map(|a| shell_quote(a))).collect::<Vec<_>>().join(" ")
}

/// A sandbox as reported by `openshell sandbox list -o json`.
#[derive(Debug, Clone, Default)]
pub struct SandboxInfo {
    pub name: String,
    pub phase: String,
    pub labels: Vec<(String, String)>,
}

impl SandboxInfo {
    /// sbx-style status: running, stopped, creating, error, ...
    pub fn status(&self) -> String {
        status_of(&self.phase)
    }
}

pub fn status_of(phase: &str) -> String {
    match phase.to_ascii_lowercase().as_str() {
        "ready" | "running" => "running".into(),
        "stopped" | "stopping" | "suspended" => "stopped".into(),
        "provisioning" | "pending" | "creating" | "starting" => "creating".into(),
        "error" | "failed" => "error".into(),
        "deleting" => "removing".into(),
        "" => "unknown".into(),
        other => other.into(),
    }
}

impl Openshell {
    pub fn command(&self, args: &[String]) -> Command {
        let mut c = Command::new(&self.bin);
        c.args(&self.global).args(args);
        c
    }

    fn full_args(&self, args: &[String]) -> Vec<String> {
        self.global.iter().chain(args).cloned().collect()
    }

    fn spawn_err(&self) -> String {
        format!("running `{}` (install OpenShell or set OSBX_OPENSHELL)", self.bin)
    }

    fn trace(&self, args: &[String]) {
        if self.dry_run || self.verbose {
            eprintln!("+ {}", render(&self.bin, &self.full_args(args)));
        }
    }

    /// Run a command that changes state, with inherited stdio. Returns the
    /// exit code. In dry-run mode only prints it.
    pub fn run(&self, args: &[String]) -> Result<i32> {
        self.run_env(args, &[])
    }

    /// `run` with extra environment for the child (used for secrets, which
    /// must never appear on a command line).
    pub fn run_env(&self, args: &[String], env: &[(String, String)]) -> Result<i32> {
        self.trace(args);
        if self.dry_run {
            return Ok(0);
        }
        let mut c = self.command(args);
        for (k, v) in env {
            c.env(k, v);
        }
        let status = c.status().with_context(|| self.spawn_err())?;
        Ok(status.code().unwrap_or(1))
    }

    /// Like `run`, but a nonzero exit is an error.
    pub fn run_ok(&self, args: &[String]) -> Result<()> {
        let code = self.run(args)?;
        if code != 0 {
            bail!("`{}` exited with {code}", render(&self.bin, &self.full_args(args)));
        }
        Ok(())
    }

    /// `run_quiet` from another working directory.
    pub fn run_quiet_in(&self, args: &[String], dir: Option<&Path>) -> Result<()> {
        let Some(dir) = dir else { return self.run_quiet(args) };
        if self.dry_run || self.verbose {
            eprintln!("+ (cd {} && {})", shell_quote(&dir.to_string_lossy()), render(&self.bin, &self.full_args(args)));
        }
        if self.dry_run {
            return Ok(());
        }
        let mut c = self.command(args);
        // A relative OSBX_OPENSHELL must not resolve against `dir`.
        if self.bin.contains('/') {
            c = Command::new(std::path::absolute(&self.bin)?);
            c.args(&self.global).args(args);
        }
        self.finish_quiet(c.current_dir(dir), args)
    }

    /// A state-changing command whose output is only shown on failure.
    pub fn run_quiet(&self, args: &[String]) -> Result<()> {
        self.run_quiet_env(args, &[])
    }

    pub fn run_quiet_env(&self, args: &[String], env: &[(String, String)]) -> Result<()> {
        self.trace(args);
        if self.dry_run {
            return Ok(());
        }
        let mut c = self.command(args);
        for (k, v) in env {
            c.env(k, v);
        }
        self.finish_quiet(&mut c, args)
    }

    fn finish_quiet(&self, c: &mut Command, args: &[String]) -> Result<()> {
        let o = c.stdin(Stdio::null()).output().with_context(|| self.spawn_err())?;
        if !o.status.success() {
            let err = String::from_utf8_lossy(&o.stderr);
            let out = String::from_utf8_lossy(&o.stdout);
            let msg = if err.trim().is_empty() { out.trim().to_string() } else { err.trim().to_string() };
            bail!("`{}` failed: {}", render(&self.bin, &self.full_args(args)), msg);
        }
        Ok(())
    }

    /// Run a read-only probe and capture its output (runs even in dry-run).
    pub fn capture(&self, args: &[String]) -> Result<Output> {
        if self.verbose {
            eprintln!("+ {}", render(&self.bin, &self.full_args(args)));
        }
        self.command(args).stdin(Stdio::null()).output().with_context(|| self.spawn_err())
    }

    /// Captured stdout of a successful probe.
    pub fn stdout(&self, args: &[String]) -> Result<String> {
        let o = self.capture(args)?;
        if !o.status.success() {
            bail!("`{}` failed: {}", render(&self.bin, &self.full_args(args)), String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }

    pub fn probe_ok(&self, args: &[String]) -> bool {
        self.capture(args).map(|o| o.status.success()).unwrap_or(false)
    }

    pub fn sandbox_exists(&self, id: &str) -> bool {
        self.probe_ok(&s(&["sandbox", "get", id]))
    }

    /// All sandboxes, or an error when the gateway is unreachable.
    pub fn sandboxes(&self) -> Result<Vec<SandboxInfo>> {
        let text = self.stdout(&s(&["sandbox", "list", "-o", "json"]))?;
        let v: Value = serde_json::from_str(&text).context("parsing `openshell sandbox list -o json`")?;
        let list = v.get("sandboxes").and_then(Value::as_array).cloned().or_else(|| v.as_array().cloned());
        Ok(list
            .unwrap_or_default()
            .iter()
            .map(|x| SandboxInfo {
                name: x.get("name").and_then(Value::as_str).unwrap_or_default().into(),
                phase: x.get("phase").and_then(Value::as_str).unwrap_or_default().into(),
                labels: x
                    .get("labels")
                    .and_then(Value::as_object)
                    .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect())
                    .unwrap_or_default(),
            })
            .collect())
    }

    /// The phase of one sandbox, or `None` if it does not exist.
    pub fn phase(&self, id: &str) -> Option<String> {
        let o = self.capture(&s(&["sandbox", "get", id, "-o", "json"])).ok()?;
        if !o.status.success() {
            return None;
        }
        let v: Value = serde_json::from_slice(&o.stdout).ok()?;
        let v = v.get("sandbox").unwrap_or(&v);
        Some(v.get("phase").and_then(Value::as_str).unwrap_or("unknown").to_string())
    }

    fn lines(&self, args: &[String]) -> Vec<String> {
        match self.capture(args) {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect(),
            _ => vec![],
        }
    }

    /// Provider names on the gateway; empty if listing fails.
    pub fn provider_names(&self) -> Vec<String> {
        self.lines(&s(&["provider", "list", "--names"]))
    }
}

pub fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("a/b:c=1"), "a/b:c=1");
        assert_eq!(shell_quote(r#"{"a":1}"#), r#"'{"a":1}'"#);
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn statuses() {
        assert_eq!(status_of("Ready"), "running");
        assert_eq!(status_of("Stopped"), "stopped");
        assert_eq!(status_of("Provisioning"), "creating");
    }
}
