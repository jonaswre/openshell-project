//! sbx `template`: sandbox snapshots as images in the local Docker store.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::process::{Command, Stdio};

pub const LABEL: &str = "osbx.template";

pub fn docker(args: &[&str]) -> Result<String> {
    let o = Command::new("docker").args(args).stdin(Stdio::null()).output().context("running docker")?;
    if !o.status.success() {
        bail!("docker {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

pub fn docker_status(args: &[&str], dry_run: bool) -> Result<()> {
    eprintln!("+ docker {}", args.join(" "));
    if dry_run {
        return Ok(());
    }
    let st = Command::new("docker").args(args).status().context("running docker")?;
    if !st.success() {
        bail!("docker {} failed", args.first().copied().unwrap_or_default());
    }
    Ok(())
}

/// The workload container (not the supervisor) that backs OpenShell
/// sandbox `id`.
pub fn container_of(id: &str) -> Result<String> {
    let out = docker(&[
        "ps", "-a", "--no-trunc", "--filter", &format!("label=openshell.ai/sandbox-name={id}"),
        "--format", "{{.ID}}\t{{.Label \"openshell.ai/isolation-role\"}}",
    ])?;
    out.lines()
        .filter_map(|l| l.split_once('\t'))
        .find(|(_, role)| *role != "supervisor")
        .map(|(cid, _)| cid.to_string())
        .with_context(|| format!("no Docker workload container for sandbox {id} (is the gateway using the docker driver?)"))
}

/// The volume (or bind source) mounted at `dest` in container `cid`.
pub fn mount_source(cid: &str, dest: &str) -> Option<(String, String)> {
    let v: Value = serde_json::from_str(&docker(&["inspect", "--format", "{{json .Mounts}}", cid]).ok()?).ok()?;
    v.as_array()?.iter().find(|m| m["Destination"] == dest).map(|m| {
        let kind = m["Type"].as_str().unwrap_or("").to_string();
        let src = if kind == "volume" { m["Name"].as_str() } else { m["Source"].as_str() };
        (kind, src.unwrap_or("").to_string())
    })
}

/// The image's `ENV` (OpenShell does not apply it to sandbox processes).
pub fn image_env(image: &str) -> Vec<(String, String)> {
    docker(&["image", "inspect", "--format", "{{json .Config.Env}}", image])
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<String>>(t.trim()).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|e| e.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())))
        .filter(|(k, _)| k != "HOME")
        .collect()
}

/// User and working directory of an image, for a clean committed config.
pub fn image_config(image: &str) -> (String, String) {
    let v: Value = docker(&["image", "inspect", image])
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let cfg = &v[0]["Config"];
    (
        cfg["User"].as_str().unwrap_or("").to_string(),
        cfg["WorkingDir"].as_str().unwrap_or("/sandbox").to_string(),
    )
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Image {
    pub repository: String,
    pub tag: String,
    pub id: String,
    pub digest: String,
    pub created: String,
    pub size: String,
}

impl Image {
    pub fn reference(&self) -> String {
        if self.repository == "<none>" { self.id.clone() } else { format!("{}:{}", self.repository, self.tag) }
    }
}

pub fn images(filters: &[&str]) -> Result<Vec<Image>> {
    let mut args = vec!["images", "--no-trunc", "--digests", "--format", "{{json .}}"];
    for f in filters {
        args.extend(["--filter", f]);
    }
    let out = docker(&args)?;
    Ok(out
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|v| {
            let g = |k: &str| v[k].as_str().unwrap_or("").to_string();
            Image {
                repository: g("Repository"),
                tag: g("Tag"),
                id: g("ID"),
                digest: g("Digest"),
                created: g("CreatedAt"),
                size: g("Size"),
            }
        })
        .collect())
}

/// Unix seconds an image was created.
pub fn created_secs(id: &str) -> Option<u64> {
    let t = docker(&["image", "inspect", "--format", "{{.Created}}", id]).ok()?;
    crate::out::parse_until(t.trim().get(..19)?).ok()
}
