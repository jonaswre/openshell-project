//! sbx `skills`: a shared skills store linked into each sandbox's agent
//! skills directory (read-only by default).

use crate::cli::SkillsMode;
use crate::openshell::{s, shell_quote};
use crate::sandbox::Ctx;
use crate::state;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const READONLY_MOUNT: &str = "/opt/osbx/skills";

pub fn mode(value: &str) -> Option<SkillsMode> {
    match value {
        "readonly" => Some(SkillsMode::Readonly),
        "readwrite" => Some(SkillsMode::Readwrite),
        "off" => Some(SkillsMode::Off),
        _ => None,
    }
}

pub fn store() -> PathBuf {
    state::data_dir().join("skills")
}

fn sources_path() -> PathBuf {
    state::data_dir().join("skills-sources.json")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Source {
    pub repository: String,
    /// Path of the skill inside the repository.
    pub path: String,
}

pub fn sources() -> BTreeMap<String, Source> {
    std::fs::read_to_string(sources_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_sources(m: &BTreeMap<String, Source>) -> Result<()> {
    std::fs::create_dir_all(state::data_dir())?;
    std::fs::write(sources_path(), serde_json::to_string_pretty(m)?)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub source: String,
    pub path: PathBuf,
}

/// `description:` from a SKILL.md front matter.
fn description(md: &Path) -> String {
    let text = std::fs::read_to_string(md).unwrap_or_default();
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("---") {
        return String::new();
    }
    for l in lines {
        if l.trim() == "---" {
            break;
        }
        if let Some(d) = l.strip_prefix("description:") {
            return d.trim().trim_matches('"').to_string();
        }
    }
    String::new()
}

pub fn list() -> Vec<Skill> {
    let src = sources();
    let mut v: Vec<Skill> = std::fs::read_dir(store())
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("SKILL.md").is_file())
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            Skill {
                description: description(&e.path().join("SKILL.md")),
                source: src.get(&name).map(|s| s.repository.clone()).unwrap_or_else(|| "imported".into()),
                path: e.path(),
                name,
            }
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

fn copy_dir(src: &Path, dst: &Path, follow_top: bool) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let ft = e.file_type()?;
        let to = dst.join(e.file_name());
        if ft.is_symlink() && !follow_top {
            continue; // symlinks inside skills are skipped
        }
        let meta = std::fs::metadata(e.path())?;
        if meta.is_dir() {
            if e.file_name() == ".git" {
                continue;
            }
            copy_dir(&e.path(), &to, false)?;
        } else if meta.is_file() {
            std::fs::copy(e.path(), &to)?;
        }
    }
    Ok(())
}

/// Replace skill `name` in the store with the directory `src`.
pub fn install(name: &str, src: &Path) -> Result<()> {
    let dst = store().join(name);
    let tmp = store().join(format!(".{name}.tmp"));
    let _ = std::fs::remove_dir_all(&tmp);
    copy_dir(src, &tmp, true)?;
    let _ = std::fs::remove_dir_all(&dst);
    std::fs::rename(&tmp, &dst)?;
    Ok(())
}

pub fn exists(name: &str) -> bool {
    store().join(name).join("SKILL.md").is_file()
}

pub fn remove(name: &str) -> Result<()> {
    if !exists(name) {
        bail!("no skill {name:?}");
    }
    std::fs::remove_dir_all(store().join(name))?;
    let mut s = sources();
    if s.remove(name).is_some() {
        save_sources(&s)?;
    }
    Ok(())
}

/// Directories under `root` that contain a SKILL.md.
pub fn discover(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if d.join("SKILL.md").is_file() {
            out.push(d);
            continue;
        }
        for e in std::fs::read_dir(&d).into_iter().flatten().filter_map(|e| e.ok()) {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) && e.file_name() != ".git" {
                stack.push(e.path());
            }
        }
    }
    out.sort();
    out
}

pub fn repo_url(r: &str) -> String {
    if r.contains("://") || r.starts_with("git@") || Path::new(r).exists() {
        r.to_string()
    } else {
        format!("https://github.com/{}.git", r.trim_end_matches(".git"))
    }
}

/// Shallow-clone a repository into a scratch directory.
pub fn fetch(repo: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("osbx-skills-{}-{}", std::process::id(), crate::netpolicy::now()));
    let st = std::process::Command::new("git")
        .args(["clone", "--depth", "1", "--quiet", &repo_url(repo)])
        .arg(&dir)
        .status()
        .context("running git")?;
    if !st.success() {
        bail!("git clone {} failed", repo_url(repo));
    }
    Ok(dir)
}

pub fn record_source(name: &str, repo: &str, path: &str) -> Result<()> {
    let mut s = sources();
    s.insert(name.into(), Source { repository: repo.into(), path: path.into() });
    save_sources(&s)
}

pub fn forget_source(name: &str) -> Result<()> {
    let mut s = sources();
    if s.remove(name).is_some() {
        save_sources(&s)?;
    }
    Ok(())
}

/// Host directories `skills import` checks, in order.
pub fn import_dirs() -> Vec<PathBuf> {
    let h = state::home();
    [".agents/skills", ".claude/skills", ".config/opencode/skills", ".copilot/skills", ".cursor/skills", ".factory/skills"]
        .iter()
        .map(|d| h.join(d))
        .collect()
}

/// T3 launches its providers in the same home, each with its own discovery path.
pub fn agent_dirs(agent: &str) -> Vec<&'static str> {
    let providers = if agent == "t3" { crate::agents::T3_PROVIDERS } else { std::slice::from_ref(&agent) };
    providers.iter().filter_map(|provider| agent_dir(provider)).collect()
}

fn agent_dir(agent: &str) -> Option<&'static str> {
    Some(match agent {
        "claude" => "/sandbox/.claude/skills",
        "codex" => "/sandbox/.codex/skills",
        "antigravity" => "/sandbox/.gemini/config/skills",
        "copilot" => "/sandbox/.copilot/skills",
        "cursor" => "/sandbox/.cursor/skills",
        "droid" => "/sandbox/.factory/skills",
        "opencode" => "/sandbox/.config/opencode/skills",
        "gemini" => "/sandbox/.gemini/skills",
        "shell" | "docker-agent" | "kiro" | "devin" => "/sandbox/.agents/skills",
        _ => return None,
    })
}

// Ship with the CLI so existing images and copy-only gateways also get the guides.
const BUILTINS: &[(&str, &str)] = &[
    ("osbx-lifecycle", include_str!("../skills/osbx-lifecycle/SKILL.md")),
    ("osbx-network-credentials", include_str!("../skills/osbx-network-credentials/SKILL.md")),
    ("osbx-gpu", include_str!("../skills/osbx-gpu/SKILL.md")),
    ("osbx-kits", include_str!("../skills/osbx-kits/SKILL.md")),
];

/// Gateways without bind mounts need a copy of each user-installed skill.
/// With writable mounts the provider directories already hold the store.
pub fn provision(ctx: &Ctx, id: &str, dirs: &[&str], installed: &[Skill], mounted: bool, mode: SkillsMode) -> Result<()> {
    if !mounted && !installed.is_empty() {
        for dir in dirs {
            ctx.os.run_quiet(&s(&["sandbox", "exec", "--name", id, "--no-tty", "--", "mkdir", "-p", dir]))?;
            for skill in installed {
                let target = format!("{dir}/{}", skill.name);
                ctx.os.run_quiet(&s(&["sandbox", "upload", "--no-git-ignore", id, &skill.path.to_string_lossy(), &target]))?;
            }
        }
    }
    let links = if mounted && mode == SkillsMode::Readonly { installed } else { &[] };
    let mut argv = s(&["sh", "-s", "--"]);
    argv.extend(s(dirs));
    crate::kitrun::exec_stdin(ctx, id, &argv, &[], install_script(links).as_bytes())
}

/// Pass the guides on stdin once, even when T3 has several providers.
/// Shared skills and files already in the sandbox take precedence.
fn install_script(links: &[Skill]) -> String {
    let mut script = String::from(r#"set -e
install_skill() {
    dest="$dir/$1"
    if [ -e "$dest" ] || [ -L "$dest" ]; then return; fi
    mkdir -p "$dest"
    printf '%s' "$2" > "$dest/SKILL.md"
}
for dir do
    mkdir -p "$dir"
"#);
    for skill in links {
        let name = shell_quote(&skill.name);
        script.push_str(&format!("    ln -sfn {READONLY_MOUNT}/{name} \"$dir\"/{name}\n"));
    }
    for (name, body) in BUILTINS {
        script.push_str(&format!("    install_skill {name} {}\n", shell_quote(body)));
    }
    script.push_str("done\n");
    script
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(repo_url("anthropics/skills"), "https://github.com/anthropics/skills.git");
        assert_eq!(repo_url("https://x/y.git"), "https://x/y.git");
        assert_eq!(agent_dir("claude"), Some("/sandbox/.claude/skills"));
    }

    #[test]
    fn t3_provisions_each_provider_and_keeps_user_skills() {
        let dirs = agent_dirs("t3");
        assert_eq!(dirs, ["/sandbox/.claude/skills", "/sandbox/.codex/skills", "/sandbox/.gemini/config/skills"]);
        let root = std::env::temp_dir().join(format!("osbx-t3-skills-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let targets: Vec<_> = dirs.iter().map(|dir| root.join(dir.strip_prefix("/sandbox/").unwrap())).collect();
        let script = root.join("install.sh");
        std::fs::write(&script, install_script(&[])).unwrap();
        let install = || assert!(std::process::Command::new("sh").arg(&script).args(&targets).status().unwrap().success());
        install();
        for dir in &targets {
            for (name, body) in BUILTINS {
                assert_eq!(std::fs::read_to_string(dir.join(name).join("SKILL.md")).unwrap(), *body);
            }
        }
        let custom = targets[0].join("osbx-gpu/SKILL.md");
        std::fs::write(&custom, "my GPU instructions").unwrap();
        install();
        assert_eq!(std::fs::read_to_string(custom).unwrap(), "my GPU instructions");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discovery() {
        let root = std::env::temp_dir().join(format!("osbx-skill-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a/pdf")).unwrap();
        std::fs::write(root.join("a/pdf/SKILL.md"), "---\nname: pdf\ndescription: \"Read PDFs\"\n---\n").unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        let found = discover(&root);
        assert_eq!(found, vec![root.join("a/pdf")]);
        assert_eq!(description(&root.join("a/pdf/SKILL.md")), "Read PDFs");
        std::fs::remove_dir_all(root).unwrap();
    }
}
