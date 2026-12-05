//! Copy-mode workspace sync (`osbx sync push|pull`).

use crate::openshell::{Openshell, s};
use crate::state::Record;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

/// Upload the host `.git` directory next to an uploaded workspace. Git-aware
/// uploads skip it, and agents need it to commit.
pub fn push_git_dir(os: &Openshell, name: &str, ws: &Path, target: &str) -> Result<()> {
    let git = ws.join(".git");
    if git.is_dir() {
        os.run_ok(&[
            s(&["sandbox", "upload", "--no-git-ignore", name]),
            vec![git.to_string_lossy().into_owned(), target.to_string()],
        ]
        .concat())?;
    }
    Ok(())
}

pub fn push(os: &Openshell, rec: &Record, no_git_ignore: bool, with_git: bool) -> Result<()> {
    for (i, w) in rec.workspaces.iter().enumerate() {
        if w.read_only && i > 0 {
            continue;
        }
        let mut args = s(&["sandbox", "upload"]);
        if no_git_ignore {
            args.push("--no-git-ignore".into());
        }
        args.extend([rec.id.clone(), w.host.to_string_lossy().into_owned(), w.target.clone()]);
        os.run_ok(&args)?;
        if with_git && i == 0 {
            push_git_dir(os, &rec.id, &w.host, &w.target)?;
        }
    }
    Ok(())
}

pub fn pull(os: &Openshell, rec: &Record, with_git: bool) -> Result<()> {
    let w = rec.primary().with_context(|| format!("sandbox {} has no host workspace", rec.name))?;
    let ws = w.host.clone();
    let scratch = scratch_dir()?;
    let dest = scratch.join("out");
    let res = (|| {
        os.run_ok(&[
            s(&["sandbox", "download", &rec.id, &w.target]),
            vec![dest.to_string_lossy().into_owned()],
        ]
        .concat())?;
        if os.dry_run {
            return Ok(());
        }
        let root = download_root(&dest, &ws);
        let n = copy_tree(&root, &ws, with_git)?;
        eprintln!("osbx: updated {n} file(s) in {}", ws.display());
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    res
}

fn scratch_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for i in 0..1000u32 {
        let p = base.join(format!("osbx-pull-{}-{i}", std::process::id()));
        if std::fs::create_dir(&p).is_ok() {
            return Ok(p);
        }
    }
    bail!("could not create a scratch directory in {}", base.display())
}

/// `openshell sandbox download NAME /sandbox/proj out` writes either `out/`
/// (cp semantics for a missing destination) or `out/proj/`. Accept both.
pub fn download_root(dest: &Path, ws: &Path) -> PathBuf {
    if let (Some(base), Ok(rd)) = (ws.file_name(), std::fs::read_dir(dest)) {
        let entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        if entries.len() == 1
            && entries[0].file_name() == base
            && entries[0].file_type().map(|t| t.is_dir()).unwrap_or(false)
        {
            return entries[0].path();
        }
    }
    dest.to_path_buf()
}

/// Merge `src` into `dst` (overwrite, never delete). Returns files written.
pub fn copy_tree(src: &Path, dst: &Path, with_git: bool) -> Result<usize> {
    let mut n = 0;
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        if !with_git && name == ".git" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            let link = std::fs::read_link(&from)?;
            if to.symlink_metadata().is_ok() {
                if to.is_dir() && !to.symlink_metadata()?.file_type().is_symlink() {
                    std::fs::remove_dir_all(&to)?;
                } else {
                    std::fs::remove_file(&to)?;
                }
            }
            std::os::unix::fs::symlink(link, &to)?;
            n += 1;
        } else if ft.is_dir() {
            if to.symlink_metadata().map(|m| !m.is_dir()).unwrap_or(false) {
                std::fs::remove_file(&to)?;
            }
            n += copy_tree(&from, &to, true)?;
        } else if ft.is_file() {
            match to.symlink_metadata() {
                Ok(m) if m.file_type().is_symlink() => std::fs::remove_file(&to)?,
                Ok(m) if m.is_file() && same_contents(&from, &to)? => continue,
                // Read-only targets (git objects): replace instead of writing.
                Ok(m) if m.is_file() && m.permissions().readonly() => std::fs::remove_file(&to)?,
                _ => {}
            }
            std::fs::copy(&from, &to)
                .with_context(|| format!("copying to {}", to.display()))?;
            n += 1;
        }
    }
    Ok(n)
}

fn same_contents(a: &Path, b: &Path) -> Result<bool> {
    if std::fs::metadata(a)?.len() != std::fs::metadata(b)?.len() {
        return Ok(false);
    }
    Ok(std::fs::read(a)? == std::fs::read(b)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("osbx-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn merge_copy_skips_git() {
        let root = tmp("copy");
        let (src, dst) = (root.join("src"), root.join("dst"));
        std::fs::create_dir_all(src.join("a/.git")).unwrap();
        std::fs::create_dir_all(src.join(".git")).unwrap();
        std::fs::write(src.join(".git/HEAD"), "x").unwrap();
        std::fs::write(src.join("a/f.txt"), "new").unwrap();
        std::os::unix::fs::symlink("a/f.txt", src.join("link")).unwrap();
        std::fs::create_dir_all(dst.join("a")).unwrap();
        std::fs::write(dst.join("a/f.txt"), "old").unwrap();
        std::fs::write(dst.join("keep.txt"), "keep").unwrap();

        std::fs::write(src.join("same.txt"), "same").unwrap();
        std::fs::write(dst.join("same.txt"), "same").unwrap();
        std::fs::write(src.join("ro.txt"), "new").unwrap();
        std::fs::write(dst.join("ro.txt"), "old").unwrap();
        let mut perm = std::fs::metadata(dst.join("ro.txt")).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(dst.join("ro.txt"), perm).unwrap();

        let n = copy_tree(&src, &dst, false).unwrap();
        assert_eq!(n, 3);
        assert_eq!(std::fs::read_to_string(dst.join("ro.txt")).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(dst.join("a/f.txt")).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(dst.join("keep.txt")).unwrap(), "keep");
        assert_eq!(std::fs::read_link(dst.join("link")).unwrap(), Path::new("a/f.txt"));
        assert!(!dst.join(".git").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn root_detection() {
        let root = tmp("root");
        let out = root.join("out");
        std::fs::create_dir_all(out.join("proj")).unwrap();
        assert_eq!(download_root(&out, Path::new("/h/proj")), out.join("proj"));
        std::fs::write(out.join("other"), "").unwrap();
        assert_eq!(download_root(&out, Path::new("/h/proj")), out);
        std::fs::remove_dir_all(root).unwrap();
    }
}
