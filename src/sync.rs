//! Copy-mode workspace sync (`osbx sync push|pull`).

use crate::openshell::{Openshell, s};
use crate::state::Record;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

/// Upload a directory so its contents land directly in `target`. OpenShell
/// follows `cp -r` and would create `target/<basename>` for a named
/// directory, so upload `.` from inside it.
pub fn upload_contents(os: &Openshell, id: &str, host: &Path, target: &str, no_git_ignore: bool) -> Result<()> {
    let mut args = s(&["sandbox", "upload"]);
    if no_git_ignore {
        args.push("--no-git-ignore".into());
    }
    let dir = host.is_dir();
    let source = if dir { ".".into() } else { host.to_string_lossy().into_owned() };
    args.extend([id.to_string(), source, target.to_string()]);
    os.run_quiet_in(&args, dir.then_some(host)).with_context(|| format!("uploading {}", host.display()))
}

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
        upload_contents(os, &rec.id, &w.host, &w.target, no_git_ignore)?;
        if with_git && i == 0 {
            push_git_dir(os, &rec.id, &w.host, &w.target)?;
        }
    }
    Ok(())
}

// Filter in the sandbox. OpenShell's download would unpack the entire build
// tree in TMPDIR before we could skip even one file. Git lists tracked paths
// even after deletion, so check existence and retain dangling symlinks.
const PACK_WORKSPACE: &str = r#"set -eu
filter=$1
with_git=$2
shift 2
if [ "$filter" = true ] && [ -e .git ] && command -v git >/dev/null && command -v bash >/dev/null; then
    if [ "$with_git" = true ]; then set -- "$@" .git; fi
    exec bash -o pipefail -c '
        git ls-files -z --cached --others --exclude-standard |
        while IFS= read -r -d "" path; do
            if [[ -e "$path" || -L "$path" ]]; then printf "%s\0" "$path"; fi
        done | tar -cf - "$@" --null -T -
    ' bash "$@"
fi
if [ "$with_git" = false ]; then set -- "$@" --exclude=./.git; fi
exec tar -cf - "$@" ."#;

pub fn pull(os: &Openshell, rec: &Record, destination: Option<&Path>, with_git: bool, no_git_ignore: bool, exclude: &[String]) -> Result<()> {
    let w = rec.primary().with_context(|| format!("sandbox {} has no host workspace", rec.name))?;
    let ws = destination.unwrap_or(&w.host);
    let mut args = s(&[
        "sandbox", "exec", "--name", &rec.id, "--no-tty", "--no-login-shell", "--workdir", &w.target,
        "--", "sh", "-c", PACK_WORKSPACE, "sh", &(!no_git_ignore).to_string(), &with_git.to_string(),
    ]);
    args.extend(exclude.iter().map(|pattern| format!("--exclude={pattern}")));
    if os.dry_run {
        return os.run_ok(&args);
    }
    let scratch = scratch_dir()?;
    let res = (|| {
        extract_tar(os, &args, &scratch)?;
        let n = copy_tree(&scratch, ws, with_git)?;
        eprintln!("osbx: updated {n} file(s) in {}", ws.display());
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    res
}

/// Only merge after both the remote producer and local extractor succeed.
pub fn extract_tar(os: &Openshell, args: &[String], scratch: &Path) -> Result<()> {
    use std::process::{Command, Stdio};
    if os.verbose {
        eprintln!("+ {} | tar -x", crate::openshell::render(&os.bin, args));
    }
    let mut remote = os.command(args).stdout(Stdio::piped()).spawn().with_context(|| format!("running {}", os.bin))?;
    let extract = Command::new("tar").arg("-C").arg(scratch).args(["-xf", "-"]).stdin(remote.stdout.take().unwrap()).status();
    let status = remote.wait()?;
    if !extract.context("running tar to unpack sandbox files")?.success() {
        bail!("failed to unpack sandbox files in {} (check available space and quota or set TMPDIR)", scratch.display());
    }
    if !status.success() {
        bail!("sandbox archive transfer failed ({status})");
    }
    Ok(())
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
}
