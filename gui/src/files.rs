//! Disk usage inside a sandbox, for finding and deleting what fills it up.
//!
//! `LIST_SCRIPT` runs in the sandbox (`osbx exec NAME sh -c LIST_SCRIPT sh DIR`)
//! and prints one tab-separated record per line:
//!
//! - `F <size_kb> <used_kb> <avail_kb>`: the filesystem holding DIR (`df -kP`)
//! - `T <type> <name>`: an entry of DIR; type `d`, `f`, `l` (symlink) or `o`
//! - `E <type> <name>`: an entry that is a pseudo filesystem (`/proc`, …); not measured
//! - `S <kb> <name>`: disk usage of an entry (`du -xsk`, same filesystem only)
//!
//! Names with tabs or newlines are skipped. Other output (a login banner) is ignored.

use std::collections::HashMap;

pub const LIST_SCRIPT: &str = r#"d=$1
cd -- "$d" 2>/dev/null || { echo "osbx-gui: cannot open $d" >&2; exit 2; }
df -kP . 2>/dev/null | while read -r fs size used avail rest; do
  case "$size$used$avail" in ''|*[!0-9]*) ;; *) printf 'F\t%s\t%s\t%s\n' "$size" "$used" "$avail";; esac
done
nl='
'
tab='	'
pseudo=$nl
if [ -r /proc/self/mounts ]; then
  while read -r dev mp fstype rest; do
    case "$fstype" in
      proc|sysfs|devtmpfs|devpts|cgroup|cgroup2|mqueue|tracefs|debugfs|securityfs|bpf|fusectl|configfs|pstore|hugetlbfs|autofs|binfmt_misc|nsfs)
        pseudo="$pseudo$mp$nl";;
    esac
  done < /proc/self/mounts
fi
set --
for e in * .[!.]* ..?*; do
  [ -e "$e" ] || [ -L "$e" ] || continue
  case "$e" in *"$nl"*|*"$tab"*) continue;; esac
  if [ -L "$e" ]; then t=l; elif [ -d "$e" ]; then t=d; elif [ -f "$e" ]; then t=f; else t=o; fi
  case "$pseudo" in *"$nl${d%/}/$e$nl"*) printf 'E\t%s\t%s\n' "$t" "$e"; continue;; esac
  printf 'T\t%s\t%s\n' "$t" "$e"
  set -- "$@" "$e"
done
if [ $# -gt 0 ]; then
  du -xsk -- "$@" 2>/dev/null | while IFS="$tab" read -r s n; do printf 'S\t%s\t%s\n' "$s" "$n"; done
fi
exit 0
"#;

/// Deletes `$1` (`rm -rf`).
pub const DELETE_SCRIPT: &str = r#"rm -rf -- "$1""#;

/// Deletes everything inside the directory `$1`, keeping the directory.
pub const EMPTY_SCRIPT: &str = r#"cd -- "$1" || exit 1
for e in * .[!.]* ..?*; do
  [ -e "$e" ] || [ -L "$e" ] || continue
  set -- "$@" "$e"
done
shift
[ $# -eq 0 ] || rm -rf -- "$@""#;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Dir,
    File,
    Link,
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub kind: Kind,
    /// Disk usage in KiB; `None` for pseudo filesystems and entries `du` could not read.
    pub size_kb: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FsUsage {
    pub size_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Listing {
    pub entries: Vec<Entry>,
    pub fs: Option<FsUsage>,
}

impl Listing {
    pub fn total_kb(&self) -> u64 {
        self.entries.iter().filter_map(|e| e.size_kb).sum()
    }
}

/// Parse `LIST_SCRIPT`'s output for directory `dir`. Entries come largest first.
pub fn parse_listing(dir: &str, out: &str) -> Listing {
    let mut fs = None;
    let mut entries: Vec<Entry> = vec![];
    let mut sizes: HashMap<&str, u64> = HashMap::new();
    for line in out.lines() {
        let f: Vec<&str> = line.splitn(4, '\t').collect();
        match f.as_slice() {
            ["F", size, used, avail] => {
                if let (Ok(size_kb), Ok(used_kb), Ok(avail_kb)) = (size.parse(), used.parse(), avail.parse()) {
                    fs = Some(FsUsage { size_kb, used_kb, avail_kb });
                }
            }
            ["T" | "E", t, name] if !name.is_empty() => {
                let kind = match *t {
                    "d" => Kind::Dir,
                    "f" => Kind::File,
                    "l" => Kind::Link,
                    _ => Kind::Other,
                };
                entries.push(Entry { name: name.to_string(), path: join(dir, name), kind, size_kb: None });
            }
            ["S", kb, name] => {
                if let Ok(kb) = kb.parse() {
                    sizes.insert(name, kb);
                }
            }
            _ => {}
        }
    }
    for e in &mut entries {
        e.size_kb = sizes.get(e.name.as_str()).copied();
    }
    entries.sort_by(|a, b| b.size_kb.cmp(&a.size_kb).then_with(|| a.name.cmp(&b.name)));
    Listing { entries, fs }
}

pub fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

/// `/a/b/c` → `/a/b`; `/a` → `/`; `/` → `None`.
pub fn parent(path: &str) -> Option<String> {
    let p = path.trim_end_matches('/');
    if p.is_empty() {
        return None;
    }
    Some(match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].into(),
    })
}

/// Clean up a path typed by the user: absolute, no `.`/`..`, no trailing slash.
pub fn normalize(path: &str) -> Result<String, String> {
    let path = path.trim();
    if !path.starts_with('/') {
        return Err(format!("{path:?} is not an absolute path"));
    }
    let mut parts: Vec<&str> = vec![];
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

/// Whether `path` is `root` or inside it.
pub fn is_within(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('/');
    root.is_empty() || path == root || path.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
}

/// Refuse paths that must never be deleted from the GUI.
pub fn check_deletable(path: &str) -> Result<(), String> {
    match normalize(path) {
        Ok(p) if p == "/" => Err("refusing to delete /".into()),
        Ok(p) if p != path => Err(format!("{path:?} is not a normalized path")),
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `1536` → `1.5 MiB`.
pub fn human(kb: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = kb as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 || v >= 100.0 { format!("{v:.0} {}", UNITS[u]) } else { format!("{v:.1} {}", UNITS[u]) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::process::Command;

    #[test]
    fn parses_records() {
        let out = "Welcome!\nF\t1000\t600\t400\nT\td\tcache\nT\tf\ta file.txt\nE\td\tproc\nT\tl\tlink\nS\t500\tcache\nS\t4\ta file.txt\nS\t0\tlink\n";
        let l = parse_listing("/", out);
        assert_eq!(l.fs, Some(FsUsage { size_kb: 1000, used_kb: 600, avail_kb: 400 }));
        let names: Vec<_> = l.entries.iter().map(|e| (e.name.as_str(), e.size_kb)).collect();
        assert_eq!(names, [("cache", Some(500)), ("a file.txt", Some(4)), ("link", Some(0)), ("proc", None)]);
        assert_eq!(l.entries[0].path, "/cache");
        assert_eq!(l.entries[0].kind, Kind::Dir);
        assert_eq!(l.total_kb(), 504);
    }

    #[test]
    fn paths() {
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/a/", "b"), "/a/b");
        assert_eq!(parent("/a/b").as_deref(), Some("/a"));
        assert_eq!(parent("/a").as_deref(), Some("/"));
        assert_eq!(parent("/"), None);
        assert_eq!(normalize(" /a/./b/../c/ ").unwrap(), "/a/c");
        assert_eq!(normalize("/..").unwrap(), "/");
        assert!(normalize("a/b").is_err());
        assert!(is_within("/w/x", "/w") && is_within("/w", "/w/") && !is_within("/wx", "/w"));
        assert!(check_deletable("/").is_err());
        assert!(check_deletable("/a/../b").is_err());
        assert!(check_deletable("/sandbox/.cache").is_ok());
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human(0), "0 KiB");
        assert_eq!(human(1536), "1.5 MiB");
        assert_eq!(human(300 * 1024 * 1024), "300 GiB");
    }

    #[cfg(unix)]
    fn sh(script: &str, arg: &std::path::Path) -> std::process::Output {
        Command::new("sh").args(["-c", script, "sh"]).arg(arg).output().unwrap()
    }

    // The scripts run in Linux sandboxes; check them where there is a POSIX sh.
    #[cfg(unix)]
    #[test]
    fn scripts_list_and_delete_on_this_host() {
        let dir = std::env::temp_dir().join(format!("osbx-gui-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("big dir/sub")).unwrap();
        std::fs::write(dir.join("big dir/sub/blob"), vec![1u8; 256 * 1024]).unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        std::fs::write(dir.join("-dash"), b"x").unwrap();
        std::fs::write(dir.join("tab\tname"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("link")).unwrap();

        let out = sh(LIST_SCRIPT, &dir);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let l = parse_listing(dir.to_str().unwrap(), &String::from_utf8_lossy(&out.stdout));
        let names: Vec<_> = l.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names[0], "big dir");
        assert!(l.entries[0].size_kb.unwrap() >= 256);
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(sorted, ["-dash", ".hidden", "big dir", "link"]);
        assert_eq!(l.entries.iter().find(|e| e.name == "link").unwrap().kind, Kind::Link);
        assert!(l.entries.iter().all(|e| e.size_kb.is_some()));
        assert!(l.fs.is_some());
        assert_eq!(String::from_utf8_lossy(&out.stdout).lines().filter(|l| l.starts_with("F\t")).count(), 1);

        let out = sh(EMPTY_SCRIPT, &dir.join("big dir"));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(dir.join("big dir").is_dir() && std::fs::read_dir(dir.join("big dir")).unwrap().next().is_none());

        assert!(sh(DELETE_SCRIPT, &dir.join("-dash")).status.success());
        assert!(!dir.join("-dash").exists());
        assert!(!sh(LIST_SCRIPT, &dir.join("missing")).status.success());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
