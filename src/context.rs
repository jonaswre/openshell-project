//! Agent instruction profiles (`CLAUDE.md`, `AGENTS.md`, …), as sbx writes
//! them: each profile starts with runtime guidance about the sandbox, then
//! the always-loaded kit bodies, then a "Kits" index of the guides the agent
//! reads on demand (agent-context@1/@2). Every part sits between sbx's
//! `<!-- sbx:… start/end -->` markers; text outside them is the user's and is
//! kept.

use crate::kits::ContextEntry;
use crate::plan::WorkspaceMode;
use crate::state::Record;

pub const GUIDANCE_START: &str = "<!-- sbx:guidance start -->";
pub const GUIDANCE_END: &str = "<!-- sbx:guidance end -->";
pub const KITS_START: &str = "<!-- sbx:kits-section start -->";
pub const KITS_END: &str = "<!-- sbx:kits-section end -->";
/// Directory beside a profile holding the progressive per-kit guides.
pub const KITS_DIR: &str = "kits-agent-context";

/// The profile a built-in agent discovers at startup.
pub fn default_profile(agent: &str, home: &str) -> String {
    let rel = match agent {
        "claude" => ".claude/CLAUDE.md",
        "codex" => ".codex/AGENTS.md",
        "gemini" | "antigravity" => ".gemini/GEMINI.md",
        "opencode" => ".config/opencode/AGENTS.md",
        "copilot" => ".copilot/copilot-instructions.md",
        "droid" => ".factory/AGENTS.md",
        "kiro" => ".kiro/steering/AGENTS.md",
        _ => "AGENTS.md",
    };
    format!("{}/{rel}", home.trim_end_matches('/'))
}

/// Kit directories name `/home/agent`; osbx's own image keeps the agent's
/// home at `home`.
fn rehome(path: &str, home: &str) -> String {
    match path.strip_prefix("/home/agent") {
        Some(rest) if home != "/home/agent" && (rest.is_empty() || rest.starts_with('/')) => format!("{}{rest}", home.trim_end_matches('/')),
        _ => path.to_string(),
    }
}

/// Every profile to materialize. Explicit profiles (`directory` and
/// `filename`) win over a workload's legacy `filename`; a built-in agent
/// always keeps its own profile so its guidance is never lost.
pub fn profiles(entries: &[ContextEntry], agent: &str, home: &str, builtin_agent: bool) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut push = |p: String| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if builtin_agent {
        push(default_profile(agent, home));
        if agent == "t3" {
            for provider in crate::agents::T3_PROVIDERS {
                push(default_profile(provider, home));
            }
        }
    }
    let explicit: Vec<String> = entries
        .iter()
        .filter_map(|e| Some(format!("{}/{}", rehome(e.directory.as_deref()?, home).trim_end_matches('/'), e.filename.as_deref()?)))
        .collect();
    if !explicit.is_empty() {
        explicit.into_iter().for_each(&mut push);
    } else if !builtin_agent {
        match entries.iter().find(|e| e.workload && e.directory.is_none()).and_then(|e| e.filename.clone()) {
            Some(f) => push(format!("{}/{f}", home.trim_end_matches('/'))),
            None => push(default_profile(agent, home)),
        }
    }
    out
}

/// Kit text is prose for the agent; it must not open or close our sections.
pub fn neutralize(text: &str) -> String {
    text.replace("<!-- sbx:", "<!-- (sbx):")
}

/// A kit body loaded into every profile.
pub struct Inline {
    pub kit: String,
    pub body: String,
}

/// A kit guide the agent reads on demand.
pub struct Indexed {
    pub kit: String,
    pub description: String,
    pub path: String,
}

/// `existing` with the managed sections replaced: guidance first, the
/// inline kit bodies, the Kits index, then the user's own text.
pub fn render(existing: &str, guidance: &str, inline: &[Inline], index: &[Indexed]) -> String {
    let user = strip_managed(existing);
    let mut out = format!("{GUIDANCE_START}\n{}\n{GUIDANCE_END}\n", guidance.trim());
    for i in inline {
        let tag = format!("sbx:kit-inline:{}", i.kit);
        out.push_str(&format!("\n<!-- {tag} start -->\n**Kit name:** `{}`\n\n{}\n<!-- {tag} end -->\n", i.kit, neutralize(i.body.trim())));
    }
    if !index.is_empty() {
        out.push_str(&format!(
            "\n{KITS_START}\n## Kits\n\nThese kits are installed in this sandbox. Each has a guide: read it when a task involves the kit.\n\n"
        ));
        for k in index {
            let desc = neutralize(k.description.trim());
            let desc = if desc.is_empty() { String::new() } else { format!(": {}", desc.trim_end_matches('.')) };
            out.push_str(&format!("- **{}**{desc}. Guide: `{}`\n", k.kit, k.path));
        }
        out.push_str(&format!("{KITS_END}\n"));
    }
    if !user.trim().is_empty() {
        out.push_str(&format!("\n{}\n", user.trim()));
    }
    out
}

/// Text outside every `<!-- sbx:… start -->` … `<!-- sbx:… end -->` pair.
/// A start marker without its end is left as text.
pub fn strip_managed(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<&str> = vec![];
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim();
        if let Some(tag) = l.strip_prefix("<!-- sbx:").and_then(|r| r.strip_suffix(" start -->")) {
            let end = format!("<!-- sbx:{tag} end -->");
            if let Some(j) = lines[i + 1..].iter().position(|x| x.trim() == end) {
                i += j + 2;
                continue;
            }
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

/// What the guidance needs to know about a sandbox.
pub struct Facts {
    pub name: String,
    pub workdir: String,
    pub mode: WorkspaceMode,
    /// (host repository, host remote) of a `--clone` sandbox.
    pub clone: Option<(String, String)>,
    pub gpus: String,
    /// The persistent environment file of images that wire one up:
    /// `$CLAUDE_ENV_FILE`, or `$BASH_ENV` in images from before osbx's
    /// system BASH_ENV file (/etc/osbx/bash-env.sh, which loads it).
    pub persistent_env: Option<String>,
    /// The image manages tools with mise (its shims are on `PATH`).
    pub mise: bool,
}

impl Facts {
    pub fn of(rec: &Record) -> Facts {
        Facts {
            name: rec.name.clone(),
            workdir: rec.workdir.clone(),
            mode: rec.mode,
            clone: rec.clone.as_ref().map(|c| (c.repo.display().to_string(), c.remote.clone())),
            gpus: rec.gpus.clone(),
            persistent_env: ["CLAUDE_ENV_FILE", "BASH_ENV"]
                .iter()
                .find_map(|n| rec.env.iter().find(|(k, v)| k == n && !v.is_empty()).map(|(_, v)| v.clone())),
            mise: has_mise(rec),
        }
    }
}

/// Does the sandbox's image manage tools with mise (its shims on `PATH`)?
pub fn has_mise(rec: &Record) -> bool {
    rec.env.iter().any(|(k, v)| k == "PATH" && v.contains("/mise/shims"))
}

/// osbx's runtime guidance (the `sbx:guidance` section).
pub fn guidance(f: &Facts) -> String {
    let n = &f.name;
    let mut g = format!(
        "# osbx sandbox

You are running inside an osbx sandbox named `{n}` (also in `$SANDBOX_NAME`). Run project commands
here. The user runs `osbx` on the host. When a task needs more access, explain what is blocked and
why, give the user the narrowest host command scoped to `{n}`, then retry the original operation
once access is granted. Use this name in place of example sandbox names in the osbx skills.

For repeatable project requirements, propose a mixin in `.sbx/<name>/spec.yaml` and list it in
`sbxenv.yaml` under `kits`. The user can run `osbx kit validate ./.sbx/<name>` and
`osbx kit add {n} ./.sbx/<name>` on the host. Adding a kit recreates the sandbox and restarts
processes. Editing a project file alone does not grant access.

- You are an unprivileged user: there is no root and no `sudo`, so `apt-get install` fails. Install
  into user space instead (`uv`, `pip install --user`, `npm install --prefix ~/.local`, binaries in
  `~/.local/bin`, which is on `PATH`), or ask the user for an image or kit with the tool built in.
- Your home `/sandbox` survives stopping and restarting the sandbox and is deleted with it.
- There is no Docker engine in the sandbox.
"
    );
    if f.mise {
        g.push_str(
            "
## Developer tools (mise)

[mise](https://mise.jdx.dev) manages tool versions here. Prefer it to hand-installed binaries:
`mise use node@22` (or `python@3.12`, `go@1.24`, `rust`, `jq`, `npm:prettier`, `pipx:black`, ...)
installs into your home and pins the version in the project's `mise.toml`; `mise use -g` pins it for
the whole sandbox. The project's mise config (its tools and its `bootstrap` task) was provisioned
when the sandbox was created; after it changes, run `mise install` (and `mise bootstrap --only task`
if the task changed; the other bootstrap parts need root). Every directory is trusted. Each bash
command gets the tools and the `[env]` variables of the mise config for its directory, set when the
shell starts: in `cd sub && node -v`, `node` is still the one for the starting directory, so run it
as a separate command or use `mise x -- node -v`. Other programs go through the shims on `PATH`,
which fall back to the system tools where nothing is pinned.
",
        );
    }
    if let Some(p) = &f.persistent_env {
        g.push_str(&format!(
            "
## Environment persistence

Append `export` lines to `{p}` to keep variables across commands: every bash loads it
(non-interactive, login and interactive shells), and Claude Code sources it before each Bash tool
call. It runs before **every** command, so put only quiet `export` and `PATH`
lines in it: never shell completion scripts or anything that prints.
"
        ));
    }
    g.push_str(&format!(
        "
## Network access

All outbound traffic goes through an egress proxy that allows only the hosts in this sandbox's
policy. There is no UDP at all (no QUIC/HTTP3, no custom DNS servers).

### When a request is blocked

A host outside the policy shows up as **HTTP 403** from the proxy, a refused or reset connection, or
a name that does not resolve. Do not work around it with other mirrors, proxies or disabled TLS
verification. Ask the user to allow the host on their machine:

```bash
osbx policy allow network --sandbox {n} <host>[,<host>…]   # this sandbox only
osbx policy allow network <host>[,<host>…]                   # every sandbox
```

Suggest the `--sandbox` form unless the user wants the host for every sandbox. Rules apply at once,
without a restart: retry after the user confirms. Deny rules win over allow rules, so a host that
stays blocked may have one; `osbx policy ls {n}` shows the rules and `osbx policy log {n}` the recent
blocked and allowed connections. Blocked requests can also wait as approvals, which the user answers
with `osbx policy approval ls` and `osbx policy approval respond <id> --option allow`.

Under an allow-all policy the first connection to a new host fails and is approved within seconds:
wait a few seconds and retry once before reporting a block.

### Credentials

API keys in the environment (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GH_TOKEN`, …) hold
placeholders. The proxy swaps in the real value only on HTTPS requests to that service's hosts, so
SDKs and CLIs work while the secret never enters the sandbox. Never print, log or copy these
values, and never ask the user to paste a key. When a service answers 401, ask the user to store the
secret on the host: `osbx secret set --sandbox {n} <service>` (e.g. `github`, `openai`, `anthropic`), or
`osbx secret set-custom` for other APIs.

### Ports and host services

A server you start is reachable from the host only after the user publishes its port, e.g.
`osbx port publish {n} 8080` (`osbx port ls {n}` shows the host port it got). Services on the host
are at `host.openshell.internal:<port>` once the user allows it:
`osbx policy allow network --sandbox {n} host.openshell.internal:<port>`.
"
    ));
    let gpu = match f.gpus.as_str() {
        "" | "none" => format!(
            "
## GPUs

This sandbox has no GPU. If the task needs one, ask the user to create a new sandbox with
`--gpus 1` on the host. Keep `{n}` until work in its home or private workspace is saved.
"
        ),
        _ => format!(
            "
## GPUs

This sandbox requested `--gpus {}`. Check device visibility and driver support with `nvidia-smi`.
Check the image's `CUDA_VERSION` and run `nvcc --version` if compilation is needed. The CUDA version
in `nvidia-smi` is the driver's maximum. Point model caches (`HF_HOME`,
`TORCH_HOME`) into the workspace to keep downloads when the sandbox is removed.
",
            f.gpus
        ),
    };
    g.push_str(&gpu);
    let w = &f.workdir;
    let ws = match (&f.clone, f.mode) {
        (Some((repo, remote)), _) => format!(
            "Your working directory `{w}` is a **standalone Git clone** of the host repository `{repo}`,
made when the sandbox was created; it does not sync to the host by itself.

- Your commits stay in the sandbox until the user fetches them on the host with
  `git fetch {remote}`, which works only while the sandbox runs. Work that was neither fetched nor
  pushed to a Git host is lost when the sandbox is removed.
- No branch is created for you: run `git checkout -b <branch>` before changing things.
- The host repository is mounted read-only at `{repo}`: `git fetch {repo}` brings in commits the host
  made later."
        ),
        (None, WorkspaceMode::Mount) => format!(
            "`{w}` is the user's directory, mounted live at the same path as on the host: your edits,
commits and branches appear on the host immediately. Commit and push as you would on the host."
        ),
        (None, WorkspaceMode::Copy) => format!(
            "`{w}` is a **copy** of the user's directory. Your changes stay in the sandbox until the user
runs `osbx sync pull {n}` on the host (it merges and never deletes host files)."
        ),
        (None, WorkspaceMode::None) => format!(
            "This sandbox has no workspace: work in `/sandbox`. The user copies files in and out with
`osbx cp` (for example `osbx cp {n}:/sandbox/out ./out`)."
        ),
    };
    g.push_str(&format!("\n## Workspace\n\n{ws}\n"));
    g
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kit: &str, workload: bool) -> ContextEntry {
        ContextEntry { kit: kit.into(), workload, version: 2, inline: workload, ..Default::default() }
    }

    #[test]
    fn profiles_choice() {
        assert_eq!(profiles(&[], "claude", "/sandbox", true), ["/sandbox/.claude/CLAUDE.md"]);
        assert_eq!(profiles(&[], "t3", "/sandbox", true), [
            "/sandbox/AGENTS.md", "/sandbox/.claude/CLAUDE.md", "/sandbox/.codex/AGENTS.md", "/sandbox/.gemini/GEMINI.md",
        ]);
        let mut w = entry("w", true);
        w.filename = Some("AGENTS.md".into());
        assert_eq!(profiles(&[w.clone()], "shell", "/home/agent", false), ["/home/agent/AGENTS.md"]);
        let mut x = entry("codex-mixin", false);
        x.filename = Some("AGENTS.md".into());
        x.directory = Some("/home/agent/.codex".into());
        // Explicit wins over legacy; a built-in agent keeps its own profile.
        assert_eq!(profiles(&[w.clone(), x.clone()], "shell", "/home/agent", false), ["/home/agent/.codex/AGENTS.md"]);
        assert_eq!(profiles(&[x.clone(), x], "claude", "/sandbox", true), ["/sandbox/.claude/CLAUDE.md", "/sandbox/.codex/AGENTS.md"]);
    }

    #[test]
    fn render_keeps_user_text_and_replaces_managed() {
        let first = render("my notes\n", "G1", &[Inline { kit: "w".into(), body: "body <!-- sbx:guidance end -->".into() }], &[
            Indexed { kit: "gh".into(), description: "GitHub CLI.".into(), path: "/p/gh.md".into() },
        ]);
        assert!(first.starts_with(GUIDANCE_START));
        assert!(first.contains("**Kit name:** `w`") && first.contains("<!-- (sbx):guidance end -->"));
        assert!(first.contains("- **gh**: GitHub CLI. Guide: `/p/gh.md`"));
        assert!(first.trim_end().ends_with("my notes"));
        // Re-rendering replaces every managed section and keeps the user's text once.
        let second = render(&format!("{first}\nmore notes\n"), "G2", &[], &[]);
        assert!(!second.contains("G1") && second.contains("G2") && !second.contains(KITS_START) && !second.contains("Kit name"));
        assert_eq!(second.matches("my notes").count(), 1);
        assert!(second.contains("more notes"));
        // An unterminated marker is user text, not a section to delete.
        assert!(strip_managed("<!-- sbx:x start -->\nkeep").contains("keep"));
    }

    #[test]
    fn guidance_follows_the_sandbox() {
        let f = Facts { name: "claude-app".into(), workdir: "/w/app".into(), mode: WorkspaceMode::Mount, clone: None, gpus: "all".into(), persistent_env: None, mise: false };
        let g = guidance(&f);
        assert!(g.contains("--sandbox claude-app") && g.contains("nvidia-smi") && g.contains("mounted live"));
        assert!(g.contains("osbx kit add claude-app") && g.contains("osbx secret set --sandbox claude-app"));
        assert!(!g.contains("Environment persistence") && !g.contains("mise"));
        let f = Facts { gpus: "none".into(), clone: Some(("/w/app".into(), "sandbox-claude-app".into())), persistent_env: Some("/sandbox/.p.sh".into()), mise: true, ..f };
        let g = guidance(&f);
        assert!(g.contains("no GPU") && g.contains("git fetch sandbox-claude-app") && g.contains("/sandbox/.p.sh"));
        assert!(g.contains("mise use node@22"));
    }
}
