//! Built-in launch targets for `osbx run AGENT`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agent {
    pub name: &'static str,
    /// Always-present command prefix (sbx's image ENTRYPOINT).
    pub entry: &'static [&'static str],
    /// Default arguments (sbx's CMD), replaced when the first forwarded
    /// argument is not a flag.
    pub defaults: &'static [&'static str],
    /// The subset of `defaults` that disables the agent's own permission
    /// prompts; `--no-yolo` drops them.
    pub yolo: &'static [&'static str],
    /// sbx secret services the agent uses, for hints.
    pub services: &'static [&'static str],
}

/// Providers enabled by the T3 configuration in the agent image.
pub const T3_PROVIDERS: &[&str] = &["claude", "codex", "antigravity"];

pub const AGENTS: &[Agent] = &[
    Agent {
        name: "claude",
        entry: &["claude"],
        defaults: &["--dangerously-skip-permissions"],
        yolo: &["--dangerously-skip-permissions"],
        services: &["anthropic"],
    },
    Agent {
        name: "codex",
        entry: &["codex"],
        defaults: &["--dangerously-bypass-approvals-and-sandbox"],
        yolo: &["--dangerously-bypass-approvals-and-sandbox"],
        services: &["openai"],
    },
    Agent {
        name: "antigravity",
        entry: &["agy"],
        defaults: &["--dangerously-skip-permissions"],
        yolo: &["--dangerously-skip-permissions"],
        services: &[],
    },
    Agent {
        name: "t3",
        // `t3 serve` skips workspace registration, even in a project directory.
        entry: &["t3", "--no-browser", "--host", "127.0.0.1", "--auto-bootstrap-project-from-cwd"],
        defaults: &[],
        yolo: &[],
        services: &["anthropic", "openai"],
    },
    Agent { name: "copilot", entry: &["copilot"], defaults: &["--yolo"], yolo: &["--yolo"], services: &["github"] },
    Agent { name: "cursor", entry: &["cursor-agent"], defaults: &["--yolo"], yolo: &["--yolo"], services: &["cursor"] },
    Agent {
        name: "devin",
        entry: &["devin"],
        defaults: &["--permission-mode", "dangerous", "--respect-workspace-trust=false"],
        yolo: &["--permission-mode", "dangerous"],
        services: &["devin"],
    },
    Agent {
        name: "docker-agent",
        entry: &["docker-agent", "run"],
        defaults: &["--yolo"],
        yolo: &["--yolo"],
        services: &["openai", "anthropic", "google", "xai", "nebius", "mistral", "openrouter"],
    },
    Agent { name: "droid", entry: &["droid"], defaults: &[], yolo: &[], services: &["droid"] },
    Agent { name: "kiro", entry: &["kiro-cli", "chat", "--trust-all-tools"], defaults: &[], yolo: &[], services: &[] },
    Agent {
        name: "opencode",
        entry: &["opencode"],
        defaults: &[],
        yolo: &[],
        services: &["openai", "anthropic", "google", "xai", "groq", "openrouter"],
    },
    Agent { name: "gemini", entry: &["gemini"], defaults: &["--yolo"], yolo: &["--yolo"], services: &["google"] },
    Agent { name: "shell", entry: &["bash"], defaults: &["-l"], yolo: &[], services: &[] },
];

pub fn find(name: &str) -> Option<&'static Agent> {
    AGENTS.iter().find(|a| a.name == name)
}

pub fn names() -> String {
    AGENTS.iter().map(|a| a.name).collect::<Vec<_>>().join(", ")
}

impl Agent {
    /// sbx argument forwarding: no args → entry + defaults; first arg is a
    /// flag → entry + defaults + args; otherwise entry + args.
    pub fn argv(&self, yolo: bool, extra: &[String]) -> Vec<String> {
        let mut v: Vec<String> = self.entry.iter().map(|s| s.to_string()).collect();
        let keep_defaults = extra.first().is_none_or(|a| a.starts_with('-'));
        if keep_defaults {
            let mut d: Vec<&str> = self.defaults.to_vec();
            if !yolo {
                // Drop each yolo token once (handles `--permission-mode dangerous`).
                for y in self.yolo {
                    if let Some(i) = d.iter().position(|x| x == y) {
                        d.remove(i);
                    }
                }
            }
            v.extend(d.iter().map(|s| s.to_string()));
        }
        v.extend(extra.iter().cloned());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn forwarding_rules() {
        let c = find("claude").unwrap();
        assert_eq!(c.argv(true, &[]), ["claude", "--dangerously-skip-permissions"]);
        assert_eq!(c.argv(true, &s(&["-c"])), ["claude", "--dangerously-skip-permissions", "-c"]);
        assert_eq!(c.argv(true, &s(&["explain"])), ["claude", "explain"]);
        assert_eq!(c.argv(false, &[]), ["claude"]);
        let agy = find("antigravity").unwrap();
        assert_eq!(agy.argv(false, &[]), ["agy"]);
        assert_eq!(agy.argv(true, &s(&["login", "--no-browser"])), ["agy", "login", "--no-browser"]);
        assert_eq!(agy.argv(true, &s(&["-p", "review"])), ["agy", "--dangerously-skip-permissions", "-p", "review"]);
        let sh = find("shell").unwrap();
        assert_eq!(sh.argv(true, &s(&["-c", "echo hi"])), ["bash", "-l", "-c", "echo hi"]);
        assert_eq!(sh.argv(true, &s(&["script.sh"])), ["bash", "script.sh"]);
        let k = find("kiro").unwrap();
        assert_eq!(k.argv(true, &s(&["explain"])), ["kiro-cli", "chat", "--trust-all-tools", "explain"]);
        let d = find("devin").unwrap();
        assert_eq!(d.argv(false, &[]), ["devin", "--respect-workspace-trust=false"]);
    }

    #[test]
    fn sbx_agents_present() {
        for a in ["claude", "codex", "copilot", "cursor", "devin", "docker-agent", "droid", "kiro", "opencode", "shell"] {
            assert!(find(a).is_some(), "{a}");
        }
        assert!(find("nope").is_none());
    }
}
