//! sbx `mcp`: a local registry of MCP servers, loaded into sandboxes through
//! the agent's own MCP configuration. Remote (`--url`) servers are reached
//! through the sandbox network policy; host stdio (`--command`) servers are
//! started inside the sandbox when the command exists there.

use crate::state;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Server {
    pub name: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub dir: Option<String>,
    /// `Name: value` headers.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Sandboxes the server is loaded into.
    #[serde(default)]
    pub loaded: Vec<String>,
    /// Authorized with OAuth (token held by an OpenShell provider).
    #[serde(default)]
    pub oauth: bool,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub no_scope: bool,
    #[serde(default)]
    pub auth_server: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub callback_port: Option<u16>,
}

impl Server {
    /// Provider (and profile) holding the server's OAuth token.
    pub fn provider(&self) -> String {
        let n: String = self.name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
        format!("{}{n}", crate::secrets::MCP_PREFIX)
    }
    /// Env var carrying the token placeholder in sandboxes.
    pub fn token_env(&self) -> String {
        let n: String = self.name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
        format!("OSBX_MCP_{n}_TOKEN")
    }
    pub fn transport(&self) -> &'static str {
        if self.url.is_some() { "http" } else { "stdio" }
    }
    pub fn host(&self) -> Option<String> {
        let u = self.url.as_deref()?;
        crate::netpolicy::split_target(u).ok().map(|(h, p, ..)| if p == 443 || p == 80 { h } else { format!("{h}:{p}") })
    }
}

fn path() -> std::path::PathBuf {
    state::config_dir().join("mcp.json")
}

pub fn load_all() -> BTreeMap<String, Server> {
    std::fs::read_to_string(path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn save_all(m: &BTreeMap<String, Server>) -> Result<()> {
    let p = path();
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, serde_json::to_string_pretty(m)?).with_context(|| format!("writing {}", p.display()))
}

pub fn get(name: &str) -> Result<Server> {
    load_all().remove(name).with_context(|| format!("no MCP server {name:?} (register it with `osbx mcp add`)"))
}

/// The agent command that registers `srv` (run inside the sandbox).
pub fn add_command(agent: &str, srv: &Server, bearer: Option<&str>) -> Result<Vec<String>> {
    let mut v: Vec<String> = match agent {
        "claude" => vec!["claude".into(), "mcp".into(), "add".into(), "--scope".into(), "user".into()],
        "codex" => vec!["codex".into(), "mcp".into(), "add".into()],
        "gemini" => vec!["gemini".into(), "mcp".into(), "add".into(), "--scope".into(), "user".into()],
        other => bail!("osbx cannot configure MCP servers for {other}; configure them inside the sandbox"),
    };
    match (&srv.url, &srv.command) {
        (Some(url), _) => match agent {
            "codex" => {
                v.extend([srv.name.clone(), "--url".into(), url.clone()]);
                if bearer.is_some() {
                    v.extend(["--bearer-token-env-var".into(), srv.token_env()]);
                }
            }
            _ => {
                // `--header` takes several values: keep it after NAME URL.
                v.extend(["--transport".into(), "http".into(), srv.name.clone(), url.clone()]);
                for h in &srv.headers {
                    v.extend(["--header".into(), h.clone()]);
                }
                if let Some(b) = bearer {
                    v.extend(["--header".into(), format!("Authorization: Bearer {b}")]);
                }
            }
        },
        (None, Some(cmd)) => {
            v.push(srv.name.clone());
            v.push("--".into());
            v.push(cmd.clone());
            v.extend(srv.args.iter().cloned());
        }
        (None, None) => bail!("MCP server {} has neither --url nor --command", srv.name),
    }
    Ok(v)
}

pub fn remove_command(agent: &str, name: &str) -> Result<Vec<String>> {
    Ok(match agent {
        "claude" => vec!["claude".into(), "mcp".into(), "remove".into(), "--scope".into(), "user".into(), name.into()],
        "codex" => vec!["codex".into(), "mcp".into(), "remove".into(), name.into()],
        "gemini" => vec!["gemini".into(), "mcp".into(), "remove".into(), "--scope".into(), "user".into(), name.into()],
        other => bail!("osbx cannot configure MCP servers for {other}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        let srv = Server { name: "notion".into(), url: Some("https://mcp.notion.com/mcp".into()), ..Default::default() };
        assert_eq!(
            add_command("claude", &srv, None).unwrap().join(" "),
            "claude mcp add --scope user --transport http notion https://mcp.notion.com/mcp"
        );
        assert_eq!(srv.host().as_deref(), Some("mcp.notion.com"));
        let local = Server { name: "fs".into(), command: Some("npx".into()), args: vec!["-y".into(), "x".into()], ..Default::default() };
        assert_eq!(add_command("codex", &local, None).unwrap().join(" "), "codex mcp add fs -- npx -y x");
        assert!(add_command("droid", &local, None).is_err());
    }
}
