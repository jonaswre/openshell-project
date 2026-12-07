//! sbx secrets on OpenShell providers.
//!
//! Each sbx service maps to an OpenShell provider profile `osbx-<service>`
//! (credential env vars, the API hosts that may receive the credential, and
//! the header it goes in). `secret set` creates a provider instance:
//! `osbx-<service>` (global) or `osbx-<service>--<sandbox id>` (scoped).
//! Sandboxes see a placeholder in the env var; OpenShell's proxy substitutes
//! the real value only for requests to the declared hosts, as sbx does.

use crate::openshell::{Openshell, s};
use crate::{assets, state};
use anyhow::{Context, Result, bail};
use serde::Serialize;

#[derive(Debug, Clone, Copy)]
pub struct Service {
    pub name: &'static str,
    pub env: &'static [&'static str],
    pub hosts: &'static [&'static str],
    /// Header that carries the credential; `None` = `Authorization`.
    pub header: Option<&'static str>,
}

pub const SERVICES: &[Service] = &[
    Service {
        name: "anthropic",
        env: &["ANTHROPIC_API_KEY"],
        hosts: &["api.anthropic.com", "console.anthropic.com", "claude.ai", "mcp-proxy.anthropic.com"],
        header: Some("x-api-key"),
    },
    Service {
        name: "copilot",
        env: &["COPILOT_GITHUB_TOKEN"],
        hosts: &["api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com", "copilot.github.com", "api.github.com"],
        header: None,
    },
    Service {
        name: "cursor",
        env: &["CURSOR_API_KEY"],
        hosts: &["api2.cursor.sh", "api3.cursor.sh", "repo42.cursor.sh", "cursor.com"],
        header: None,
    },
    Service { name: "devin", env: &["DEVIN_API_KEY"], hosts: &["api.devin.ai", "app.devin.ai"], header: None },
    Service {
        name: "droid",
        env: &["FACTORY_API_KEY"],
        hosts: &["api.factory.ai", "app.factory.ai", "relay.factory.ai"],
        header: None,
    },
    Service {
        name: "github",
        env: &["GH_TOKEN", "GITHUB_TOKEN"],
        hosts: &["api.github.com", "github.com", "raw.githubusercontent.com", "gist.github.com", "copilot.github.com", "api.githubcopilot.com"],
        header: None,
    },
    Service {
        name: "google",
        env: &["GOOGLE_API_KEY", "GEMINI_API_KEY"],
        hosts: &["generativelanguage.googleapis.com", "oauth2.googleapis.com", "aiplatform.googleapis.com", "vertexai.googleapis.com"],
        header: Some("x-goog-api-key"),
    },
    Service { name: "groq", env: &["GROQ_API_KEY"], hosts: &["api.groq.com"], header: None },
    Service { name: "mistral", env: &["MISTRAL_API_KEY"], hosts: &["api.mistral.ai"], header: None },
    Service {
        name: "nebius",
        env: &["NEBIUS_API_KEY"],
        hosts: &["api.studio.nebius.com", "api.tokenfactory.nebius.com"],
        header: None,
    },
    Service {
        name: "openai",
        env: &["OPENAI_API_KEY"],
        hosts: &["api.openai.com", "openai.com", "chatgpt.com", "www.chatgpt.com"],
        header: None,
    },
    Service { name: "openrouter", env: &["OPENROUTER_API_KEY"], hosts: &["openrouter.ai"], header: None },
    Service { name: "xai", env: &["XAI_API_KEY"], hosts: &["api.x.ai"], header: None },
];

/// A credential service declared by a kit (`credential@1`, v2
/// `credentials`), remembered so `secret set SERVICE` accepts it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct KitService {
    pub env: Vec<String>,
    pub hosts: Vec<String>,
    pub header: Option<String>,
}

fn kit_services_path() -> std::path::PathBuf {
    state::state_dir().join("kit-services.json")
}

pub fn kit_services() -> std::collections::BTreeMap<String, KitService> {
    std::fs::read_to_string(kit_services_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn register_kit_service(name: &str, svc: KitService) -> Result<()> {
    if SERVICES.iter().any(|s| s.name == name) {
        return Ok(());
    }
    let mut all = kit_services();
    if all.get(name) == Some(&svc) {
        return Ok(());
    }
    all.insert(name.into(), svc);
    std::fs::create_dir_all(state::state_dir())?;
    std::fs::write(kit_services_path(), serde_json::to_string_pretty(&all)?)?;
    Ok(())
}

/// Variable for a kit service that names none: `my-api` -> `MY_API_API_KEY`.
pub fn default_env(service: &str) -> String {
    let s: String = service.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    format!("{s}_API_KEY")
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

pub fn find(name: &str) -> Option<&'static Service> {
    if let Some(s) = SERVICES.iter().find(|s| s.name == name) {
        return Some(s);
    }
    let mut k = kit_services().remove(name)?;
    if k.env.is_empty() {
        k.env.push(default_env(name));
    }
    let env: Vec<&'static str> = k.env.into_iter().map(leak).collect();
    let hosts: Vec<&'static str> = k.hosts.into_iter().map(leak).collect();
    Some(Box::leak(Box::new(Service {
        name: leak(name.to_string()),
        env: Box::leak(env.into_boxed_slice()),
        hosts: Box::leak(hosts.into_boxed_slice()),
        header: k.header.map(leak),
    })))
}

pub fn service_names() -> String {
    let mut v: Vec<String> = SERVICES.iter().map(|s| s.name.to_string()).collect();
    v.extend(kit_services().into_keys());
    v.join(", ")
}

pub const PREFIX: &str = "osbx-";
const CUSTOM: &str = "osbx-custom-";

pub fn provider_name(service: &str, sandbox_id: Option<&str>) -> String {
    match sandbox_id {
        Some(id) => format!("{PREFIX}{service}--{id}"),
        None => format!("{PREFIX}{service}"),
    }
}

/// A stored secret, decoded from its provider name.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Stored {
    pub provider: String,
    pub service: String,
    /// sbx sandbox name; `None` = global.
    pub sandbox: Option<String>,
    pub custom: bool,
    /// OAuth tokens (gateway-refreshed) rather than an API key.
    #[serde(default)]
    pub oauth: bool,
}

pub const OAUTH_PREFIX: &str = "osbx-oauth-";
pub const MCP_PREFIX: &str = "osbx-mcp-";

pub fn decode(provider: &str) -> Option<Stored> {
    if let Some(svc) = provider.strip_prefix(OAUTH_PREFIX) {
        return Some(Stored { provider: provider.into(), service: svc.into(), sandbox: None, custom: false, oauth: true });
    }
    if let Some(name) = provider.strip_prefix(MCP_PREFIX) {
        return Some(Stored { provider: provider.into(), service: format!("mcp:{name}"), sandbox: None, custom: true, oauth: true });
    }
    let rest = provider.strip_prefix(PREFIX)?;
    let (body, custom) = match rest.strip_prefix("custom-") {
        Some(b) => (b, true),
        None => (rest, false),
    };
    let (service, id) = match body.split_once("--") {
        Some((svc, id)) => (svc, Some(id)),
        None => (body, None),
    };
    if !custom && find(service).is_none() {
        return None;
    }
    let sandbox = id.map(|id| state::find(id).map(|r| r.name).unwrap_or_else(|| id.to_string()));
    Some(Stored { provider: provider.into(), service: service.into(), sandbox, custom, oauth: false })
}

pub fn stored(os: &Openshell) -> Vec<Stored> {
    let mut v: Vec<Stored> = os.provider_names().iter().filter_map(|p| decode(p)).collect();
    v.sort_by(|a, b| (&a.sandbox, &a.service).cmp(&(&b.sandbox, &b.service)));
    v
}

/// Providers to attach to a new sandbox: every global secret.
pub fn global_providers(os: &Openshell) -> Vec<String> {
    // MCP tokens attach only where their server is loaded.
    stored(os).into_iter().filter(|s| s.sandbox.is_none() && !s.service.starts_with("mcp:")).map(|s| s.provider).collect()
}

fn profile_yaml(id: &str, display: &str, env: &[&str], hosts: &[String], header: Option<&str>) -> String {
    let header = header.unwrap_or("Authorization");
    let mut y = format!(
        "id: {id}\ndisplay_name: {display}\ndescription: osbx secret {display}\ncategory: inference\n\
         inference_capable: false\ncredentials:\n  - name: api_key\n    description: {display} credential\n\
         \x20   env_vars: [{}]\n    required: true\n    auth_style: header\n    header_name: {header}\n\
         discovery:\n  credentials: [api_key]\nendpoints:\n",
        env.join(", ")
    );
    for h in hosts {
        y.push_str(&format!("  - {{ host: \"{h}\", port: 443, protocol: rest, access: full, enforcement: enforce }}\n"));
    }
    y.push_str("binaries: [\"/**\"]\n");
    y
}

/// Import a profile, or update it in place when it already exists and
/// differs (updates must carry the current `resource_version`).
fn ensure_profile(os: &Openshell, id: &str, yaml: &str) -> Result<()> {
    let path = assets::materialize(&state::state_dir().join("profiles"), &format!("{id}.yaml"), yaml)?;
    let p = path.to_string_lossy().to_string();
    if os.run_quiet(&s(&["profile", "import", "-f", &p])).is_ok() {
        return Ok(());
    }
    let current = os.stdout(&s(&["profile", "export", id, "-o", "json"])).with_context(|| format!("importing provider profile {id}"))?;
    let cur: serde_json::Value = serde_json::from_str(&current).context("parsing the exported profile")?;
    let want: serde_json::Value = serde_json::to_value(serde_yaml::from_str::<serde_yaml::Value>(yaml)?)?;
    let same = ["credentials", "endpoints", "binaries"].iter().all(|k| normalize(&cur[k]) == normalize(&want[k]));
    if same {
        return Ok(());
    }
    let version = cur["resource_version"].as_u64().unwrap_or(1);
    let versioned = assets::materialize(
        &state::state_dir().join("profiles"),
        &format!("{id}.update.yaml"),
        &format!("resource_version: {version}\n{yaml}"),
    )?;
    os.run_quiet(&s(&["profile", "update", id, "-f", &versioned.to_string_lossy()]))
        .with_context(|| format!("updating provider profile {id}"))
}

/// Compare profile sections ignoring fields the gateway fills in.
fn normalize(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(m) => serde_json::Value::Object(
            m.iter().filter(|(_, x)| !x.is_null() && *x != &serde_json::json!(false) && *x != &serde_json::json!([])).map(|(k, x)| (k.clone(), normalize(x))).collect(),
        ),
        serde_json::Value::Array(a) => serde_json::Value::Array(a.iter().map(normalize).collect()),
        other => other.clone(),
    }
}

pub fn ensure_service_profile(os: &Openshell, svc: &Service) -> Result<String> {
    let id = format!("{PREFIX}{}", svc.name);
    let hosts: Vec<String> = svc.hosts.iter().map(|h| h.to_string()).collect();
    ensure_profile(os, &id, &profile_yaml(&id, svc.name, svc.env, &hosts, svc.header))?;
    Ok(id)
}

/// Create or update provider `name` of profile `profile` with `value` in env
/// var `env` (passed through the child environment, never argv).
pub fn upsert(os: &Openshell, name: &str, profile: &str, env: &str, value: &str, exists: bool) -> Result<()> {
    let cred = vec![(env.to_string(), value.to_string())];
    if exists {
        os.run_quiet_env(&s(&["provider", "update", name, "--credential", env]), &cred)
    } else {
        os.run_quiet_env(&s(&["provider", "create", "--name", name, "--type", profile, "--credential", env]), &cred)
    }
}

pub fn attach(os: &Openshell, sandbox_id: &str, provider: &str) -> Result<()> {
    os.run_quiet(&s(&["sandbox", "provider", "attach", sandbox_id, provider, "--wait"]))
}

pub fn detach(os: &Openshell, sandbox_id: &str, provider: &str) {
    let _ = os.run_quiet(&s(&["sandbox", "provider", "detach", sandbox_id, provider]));
}

/// Make the right provider for `service` active on each running sandbox:
/// a sandbox-scoped secret wins over the global one.
pub fn sync_attachments(os: &Openshell, service: &str) {
    let all: Vec<Stored> = stored(os).into_iter().filter(|s| !s.oauth).collect();
    let global = all.iter().find(|s| s.service == service && s.sandbox.is_none() && !s.custom);
    for rec in state::all() {
        let scoped = all.iter().find(|s| s.service == service && s.sandbox.as_deref() == Some(&rec.name));
        let want = scoped.or(global);
        for s in all.iter().filter(|s| s.service == service) {
            if Some(s) != want {
                detach(os, &rec.id, &s.provider);
            }
        }
        if let Some(w) = want {
            if let Err(e) = attach(os, &rec.id, &w.provider) {
                if os.verbose {
                    eprintln!("osbx: attaching {} to {}: {e:#}", w.provider, rec.name);
                }
            }
        }
    }
}

/// Every host a stored or built-in credential can be sent to.
pub fn credential_hosts() -> Vec<String> {
    let mut v: Vec<String> = SERVICES.iter().flat_map(|s| s.hosts.iter().map(|h| h.to_string())).collect();
    v.extend(kit_services().into_values().flat_map(|k| k.hosts));
    v.extend(["auth.openai.com", "ab.chatgpt.com"].iter().map(|h| h.to_string()));
    for e in std::fs::read_dir(state::state_dir().join("profiles")).into_iter().flatten().filter_map(|e| e.ok()) {
        if !e.file_name().to_string_lossy().starts_with(PREFIX) {
            continue;
        }
        let text = std::fs::read_to_string(e.path()).unwrap_or_default();
        if let Ok(y) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
            for ep in y["endpoints"].as_sequence().into_iter().flatten() {
                if let Some(h) = ep["host"].as_str() {
                    v.push(h.to_string());
                }
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

/// Resolve a dynamic secret source now (osbx has no background refresh).
pub fn resolve_source(reference: Option<&str>, command: Option<&str>, show_error: bool) -> Result<Option<String>> {
    let run = |cmd: &mut std::process::Command, what: &str| -> Result<String> {
        let tmp = std::env::temp_dir();
        let o = cmd.current_dir(&tmp).output().with_context(|| format!("running {what}"))?;
        if !o.status.success() {
            let err = if show_error { format!(": {}", String::from_utf8_lossy(&o.stderr).trim()) } else { String::new() };
            bail!("{what} failed ({}){err}", o.status);
        }
        let v = String::from_utf8_lossy(&o.stdout).trim_end_matches(['\n', '\r']).to_string();
        if v.is_empty() {
            bail!("{what} printed nothing");
        }
        Ok(v)
    };
    if let Some(r) = reference {
        if r.starts_with("op://") {
            return run(std::process::Command::new("op").args(["read", r]), "op read").map(Some);
        }
        if r.starts_with("arn:aws:secretsmanager:") {
            return run(
                std::process::Command::new("aws").args([
                    "secretsmanager", "get-secret-value", "--secret-id", r, "--query", "SecretString", "--output", "text",
                ]),
                "aws secretsmanager get-secret-value",
            )
            .map(Some);
        }
        bail!("--ref must be a 1Password op:// reference or an AWS Secrets Manager ARN");
    }
    if let Some(c) = command {
        return run(std::process::Command::new("sh").args(["-c", c]), "the --command source").map(Some);
    }
    Ok(None)
}

/// Custom secret profile/provider name.
pub fn custom_name(name: &str, sandbox_id: Option<&str>) -> String {
    match sandbox_id {
        Some(id) => format!("{CUSTOM}{name}--{id}"),
        None => format!("{CUSTOM}{name}"),
    }
}

pub fn ensure_custom_profile(os: &Openshell, name: &str, env: &str, hosts: &[String], header: &str) -> Result<String> {
    let id = format!("{CUSTOM}{name}");
    ensure_profile(os, &id, &profile_yaml(&id, name, &[env], hosts, Some(header)))?;
    Ok(id)
}

/// Profile for a refreshable OAuth credential set.
pub fn oauth_profile_yaml(id: &str, display: &str, creds: &[(&str, &str, &str, Option<&str>)], token_url: &str, hosts: &[String], with_secret: bool) -> String {
    let mut y = format!("id: {id}\ndisplay_name: \"{display}\"\ndescription: osbx OAuth secret\ncategory: agent\ninference_capable: false\ncredentials:\n");
    for (i, (name, env, style, header)) in creds.iter().enumerate() {
        y.push_str(&format!("  - name: {name}\n    env_vars: [{env}]\n    required: true\n    auth_style: {style}\n"));
        if let Some(h) = header {
            y.push_str(&format!("    header_name: {h}\n"));
        }
        if i == 0 {
            y.push_str(&format!("    refresh:\n      strategy: oauth2_refresh_token\n      token_url: {token_url}\n      refresh_before: \"300s\"\n      material:\n        - name: client_id\n          required: true\n        - name: refresh_token\n          required: true\n          secret: true\n"));
            if with_secret {
                y.push_str("        - name: client_secret\n          required: true\n          secret: true\n");
            }
        }
    }
    y.push_str("endpoints:\n");
    for h in hosts {
        let (host, port) = match h.rsplit_once(':') {
            Some((x, p)) if p.parse::<u16>().is_ok() => (x, p.parse::<u16>().unwrap()),
            _ => (h.as_str(), 443),
        };
        y.push_str(&format!("  - {{ host: \"{host}\", port: {port}, protocol: rest, access: full, enforcement: enforce }}\n"));
    }
    y.push_str("binaries: [\"/**\"]\n");
    y
}

pub fn ensure_profile_pub(os: &Openshell, id: &str, yaml: &str) -> Result<()> {
    ensure_profile(os, id, yaml)
}

/// Create/update an OAuth provider and hand refresh to the gateway.
#[allow(clippy::too_many_arguments)]
pub fn store_oauth(
    os: &Openshell,
    provider: &str,
    profile: &str,
    creds: &[(String, String)],
    refresh_key: &str,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: Option<&str>,
    expires_in: Option<u64>,
) -> Result<()> {
    let exists = os.provider_names().iter().any(|p| p == provider);
    let mut args = if exists { s(&["provider", "update", provider]) } else { s(&["provider", "create", "--name", provider, "--type", profile]) };
    for (k, _) in creds {
        args.extend(["--credential".into(), k.clone()]);
    }
    os.run_quiet_env(&args, creds)?;
    if let Some(rt) = refresh_token {
        let mut a = s(&["provider", "refresh", "configure", provider, "--credential-key", refresh_key, "--strategy", "oauth2-refresh-token", "--material", &format!("client_id={client_id}"), "--secret-material-env", "refresh_token=OSBX_RT"]);
        let mut env = vec![("OSBX_RT".to_string(), rt.to_string())];
        if let Some(sec) = client_secret {
            a.extend(["--secret-material-env".into(), "client_secret=OSBX_CS".into()]);
            env.push(("OSBX_CS".into(), sec.into()));
        }
        if let Some(e) = expires_in {
            a.extend(["--credential-expires-at".into(), ((crate::netpolicy::now() + e) * 1000).to_string()]);
        }
        os.run_quiet_env(&a, &env)?;
    }
    Ok(())
}

/// Last four characters of a value, for import previews.
pub fn preview(v: &str) -> String {
    let n = v.chars().count();
    let tail: String = v.chars().skip(n.saturating_sub(4)).collect();
    format!("…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_roundtrip() {
        assert_eq!(provider_name("anthropic", None), "osbx-anthropic");
        let d = decode("osbx-anthropic").unwrap();
        assert_eq!((d.service.as_str(), d.sandbox.is_none(), d.custom), ("anthropic", true, false));
        let d = decode("osbx-openai--my-sb").unwrap();
        assert_eq!(d.sandbox.as_deref(), Some("my-sb"));
        assert!(decode("osbx-custom-npm").unwrap().custom);
        assert!(decode("osbx-unknown").is_none());
        assert!(decode("claude").is_none());
    }

    #[test]
    fn profile() {
        let y = profile_yaml("osbx-xai", "xai", &["XAI_API_KEY"], &["api.x.ai".into()], None);
        assert!(y.contains("env_vars: [XAI_API_KEY]"));
        assert!(y.contains("header_name: Authorization"));
        assert!(y.contains("host: \"api.x.ai\""));
        let v: serde_yaml::Value = serde_yaml::from_str(&y).unwrap();
        assert_eq!(v["binaries"][0], "/**");
    }
}
