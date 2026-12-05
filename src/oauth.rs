//! OAuth on the host: the ChatGPT login behind `secret set openai --oauth`
//! and MCP server authorization (`mcp auth`). Tokens go to OpenShell
//! providers with gateway-side refresh; sandboxes only see placeholders.
//! HTTP uses the host's `curl`, so osbx needs no TLS stack of its own.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use sha2::Digest;
use std::io::{BufRead, BufReader, Write};
use std::process::Command;

pub const OPENAI_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const OPENAI_ISSUER: &str = "https://auth.openai.com";
const OPENAI_PORT: u16 = 1455;

#[derive(Debug, Clone, Default)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_in: Option<u64>,
    pub account_id: Option<String>,
}

pub fn b64url(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    let mut out = vec![];
    for c in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, b) in c.iter().enumerate() {
            n |= val(*b)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if c.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if c.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    }
    b
}

/// (verifier, S256 challenge)
pub fn pkce() -> (String, String) {
    let v = b64url(&random(48));
    let c = b64url(&sha2::Sha256::digest(v.as_bytes()));
    (v, c)
}

pub fn jwt_claims(token: &str) -> Value {
    token.split('.').nth(1).and_then(b64url_decode).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

fn query(params: &[(&str, &str)]) -> String {
    params.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
}

/// HTTP via curl: (status, headers, body).
fn http(method: &str, url: &str, headers: &[(&str, &str)], body: Option<(&str, String)>) -> Result<(u16, String, String)> {
    let mut c = Command::new("curl");
    c.args(["-sS", "--max-time", "30", "-X", method, "-D", "-", "-o", "-", "-w", "\n__OSBX_STATUS__%{http_code}"]);
    for (k, v) in headers {
        c.args(["-H", &format!("{k}: {v}")]);
    }
    if let Some((ct, _)) = &body {
        c.args(["-H", &format!("Content-Type: {ct}"), "--data-binary", "@-"]);
    }
    c.arg(url);
    c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = c.spawn().context("OAuth needs curl on the host")?;
    if let Some((_, b)) = body {
        child.stdin.take().unwrap().write_all(b.as_bytes())?;
    } else {
        drop(child.stdin.take());
    }
    let o = child.wait_with_output()?;
    if !o.status.success() {
        bail!("{method} {url}: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    let (rest, status) = text.rsplit_once("\n__OSBX_STATUS__").context("unexpected curl output")?;
    let status: u16 = status.trim().parse().unwrap_or(0);
    // Headers then body (curl writes all header blocks, e.g. after redirects).
    let split = rest.rfind("\r\n\r\n").map(|i| i + 4).unwrap_or(0);
    let (h, b) = rest.split_at(split);
    Ok((status, h.to_string(), b.to_string()))
}

fn json_of(status: u16, body: &str, what: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(body).with_context(|| format!("{what}: HTTP {status}, not JSON"))?;
    if !(200..300).contains(&status) {
        bail!("{what}: HTTP {status}: {}", v.get("error_description").or(v.get("error")).cloned().unwrap_or(v.clone()));
    }
    Ok(v)
}

fn open_browser(url: &str) {
    eprintln!("Open this URL to sign in:\n\n  {url}\n");
    for b in ["xdg-open", "open", "wslview"] {
        if Command::new(b).arg(url).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().is_ok() {
            break;
        }
    }
}

/// Wait for the OAuth redirect on 127.0.0.1:`port` and return the code.
fn await_code(listener: std::net::TcpListener, state: &str) -> Result<String> {
    listener.set_nonblocking(false)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    loop {
        if std::time::Instant::now() > deadline {
            bail!("timed out waiting for the browser sign-in");
        }
        let (mut stream, _) = listener.accept()?;
        let mut line = String::new();
        BufReader::new(stream.try_clone()?).read_line(&mut line)?;
        let target = line.split_whitespace().nth(1).unwrap_or("");
        let q = target.split_once('?').map(|(_, q)| q).unwrap_or("");
        let params: Vec<(String, String)> = q
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), percent_decode(v)))
            .collect();
        let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let (status, msg, result) = match (get("code"), get("error")) {
            (Some(code), _) if get("state").as_deref() == Some(state) => ("200 OK", "Signed in. You can close this window and return to the terminal.", Some(Ok(code))),
            (Some(_), _) => ("400 Bad Request", "State mismatch; sign-in refused.", Some(Err(anyhow::anyhow!("OAuth state mismatch")))),
            (None, Some(e)) => ("400 Bad Request", "Sign-in failed.", Some(Err(anyhow::anyhow!("sign-in failed: {e} {}", get("error_description").unwrap_or_default())))),
            _ => ("404 Not Found", "", None),
        };
        let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><p>{msg}</p></body></html>");
        if let Some(r) = result {
            return r;
        }
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn tokens_of(v: &Value) -> Result<Tokens> {
    Ok(Tokens {
        access_token: v["access_token"].as_str().context("token response has no access_token")?.into(),
        refresh_token: v["refresh_token"].as_str().map(String::from),
        id_token: v["id_token"].as_str().map(String::from),
        expires_in: v["expires_in"].as_u64(),
        account_id: None,
    })
}

// ------------------------------------------------------------------ OpenAI

/// An existing host Codex login (`~/.codex/auth.json`).
pub fn codex_auth_file() -> Option<Tokens> {
    let p = crate::state::home().join(".codex/auth.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()?;
    let t = &v["tokens"];
    Some(Tokens {
        access_token: t["access_token"].as_str()?.into(),
        refresh_token: t["refresh_token"].as_str().map(String::from),
        id_token: t["id_token"].as_str().map(String::from),
        expires_in: None,
        account_id: t["account_id"].as_str().map(String::from),
    })
}

/// Sign in with ChatGPT (the Codex CLI's OAuth client).
pub fn openai_login() -> Result<Tokens> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", OPENAI_PORT))
        .with_context(|| format!("the ChatGPT sign-in needs port {OPENAI_PORT} free on this host"))?;
    let redirect = format!("http://localhost:{OPENAI_PORT}/auth/callback");
    let (verifier, challenge) = pkce();
    let state = b64url(&random(24));
    let url = format!(
        "{OPENAI_ISSUER}/oauth/authorize?{}",
        query(&[
            ("response_type", "code"),
            ("client_id", OPENAI_CLIENT_ID),
            ("redirect_uri", &redirect),
            ("scope", "openid profile email offline_access"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("id_token_add_organizations", "true"),
            ("codex_cli_simplified_flow", "true"),
            ("state", &state),
        ])
    );
    open_browser(&url);
    let code = await_code(listener, &state)?;
    let (st, _, body) = http(
        "POST",
        &format!("{OPENAI_ISSUER}/oauth/token"),
        &[],
        Some((
            "application/x-www-form-urlencoded",
            query(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &redirect),
                ("client_id", OPENAI_CLIENT_ID),
                ("code_verifier", &verifier),
            ]),
        )),
    )?;
    let mut t = tokens_of(&json_of(st, &body, "token exchange")?)?;
    t.account_id = t.id_token.as_deref().map(jwt_claims).and_then(|c| c["https://api.openai.com/auth"]["chatgpt_account_id"].as_str().map(String::from));
    Ok(t)
}

/// A non-secret placeholder ID token for Codex (it parses the claims
/// locally; the gateway owns the real tokens), as OpenShell's example does.
pub fn placeholder_id_token() -> String {
    let now = crate::netpolicy::now();
    let h = b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let c = b64url(json!({"iss": OPENAI_ISSUER, "aud": "codex", "sub": "osbx-sandbox", "email": "sandbox@osbx.local", "iat": now, "exp": now + 86400}).to_string().as_bytes());
    format!("{h}.{c}.placeholder")
}

/// Shell prefix that writes ~/.codex/auth.json from the provider handles
/// before launching codex (`sh -c PREFIX sh ID_TOKEN codex ...`).
pub const CODEX_AUTH_PREFIX: &str = r#"if [ -n "$CODEX_AUTH_ACCESS_TOKEN" ]; then
  mkdir -p "$HOME/.codex" && umask 077
  printf '{"auth_mode":"chatgptAuthTokens","OPENAI_API_KEY":null,"tokens":{"id_token":"%s","access_token":"%s","refresh_token":"","account_id":"%s"},"last_refresh":"%s"}\n' \
    "$1" "$CODEX_AUTH_ACCESS_TOKEN" "$CODEX_AUTH_ACCOUNT_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$HOME/.codex/auth.json"
fi
shift; exec "$@""#;

// --------------------------------------------------------------------- MCP

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AsMeta {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub registration_endpoint: Option<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// RFC 8707 resource indicator.
    #[serde(default)]
    pub resource: String,
    /// Scopes the protected resource requires (RFC 9728).
    #[serde(default)]
    pub resource_scopes: Vec<String>,
}

fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let host = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{host}")
}

/// Does the server ask for OAuth? Returns discovery metadata if so.
pub fn mcp_discover(url: &str, metadata_override: Option<&str>, resource_override: Option<&str>) -> Result<Option<AsMeta>> {
    // RFC 9728: protected-resource metadata from WWW-Authenticate or well-known.
    let (st, headers, _) = http(
        "POST",
        url,
        &[("Accept", "application/json, text/event-stream")],
        Some(("application/json", json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "osbx", "version": env!("CARGO_PKG_VERSION")}}}).to_string())),
    )?;
    if st != 401 && metadata_override.is_none() {
        return Ok(None);
    }
    let www = headers.lines().find(|l| l.to_ascii_lowercase().starts_with("www-authenticate:")).unwrap_or("").to_string();
    let rm_url = www
        .split("resource_metadata=\"")
        .nth(1)
        .and_then(|x| x.split('"').next())
        .map(String::from)
        .unwrap_or_else(|| {
            let path = url.split_once("://").map(|(_, r)| r).and_then(|r| r.split_once('/')).map(|(_, p)| p).unwrap_or("");
            format!("{}/.well-known/oauth-protected-resource{}", origin(url), if path.is_empty() { String::new() } else { format!("/{path}") })
        });
    let mut resource = resource_override.unwrap_or(url).to_string();
    let mut resource_scopes = vec![];
    let mut issuer = origin(url);
    if let Ok((s, _, b)) = http("GET", &rm_url, &[("Accept", "application/json")], None) {
        if let Ok(v) = json_of(s, &b, "protected-resource metadata") {
            if let Some(a) = v["authorization_servers"].as_array().and_then(|a| a.first()).and_then(Value::as_str) {
                issuer = a.trim_end_matches('/').to_string();
            }
            if resource_override.is_none() {
                if let Some(r) = v["resource"].as_str() {
                    resource = r.to_string();
                }
            }
            resource_scopes = v["scopes_supported"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
        }
    }
    let meta_doc: Value = match metadata_override {
        Some(m) if m.starts_with("http") => {
            let (s, _, b) = http("GET", m, &[], None)?;
            json_of(s, &b, "authorization-server metadata")?
        }
        Some(m) => serde_json::from_str(&std::fs::read_to_string(m).with_context(|| m.to_string())?)?,
        None => {
            let (iss_origin, iss_path) = match issuer.split_once("://").and_then(|(_, r)| r.split_once('/')) {
                Some((_, p)) => (origin(&issuer), format!("/{p}")),
                None => (issuer.clone(), String::new()),
            };
            let mut doc = None;
            for c in [
                format!("{iss_origin}/.well-known/oauth-authorization-server{iss_path}"),
                format!("{iss_origin}/.well-known/openid-configuration{iss_path}"),
                format!("{issuer}/.well-known/openid-configuration"),
            ] {
                if let Ok((s, _, b)) = http("GET", &c, &[("Accept", "application/json")], None) {
                    if let Ok(v) = json_of(s, &b, "metadata") {
                        doc = Some(v);
                        break;
                    }
                }
            }
            doc.context("the server requires OAuth but publishes no authorization-server metadata (pass --oauth-authorization-server)")?
        }
    };
    Ok(Some(AsMeta {
        issuer: meta_doc["issuer"].as_str().unwrap_or(&issuer).into(),
        authorization_endpoint: meta_doc["authorization_endpoint"].as_str().context("metadata has no authorization_endpoint")?.into(),
        token_endpoint: meta_doc["token_endpoint"].as_str().context("metadata has no token_endpoint")?.into(),
        registration_endpoint: meta_doc["registration_endpoint"].as_str().map(String::from),
        scopes_supported: meta_doc["scopes_supported"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect(),
        resource,
        resource_scopes,
    }))
}

/// Scope selection: explicit > resource-required > OIDC defaults offered.
pub fn choose_scopes(meta: &AsMeta, explicit: &[String], no_scope: bool) -> Vec<String> {
    if no_scope {
        return vec![];
    }
    if !explicit.is_empty() {
        return explicit.to_vec();
    }
    let mut v = meta.resource_scopes.clone();
    if v.is_empty() {
        v = ["openid", "email", "profile"].iter().filter(|s| meta.scopes_supported.iter().any(|x| x == *s)).map(|s| s.to_string()).collect();
    }
    if meta.scopes_supported.iter().any(|x| x == "offline_access") && !v.iter().any(|x| x == "offline_access") {
        v.push("offline_access".into());
    }
    v
}

pub struct McpLogin {
    pub tokens: Tokens,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub meta: AsMeta,
}

pub fn mcp_login(meta: AsMeta, scopes: &[String], client_id: Option<&str>, client_secret: Option<&str>, port: u16) -> Result<McpLogin> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).with_context(|| format!("binding the OAuth callback on port {port}"))?;
    let port = listener.local_addr()?.port();
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let (cid, secret) = match client_id {
        Some(c) => (c.to_string(), client_secret.map(String::from)),
        None => {
            let reg = meta.registration_endpoint.clone().context("the authorization server has no dynamic client registration; pass --client-id")?;
            let (s, _, b) = http(
                "POST",
                &reg,
                &[],
                Some((
                    "application/json",
                    json!({"client_name": "osbx", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "token_endpoint_auth_method": "none"}).to_string(),
                )),
            )?;
            let v = json_of(s, &b, "client registration")?;
            (v["client_id"].as_str().context("registration returned no client_id")?.to_string(), v["client_secret"].as_str().map(String::from))
        }
    };
    let (verifier, challenge) = pkce();
    let state = b64url(&random(24));
    let scope = scopes.join(" ");
    let mut params: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", &cid),
        ("redirect_uri", &redirect),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", &state),
        ("resource", &meta.resource),
    ];
    if !scope.is_empty() {
        params.push(("scope", &scope));
    }
    let sep = if meta.authorization_endpoint.contains('?') { '&' } else { '?' };
    open_browser(&format!("{}{sep}{}", meta.authorization_endpoint, query(&params)));
    let code = await_code(listener, &state)?;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("client_id", cid.as_str()),
        ("code_verifier", verifier.as_str()),
        ("resource", meta.resource.as_str()),
    ];
    if let Some(sec) = &secret {
        form.push(("client_secret", sec.as_str()));
    }
    let (s, _, b) = http("POST", &meta.token_endpoint, &[("Accept", "application/json")], Some(("application/x-www-form-urlencoded", query(&form))))?;
    let tokens = tokens_of(&json_of(s, &b, "token exchange")?)?;
    Ok(McpLogin { tokens, client_id: cid, client_secret: secret, meta })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_and_pkce() {
        assert_eq!(b64url(b"hello"), "aGVsbG8");
        assert_eq!(b64url_decode("aGVsbG8").unwrap(), b"hello");
        let (v, c) = pkce();
        assert!(v.len() >= 43 && !c.contains('='));
        // RFC 7636 appendix B.
        assert_eq!(b64url(&sha2::Sha256::digest(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let t = placeholder_id_token();
        assert_eq!(jwt_claims(&t)["aud"], "codex");
        assert_eq!(percent_decode("a%2Fb+c"), "a/b c");
    }

    #[test]
    fn scopes() {
        let m = AsMeta { scopes_supported: vec!["openid".into(), "email".into(), "offline_access".into()], ..Default::default() };
        assert_eq!(choose_scopes(&m, &[], false), ["openid", "email", "offline_access"]);
        assert_eq!(choose_scopes(&m, &["read".into()], false), ["read"]);
        assert!(choose_scopes(&m, &[], true).is_empty());
    }
}
