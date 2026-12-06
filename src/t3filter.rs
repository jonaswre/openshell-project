//! Filtering proxy between sandboxed agents and T3 Code's MCP server.
//!
//! T3 Code gives every agent it starts an HTTP MCP server with tools that act
//! outside the agent's sandbox: start threads on any provider, message other
//! threads, drive the host browser, schedule work, use other machines.
//! Sandboxes reach T3 only through this proxy (`osbx shim install --t3`),
//! which passes T3's read-only tools and the tools that only touch the
//! calling thread, lets agents start other agents only on sandboxed provider
//! instances, and hides and refuses everything else.
//!
//! The proxy speaks just enough HTTP/1.1 for MCP's Streamable HTTP
//! transport: it reads each request, refuses denied `tools/call`s itself,
//! forwards the rest with `Connection: close`, and rewrites `tools/list`
//! results (plain JSON or server-sent events).

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

/// T3's own list for read-only agents (CLAUDE_READ_ONLY_T3_MCP_ALLOWED_TOOLS).
const READ_ONLY: &[&str] = &[
    "orchestrator_capabilities",
    "list_scheduled_tasks",
    "t3_thread_list",
    "t3_thread_wait",
    "t3_worktree_status",
    "t3_worktree_list",
    "t3_project_list",
    "t3_project_read",
    "t3_thread_search",
    "t3_preview_list",
    "t3_environment_read",
    "t3_environment_links",
    "html_preview",
    "html_render",
];

/// Tools that read threads or only touch the calling thread and its tasks.
const OWN: &[&str] = &[
    "t3_thread_read",
    "t3_background_wait",
    "task_status",
    "task_cancel",
    "link_pull_request",
    "unlink_pull_request",
    "list_thread_pull_requests",
    "read_pull_request_guide",
    "watch_pull_request",
    "unwatch_pull_request",
];

/// Tools that start agents: allowed on sandboxed provider instances only.
const SPAWN: &[&str] = &["delegate_task", "t3_thread_launch", "create_threads"];

#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Provider instances whose agents run sandboxed (through a shim).
    pub instances: Vec<String>,
    /// Extra tools to pass (`*` suffix = prefix match).
    pub allow: Vec<String>,
}

impl Policy {
    fn allowed(&self, tool: &str) -> bool {
        READ_ONLY.contains(&tool)
            || OWN.contains(&tool)
            || self.allow.iter().any(|a| a == tool || a.strip_suffix('*').is_some_and(|p| tool.starts_with(p)))
    }

    /// Whether `tools/list` shows the tool.
    pub fn visible(&self, tool: &str) -> bool {
        self.allowed(tool) || (SPAWN.contains(&tool) && !self.instances.is_empty())
    }

    /// `Err(reason)` when a call must not reach T3.
    pub fn check(&self, tool: &str, args: &Value) -> std::result::Result<(), String> {
        if self.allowed(tool) {
            return Ok(());
        }
        if !SPAWN.contains(&tool) {
            return Err(format!(
                "osbx: `{tool}` is not available to sandboxed agents: it can act outside the sandbox. \
                 The user can allow it with `osbx shim install --t3 --t3-allow-tool {tool}`."
            ));
        }
        if self.instances.is_empty() {
            return Err(format!(
                "osbx: `{tool}` is not available to sandboxed agents: no sandboxed provider instance is configured \
                 (`osbx shim install --t3 --t3-instance ID`)."
            ));
        }
        let top_env = args.get("environmentId").filter(|v| !v.is_null());
        let targets: Vec<&Value> = match tool {
            "delegate_task" => vec![args.get("target").unwrap_or(&Value::Null)],
            "create_threads" => args["threads"].as_array().map(|t| t.iter().map(|x| x.get("target").unwrap_or(&Value::Null)).collect()).unwrap_or_default(),
            _ => vec![args.get("modelSelection").unwrap_or(&Value::Null)],
        };
        if top_env.is_some() {
            return Err(self.env_denied(tool));
        }
        for t in targets {
            self.check_target(tool, t)?;
        }
        Ok(())
    }

    fn env_denied(&self, tool: &str) -> String {
        format!("osbx: `{tool}` cannot run agents on other machines (environmentId) from a sandbox.")
    }

    fn check_target(&self, tool: &str, t: &Value) -> std::result::Result<(), String> {
        if t.get("environmentId").is_some_and(|v| !v.is_null()) {
            return Err(self.env_denied(tool));
        }
        let field = if tool == "t3_thread_launch" { "instanceId" } else { "providerInstanceId" };
        let inst = t.get(field).or_else(|| t.get("instanceId")).or_else(|| t.get("providerInstanceId")).and_then(Value::as_str);
        let names = self.instances.join("`, `");
        match inst {
            Some(i) if self.instances.iter().any(|x| x == i) => Ok(()),
            Some(i) => Err(format!(
                "osbx: provider instance `{i}` does not run sandboxed, so `{tool}` cannot use it from a sandbox. \
                 Use `{field}: \"{}\"` (sandboxed: `{names}`) or omit the target to inherit yours.",
                self.instances[0]
            )),
            None if ["model", "provider", "driverKind"].iter().any(|k| t.get(*k).is_some_and(|v| !v.is_null())) => Err(format!(
                "osbx: choosing a model or provider needs an explicit sandboxed instance: add `{field}: \"{}\"` \
                 (sandboxed: `{names}`), or omit the target to inherit yours.",
                self.instances[0]
            )),
            None => Ok(()),
        }
    }

    /// Drop hidden tools from a `tools/list` result (or a batch of them).
    pub fn rewrite(&self, v: &mut Value) -> bool {
        match v {
            Value::Array(a) => {
                let mut changed = false;
                for x in a.iter_mut() {
                    changed |= self.rewrite(x);
                }
                changed
            }
            Value::Object(_) => match v.pointer_mut("/result/tools").and_then(Value::as_array_mut) {
                Some(tools) => {
                    let n = tools.len();
                    tools.retain(|t| t["name"].as_str().is_some_and(|name| self.visible(name)));
                    tools.len() != n
                }
                None => false,
            },
            _ => false,
        }
    }
}

// --------------------------------------------------------------- the proxy

pub struct Upstream {
    pub host: String,
    pub port: u16,
}

/// Serve on `127.0.0.1:listen` until killed. `policy` is re-read for every
/// request, so `osbx shim install` changes apply at once.
pub fn serve(listen: u16, upstream: Upstream, policy: impl Fn() -> Policy + Send + Sync + 'static) -> Result<i32> {
    let l = TcpListener::bind(("127.0.0.1", listen)).with_context(|| format!("listening on 127.0.0.1:{listen}"))?;
    let up = std::sync::Arc::new(upstream);
    let policy = std::sync::Arc::new(policy);
    for c in l.incoming() {
        let Ok(c) = c else { continue };
        let (up, policy) = (up.clone(), policy.clone());
        std::thread::spawn(move || {
            if let Err(e) = handle(c, &up, &policy()) {
                crate::shim::log(&format!("t3 filter: {e:#}"));
            }
        });
    }
    Ok(0)
}

struct Head {
    first: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn get(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.trim())
    }
    fn chunked(&self) -> bool {
        self.get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }
    fn length(&self) -> Option<u64> {
        self.get("content-length").and_then(|v| v.parse().ok())
    }
}

fn read_head(r: &mut impl BufRead) -> Result<Option<Head>> {
    let mut first = String::new();
    if r.read_line(&mut first)? == 0 {
        return Ok(None);
    }
    let mut headers = vec![];
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            bail!("connection closed inside the headers");
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        if headers.len() > 200 {
            bail!("too many headers");
        }
    }
    Ok(Some(Head { first: first.trim_end_matches(['\r', '\n']).to_string(), headers }))
}

const HOP: &[&str] = &["connection", "keep-alive", "proxy-connection", "transfer-encoding", "content-length", "upgrade", "te", "trailer"];

fn write_head(w: &mut impl Write, first: &str, headers: &[(String, String)], extra: &[(&str, String)]) -> Result<()> {
    let mut s = format!("{first}\r\n");
    for (k, v) in headers.iter().filter(|(k, _)| !HOP.contains(&k.to_ascii_lowercase().as_str())) {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    w.write_all(s.as_bytes())?;
    Ok(())
}

fn handle(client: TcpStream, up: &Upstream, policy: &Policy) -> Result<()> {
    let mut out = client.try_clone()?;
    let mut r = BufReader::new(client);
    let Some(req) = read_head(&mut r)? else { return Ok(()) };
    let body = read_body(&mut r, &req)?;
    let post = req.first.starts_with("POST ");

    let mut list = false;
    if post {
        if let Ok(v) = serde_json::from_slice::<Value>(&body) {
            let batch = v.is_array();
            let msgs: Vec<&Value> = if batch { v.as_array().unwrap().iter().collect() } else { vec![&v] };
            let mut refused = vec![];
            for m in &msgs {
                match m["method"].as_str() {
                    Some("tools/call") => {
                        let name = m.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
                        let args = m.pointer("/params/arguments").cloned().unwrap_or(Value::Null);
                        if let Err(why) = policy.check(name, &args) {
                            crate::shim::log(&format!("t3 filter: refused {name}"));
                            refused.push(json!({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": why}], "isError": true}}));
                        }
                    }
                    Some("tools/list") => list = true,
                    _ => {}
                }
            }
            if !refused.is_empty() {
                // A batch with a refused call is refused whole.
                for m in msgs.iter().filter(|m| m["method"].as_str() != Some("tools/call") && m.get("id").is_some_and(|i| !i.is_null())) {
                    refused.push(json!({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32600, "message": "osbx: batch refused"}}));
                }
                let reply = if batch { Value::Array(refused) } else { refused.remove(0) };
                let b = serde_json::to_vec(&reply)?;
                write_head(
                    &mut out,
                    "HTTP/1.1 200 OK",
                    &[],
                    &[("Content-Type", "application/json".into()), ("Content-Length", b.len().to_string()), ("Connection", "close".into())],
                )?;
                out.write_all(&b)?;
                return Ok(());
            }
        }
    }

    let mut upstream = TcpStream::connect((up.host.as_str(), up.port)).with_context(|| format!("connecting to {}:{}", up.host, up.port))?;
    let mut extra = vec![("Connection", "close".to_string())];
    if !body.is_empty() || post {
        extra.push(("Content-Length", body.len().to_string()));
    }
    write_head(&mut upstream, &req.first, &req.headers, &extra)?;
    upstream.write_all(&body)?;
    let mut ur = BufReader::new(upstream);
    let Some(resp) = read_head(&mut ur)? else { bail!("T3 closed the connection") };

    if !list {
        // Pass through as is (the body keeps its framing).
        let mut hdrs = resp.headers.clone();
        hdrs.retain(|(k, _)| !k.eq_ignore_ascii_case("connection") && !k.eq_ignore_ascii_case("keep-alive"));
        let mut s = format!("{}\r\n", resp.first);
        for (k, v) in &hdrs {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("Connection: close\r\n\r\n");
        out.write_all(s.as_bytes())?;
        std::io::copy(&mut ur, &mut out)?;
        return Ok(());
    }

    let sse = resp.get("content-type").is_some_and(|c| c.starts_with("text/event-stream"));
    let mut body_r: Box<dyn Read> = if resp.chunked() {
        Box::new(Dechunk { r: ur, left: 0, done: false })
    } else if let Some(n) = resp.length() {
        Box::new(ur.take(n))
    } else {
        Box::new(ur)
    };
    if sse {
        write_head(&mut out, &resp.first, &resp.headers, &[("Connection", "close".into())])?;
        let mut lines = BufReader::new(body_r);
        loop {
            let mut line = Vec::new();
            if lines.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if let Some(data) = line.strip_prefix(b"data:") {
                if let Ok(mut v) = serde_json::from_slice::<Value>(data) {
                    if policy.rewrite(&mut v) {
                        line = format!("data: {}\n", serde_json::to_string(&v)?).into_bytes();
                    }
                }
            }
            out.write_all(&line)?;
            out.flush()?;
        }
    } else {
        let mut b = vec![];
        body_r.read_to_end(&mut b)?;
        if let Ok(mut v) = serde_json::from_slice::<Value>(&b) {
            if policy.rewrite(&mut v) {
                b = serde_json::to_vec(&v)?;
            }
        }
        write_head(&mut out, &resp.first, &resp.headers, &[("Content-Length", b.len().to_string()), ("Connection", "close".into())])?;
        out.write_all(&b)?;
    }
    Ok(())
}

fn read_body(r: &mut BufReader<TcpStream>, h: &Head) -> Result<Vec<u8>> {
    const MAX: u64 = 64 << 20;
    let mut b = vec![];
    if h.chunked() {
        Dechunk { r, left: 0, done: false }.take(MAX).read_to_end(&mut b)?;
    } else if let Some(n) = h.length() {
        if n > MAX {
            bail!("request body too large");
        }
        r.take(n).read_to_end(&mut b)?;
    }
    Ok(b)
}

/// Reads the payload of a `Transfer-Encoding: chunked` body.
struct Dechunk<R: BufRead> {
    r: R,
    left: u64,
    done: bool,
}

impl<R: BufRead> Read for Dechunk<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let mut line = String::new();
            self.r.read_line(&mut line)?;
            let size = line.trim().split(';').next().unwrap_or("");
            self.left = u64::from_str_radix(size, 16).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
            if self.left == 0 {
                // Trailers, then the empty line.
                loop {
                    let mut t = String::new();
                    if self.r.read_line(&mut t)? == 0 || t.trim().is_empty() {
                        break;
                    }
                }
                self.done = true;
                return Ok(0);
            }
        }
        let want = buf.len().min(self.left as usize);
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        if self.left == 0 {
            let mut crlf = String::new();
            self.r.read_line(&mut crlf)?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> Policy {
        Policy { instances: vec!["claudeOsbx".into()], allow: vec![] }
    }

    #[test]
    fn read_only_and_own_tools_pass() {
        assert!(p().check("t3_project_list", &json!({})).is_ok());
        assert!(p().check("task_status", &json!({"taskId": "x"})).is_ok());
    }

    #[test]
    fn host_side_tools_are_refused() {
        for t in ["t3_thread_send", "preview_evaluate", "schedule_task", "t3_thread_configure", "request_secret", "device_open"] {
            assert!(p().check(t, &json!({})).is_err(), "{t}");
            assert!(!p().visible(t), "{t}");
        }
        let open = Policy { allow: vec!["preview_*".into()], ..p() };
        assert!(open.check("preview_evaluate", &json!({})).is_ok());
    }

    #[test]
    fn spawning_needs_a_sandboxed_instance() {
        let pol = p();
        assert!(pol.check("delegate_task", &json!({"task": "x"})).is_ok());
        assert!(pol.check("delegate_task", &json!({"task": "x", "target": {"options": {"effort": "max"}}})).is_ok());
        assert!(pol.check("delegate_task", &json!({"task": "x", "target": {"providerInstanceId": "claudeOsbx", "model": "m"}})).is_ok());
        assert!(pol.check("delegate_task", &json!({"task": "x", "target": {"providerInstanceId": "claudeAgent"}})).is_err());
        assert!(pol.check("delegate_task", &json!({"task": "x", "target": {"model": "gpt"}})).is_err());
        assert!(pol.check("delegate_task", &json!({"task": "x", "target": {"environmentId": "e"}})).is_err());
        assert!(pol.check("t3_thread_launch", &json!({"title": "t", "modelSelection": {"instanceId": "claudeOsbx", "model": "m"}})).is_ok());
        assert!(pol.check("t3_thread_launch", &json!({"title": "t", "modelSelection": {"instanceId": "codex", "model": "m"}})).is_err());
        assert!(pol.check("t3_thread_launch", &json!({"title": "t", "environmentId": "e"})).is_err());
        assert!(pol.check("create_threads", &json!({"threads": [{"prompt": "a"}, {"target": {"providerInstanceId": "codex"}}]})).is_err());
        assert!(pol.check("create_threads", &json!({"threads": [{"prompt": "a"}]})).is_ok());
        let none = Policy::default();
        assert!(none.check("delegate_task", &json!({"task": "x"})).is_err());
        assert!(!none.visible("delegate_task"));
    }

    #[test]
    fn tool_lists_are_filtered() {
        let mut v = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "t3_project_list"}, {"name": "t3_thread_send"}, {"name": "delegate_task"}]}});
        assert!(p().rewrite(&mut v));
        let names: Vec<&str> = v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["t3_project_list", "delegate_task"]);
    }

    #[test]
    fn dechunk() {
        let raw = b"4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\nT: v\r\n\r\nrest";
        let mut d = Dechunk { r: &raw[..], left: 0, done: false };
        let mut s = String::new();
        d.read_to_string(&mut s).unwrap();
        assert_eq!(s, "Wikipedia");
    }
}
