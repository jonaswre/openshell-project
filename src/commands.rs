//! sbx command groups other than the sandbox lifecycle.

use crate::cli::*;
use crate::netpolicy::{self, Decision, Http, Preset, Store};
use crate::openshell::s;
use crate::out::{self, FmtArgs, Format};
use crate::sandbox::{self, Ctx, cloud_only};
use crate::{envfile, gateway, mcp, plan, secrets, settings, skills, spec, state, templates};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

// ------------------------------------------------------------------ policy

fn http_of(h: &HttpArgs) -> Result<Option<Http>> {
    if h.method.is_none() && h.path.is_none() && h.query.is_empty() {
        return Ok(None);
    }
    let methods: Vec<String> = h
        .method
        .as_deref()
        .unwrap_or("ANY")
        .split(',')
        .map(|m| m.trim().to_ascii_uppercase())
        .map(|m| if m == "ANY" { "*".into() } else { m })
        .collect();
    let query = h
        .query
        .iter()
        .map(|q| q.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).with_context(|| format!("--query {q:?}: want name=value")))
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(Http { methods, path: h.path.clone().unwrap_or_else(|| "/**".into()), query }))
}

fn protocols(p: &[String], default: &[&str]) -> Result<Vec<String>> {
    let v: Vec<String> = if p.is_empty() { default.iter().map(|s| s.to_string()).collect() } else { p.iter().map(|x| x.to_ascii_lowercase()).collect() };
    for x in &v {
        if x != "tcp" && x != "udp" {
            bail!("--protocol must be tcp or udp, not {x:?}");
        }
    }
    Ok(v)
}

fn check_sandbox(ctx: &Ctx, name: Option<&str>) -> Result<()> {
    if let Some(n) = name {
        sandbox::resolve(ctx, n)?;
    }
    Ok(())
}

pub fn policy(ctx: &Ctx, cmd: PolicyCmd) -> Result<i32> {
    match cmd {
        PolicyCmd::Allow { what: NetworkOnly::Network { resources, sandbox, protocol, http } } => {
            add_rule(ctx, Decision::Allow, &resources, sandbox.as_deref(), &protocols(&protocol, &["tcp"])?, http_of(&http)?)
        }
        PolicyCmd::Deny { what: NetworkOnly::Network { resources, sandbox, protocol, http } } => {
            add_rule(ctx, Decision::Deny, &resources, sandbox.as_deref(), &protocols(&protocol, &["tcp", "udp"])?, http_of(&http)?)
        }
        PolicyCmd::Rm { what: RmNetwork::Network { force: _, id, resource, sandbox, http } } => {
            let mut store = Store::load()?;
            if id.is_none() && resource.is_none() {
                bail!("pass --id RULE_ID or --resource HOST (see `osbx policy ls --wide`)");
            }
            let res: Vec<String> = resource.iter().flat_map(|r| r.split(',')).map(|r| r.trim().to_string()).collect();
            let h = http_of(&http)?;
            if let Some(i) = &id {
                if let Some(r) = store.rules.iter().find(|r| &r.id == i) {
                    if r.sandbox != sandbox {
                        let hint = r.sandbox.as_deref().map(|s| format!(" --sandbox {s}")).unwrap_or_default();
                        bail!("rule {i} is in a different scope; run: osbx policy rm network --id {i}{hint}");
                    }
                }
            }
            let before = store.rules.len();
            let mut removed = vec![];
            store.rules.retain(|r| {
                let hit = r.sandbox == sandbox
                    && id.as_ref().is_none_or(|i| &r.id == i)
                    && (res.is_empty() || res.contains(&r.resource))
                    && (h.is_none() || r.http == h);
                if hit {
                    removed.push(r.id.clone());
                }
                !hit
            });
            if store.rules.len() == before {
                bail!("no matching rule (see `osbx policy ls --wide`)");
            }
            if !ctx.os.dry_run {
                store.save()?;
            }
            sandbox::apply_policy_all(ctx, sandbox.as_deref())?;
            for r in removed {
                println!("{r}");
            }
            Ok(0)
        }
        PolicyCmd::Ls { sandbox, created_via, decision, fmt, include_inactive: _, protocol, quiet, source, kind, wide } => {
            check_sandbox(ctx, sandbox.as_deref())?;
            let store = Store::load()?;
            let mut rules: Vec<&netpolicy::Rule> = match &sandbox {
                Some(n) => store.effective(Some(n)),
                None => store.rules.iter().collect(),
            };
            rules.retain(|r| {
                created_via.as_ref().is_none_or(|c| &r.created_via == c)
                    && decision.as_ref().is_none_or(|d| r.decision.as_str() == d)
                    && protocol.as_ref().is_none_or(|p| r.protocols.contains(p))
                    && source.as_ref().is_none_or(|s| s == "local")
                    && match kind.as_str() {
                        "network" => r.http.is_none(),
                        "http" => r.http.is_some(),
                        "filesystem" => false,
                        _ => true,
                    }
            });
            if quiet {
                for r in &rules {
                    println!("{}", r.id);
                }
                return Ok(0);
            }
            let v: Vec<Value> = rules.iter().map(|r| rule_json(r)).collect();
            if out::structured(fmt.get(), &json!({"preset": store.preset.map(|p| p.as_str()), "rules": v}))? {
                return Ok(0);
            }
            if wide || sandbox.is_some() {
                let rows: Vec<Vec<String>> = rules
                    .iter()
                    .map(|r| {
                        vec![
                            r.policy_name().into(),
                            r.decision.as_str().into(),
                            r.id.clone(),
                            display_resource(r),
                            r.protocols.join(","),
                            r.scope(),
                            r.created_via.clone(),
                        ]
                    })
                    .collect();
                out::table(&["POLICY", "DECISION", "RULE_ID", "RESOURCES", "PROTOCOL", "APPLIES TO", "CREATED VIA"], &rows);
            } else {
                let mut rows = vec![];
                for pol in ["default", "global", "local"] {
                    let rs: Vec<&&netpolicy::Rule> = rules.iter().filter(|r| r.policy_name() == pol).collect();
                    if rs.is_empty() {
                        continue;
                    }
                    let allow = rs.iter().filter(|r| r.decision == Decision::Allow).count();
                    let deny = rs.len() - allow;
                    let applies = if pol == "local" {
                        let mut v: Vec<String> = rs.iter().filter_map(|r| r.sandbox.clone()).collect();
                        v.dedup();
                        v.join(", ")
                    } else {
                        "all sandboxes".into()
                    };
                    let name = if pol == "default" { format!("default ({})", store.preset.map(|p| p.as_str()).unwrap_or("")) } else { pol.into() };
                    rows.push(vec![name, "local".into(), applies, format!("network: {allow} allow, {deny} deny")]);
                }
                out::table(&["POLICY", "SOURCE", "APPLIES TO", "RULES"], &rows);
            }
            Ok(0)
        }
        PolicyCmd::Inspect { selector, fmt } => {
            let store = Store::load()?;
            let rules: Vec<&netpolicy::Rule> = match store.rules.iter().find(|r| r.id == selector) {
                Some(r) => vec![r],
                None => {
                    let rs: Vec<&netpolicy::Rule> = store
                        .rules
                        .iter()
                        .filter(|r| r.policy_name() == selector || (selector.starts_with("default") && r.policy_name() == "default"))
                        .collect();
                    if rs.is_empty() {
                        bail!("no policy or rule {selector:?} (policies: default, global, local; rule IDs in `osbx policy ls --wide`)");
                    }
                    rs
                }
            };
            let v: Vec<Value> = rules.iter().map(|r| rule_json(r)).collect();
            if out::structured(fmt.get(), &Value::Array(v))? {
                return Ok(0);
            }
            let rows: Vec<Vec<String>> = rules
                .iter()
                .map(|r| {
                    let scope = r.sandbox.as_deref().map(|s| format!(" --sandbox {s}")).unwrap_or_default();
                    vec![
                        r.id.clone(),
                        r.decision.as_str().into(),
                        display_resource(r),
                        r.scope(),
                        format!("osbx policy rm network --id {}{scope}", r.id),
                    ]
                })
                .collect();
            out::table(&["RULE_ID", "DECISION", "RESOURCE", "APPLIES TO", "REMOVE WITH"], &rows);
            Ok(0)
        }
        PolicyCmd::Init { policy, sandbox } => {
            if sandbox.is_some() {
                return Err(cloud_only("policy init --sandbox"));
            }
            let p = Preset::parse(&policy)?;
            if Store::is_initialized() {
                let cur = Store::load()?.preset.map(|p| p.as_str()).unwrap_or("");
                if cur == p.as_str() {
                    eprintln!("osbx: the global network policy is already {cur}");
                    return Ok(0);
                }
                bail!("the global network policy is already initialized ({cur}); run `osbx policy reset` first");
            }
            init_policy(ctx, p)?;
            Ok(0)
        }
        PolicyCmd::Reset { force } => {
            if !out::confirm("Remove all custom policies and restore defaults?", force, ctx.no_input, "--force")? {
                bail!("aborted");
            }
            if !ctx.os.dry_run {
                Store::reset()?;
            }
            if out::interactive() && !ctx.no_input && !force {
                eprint!("Choose the global network policy [allow-all/balanced/deny-all] (balanced): ");
                let mut l = String::new();
                std::io::stdin().read_line(&mut l)?;
                let choice = if l.trim().is_empty() { "balanced" } else { l.trim() };
                init_policy(ctx, Preset::parse(choice)?)?;
            } else {
                eprintln!("osbx: policies reset; initialize with `osbx policy init balanced|allow-all|deny-all` (balanced is used until then)");
                sandbox::apply_policy_all(ctx, None)?;
            }
            Ok(0)
        }
        PolicyCmd::Refresh => {
            let n = sandbox::apply_policy_all(ctx, None)?;
            eprintln!("osbx: policy applied to {n} running sandbox(es)");
            Ok(0)
        }
        PolicyCmd::Check { cmd } => {
            let store = Store::load()?;
            let (sb, target, http, proto, fmt, verbose) = match &cmd {
                CheckCmd::Network { target, sandbox, protocol, fmt, verbose } => {
                    (sandbox.clone(), target.clone(), None, protocol.clone().unwrap_or("tcp".into()), fmt.clone(), *verbose)
                }
                CheckCmd::Http { url, sandbox, method, fmt, verbose } => {
                    if !url.starts_with("http://") && !url.starts_with("https://") {
                        bail!("URL must be an absolute http:// or https:// URL");
                    }
                    (sandbox.clone(), url.clone(), Some(method.to_ascii_uppercase()), "tcp".into(), fmt.clone(), *verbose)
                }
            };
            check_sandbox(ctx, sb.as_deref())?;
            let (host, port, path, query) = netpolicy::split_target(&target)?;
            let rules = store.effective(sb.as_deref());
            let v = netpolicy::check(&rules, &host, port, &proto, http.as_deref().map(|m| (m, path.as_str(), query.as_slice())));
            let mut j = serde_json::to_value(&v)?;
            j["target"] = json!(target);
            if !out::structured(fmt.get(), &j)? {
                println!("{}", if v.allowed { "allowed" } else { "denied" });
                if verbose {
                    out::kv(&[
                        ("Action", v.action.clone()),
                        ("Resource", v.resource.clone()),
                        ("Rule", v.rule_id.clone().map(|r| format!("{r} ({})", v.rule_resource.clone().unwrap_or_default())).unwrap_or("none (default deny)".into())),
                        ("Policy", v.policy.clone().unwrap_or_default()),
                    ]);
                }
            }
            Ok(if v.allowed { 0 } else { 1 })
        }
        PolicyCmd::Log { sandbox, fmt, limit, kind: _ } => policy_log(ctx, sandbox.as_deref(), &fmt, limit),
        PolicyCmd::Approval { cmd } => approval(ctx, cmd),
        PolicyCmd::Show { sandbox } => {
            let rec = sandbox::resolve(ctx, &sandbox)?;
            let (p, notes) = sandbox::policy_file(&rec)?;
            print!("{}", std::fs::read_to_string(p)?);
            for n in notes {
                eprintln!("osbx: note: {n}");
            }
            Ok(0)
        }
    }
}

fn init_policy(ctx: &Ctx, p: Preset) -> Result<()> {
    let mut store = Store::load()?;
    store.init(p);
    if !ctx.os.dry_run {
        store.save()?;
        Store::mark_initialized()?;
    }
    sandbox::apply_policy_all(ctx, None)?;
    eprintln!("osbx: global network policy: {}", p.as_str());
    Ok(())
}

fn display_resource(r: &netpolicy::Rule) -> String {
    match &r.http {
        Some(h) => format!("{} {} {}", h.methods.join(","), r.resource, h.path),
        None => r.resource.clone(),
    }
}

fn rule_json(r: &netpolicy::Rule) -> Value {
    json!({
        "id": r.id,
        "policy": r.policy_name(),
        "decision": r.decision.as_str(),
        "type": if r.http.is_some() { "http" } else { "network" },
        "resource": r.resource,
        "protocols": r.protocols,
        "methods": r.http.as_ref().map(|h| h.methods.clone()),
        "path": r.http.as_ref().map(|h| h.path.clone()),
        "query": r.http.as_ref().map(|h| h.query.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>()),
        "sandbox": r.sandbox,
        "created_via": r.created_via,
        "created_at": out::rfc3339(r.created_at),
        "source": "local",
        "status": "active",
    })
}

fn add_rule(ctx: &Ctx, d: Decision, resources: &str, sandbox: Option<&str>, protos: &[String], http: Option<Http>) -> Result<i32> {
    check_sandbox(ctx, sandbox)?;
    let res: Vec<String> = resources.split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    if res.is_empty() {
        bail!("no resources given");
    }
    let mut store = Store::load()?;
    let ids = store.add(d, &res, sandbox, protos, http, "added")?;
    if !ctx.os.dry_run {
        store.save()?;
    }
    if protos.iter().all(|p| p == "udp") && d == Decision::Allow {
        eprintln!("osbx: note: OpenShell sandboxes have no UDP egress; the rule is stored but has no effect");
    }
    sandbox::apply_policy_all(ctx, sandbox)?;
    for i in ids {
        println!("{i}");
    }
    Ok(0)
}

/// Aggregate OpenShell's OCSF network events into sbx's policy log.
fn policy_log(ctx: &Ctx, only: Option<&str>, fmt: &FmtArgs, limit: usize) -> Result<i32> {
    use std::collections::BTreeMap;
    let recs: Vec<state::Record> = match only {
        Some(n) => vec![sandbox::resolve(ctx, n)?],
        None => state::all(),
    };
    // (sandbox, host, rule, proxy, verdict) -> count
    type Key = (String, String, String, String, bool);
    let mut agg: BTreeMap<Key, u64> = BTreeMap::new();
    for rec in &recs {
        let Ok(text) = ctx.os.stdout(&s(&["logs", &rec.id, "-n", "5000", "--source", "sandbox"])) else { continue };
        for line in text.lines() {
            let (allowed, rest) = if let Some(i) = line.find(" ALLOWED ") {
                (true, &line[i + 9..])
            } else if let Some(i) = line.find(" DENIED ") {
                (false, &line[i + 8..])
            } else {
                continue;
            };
            let (proxy, host) = if line.contains("NET:OPEN") {
                let Some(dest) = rest.split("-> ").nth(1) else { continue };
                ("network", dest.split_whitespace().next().unwrap_or("").to_string())
            } else if line.contains("HTTP:") {
                let mut it = rest.split_whitespace();
                let (m, url) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                let host = netpolicy::split_target(url).map(|(h, p, path, _)| format!("{h}:{p} {m} {path}")).unwrap_or(url.into());
                ("http", host)
            } else {
                continue;
            };
            let rule = rest
                .split("[policy:")
                .nth(1)
                .and_then(|x| x.split([' ', ']']).next())
                .or_else(|| rest.split("[reason:").nth(1).and_then(|x| x.split([' ', ']']).next()))
                .unwrap_or("")
                .to_string();
            *agg.entry((rec.name.clone(), host, rule, proxy.into(), allowed)).or_default() += 1;
        }
    }
    let pick = |want: bool| -> Vec<Value> {
        let mut v: Vec<(&Key, &u64)> = agg.iter().filter(|(k, _)| k.4 == want).collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        if limit > 0 {
            v.truncate(limit);
        }
        v.into_iter().map(|(k, c)| json!({"sandbox": k.0, "host": k.1, "rule": k.2, "proxy": k.3, "count": c})).collect()
    };
    let (allowed, blocked) = (pick(true), pick(false));
    if out::structured(fmt.get(), &json!({"allowed": allowed, "blocked": blocked}))? {
        return Ok(0);
    }
    for (title, list) in [("Blocked", &blocked), ("Allowed", &allowed)] {
        println!("{title}:");
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|x| ["sandbox", "host", "rule", "proxy"].iter().map(|k| x[k].as_str().unwrap_or("").to_string()).chain([x["count"].to_string()]).collect())
            .collect();
        out::table(&["SANDBOX", "HOST", "RULE", "PROXY", "COUNT"], &rows);
        println!();
    }
    Ok(0)
}

type Pending = netpolicy::Chunk;

fn pending(ctx: &Ctx) -> Vec<(Pending, state::Record)> {
    let mut out = vec![];
    for rec in state::all() {
        let Ok(text) = ctx.os.stdout(&s(&["rule", "get", &rec.id, "--status", "pending"])) else { continue };
        for c in netpolicy::parse_chunks(&text) {
            out.push((c, rec.clone()));
        }
    }
    out
}

const OPTIONS: &[(&str, &str)] = &[
    ("allow", "Allow this host for this sandbox from now on"),
    ("allow-global", "Allow this host for every sandbox from now on"),
    ("deny", "Block this host for this sandbox from now on"),
    ("dismiss", "Dismiss without a rule (a later request can prompt again)"),
];

fn approval(ctx: &Ctx, cmd: ApprovalCmd) -> Result<i32> {
    match cmd {
        ApprovalCmd::Ls { fmt, quiet } => {
            let p = pending(ctx);
            if quiet {
                for (x, _) in &p {
                    println!("{}", x.id);
                }
                return Ok(0);
            }
            let v: Vec<Value> = p.iter().map(|(x, r)| json!({"id": x.id, "sandbox": r.name, "request": x.endpoints, "binary": x.binary, "options": OPTIONS.iter().map(|o| o.0).collect::<Vec<_>>()})).collect();
            if !out::structured(fmt.get(), &Value::Array(v))? {
                let rows: Vec<Vec<String>> = p.iter().map(|(x, r)| vec![x.id.clone(), r.name.clone(), x.endpoints.join(", "), x.binary.clone(), OPTIONS.iter().map(|o| o.0).collect::<Vec<_>>().join(", ")]).collect();
                out::table(&["APPROVAL ID", "SANDBOX", "REQUEST", "BINARY", "OPTIONS"], &rows);
            }
            Ok(0)
        }
        ApprovalCmd::Inspect { id, fmt } => {
            let (x, r) = pending(ctx).into_iter().find(|(x, _)| x.id == id).with_context(|| format!("no pending approval {id}"))?;
            let v = json!({"id": x.id, "sandbox": r.name, "request": x.endpoints, "binary": x.binary, "rationale": x.rationale,
                "options": OPTIONS.iter().map(|(i, d)| json!({"id": i, "description": d})).collect::<Vec<_>>()});
            if !out::structured(fmt.get(), &v)? {
                out::kv(&[("Approval", x.id.clone()), ("Sandbox", r.name.clone()), ("Request", x.endpoints.join(", ")), ("Binary", x.binary.clone()), ("Reason", x.rationale.clone())]);
                println!("\nOptions:");
                out::table(&["OPTION ID", "DESCRIPTION"], &OPTIONS.iter().map(|(i, d)| vec![i.to_string(), d.to_string()]).collect::<Vec<_>>());
            }
            Ok(0)
        }
        ApprovalCmd::Respond { id, option } => {
            let (x, rec) = pending(ctx).into_iter().find(|(x, _)| x.id == id).with_context(|| format!("no pending approval {id} (already answered?)"))?;
            let hosts: Vec<String> = x.endpoints.iter().map(|e| netpolicy::endpoint_resource(e)).collect();
            let mut store = Store::load()?;
            match option.as_str() {
                "allow" | "allow-global" => {
                    let scope = (option == "allow").then_some(rec.name.as_str());
                    store.add(Decision::Allow, &hosts, scope, &["tcp".into()], None, "approval")?;
                    if !ctx.os.dry_run {
                        store.save()?;
                    }
                    ctx.os.run_quiet(&s(&["rule", "approve", &rec.id, "--chunk-id", &x.id]))?;
                }
                "deny" => {
                    store.add(Decision::Deny, &hosts, Some(&rec.name), &["tcp".into(), "udp".into()], None, "approval")?;
                    if !ctx.os.dry_run {
                        store.save()?;
                    }
                    ctx.os.run_quiet(&s(&["rule", "reject", &rec.id, "--chunk-id", &x.id, "--reason", "denied with osbx"]))?;
                }
                "dismiss" => ctx.os.run_quiet(&s(&["rule", "reject", &rec.id, "--chunk-id", &x.id, "--reason", "dismissed with osbx"]))?,
                _ => bail!("unknown option {option:?}; one of: {}", OPTIONS.iter().map(|o| o.0).collect::<Vec<_>>().join(", ")),
            }
            sandbox::apply_policy_all(ctx, None)?;
            eprintln!("osbx: {option}: {}; retry the blocked operation", hosts.join(", "));
            Ok(0)
        }
    }
}

// ----------------------------------------------------------------- secrets

pub fn secret(ctx: &Ctx, cmd: SecretCmd) -> Result<i32> {
    match cmd {
        SecretCmd::Set { service, all_sandboxes, command, force, no_verify: _, oauth, password_stdin, reference, refresh, registry, registry_auth_endpoint: _, sandbox, show_error, token, username } => {
            if let Some(reg) = registry {
                if all_sandboxes || sandbox.is_some() {
                    bail!("injecting registry credentials into sandboxes is not supported by osbx; they are used for host pulls only");
                }
                let pw = match token {
                    Some(t) => t,
                    None if password_stdin || !out::interactive() => out::read_secret("Password", ctx.no_input)?,
                    None => out::read_secret(&format!("Password for {reg}"), ctx.no_input)?,
                };
                let mut c = std::process::Command::new("docker");
                c.args(["login", &reg, "--password-stdin"]);
                if let Some(u) = &username {
                    c.args(["--username", u]);
                }
                if ctx.os.dry_run {
                    eprintln!("+ docker login {reg} --password-stdin");
                    return Ok(0);
                }
                let mut child = c.stdin(std::process::Stdio::piped()).spawn().context("running docker login")?;
                use std::io::Write;
                child.stdin.take().unwrap().write_all(pw.as_bytes())?;
                return Ok(child.wait()?.code().unwrap_or(1));
            }
            if all_sandboxes {
                bail!("--all-sandboxes requires --registry");
            }
            if oauth {
                if service.as_deref().is_some_and(|s| s != "openai") {
                    bail!("--oauth is available for openai only (sign in to other agents inside the sandbox)");
                }
                if sandbox.is_some() {
                    bail!("OAuth secrets are global; drop --sandbox");
                }
                return openai_oauth(ctx, force);
            }
            let service = match service {
                Some(s) => s,
                None if out::interactive() && !ctx.no_input => {
                    eprint!("Service ({}): ", secrets::service_names());
                    let mut l = String::new();
                    std::io::stdin().read_line(&mut l)?;
                    l.trim().to_string()
                }
                None => bail!("name a service: {}", secrets::service_names()),
            };
            let svc = secrets::find(&service).with_context(|| format!("unknown service {service:?}; available: {}", secrets::service_names()))?;
            if refresh.is_some() {
                eprintln!("osbx: note: osbx resolves --ref/--command once now; run `osbx secret set` again to refresh");
            }
            let value = match (token, secrets::resolve_source(reference.as_deref(), command.as_deref(), show_error)?) {
                (Some(t), _) => t,
                (None, Some(v)) => v,
                (None, None) => out::read_secret(&format!("{} secret", svc.name), ctx.no_input)?,
            };
            if value.is_empty() {
                bail!("empty secret");
            }
            let rec = sandbox.as_deref().map(|n| sandbox::resolve(ctx, n)).transpose()?;
            store_secret(ctx, svc, &value, rec.as_ref(), force)?;
            Ok(0)
        }
        SecretCmd::SetCustom { command, env, format: _, header, host, name, no_verify: _, placeholder, reference, refresh: _, sandbox, show_error, token, value, value_stdin } => {
            if host.is_empty() {
                bail!("--host is required");
            }
            if placeholder.is_some() {
                eprintln!("osbx: note: OpenShell generates the placeholder; --placeholder is ignored");
            }
            let hosts: Vec<String> = host.iter().map(|h| h.trim().to_string()).collect();
            for h in &hosts {
                netpolicy::parse_resource(h)?;
            }
            let name = name.unwrap_or_else(|| hosts[0].replace(['*', '.'], "-").trim_matches('-').to_string());
            let env = env.unwrap_or_else(|| format!("OSBX_{}", name.to_ascii_uppercase().replace('-', "_")));
            let header = header.first().cloned().unwrap_or_else(|| "Authorization".into());
            let v = match (token.or(value), secrets::resolve_source(reference.as_deref(), command.as_deref(), show_error)?) {
                (Some(t), _) => t,
                (None, Some(v)) => v,
                (None, None) if value_stdin || !out::interactive() => out::read_secret("value", true)?,
                (None, None) => out::read_secret("Secret value", ctx.no_input)?,
            };
            let rec = sandbox.as_deref().map(|n| sandbox::resolve(ctx, n)).transpose()?;
            let pname = secrets::custom_name(&name, rec.as_ref().map(|r| r.id.as_str()));
            let profile = secrets::ensure_custom_profile(&ctx.os, &name, &env, &hosts, &header)?;
            let exists = ctx.os.provider_names().contains(&pname);
            secrets::upsert(&ctx.os, &pname, &profile, &env, &v, exists)?;
            match &rec {
                Some(r) => secrets::attach(&ctx.os, &r.id, &pname)?,
                None => {
                    for r in state::all() {
                        let _ = secrets::attach(&ctx.os, &r.id, &pname);
                    }
                }
            }
            eprintln!("osbx: stored custom secret {name}: ${env} in the sandbox is a placeholder the proxy replaces for {}", hosts.join(", "));
            Ok(0)
        }
        SecretCmd::Ls { env_name: _, fmt, global, host: _, placeholder: _, quiet, sandbox, service } => {
            let list: Vec<secrets::Stored> = secrets::stored(&ctx.os)
                .into_iter()
                .filter(|x| !global || x.sandbox.is_none())
                .filter(|x| sandbox.as_ref().is_none_or(|s| x.sandbox.as_ref() == Some(s)))
                .filter(|x| service.as_ref().is_none_or(|s| &x.service == s))
                .collect();
            if quiet {
                for x in &list {
                    println!("{}", x.service);
                }
                return Ok(0);
            }
            let kind = |x: &secrets::Stored| if x.oauth { "oauth" } else if x.custom { "custom" } else { "api-key" };
            let v: Vec<Value> = list.iter().map(|x| json!({"service": x.service, "scope": x.sandbox.clone().unwrap_or("global".into()), "type": kind(x), "provider": x.provider})).collect();
            if !out::structured(fmt.get(), &Value::Array(v))? {
                let rows: Vec<Vec<String>> = list.iter().map(|x| vec![x.sandbox.clone().unwrap_or("(global)".into()), x.service.clone(), kind(x).into()]).collect();
                out::table(&["SCOPE", "SERVICE", "TYPE"], &rows);
            }
            Ok(0)
        }
        SecretCmd::Rm { service, all, all_sandboxes: _, force, placeholder: _, registry, sandbox } => {
            if let Some(reg) = registry {
                return Ok(std::process::Command::new("docker").args(["logout", &reg]).status()?.code().unwrap_or(1));
            }
            let list = secrets::stored(&ctx.os);
            let targets: Vec<secrets::Stored> = if all {
                list
            } else {
                let svc = service.context("name a service, or pass --all")?;
                list.into_iter().filter(|x| x.service == svc && x.sandbox == sandbox).collect()
            };
            if targets.is_empty() {
                bail!("no matching secret (see `osbx secret ls`)");
            }
            let what: Vec<String> = targets.iter().map(|t| format!("{} ({})", t.service, t.sandbox.clone().unwrap_or("global".into()))).collect();
            if !out::confirm(&format!("Remove {}?", what.join(", ")), force, ctx.no_input, "--force")? {
                bail!("aborted");
            }
            for t in &targets {
                for r in state::all() {
                    secrets::detach(&ctx.os, &r.id, &t.provider);
                }
                ctx.os.run_quiet(&s(&["provider", "delete", &t.provider]))?;
                if !t.custom {
                    secrets::sync_attachments(&ctx.os, &t.service);
                }
                println!("{}", t.service);
            }
            Ok(0)
        }
        SecretCmd::Import { service, all, dry_run, force } => import_secrets(ctx, service.as_deref(), all, dry_run, force),
    }
}

/// `secret set openai --oauth`: ChatGPT sign-in with gateway-side refresh.
fn openai_oauth(ctx: &Ctx, force: bool) -> Result<i32> {
    let provider = format!("{}openai", secrets::OAUTH_PREFIX);
    if ctx.os.provider_names().contains(&provider) && !out::confirm("Replace the stored OpenAI OAuth sign-in?", force, ctx.no_input, "--force")? {
        bail!("aborted");
    }
    let existing = crate::oauth::codex_auth_file().filter(|t| t.refresh_token.is_some() && t.account_id.is_some());
    let tokens = match existing {
        Some(t) if ctx.no_input || !out::interactive() || out::confirm("Use the existing Codex sign-in from ~/.codex/auth.json?", false, false, "")? => t,
        _ => crate::oauth::openai_login()?,
    };
    let account = tokens.account_id.clone().context("the sign-in returned no ChatGPT account id")?;
    let profile = "osbx-openai-oauth";
    let hosts: Vec<String> = ["api.openai.com", "chatgpt.com", "auth.openai.com", "ab.chatgpt.com"].iter().map(|h| h.to_string()).collect();
    let yaml = secrets::oauth_profile_yaml(
        profile,
        "OpenAI (ChatGPT sign-in)",
        &[("access_token", "CODEX_AUTH_ACCESS_TOKEN", "bearer", Some("authorization")), ("account_id", "CODEX_AUTH_ACCOUNT_ID", "header", Some("chatgpt-account-id"))],
        &format!("{}/oauth/token", crate::oauth::OPENAI_ISSUER),
        &hosts,
        false,
    );
    secrets::ensure_profile_pub(&ctx.os, profile, &yaml)?;
    secrets::store_oauth(
        &ctx.os,
        &provider,
        profile,
        &[("CODEX_AUTH_ACCESS_TOKEN".into(), tokens.access_token.clone()), ("CODEX_AUTH_ACCOUNT_ID".into(), account)],
        "CODEX_AUTH_ACCESS_TOKEN",
        crate::oauth::OPENAI_CLIENT_ID,
        None,
        tokens.refresh_token.as_deref(),
        tokens.expires_in,
    )?;
    sandbox::apply_policy_all(ctx, None)?;
    for r in state::all() {
        let _ = secrets::attach(&ctx.os, &r.id, &provider);
    }
    eprintln!("osbx: stored the OpenAI sign-in; the gateway refreshes it and sandboxes only see placeholders");
    Ok(0)
}

/// Store a service secret globally or for one sandbox and attach it.
pub fn store_secret(ctx: &Ctx, svc: &secrets::Service, value: &str, rec: Option<&state::Record>, force: bool) -> Result<()> {
    let name = secrets::provider_name(svc.name, rec.map(|r| r.id.as_str()));
    let exists = ctx.os.provider_names().contains(&name);
    if exists && !out::confirm(&format!("Overwrite the stored {} secret?", svc.name), force, ctx.no_input, "--force")? {
        bail!("aborted");
    }
    let profile = secrets::ensure_service_profile(&ctx.os, svc)?;
    secrets::upsert(&ctx.os, &name, &profile, svc.env[0], value, exists)?;
    secrets::sync_attachments(&ctx.os, svc.name);
    eprintln!("osbx: stored {} secret ({})", svc.name, rec.map(|r| format!("sandbox {}", r.name)).unwrap_or("global".into()));
    Ok(())
}

pub fn import_secrets(ctx: &Ctx, only: Option<&str>, all: bool, dry_run: bool, force: bool) -> Result<i32> {
    let existing = ctx.os.provider_names();
    let mut n = 0;
    for svc in secrets::SERVICES.iter().filter(|s| only.is_none_or(|o| o == s.name)) {
        let Some((var, val)) = svc.env.iter().find_map(|v| std::env::var(v).ok().filter(|x| !x.is_empty()).map(|x| (*v, x))) else { continue };
        let name = secrets::provider_name(svc.name, None);
        let exists = existing.contains(&name);
        if existing.contains(&format!("{}{}", secrets::OAUTH_PREFIX, svc.name)) {
            eprintln!("osbx: skipping {}: an OAuth sign-in is stored and takes precedence", svc.name);
            continue;
        }
        let label = format!("{} from ${var} ({})", svc.name, secrets::preview(&val));
        if dry_run {
            println!("would import {label}{}", if exists { " (exists; needs --force)" } else { "" });
            continue;
        }
        let go = if force {
            true
        } else if exists {
            if all { false } else { out::confirm(&format!("Overwrite stored {}?", svc.name), false, ctx.no_input, "--force").unwrap_or(false) }
        } else if all || ctx.no_input || !out::interactive() {
            true
        } else {
            out::confirm(&format!("Import {label}?"), false, false, "--all")?
        };
        if !go {
            continue;
        }
        let profile = secrets::ensure_service_profile(&ctx.os, svc)?;
        secrets::upsert(&ctx.os, &name, &profile, svc.env[0], &val, exists)?;
        secrets::sync_attachments(&ctx.os, svc.name);
        println!("imported {label}");
        n += 1;
    }
    if n == 0 && !dry_run {
        eprintln!("osbx: nothing imported");
    }
    Ok(0)
}

// ---------------------------------------------------------------- settings

pub fn settings_cmd(cmd: SettingsCmd) -> Result<i32> {
    match cmd {
        SettingsCmd::Get { key, fmt } => {
            let st = settings::find(&key)?;
            let rec = settings::record(st);
            if !out::structured(fmt.get(), &rec)? {
                match &rec["value"] {
                    Value::String(s) => println!("{s}"),
                    v => println!("{v}"),
                }
            }
            Ok(0)
        }
        SettingsCmd::Ls { fmt, no_trunc, quiet } => {
            if quiet {
                for st in settings::SETTINGS {
                    println!("{}", st.key);
                }
                return Ok(0);
            }
            let mut v: Vec<Value> = settings::SETTINGS.iter().map(settings::record).collect();
            for k in settings::shortcut_keys() {
                v.push(settings::record(settings::find(&k)?));
            }
            if out::structured(fmt.get(), &Value::Array(v.clone()))? {
                return Ok(0);
            }
            let trunc = |s: String, n: usize| if no_trunc || s.chars().count() <= n { s } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) };
            let rows: Vec<Vec<String>> = v
                .iter()
                .map(|r| {
                    let val = match &r["value"] { Value::String(s) => s.clone(), x => x.to_string() };
                    vec![
                        r["key"].as_str().unwrap_or("").into(),
                        trunc(val, 40),
                        r["type"].as_str().unwrap_or("").into(),
                        r["source"].as_str().unwrap_or("").into(),
                        if r["restart"] == true { "yes".into() } else { String::new() },
                        trunc(r["description"].as_str().unwrap_or("").into(), 60),
                    ]
                })
                .collect();
            out::table(&["KEY", "VALUE", "TYPE", "SOURCE", "RESTART", "DESCRIPTION"], &rows);
            Ok(0)
        }
        SettingsCmd::Set { key, value } => {
            let st = settings::set(&key, &value)?;
            if let Some(var) = st.env.filter(|v| std::env::var(v).is_ok()) {
                eprintln!("osbx: note: ${var} is set and takes precedence over this override");
            }
            if st.restart {
                eprintln!("osbx: restart the daemon to apply: osbx daemon restart");
            }
            Ok(0)
        }
        SettingsCmd::Unset { key } => {
            settings::unset(&key)?;
            Ok(0)
        }
    }
}

// --------------------------------------------------------------- templates

pub fn template(ctx: &Ctx, cmd: TemplateCmd) -> Result<i32> {
    match cmd {
        TemplateCmd::Inspect(_) => Err(cloud_only("template inspect")),
        TemplateCmd::Load { file, capture_mode, cpus, description, memory_mib } => {
            if capture_mode.is_some() || cpus.is_some() || description.is_some() || memory_mib.is_some() {
                return Err(cloud_only("template load --capture-mode/--cpus/--memory-mib/--description"));
            }
            templates::docker_status(&["load", "-i", &file.to_string_lossy()], ctx.os.dry_run)?;
            Ok(0)
        }
        TemplateCmd::Save { sandbox, tag, output, capture_mode, description } => {
            if capture_mode.is_some() || description.is_some() {
                return Err(cloud_only("template save --capture-mode/--description"));
            }
            let rec = sandbox::resolve(ctx, &sandbox)?;
            let cid = templates::container_of(&rec.id)?;
            let (user, wd) = templates::image_config(&rec.image);
            let mut changes: Vec<String> = vec![
                format!("LABEL {}=true", templates::LABEL),
                "ENTRYPOINT []".into(),
                "CMD [\"/bin/bash\", \"-l\"]".into(),
                format!("WORKDIR {wd}"),
            ];
            if !user.is_empty() {
                changes.push(format!("USER {user}"));
            }
            let commit = |from: &str, to: &str, ch: &[String]| -> Result<()> {
                let mut a: Vec<String> = vec!["commit".into()];
                for c in ch {
                    a.extend(["--change".into(), c.clone()]);
                }
                a.extend([from.to_string(), to.to_string()]);
                templates::docker_status(&a.iter().map(String::as_str).collect::<Vec<_>>(), ctx.os.dry_run)
            };
            // `docker commit` skips volumes and the sandbox home (/sandbox)
            // is one. Keep a copy at /opt/osbx/home; `create` restores it
            // into the new sandbox's (empty) home.
            match templates::mount_source(&cid, plan::SANDBOX_ROOT) {
                Some((kind, src)) if kind == "volume" && !src.is_empty() => {
                    let stage = format!("osbx-template-stage:{}", netpolicy::now());
                    commit(&cid, &stage, &[])?;
                    let helper = format!("osbx-template-copy-{}", std::process::id());
                    let r = (|| -> Result<()> {
                        templates::docker_status(
                            &["run", "--name", &helper, "--user", "0", "--entrypoint", "/bin/sh", "-v", &format!("{src}:/osbx-src:ro"), &stage, "-c",
                              "rm -rf /opt/osbx/home && mkdir -p /opt/osbx/home && cp -a /osbx-src/. /opt/osbx/home/"],
                            ctx.os.dry_run,
                        )?;
                        commit(&helper, &tag, &changes)
                    })();
                    let _ = templates::docker(&["rm", "-f", &helper]);
                    let _ = templates::docker(&["rmi", &stage]);
                    r?;
                }
                _ => commit(&cid, &tag, &changes)?,
            }
            if let Some(o) = output {
                templates::docker_status(&["save", "-o", &o.to_string_lossy(), &tag], ctx.os.dry_run)?;
            }
            eprintln!("osbx: saved {tag}; use it with `osbx run -t {tag} --pull never AGENT`");
            Ok(0)
        }
        TemplateCmd::Ls { all, digests, fmt, no_trunc, quiet } => {
            let mut imgs = templates::images(&[])?;
            if !all {
                imgs.retain(|i| i.repository != "<none>" && i.tag != "<none>");
            }
            let short = |id: &str| if no_trunc { id.to_string() } else { id.trim_start_matches("sha256:").chars().take(12).collect() };
            if quiet {
                for i in &imgs {
                    println!("{}", i.reference());
                }
                return Ok(0);
            }
            if out::structured(fmt.get(), &serde_json::to_value(&imgs)?)? {
                return Ok(0);
            }
            let rows: Vec<Vec<String>> = imgs
                .iter()
                .map(|i| {
                    let mut r = vec![i.repository.clone(), i.tag.clone()];
                    if digests {
                        r.push(i.digest.clone());
                    }
                    r.extend([short(&i.id), i.created.clone(), i.size.clone()]);
                    r
                })
                .collect();
            let mut h = vec!["REPOSITORY", "TAG"];
            if digests {
                h.push("DIGEST");
            }
            h.extend(["IMAGE ID", "CREATED", "SIZE"]);
            out::table(&h, &rows);
            Ok(0)
        }
        TemplateCmd::Rm { reference, force, fmt } => {
            if !out::confirm(&format!("Remove template {reference}?"), force, ctx.no_input, "--force")? {
                bail!("aborted");
            }
            templates::docker_status(&["rmi", &reference], ctx.os.dry_run)?;
            out::structured(fmt.get(), &json!({"removed": reference}))?;
            Ok(0)
        }
        TemplateCmd::Prune { all, dry_run, filter, force, fmt } => {
            let mut until = None;
            for f in &filter {
                match f.split_once('=') {
                    Some(("until", v)) => until = Some(out::parse_until(v)?),
                    _ => bail!("unsupported filter {f:?} (supported: until=TIMESTAMP)"),
                }
            }
            let used: Vec<String> = state::all().into_iter().map(|r| r.image).collect();
            let mut cands = templates::images(&["dangling=true"])?;
            if all {
                cands.extend(templates::images(&[&format!("label={}=true", templates::LABEL)])?.into_iter().filter(|i| !used.contains(&i.reference())));
            }
            if let Some(t) = until {
                cands.retain(|i| templates::created_secs(&i.id).is_some_and(|c| c < t));
            }
            let refs: Vec<String> = cands.iter().map(|i| i.reference()).collect();
            if dry_run || refs.is_empty() {
                if !out::structured(fmt.get(), &json!(refs))? {
                    for r in &refs {
                        println!("{r}");
                    }
                }
                return Ok(0);
            }
            if !out::confirm(&format!("Remove {} image(s)?", refs.len()), force, ctx.no_input, "--force")? {
                bail!("aborted");
            }
            for r in &refs {
                if let Err(e) = templates::docker_status(&["rmi", r], ctx.os.dry_run) {
                    eprintln!("osbx: {e:#}");
                }
            }
            out::structured(fmt.get(), &json!(refs))?;
            Ok(0)
        }
    }
}

// ------------------------------------------------------------------ skills

pub fn skills_cmd(ctx: &Ctx, cmd: SkillsCmd) -> Result<i32> {
    match cmd {
        SkillsCmd::Add { repository, force, skill } => {
            let dir = skills::fetch(&repository)?;
            let r = (|| -> Result<i32> {
                let found = skills::discover(&dir);
                if found.is_empty() {
                    bail!("{repository} contains no SKILL.md");
                }
                let mut n = 0;
                for p in found {
                    let name = p.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                    if !skill.is_empty() && !skill.contains(&name) {
                        continue;
                    }
                    if skills::exists(&name) && !out::confirm(&format!("Replace installed skill {name}?"), force, ctx.no_input, "--force")? {
                        continue;
                    }
                    skills::install(&name, &p)?;
                    let rel = p.strip_prefix(&dir).unwrap_or(&p).to_string_lossy().into_owned();
                    skills::record_source(&name, &repository, &rel)?;
                    println!("{name}");
                    n += 1;
                }
                if n == 0 {
                    bail!("no skills installed");
                }
                Ok(0)
            })();
            let _ = std::fs::remove_dir_all(&dir);
            r
        }
        SkillsCmd::Import { dry_run, force, verbose } => {
            let mut seen = std::collections::BTreeSet::new();
            for d in skills::import_dirs() {
                if !d.is_dir() {
                    if verbose {
                        eprintln!("osbx: {} does not exist", d.display());
                    }
                    continue;
                }
                for e in std::fs::read_dir(&d)?.filter_map(|e| e.ok()) {
                    let p = std::fs::canonicalize(e.path()).unwrap_or(e.path());
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !p.join("SKILL.md").is_file() || !seen.insert(name.clone()) {
                        continue;
                    }
                    if dry_run {
                        println!("would import {name} from {}", d.display());
                        continue;
                    }
                    if skills::exists(&name) && !out::confirm(&format!("Replace installed skill {name}?"), force, ctx.no_input, "--force")? {
                        continue;
                    }
                    skills::install(&name, &p)?;
                    skills::forget_source(&name)?;
                    println!("{name}");
                }
            }
            Ok(0)
        }
        SkillsCmd::Ls { fmt, quiet } => {
            let l = skills::list();
            if quiet {
                for x in &l {
                    println!("{}", x.name);
                }
                return Ok(0);
            }
            if !out::structured(fmt.get(), &serde_json::to_value(&l)?)? {
                out::table(&["NAME", "SOURCE", "DESCRIPTION"], &l.iter().map(|x| vec![x.name.clone(), x.source.clone(), x.description.clone()]).collect::<Vec<_>>());
            }
            Ok(0)
        }
        SkillsCmd::Rm { skills: names, force } => {
            if !out::confirm(&format!("Remove skill(s) {}?", names.join(", ")), force, ctx.no_input, "--force")? {
                bail!("aborted");
            }
            for n in &names {
                skills::remove(n)?;
                println!("{n}");
            }
            Ok(0)
        }
        SkillsCmd::Update { skills: names } => {
            let src = skills::sources();
            let targets: Vec<(String, skills::Source)> = src.into_iter().filter(|(n, _)| names.is_empty() || names.contains(n)).collect();
            for n in &names {
                if !targets.iter().any(|(t, _)| t == n) {
                    bail!("{n} was not added from a repository (use `osbx skills add`)");
                }
            }
            let mut by_repo: std::collections::BTreeMap<String, Vec<(String, String)>> = Default::default();
            for (n, s) in targets {
                by_repo.entry(s.repository).or_default().push((n, s.path));
            }
            for (repo, list) in by_repo {
                let dir = skills::fetch(&repo)?;
                for (n, rel) in list {
                    let p = dir.join(&rel);
                    if p.join("SKILL.md").is_file() {
                        skills::install(&n, &p)?;
                        println!("{n}");
                    } else {
                        eprintln!("osbx: {n}: no longer found in {repo}");
                    }
                }
                let _ = std::fs::remove_dir_all(&dir);
            }
            Ok(0)
        }
    }
}

// --------------------------------------------------------------------- mcp

pub fn mcp_cmd(ctx: &Ctx, cmd: McpCmd) -> Result<i32> {
    match cmd {
        McpCmd::Add { name, url, command, args, dir, header, callback_port, client_id, no_scope, oauth_authorization_server, resource, scope, skip_auth, .. } => {
            if url.is_none() && command.is_none() {
                bail!("pass --url URL or --command COMMAND");
            }
            if let Some(u) = &url {
                netpolicy::split_target(u)?;
            }
            for h in &header {
                if !h.contains(':') {
                    bail!("--header {h:?}: want 'Name: value'");
                }
            }
            let mut all = mcp::load_all();
            let loaded = all.get(&name).map(|s| s.loaded.clone()).unwrap_or_default();
            let srv = mcp::Server {
                name: name.clone(),
                url: url.clone(),
                command,
                args,
                dir,
                headers: header,
                loaded,
                client_id,
                scopes: scope,
                no_scope,
                auth_server: oauth_authorization_server,
                resource,
                callback_port,
                ..Default::default()
            };
            all.insert(name.clone(), srv);
            mcp::save_all(&all)?;
            if let (Some(u), false) = (&url, skip_auth) {
                let s = &all[&name];
                match crate::oauth::mcp_discover(u, s.auth_server.as_deref(), s.resource.as_deref()) {
                    Ok(Some(_)) if out::interactive() && !ctx.no_input => mcp_authorize(ctx, &name, &[], false)?,
                    Ok(Some(_)) => eprintln!("osbx: {name} requires OAuth; run `osbx mcp auth {name}`"),
                    Ok(None) => {}
                    Err(e) => eprintln!("osbx: note: could not check {name} for OAuth ({e:#}); run `osbx mcp auth {name}` if it needs it"),
                }
            }
            println!("{name}");
            Ok(0)
        }
        McpCmd::Auth { cmd, server, scope, no_scope } => match cmd {
            Some(McpAuthCmd::Status { server, fmt }) => {
                let all = mcp::load_all();
                let rows: Vec<&mcp::Server> = all.values().filter(|s| server.as_ref().is_none_or(|n| &s.name == n) && s.url.is_some()).collect();
                let status = |s: &mcp::Server| -> String {
                    if !s.oauth {
                        return "not authorized".into();
                    }
                    ctx.os
                        .stdout(&s_args(&["provider", "refresh", "status", &s.provider()]))
                        .ok()
                        .and_then(|t| t.lines().nth(1).map(|l| l.split_whitespace().nth(3).unwrap_or("authorized").to_string()))
                        .unwrap_or_else(|| "authorized".into())
                };
                let v: Vec<Value> = rows.iter().map(|s| json!({"name": s.name, "url": s.url, "status": status(s)})).collect();
                if !out::structured(fmt.get(), &Value::Array(v.clone()))? {
                    out::table(&["NAME", "URL", "STATUS"], &v.iter().map(|x| vec![x["name"].as_str().unwrap_or("").into(), x["url"].as_str().unwrap_or("").into(), x["status"].as_str().unwrap_or("").into()]).collect::<Vec<_>>());
                }
                Ok(0)
            }
            Some(McpAuthCmd::Rm { server, force }) => {
                let mut all = mcp::load_all();
                let srv = all.get_mut(&server).with_context(|| format!("no MCP server {server:?}"))?;
                if !out::confirm(&format!("Remove the OAuth credential of {server}?"), force, ctx.no_input, "--force")? {
                    bail!("aborted");
                }
                for r in state::all() {
                    secrets::detach(&ctx.os, &r.id, &srv.provider());
                }
                let _ = ctx.os.run_quiet(&s_args(&["provider", "delete", &srv.provider()]));
                srv.oauth = false;
                mcp::save_all(&all)?;
                println!("{server}");
                Ok(0)
            }
            None => {
                let names: Vec<String> = match server {
                    Some(n) => vec![n],
                    None => mcp::load_all().values().filter(|s| s.url.is_some() && !s.oauth).map(|s| s.name.clone()).collect(),
                };
                for n in names {
                    mcp_authorize(ctx, &n, &scope, no_scope)?;
                }
                Ok(0)
            }
        },
        McpCmd::Inspect { name, fmt, sandbox: _ } => {
            let srv = mcp::get(&name)?;
            if !out::structured(fmt.get(), &serde_json::to_value(&srv)?)? {
                out::kv(&[
                    ("Name", srv.name.clone()),
                    ("Transport", srv.transport().into()),
                    ("URL", srv.url.clone().unwrap_or_default()),
                    ("Command", srv.command.clone().map(|c| format!("{c} {}", srv.args.join(" "))).unwrap_or_default()),
                    ("Headers", srv.headers.iter().map(|h| h.split(':').next().unwrap_or("").to_string()).collect::<Vec<_>>().join(", ")),
                    ("Loaded in", srv.loaded.join(", ")),
                ]);
            }
            Ok(0)
        }
        McpCmd::Load { name, sandbox } => {
            let mut rec = sandbox::resolve(ctx, &sandbox)?;
            sandbox::ensure_running(ctx, &mut rec)?;
            sandbox::load_mcp(ctx, &rec, &name)?;
            println!("{name}");
            Ok(0)
        }
        McpCmd::Unload { name, sandbox } => {
            let mut rec = sandbox::resolve(ctx, &sandbox)?;
            sandbox::ensure_running(ctx, &mut rec)?;
            let cmd = mcp::remove_command(&rec.agent, &name)?;
            ctx.os.run_quiet(&[s(&["sandbox", "exec", "--name", &rec.id, "--no-tty", "--"]), cmd].concat())?;
            let mut all = mcp::load_all();
            if let Some(srv) = all.get_mut(&name) {
                srv.loaded.retain(|x| x != &rec.name);
            }
            mcp::save_all(&all)?;
            println!("{name}");
            Ok(0)
        }
        McpCmd::Ls { fmt, quiet } => {
            let all = mcp::load_all();
            if quiet {
                for n in all.keys() {
                    println!("{n}");
                }
                return Ok(0);
            }
            if !out::structured(fmt.get(), &serde_json::to_value(all.values().collect::<Vec<_>>())?)? {
                let rows: Vec<Vec<String>> = all.values().map(|s| vec![s.name.clone(), "local".into(), s.transport().into(), s.url.clone().or(s.command.clone()).unwrap_or_default(), s.loaded.join(", ")]).collect();
                out::table(&["NAME", "GATEWAY", "TRANSPORT", "TARGET", "SANDBOXES"], &rows);
            }
            Ok(0)
        }
        McpCmd::Rm { name, force, registration_only, sandbox: _ } => {
            let mut all = mcp::load_all();
            let Some(srv) = all.get(&name).cloned() else { bail!("no MCP server {name:?}") };
            if !out::confirm(&format!("Remove MCP server {name}?"), force, ctx.no_input, "--force")? {
                bail!("aborted");
            }
            if srv.oauth && !registration_only {
                for r in state::all() {
                    secrets::detach(&ctx.os, &r.id, &srv.provider());
                }
                let _ = ctx.os.run_quiet(&s_args(&["provider", "delete", &srv.provider()]));
            }
            all.remove(&name);
            mcp::save_all(&all)?;
            println!("{name}");
            Ok(0)
        }
    }
}

fn s_args(v: &[&str]) -> Vec<String> {
    s(v)
}

/// OAuth-authorize an MCP server and keep its token in an OpenShell
/// provider with gateway-side refresh.
fn mcp_authorize(ctx: &Ctx, name: &str, scopes: &[String], no_scope: bool) -> Result<()> {
    let mut all = mcp::load_all();
    let srv = all.get(name).cloned().with_context(|| format!("no MCP server {name:?}"))?;
    let url = srv.url.clone().with_context(|| format!("{name} is a local (--command) server; OAuth applies to --url servers"))?;
    let meta = crate::oauth::mcp_discover(&url, srv.auth_server.as_deref(), srv.resource.as_deref())?
        .with_context(|| format!("{name} does not ask for OAuth"))?;
    let chosen = crate::oauth::choose_scopes(&meta, if scopes.is_empty() { &srv.scopes } else { scopes }, no_scope || srv.no_scope);
    let secret = if srv.client_id.is_some() { std::env::var(format!("OSBX_MCP_{}_CLIENT_SECRET", name.to_ascii_uppercase().replace('-', "_"))).ok() } else { None };
    let login = crate::oauth::mcp_login(meta, &chosen, srv.client_id.as_deref(), secret.as_deref(), srv.callback_port.unwrap_or(0))?;
    let profile = srv.provider();
    let host = srv.host().context("server URL has no host")?;
    let yaml = secrets::oauth_profile_yaml(
        &profile,
        &format!("MCP {name}"),
        &[("access_token", &srv.token_env(), "bearer", Some("authorization"))],
        &login.meta.token_endpoint,
        std::slice::from_ref(&host),
        login.client_secret.is_some(),
    );
    secrets::ensure_profile_pub(&ctx.os, &profile, &yaml)?;
    secrets::store_oauth(
        &ctx.os,
        &profile,
        &profile,
        &[(srv.token_env(), login.tokens.access_token.clone())],
        &srv.token_env(),
        &login.client_id,
        login.client_secret.as_deref(),
        login.tokens.refresh_token.as_deref(),
        login.tokens.expires_in,
    )?;
    if let Some(e) = all.get_mut(name) {
        e.oauth = true;
        e.client_id = Some(login.client_id.clone());
    }
    mcp::save_all(&all)?;
    sandbox::apply_policy_all(ctx, None)?;
    for sb in srv.loaded {
        if let Ok(mut rec) = sandbox::resolve(ctx, &sb) {
            if sandbox::ensure_running(ctx, &mut rec).is_ok() {
                if let Err(e) = sandbox::load_mcp(ctx, &rec, name) {
                    eprintln!("osbx: warning: reloading {name} in {sb}: {e:#}");
                }
            }
        }
    }
    eprintln!("osbx: authorized {name}; sandboxes get a placeholder the proxy swaps for the token");
    Ok(())
}

// ------------------------------------------------------------------ daemon

pub fn daemon_up(ctx: &Ctx) -> Result<()> {
    let share = std::env::var_os("HOME").map(std::path::PathBuf::from).into_iter().collect();
    gateway::up(
        &ctx.os,
        &gateway::Up {
            image: gateway::DEFAULT_IMAGE.into(),
            port: settings::get_int("daemon.port").clamp(1, 65535) as u16,
            bind_mounts: settings::get_bool("daemon.bindMounts"),
            share,
            log_level: settings::get_str("daemon.logLevel"),
        },
        ctx.os.dry_run,
    )
}

pub fn daemon(ctx: &Ctx, cmd: DaemonCmd) -> Result<i32> {
    match cmd {
        DaemonCmd::Start { detach: _, policy } => {
            daemon_up(ctx)?;
            if let Some(p) = policy {
                if !Store::is_initialized() {
                    init_policy(ctx, Preset::parse(&p)?)?;
                }
            }
            Ok(0)
        }
        DaemonCmd::Stop => {
            gateway::down(&ctx.os, ctx.os.dry_run)?;
            Ok(0)
        }
        DaemonCmd::Restart => {
            daemon_up(ctx)?;
            Ok(0)
        }
        DaemonCmd::Status { fmt } => {
            let container = gateway::container_state();
            let gateway::Status { reachable, endpoint, socket } = gateway::status(&ctx.os);
            let healthy = reachable && socket.failure().is_none();
            let v = json!({
                "running": healthy,
                "docker_socket": socket.label(),
                "container": container,
                "endpoint": endpoint.unwrap_or_else(|| format!("http://127.0.0.1:{}", settings::get_int("daemon.port"))),
                "bind_mounts": state::bind_mounts_enabled(),
                "log_level": settings::get_str("daemon.logLevel"),
            });
            if !out::structured(fmt.get(), &v)? {
                out::kv(&[
                    ("Status", if !reachable { "not running" } else if healthy { "running" } else { "degraded" }.into()),
                    ("Container", container.unwrap_or_else(|| "none (external gateway or stopped)".into())),
                    ("Docker socket", socket.label().into()),
                    ("Bind mounts", if state::bind_mounts_enabled() { "on".into() } else { "off".into() }),
                    ("Log level", settings::get_str("daemon.logLevel")),
                ]);
                if let Some((message, fix)) = socket.failure() {
                    eprintln!("osbx: {message}. Run `{fix}`");
                }
            }
            Ok(if healthy { 0 } else { 1 })
        }
        DaemonCmd::Logs { follow, tail } => {
            let mut a = vec!["logs".to_string(), "--tail".into(), tail.to_string()];
            if follow {
                a.push("--follow".into());
            }
            a.push(gateway::CONTAINER.into());
            Ok(std::process::Command::new("docker").args(&a).status().context("running docker")?.code().unwrap_or(1))
        }
        DaemonCmd::LogLevel { cmd } => match cmd {
            None => {
                let l = settings::get_str("daemon.logLevel");
                out::table(&["TARGET", "LEVEL"], &[vec!["general".into(), l.clone()], vec!["proxy".into(), l]]);
                Ok(0)
            }
            Some(LogLevelCmd::Set { target, level }) => {
                if !matches!(target.as_str(), "proxy" | "general" | "all") {
                    bail!("target must be proxy, general or all");
                }
                if !matches!(level.as_str(), "error" | "warn" | "info" | "debug" | "trace") {
                    bail!("level must be error, warn, info, debug or trace");
                }
                settings::set("daemon.logLevel", &level)?;
                if gateway::container_state().is_some() {
                    daemon_up(ctx)?;
                } else {
                    eprintln!("osbx: saved; applies on the next `osbx daemon start`");
                }
                Ok(0)
            }
        },
    }
}

// ------------------------------------------------------------------- setup

pub fn setup_ssh(ctx: &Ctx, alias: &str, remove: bool) -> Result<i32> {
    let ssh_dir = state::home().join(".ssh");
    let cfg = ssh_dir.join("config");
    let ours = state::state_dir().join("ssh").join("sbx_config");
    let include = format!("Include {}", ours.display());
    let current = std::fs::read_to_string(&cfg).unwrap_or_default();
    if remove {
        let kept: Vec<&str> = current.lines().filter(|l| l.trim() != include).collect();
        if !ctx.os.dry_run {
            std::fs::write(&cfg, kept.join("\n") + "\n")?;
            let _ = std::fs::remove_file(&ours);
        }
        eprintln!("osbx: removed the SSH configuration (sandboxes are kept)");
        return Ok(0);
    }
    let suffix = alias.strip_prefix('*').unwrap_or(".sbx");
    let mut text = "# Generated by `osbx setup ssh`; re-run after creating sandboxes.\n".to_string();
    for rec in state::all() {
        let Ok(block) = ctx.os.stdout(&s(&["sandbox", "ssh-config", &rec.id])) else { continue };
        let mut lines = block.lines();
        lines.next(); // Host line
        text.push_str(&format!("Host {}{suffix}\n", rec.name));
        for l in lines {
            text.push_str(l);
            text.push('\n');
        }
        text.push('\n');
    }
    if ctx.os.dry_run {
        print!("{text}");
        return Ok(0);
    }
    std::fs::create_dir_all(ours.parent().unwrap())?;
    std::fs::write(&ours, &text)?;
    if !current.lines().any(|l| l.trim() == include) {
        std::fs::create_dir_all(&ssh_dir)?;
        std::fs::write(&cfg, format!("{include}\n{current}"))?;
    }
    eprintln!("osbx: `ssh <sandbox>{suffix}` now connects to a sandbox");
    Ok(0)
}

// --------------------------------------------------------- version/diagnose

pub fn version(ctx: &Ctx, fmt: &FmtArgs) -> Result<i32> {
    let os_ver = ctx.os.stdout(&s(&["--version"])).map(|v| v.trim().to_string()).unwrap_or_else(|_| "not found".into());
    let gw = ctx.os.stdout(&s(&["status"])).ok().and_then(|t| t.lines().find(|l| l.to_ascii_lowercase().contains("version")).map(|l| l.trim().to_string()));
    let v = json!({ "client": { "name": "osbx", "version": env!("CARGO_PKG_VERSION") }, "openshell": os_ver, "gateway": gw });
    if !out::structured(fmt.get(), &v)? {
        out::kv(&[("Client", format!("osbx {}", env!("CARGO_PKG_VERSION"))), ("OpenShell", os_ver), ("Gateway", gw.unwrap_or_else(|| "not reachable".into()))]);
    }
    Ok(0)
}

pub fn diagnose(ctx: &Ctx, format: Option<String>, json_flag: bool, upload: bool) -> Result<i32> {
    let checks = crate::setup::doctor_checks(&ctx.os, &settings::get_str("sandbox.image"), &settings::get_str("sandbox.driver"));
    let failed = checks.iter().filter(|c| c.status == "fail").count();
    let v = json!({ "checks": checks, "failures": failed, "version": env!("CARGO_PKG_VERSION") });
    let fmt = if json_flag { "json".to_string() } else { format.unwrap_or("table".into()) };
    if upload {
        let p = state::state_dir().join(format!("diagnose-{}.json", netpolicy::now()));
        std::fs::create_dir_all(state::state_dir())?;
        std::fs::write(&p, serde_json::to_string_pretty(&v)?)?;
        eprintln!("osbx: saved the diagnostics bundle to {} (osbx does not upload it; attach it to your issue)", p.display());
    }
    match fmt.as_str() {
        "json" => {
            out::structured(Format::Json, &v)?;
        }
        "yaml" => {
            out::structured(Format::Yaml, &v)?;
        }
        "github-issue" => {
            println!("### osbx diagnose\n\n| Group | Check | Status | Fix |\n|---|---|---|---|");
            for c in &checks {
                println!("| {} | {} | {} | {} |", c.group, c.message.replace('|', "\\|"), c.status, c.fix.replace('|', "\\|"));
            }
        }
        "table" => {
            let mut group = "";
            for c in &checks {
                if c.group != group {
                    println!("{}", c.group);
                    group = &c.group;
                }
                let tag = match c.status.as_str() { "ok" => "  ok   ", "warn" => "  warn ", _ => "  FAIL " };
                println!("{tag} {}", c.message);
                if !c.fix.is_empty() && c.status != "ok" {
                    println!("        -> {}", c.fix);
                }
            }
            println!();
            if failed == 0 { println!("All required checks passed.") } else { println!("{failed} check(s) failed.") }
        }
        other => bail!("unknown format {other:?}: table, json, yaml or github-issue"),
    }
    Ok(if failed == 0 { 0 } else { 1 })
}

// ------------------------------------------------------------------- reset

pub fn reset(ctx: &Ctx, force: bool, preserve_secrets: bool) -> Result<i32> {
    if !out::confirm(
        "Reset osbx? This removes ALL sandboxes, policies, settings, skills, MCP registrations and (unless --preserve-secrets) stored secrets, and stops the daemon",
        force,
        ctx.no_input,
        "--force",
    )? {
        bail!("aborted");
    }
    if let Ok(rows) = sandbox::list(ctx) {
        for (r, id, _) in rows {
            let mut rec = match r { Some(r) => r, None => sandbox::resolve(ctx, &id)? };
            if let Err(e) = sandbox::rm_one(ctx, &mut rec) {
                eprintln!("osbx: {}: {e:#}", rec.name);
            }
        }
    }
    if !preserve_secrets {
        for sec in secrets::stored(&ctx.os) {
            let _ = ctx.os.run_quiet(&s(&["provider", "delete", &sec.provider]));
        }
    }
    let _ = setup_ssh(ctx, "*.sbx", true);
    if gateway::container_state().is_some() {
        gateway::down(&ctx.os, ctx.os.dry_run)?;
    }
    if !ctx.os.dry_run {
        // The gateway container writes its data as root; remove it the same way.
        let data = gateway::dir().join("data");
        if data.exists() && std::fs::remove_dir_all(&data).is_err() {
            let image = settings::get_str("sandbox.image");
            let _ = templates::docker(&[
                "run", "--rm", "-u", "0", "-v", &format!("{}:/d", data.display()), "--entrypoint", "/bin/sh", &image,
                "-c", "rm -rf /d/* /d/.[!.]*",
            ]);
        }
        Store::reset()?;
        settings::reset();
        for d in [state::config_dir(), state::data_dir(), state::state_dir()] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
    eprintln!("osbx: reset complete; start again with `osbx daemon start`");
    Ok(0)
}

pub fn logout(ctx: &Ctx, yes: bool) -> Result<i32> {
    if !out::confirm("Stop all running sandboxes?", yes, ctx.no_input, "--yes")? {
        bail!("aborted");
    }
    for (r, _, st) in sandbox::list(ctx).unwrap_or_default() {
        if let (Some(mut r), "running") = (r, st.as_str()) {
            if let Err(e) = sandbox::stop_one(ctx, &mut r) {
                eprintln!("osbx: {}: {e:#}", r.name);
            } else {
                println!("{}", r.name);
            }
        }
    }
    eprintln!("osbx: stopped local sandboxes (osbx has no Docker sign-in to end)");
    Ok(0)
}

pub fn df(fmt: &FmtArgs, verbose: bool) -> Result<i32> {
    let mut a = vec!["system", "df"];
    if verbose {
        a.push("-v");
    }
    if fmt.structured() {
        a.extend(["--format", "{{json .}}"]);
        let out = templates::docker(&a)?;
        let v: Vec<Value> = out.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        out::structured(fmt.get(), &Value::Array(v))?;
        return Ok(0);
    }
    Ok(std::process::Command::new("docker").args(&a).status().context("running docker")?.code().unwrap_or(1))
}

// --------------------------------------------------------------------- env

fn env_load(paths: &[String], c: &EnvCommon) -> Result<envfile::Env> {
    if c.on_timeout.is_some() || c.ttl.is_some() {
        return Err(cloud_only("--ttl/--on-timeout"));
    }
    let env = envfile::load(paths, &c.env_arg, &c.env_args_file)?;
    env.check_supported()?;
    Ok(env)
}

fn env_exists(ctx: &Ctx, name: &str) -> bool {
    state::find(name).is_some() || ctx.os.sandbox_exists(&spec::openshell_id(name))
}

/// Create the environment's sandbox if needed. Returns (record, created).
#[allow(clippy::too_many_arguments)]
fn env_apply(
    ctx: &Ctx,
    env: &envfile::Env,
    common: &EnvCommon,
    name: &str,
    clone: Option<bool>,
    force: bool,
    skip_host: bool,
    detached: bool,
) -> Result<(state::Record, bool)> {
    // Kits: `agent:` may name a workload kit; `kits:` adds more.
    let mut kit_args = crate::kits::parse_kit_args(&common.kit_arg, &common.kit_args_file)?;
    let shortcut = crate::agents::find(env.agent()).and_then(|_| settings::shortcut(env.agent()));
    let workload_ref = if crate::kits::is_reference(env.agent()) { Some(env.agent().to_string()) } else { shortcut };
    let mut mixin_refs: Vec<String> = vec![];
    let mut scoped: Vec<(String, Vec<(String, String)>)> = vec![];
    for k in &env.file.kits {
        let (src, args) = match k {
            serde_yaml::Value::String(s) => (s.clone(), vec![]),
            serde_yaml::Value::Mapping(m) => (
                m.get("source").and_then(|v| v.as_str()).context("kits: an entry needs source")?.to_string(),
                m.get("args")
                    .and_then(|v| v.as_mapping())
                    .map(|a| a.iter().filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_str().map(String::from).unwrap_or_else(|| format!("{v:?}"))))).collect())
                    .unwrap_or_default(),
            ),
            _ => bail!("kits: entries are references or {{source, args}}"),
        };
        scoped.push((src.clone(), args));
        mixin_refs.push(src);
    }
    // Pin each entry's args to the kit it names (load to learn the name).
    for (src, args) in &scoped {
        if args.is_empty() {
            continue;
        }
        let k = crate::kits::load(src, &crate::kits::LoadOpts { args: &kit_args, pull: None, verbose: ctx.os.verbose, offline: false })?;
        for (n, v) in args {
            kit_args.insert(0, (Some(k.name.clone()), n.clone(), v.clone()));
        }
    }
    let kits = if workload_ref.is_some() || !mixin_refs.is_empty() {
        crate::kitrun::load_all(workload_ref.as_deref(), &mixin_refs, &kit_args, None, ctx.os.verbose)?
    } else {
        vec![]
    };
    let agent_name = match kits.first().filter(|k| k.kind == crate::kits::Kind::Workload) {
        Some(w) => w.extends.clone().unwrap_or_else(|| "shell".into()),
        None => env.agent().to_string(),
    };
    let agent = crate::agents::find(&agent_name).with_context(|| format!("unknown agent or kit {:?}", env.agent()))?;
    let mounts: Vec<(std::path::PathBuf, String)> = env.file.mounts.iter().map(|(p, h)| (std::path::PathBuf::from(h), p.clone())).collect();
    let exists = env_exists(ctx, name);
    let plan = env.plan(name, exists, skip_host);
    if !exists || !skip_host && !env.file.lifecycle.initialize.is_empty() {
        eprintln!("Environment plan:");
        for l in &plan {
            eprintln!("  - {l}");
        }
        if !out::confirm("Apply this plan?", force, ctx.no_input, "--force")? {
            bail!("aborted");
        }
    }
    if !skip_host {
        env.run_phase("initialize", &env.file.lifecycle.initialize, name, ctx.os.dry_run)?;
    }
    if exists {
        return Ok((sandbox::resolve(ctx, name)?, false));
    }
    let f = &env.file;
    let o = &f.sandbox_options;
    let opts = SandboxOpts {
        name: Some(name.to_string()),
        cpus: o.cpus.unwrap_or(0).to_string(),
        memory: o.memory.clone(),
        env: f.env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        publish: f.ports.iter().map(|p| p.spec()).collect(),
        template: o.template.clone(),
        pull: match o.pull_policy.as_deref() {
            Some("always") => Some(PullPolicy::Always),
            Some("missing") => Some(PullPolicy::Missing),
            Some("never") => Some(PullPolicy::Never),
            None => None,
            Some(other) => bail!("sandboxOptions.pullPolicy {other:?}: use always, missing or never"),
        },
        clone: clone.unwrap_or_else(|| env.workspace().is_some_and(|(_, c)| c)),
        skills: o.skills.as_deref().map(|value| {
            skills::mode(value).with_context(|| format!("sandboxOptions.skills {value:?}: use off, readonly or readwrite"))
        }).transpose()?,
        gpus: match o.gpu {
            Some(true) => Some("all".into()),
            Some(false) => Some("none".into()),
            None => None,
        },
        ..Default::default()
    };
    if o.profile.is_some() {
        eprintln!("osbx: note: sandboxOptions.profile (governance profiles) is ignored");
    }
    let workspaces: Vec<crate::spec::WsSpec> =
        env.workspace_specs().iter().map(|w| crate::spec::ws_spec(w)).collect::<Result<_>>()?;
    let rec = sandbox::create(ctx, sandbox::CreateReq { agent, name: name.to_string(), workspaces, opts: &opts, detached, kits, kit_args, mounts, restore_home: None })?;
    let post = (|| -> Result<()> {
        for (host, r) in &f.registries {
            let pw = r.secret.resolve().with_context(|| format!("registries.{host}"))?;
            let user = r.username.as_ref().map(|u| u.resolve()).transpose()?;
            let mut c = std::process::Command::new("docker");
            c.args(["login", host, "--password-stdin"]);
            if let Some(u) = &user {
                c.args(["--username", u]);
            }
            if !ctx.os.dry_run {
                let mut child = c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn()?;
                use std::io::Write;
                child.stdin.take().unwrap().write_all(pw.as_bytes())?;
                if !child.wait()?.success() {
                    bail!("docker login {host} failed");
                }
            }
        }
        for (svc, src) in &f.secrets {
            let service = secrets::find(svc).with_context(|| format!("secrets.{svc}: unknown service (available: {})", secrets::service_names()))?;
            let v = src.resolve().with_context(|| format!("secrets.{svc}"))?;
            store_secret(ctx, service, &v, Some(&rec), true)?;
        }
        if !f.mcp.servers.is_empty() {
            let mut all = mcp::load_all();
            for srv in &f.mcp.servers {
                if srv.url.is_some() == srv.command.is_some() {
                    bail!("mcp server {}: set exactly one of url or command", srv.name);
                }
                let loaded = all.get(&srv.name).map(|x| x.loaded.clone()).unwrap_or_default();
                all.insert(
                    srv.name.clone(),
                    mcp::Server { name: srv.name.clone(), url: srv.url.clone(), command: srv.command.clone(), args: srv.args.clone(), dir: None, headers: vec![], loaded, ..Default::default() },
                );
            }
            if !ctx.os.dry_run {
                mcp::save_all(&all)?;
            }
            for srv in &f.mcp.servers {
                sandbox::load_mcp(ctx, &rec, &srv.name)?;
            }
        }
        if !skip_host {
            env.run_phase("postCreate", &f.lifecycle.post_create, name, ctx.os.dry_run)?;
        }
        Ok(())
    })();
    if let Err(e) = post {
        eprintln!("osbx: environment setup failed; removing the new sandbox");
        let mut r = rec.clone();
        let _ = sandbox::rm_one(ctx, &mut r);
        return Err(e);
    }
    Ok((sandbox::resolve(ctx, name)?, true))
}

pub fn env_cmd(ctx: &Ctx, cmd: EnvCmd) -> Result<i32> {
    match cmd {
        EnvCmd::Create { paths, common, clone, force, skip_host_commands } => {
            let env = env_load(&paths, &common)?;
            let name = env.name(common.name.as_deref());
            if env_exists(ctx, &name) {
                bail!("sandbox {name:?} already exists (`osbx env run` attaches to it)");
            }
            let (rec, _) = env_apply(ctx, &env, &common, &name, clone, force, skip_host_commands, true)?;
            println!("{}", rec.name);
            Ok(0)
        }
        EnvCmd::Plan { paths, common, clone: _, skip_host_commands } => {
            let env = env_load(&paths, &common)?;
            let name = env.name(common.name.as_deref());
            for l in env.plan(&name, env_exists(ctx, &name), skip_host_commands) {
                println!("{l}");
            }
            Ok(0)
        }
        EnvCmd::Run { paths, common, clone, detach, tailcat, expose, force, skip_host_commands, args } => {
            let env = env_load(&paths, &common)?;
            let f = &env.file;
            let builtin_t3 = env.agent() == "t3" && f.entrypoint.is_none();
            if tailcat && !builtin_t3 {
                bail!("--tailcat requires agent: t3 with the built-in entrypoint");
            }
            if expose.is_some() && !builtin_t3 {
                bail!("--expose requires agent: t3 with the built-in entrypoint");
            }
            let expose = expose.map(crate::ports::expose_addr).transpose()?;
            let name = env.name(common.name.as_deref());
            let (mut rec, created) = env_apply(ctx, &env, &common, &name, clone, force, skip_host_commands, detach && !builtin_t3)?;
            if !created {
                if let Some(template) = &f.sandbox_options.template {
                    let current = rec.template.as_ref().unwrap_or(&rec.image);
                    if template != current {
                        eprintln!("osbx: {name} still uses {current}. Run `osbx env run --name <new-name>` to use {template}.");
                    }
                }
            }
            let run_t3 = builtin_t3 && rec.agent == "t3" && rec.launch.is_none();
            if tailcat && !run_t3 {
                bail!("--tailcat requires a T3 sandbox");
            }
            if expose.is_some() && !run_t3 {
                bail!("--expose requires a T3 sandbox");
            }
            let session = state::attach(&rec.name);
            sandbox::ensure_running(ctx, &mut rec)?;
            if run_t3 {
                let session = session.context("recording T3 session")?;
                if rec.ports.iter().any(|p| !crate::ports::is_active(p)) && !ctx.os.dry_run {
                    crate::ports::reactivate(&ctx.os, &mut rec);
                    state::save(&rec)?;
                }
                if let Some(addr) = expose.filter(|_| !ctx.os.dry_run) {
                    let port = rec.t3_port();
                    crate::ports::expose(&ctx.os, &mut rec, addr, port)?;
                    state::save(&rec)?;
                }
                let launch = crate::proxy::T3Launch {
                    workdir: &rec.workdir,
                    env: &[],
                    args: if args.is_empty() { f.cmd.as_deref().unwrap_or_default() } else { &args },
                    detach,
                    tailcat,
                };
                let code = crate::proxy::run(ctx, &rec, session, launch)?;
                if detach && code == 0 {
                    return sandbox::mark_detached(ctx, &mut rec);
                }
                return Ok(code);
            }
            if detach {
                return sandbox::mark_detached(ctx, &mut rec);
            }
            let agent = crate::agents::find(&rec.agent).unwrap_or_else(|| crate::agents::find("shell").unwrap());
            let argv: Vec<String> = match (&f.entrypoint, &f.cmd) {
                (Some(ep), cmd) => ep.iter().cloned().chain(if args.is_empty() { cmd.clone().unwrap_or_default() } else { args.clone() }).collect(),
                (None, Some(cmd)) => agent.entry.iter().map(|x| x.to_string()).chain(if args.is_empty() { cmd.clone() } else { args.clone() }).collect(),
                (None, None) => sandbox::launch_argv(&rec, true, &args),
            };
            ctx.os.run(&plan::exec_args(&rec.id, &rec.workdir, plan::Tty::Auto, &[], &argv))
        }
        EnvCmd::Exec { common, env, env_file, interactive, no_progress, tty, user, workdir, rest } => {
            let (paths, command) = match rest.iter().position(|a| a == "--") {
                Some(i) => (rest[..i].to_vec(), rest[i + 1..].to_vec()),
                None => (vec![], rest),
            };
            if command.is_empty() {
                bail!("no command given");
            }
            let e = env_load(&paths, &common)?;
            let name = e.name(common.name.as_deref());
            let a = ExecArgs { env, env_file, interactive, no_progress, tty, user, workdir, detach_keys: None, sandbox: name, command };
            sandbox::exec_cmd(ctx, &a)
        }
        EnvCmd::Rm { paths, common, force, prune_bindings, skip_host_commands } => {
            let env = env_load(&paths, &common)?;
            let name = env.name(common.name.as_deref());
            let mut rec = sandbox::resolve(ctx, &name)?;
            if !out::confirm(&format!("Remove environment sandbox {name} and its secrets?"), force, ctx.no_input, "--force")? {
                bail!("aborted");
            }
            if !skip_host_commands {
                if let Err(e) = env.run_phase("preRemove", &env.file.lifecycle.pre_remove, &name, ctx.os.dry_run) {
                    eprintln!("osbx: warning: {e:#}");
                }
            }
            sandbox::rm_one(ctx, &mut rec)?;
            // Command-backed MCP servers belong to the environment.
            let mut all = mcp::load_all();
            let before = all.len();
            for srv in env.file.mcp.servers.iter().filter(|s| s.command.is_some()) {
                all.remove(&srv.name);
            }
            if all.len() != before && !ctx.os.dry_run {
                mcp::save_all(&all)?;
            }
            if prune_bindings {
                eprintln!("osbx: note: osbx keeps no credential bindings; nothing to prune");
            }
            println!("{name}");
            Ok(0)
        }
    }
}

// --------------------------------------------------------------------- kit

fn cosign(args: &[String]) -> Result<i32> {
    let st = std::process::Command::new("cosign").args(args).status().context("kit signing needs cosign on PATH (https://docs.sigstore.dev/cosign/system_config/installation/)")?;
    Ok(st.code().unwrap_or(1))
}

fn sign_flags(s: &SignArgs) -> Result<Vec<String>> {
    let mut a = vec![];
    if let Some(k) = &s.key {
        a.extend(["--key".to_string(), k.clone()]);
    }
    let token = match (&s.identity_token, &s.identity_token_file) {
        (Some(t), _) => Some(t.clone()),
        (None, Some(f)) => Some(std::fs::read_to_string(f).with_context(|| format!("{}", f.display()))?.trim().to_string()),
        _ => None,
    };
    if let Some(t) = token {
        a.extend(["--identity-token".to_string(), t]);
    }
    if s.key.is_some() {
        // Key-based signatures never go to the transparency log (sbx).
        a.extend(["--use-signing-config=false".to_string(), "--tlog-upload=false".to_string()]);
    } else if !s.tlog_upload {
        a.push("--tlog-upload=false".into());
    }
    a.push("--yes".into());
    Ok(a)
}

fn verify_flags(v: &VerifyArgs) -> Vec<String> {
    let mut a = vec![];
    for (flag, val) in [
        ("--key", &v.key),
        ("--certificate-identity", &v.certificate_identity),
        ("--certificate-identity-regexp", &v.certificate_identity_regexp),
        ("--certificate-oidc-issuer", &v.certificate_oidc_issuer),
        ("--certificate-oidc-issuer-regexp", &v.certificate_oidc_issuer_regexp),
    ] {
        if let Some(x) = val {
            a.extend([flag.to_string(), x.clone()]);
        }
    }
    // Key-based signatures carry no transparency-log entry.
    if v.insecure_ignore_tlog || v.key.is_some() {
        a.push("--insecure-ignore-tlog=true".into());
    }
    a
}

/// The file a local kit's detached signature covers.
fn kit_blob(dir: &std::path::Path) -> Result<std::path::PathBuf> {
    if dir.join("spec.yaml").is_file() {
        return Ok(dir.join("spec.yaml"));
    }
    std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml") && std::fs::read_to_string(p).is_ok_and(|t| t.contains("# syntax=docker/sandbox-kit:3")))
        .with_context(|| format!("{}: no kit descriptor", dir.display()))
}

pub fn zip_dir_pub(dir: &std::path::Path, out: &std::path::Path) -> Result<usize> {
    zip_dir(dir, out)
}

fn zip_dir(dir: &std::path::Path, out: &std::path::Path) -> Result<usize> {
    let f = std::fs::File::create(out).with_context(|| format!("creating {}", out.display()))?;
    let mut z = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut n = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&d)?.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let rel = p.strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/");
            if rel.starts_with(".git") || p == out {
                continue;
            }
            if p.is_dir() {
                z.add_directory(format!("{rel}/"), opts)?;
                stack.push(p);
            } else if p.is_file() {
                z.start_file(rel, opts)?;
                std::io::copy(&mut std::fs::File::open(&p)?, &mut z)?;
                n += 1;
            }
        }
    }
    z.finish()?;
    Ok(n)
}

pub fn kit_cmd(ctx: &Ctx, cmd: KitCmd) -> Result<i32> {
    match cmd {
        KitCmd::Add { sandbox: sb, reference, args } => {
            let a = crate::kits::parse_kit_args(&args.kit_arg, &args.kit_args_file)?;
            crate::kitrun::add(ctx, &sb, &reference, a)?;
            println!("{sb}");
            Ok(0)
        }
        KitCmd::Inspect { reference, fmt, args, offline, resolved: _ } => {
            let a = crate::kits::parse_kit_args(&args.kit_arg, &args.kit_args_file)?;
            let k = crate::kits::load(&reference, &crate::kits::LoadOpts { args: &a, pull: None, verbose: ctx.os.verbose, offline })?;
            let mut v = crate::kits::summary(&k);
            if !a.is_empty() {
                let p = crate::kits::plan(std::slice::from_ref(&k), &a, k.extends.as_deref().unwrap_or("shell"), "/home/agent")?;
                v["resolved"] = serde_json::to_value(&p)?;
            }
            if !out::structured(fmt.get(), &v)? {
                out::kv(&[
                    ("Name", k.name.clone()),
                    ("Reference", k.reference.clone()),
                    ("Schema", k.schema.to_string()),
                    ("Kind", format!("{:?}", k.kind).to_ascii_lowercase()),
                    ("Display name", k.display_name.clone()),
                    ("Description", k.description.clone()),
                    ("Image", k.image.clone().unwrap_or_default()),
                    ("Extends", k.extends.clone().unwrap_or_default()),
                    ("Arguments", k.args.keys().filter(|n| !n.starts_with("__env_")).cloned().collect::<Vec<_>>().join(", ")),
                ]);
                println!("\nCapabilities:");
                out::table(
                    &["TYPE", "OPTIONAL"],
                    &k.caps.iter().map(|c| vec![c.r#type.clone(), c.optional.to_string()]).collect::<Vec<_>>(),
                );
            }
            Ok(0)
        }
        KitCmd::Validate { reference, fmt, args, offline } => {
            let a = crate::kits::parse_kit_args(&args.kit_arg, &args.kit_args_file)?;
            let r = (|| -> Result<crate::kits::Kit> {
                let k = crate::kits::load(&reference, &crate::kits::LoadOpts { args: &a, pull: None, verbose: ctx.os.verbose, offline })?;
                crate::kits::check_unknown_args(std::slice::from_ref(&k), &a)?;
                crate::kits::plan(std::slice::from_ref(&k), &a, k.extends.as_deref().unwrap_or("shell"), "/home/agent")?;
                Ok(k)
            })();
            let v = match &r {
                Ok(k) => json!({"valid": true, "name": k.name, "kind": k.kind, "schemaVersion": k.schema.to_string()}),
                Err(e) => json!({"valid": false, "error": format!("{e:#}")}),
            };
            if !out::structured(fmt.get(), &v)? {
                match &r {
                    Ok(k) => println!("{} is a valid {:?} kit (schema {})", k.name, k.kind, k.schema),
                    Err(e) => eprintln!("osbx: invalid kit: {e:#}"),
                }
            }
            Ok(if r.is_ok() { 0 } else { 1 })
        }
        KitCmd::Pack { directory, output } => {
            let dir = std::fs::canonicalize(&directory).with_context(|| format!("{}", directory.display()))?;
            let k = crate::kits::load(&dir.to_string_lossy(), &crate::kits::LoadOpts { args: &[], pull: None, verbose: ctx.os.verbose, offline: true })?;
            let out_path = output.unwrap_or_else(|| std::path::PathBuf::from(format!("{}.zip", k.name)));
            if out_path.extension().is_none_or(|e| e != "zip") {
                bail!("--output must end in .zip");
            }
            let n = zip_dir(&dir, &out_path)?;
            eprintln!("osbx: packed {n} file(s) into {}", out_path.display());
            Ok(0)
        }
        KitCmd::Pull { reference, output } => {
            let img = crate::kits::normalize_oci(&reference);
            if let Some((fmt, path, data)) = crate::oci::pull_kit(&img)? {
                let r = crate::oci::parse_ref(&img)?;
                let base = format!("{}-{}", r.repo.rsplit('/').next().unwrap_or("kit"), r.reference.trim_start_matches("sha256:").chars().take(12).collect::<String>());
                let (bytes, default) = if fmt == 1 { (data, format!("{base}.zip")) } else { (crate::oci::tar_gz_dir(&path)?, format!("{base}.tar.gz")) };
                let out_path = output.unwrap_or_else(|| std::path::PathBuf::from(default));
                std::fs::write(&out_path, bytes)?;
                eprintln!("osbx: pulled v{fmt} kit to {}", out_path.display());
                return Ok(0);
            }
            templates::docker_status(&["pull", &img], ctx.os.dry_run)?;
            let k = crate::kits::load(&img, &crate::kits::LoadOpts { args: &[], pull: Some(PullPolicy::Never), verbose: ctx.os.verbose, offline: false })?;
            if let Some(o) = output {
                templates::docker_status(&["save", "-o", &o.to_string_lossy(), &img], ctx.os.dry_run)?;
            }
            eprintln!("osbx: pulled {:?} kit {} ({img})", k.kind, k.name);
            Ok(0)
        }
        KitCmd::Push { directory, reference, sign, signing } => {
            let dir = std::fs::canonicalize(&directory).with_context(|| format!("{}", directory.display()))?;
            if dir.join("spec.yaml").is_file() || dir.join("spec.yml").is_file() {
                crate::kits::load(&dir.to_string_lossy(), &crate::kits::LoadOpts { args: &[], pull: None, verbose: ctx.os.verbose, offline: true })?;
                let digest = crate::oci::push_kit(&dir, &crate::kits::normalize_oci(&reference))?;
                eprintln!("osbx: pushed {reference} ({digest})");
                if sign {
                    let mut a = vec!["sign".to_string()];
                    a.extend(sign_flags(&signing)?);
                    a.push(format!("{}@{digest}", crate::kits::normalize_oci(&reference).rsplit_once(':').map(|(r, _)| r.to_string()).unwrap_or_default()));
                    return cosign(&a);
                }
                return Ok(0);
            }
            let desc = kit_blob(&dir)?;
            let st = std::process::Command::new("docker")
                .args(["buildx", "build", "--push", "--provenance=mode=max", "-t", &reference, "-f"])
                .arg(&desc)
                .arg(&dir)
                .status()
                .context("running docker buildx")?;
            if !st.success() {
                bail!("pushing {reference} failed");
            }
            if sign {
                let mut a = vec!["sign".to_string()];
                a.extend(sign_flags(&signing)?);
                a.push(reference.clone());
                return cosign(&a);
            }
            Ok(0)
        }
        KitCmd::Sign { reference, signing } => {
            let local = std::path::Path::new(&reference);
            if local.is_dir() {
                let blob = kit_blob(local)?;
                let mut a = vec!["sign-blob".to_string(), "--bundle".into(), local.join("kit.sig.bundle").to_string_lossy().into_owned()];
                a.extend(sign_flags(&signing)?);
                a.push(blob.to_string_lossy().into_owned());
                return cosign(&a);
            }
            let mut a = vec!["sign".to_string()];
            a.extend(sign_flags(&signing)?);
            a.push(crate::kits::normalize_oci(&reference));
            cosign(&a)
        }
        KitCmd::Verify { reference, fmt, verify } => {
            let local = std::path::Path::new(&reference);
            let code = if local.is_dir() || reference.starts_with("git+") {
                let dir = if reference.starts_with("git+") { crate::kits::fetch_git(&reference, ctx.os.verbose)? } else { local.to_path_buf() };
                let blob = kit_blob(&dir)?;
                let mut a = vec!["verify-blob".to_string(), "--bundle".into(), dir.join("kit.sig.bundle").to_string_lossy().into_owned()];
                a.extend(verify_flags(&verify));
                a.push(blob.to_string_lossy().into_owned());
                cosign(&a)?
            } else {
                let mut a = vec!["verify".to_string()];
                a.extend(verify_flags(&verify));
                a.push(crate::kits::normalize_oci(&reference));
                cosign(&a)?
            };
            out::structured(fmt.get(), &json!({"reference": reference, "verified": code == 0}))?;
            Ok(code)
        }
        KitCmd::Provenance { reference, fmt, verify } => {
            let img = crate::kits::normalize_oci(&reference);
            let raw = templates::docker(&["buildx", "imagetools", "inspect", &img, "--format", "{{json .Provenance}}"])?;
            let prov: Value = serde_json::from_str(raw.trim()).unwrap_or(Value::Null);
            if prov.is_null() || prov == json!({}) {
                bail!("{reference} has no provenance attestation");
            }
            let wants_verify = verify.key.is_some() || verify.certificate_identity.is_some() || verify.certificate_identity_regexp.is_some();
            let status = if wants_verify {
                let mut a = vec!["verify-attestation".to_string(), "--type".into(), "slsaprovenance".into()];
                a.extend(verify_flags(&verify));
                a.push(img.clone());
                let ok = std::process::Command::new("cosign").args(&a).stdout(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
                if ok { "VERIFIED" } else { "UNVERIFIED" }
            } else {
                "UNSIGNED"
            };
            let v = json!({"reference": reference, "status": status, "provenance": prov});
            if !out::structured(fmt.get(), &v)? {
                println!("{status}");
                println!("{}", serde_json::to_string_pretty(&prov)?);
            }
            Ok(0)
        }
        KitCmd::Builder { cmd } => match cmd {
            BuilderCmd::Status => Ok(std::process::Command::new("docker").args(["buildx", "inspect"]).status()?.code().unwrap_or(1)),
            BuilderCmd::Rm { force } => {
                if !out::confirm("Remove the kit build cache?", force, ctx.no_input, "--force")? {
                    bail!("aborted");
                }
                Ok(std::process::Command::new("docker").args(["buildx", "prune", "--all", "--force"]).status()?.code().unwrap_or(1))
            }
            BuilderCmd::History(raw) => Ok(std::process::Command::new("docker").args(["buildx", "history"]).args(&raw.args).status()?.code().unwrap_or(1)),
        },
    }
}
