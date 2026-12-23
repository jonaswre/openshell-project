//! Black-box tests: sbx command lines against the osbx binary and a fake,
//! stateful `openshell` that records its argv.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Env {
    root: PathBuf,
}

const FAKE: &str = r#"#!/bin/sh
# Fake openshell: sandboxes are files in $ROOT/sb holding their phase.
ROOT='@ROOT@'
printf '%s\n' "$*" >> "$ROOT/log"
mkdir -p "$ROOT/sb" "$ROOT/prov"
case "$1 $2" in
  "status -o") echo '{"gateway":"osbx","server":"http://127.0.0.1:17680","status":"connected"}'; exit 0 ;;
  "-g remote") echo '{"gateway":"remote","server":"https://remote.example","status":"connected"}'; exit 0 ;;
  "sandbox create")
    if [ -S "$ROOT/replacement.sock" ]; then
      mv -f "$ROOT/replacement.sock" "$ROOT/docker.sock"
      exit 1
    fi
    shift 2; name=""
    while [ $# -gt 0 ]; do [ "$1" = "--name" ] && name="$2"; shift; done
    echo Ready > "$ROOT/sb/$name"; exit 0 ;;
  "sandbox get")
    [ -f "$ROOT/sb/$3" ] || { echo "not found" >&2; exit 1; }
    printf '{"name":"%s","phase":"%s"}\n' "$3" "$(cat "$ROOT/sb/$3")"; exit 0 ;;
  "sandbox list")
    printf '{"sandboxes":['; sep=""
    for f in "$ROOT"/sb/*; do [ -f "$f" ] || continue
      printf '%s{"name":"%s","phase":"%s","labels":{"osbx.managed":"true"}}' "$sep" "$(basename "$f")" "$(cat "$f")"; sep=","
    done; printf ']}\n'; exit 0 ;;
  "sandbox upload")
    # Like OpenShell: a named directory lands at DEST/<basename>, "." is flat.
    shift 2; [ "$1" = "--no-git-ignore" ] && shift
    dest="$ROOT/uploaded$3"
    if [ -d "$2" ]; then
      [ "$2" = . ] || dest="$dest/$(basename "$2")"
      mkdir -p "$dest" && cp -r "$2/." "$dest"
    fi
    exit 0 ;;
  "sandbox delete") rm -f "$ROOT/sb/$3"; exit 0 ;;
  "sandbox stop") echo Stopped > "$ROOT/sb/$3"; exit 0 ;;
  "sandbox start") echo Ready > "$ROOT/sb/$3"; exit 0 ;;
  "sandbox exec")
    if [ -d "$ROOT/remote" ]; then
      cd "$ROOT/remote" || exit 1
      if [ -f "$ROOT/fail-transfer" ]; then
        tar -cf - "new file"
        exit 1
      fi
      while [ "$1" != "--" ]; do shift; done
      shift
      exec "$@"
    fi
    case "$*" in
      *" -- sh -s -- /sandbox/"*)
        cat > "$ROOT/install-skills.sh"
        exit 0 ;;
      *'"probe":true'*)
        if [ -f "$ROOT/t3-running" ]; then echo running; else echo free; fi
        exit 0 ;;
      *"/usr/bin/node -e "*)
        echo 'OSBX_T3_READY http://127.0.0.1:3773/pair#test'
        exit 0 ;;
    esac
    [ -f "$ROOT/exit" ] && exit "$(cat "$ROOT/exit")"; exit 0 ;;
  "provider list") ls "$ROOT/prov"; exit 0 ;;
  "provider create")
    shift 2
    while [ $# -gt 0 ]; do [ "$1" = "--name" ] && touch "$ROOT/prov/$2"; shift; done
    printf 'ANTHROPIC_API_KEY=%s\n' "$ANTHROPIC_API_KEY" >> "$ROOT/env"; exit 0 ;;
  "provider delete") rm -f "$ROOT/prov/$3"; exit 0 ;;
esac
exit 0
"#;

impl Env {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("osbx-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("ws/my_proj")).unwrap();
        std::fs::create_dir_all(root.join("ws/docs")).unwrap();
        let fake = root.join("bin/openshell");
        std::fs::write(&fake, FAKE.replace("@ROOT@", &root.display().to_string())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        Env { root }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_osbx"));
        c.args(args)
            .current_dir(self.ws())
            .env("OSBX_OPENSHELL", self.root.join("bin/openshell"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("HOME", &self.root)
            // No GPUs and no docker image checks in tests.
            .env("OSBX_GPUS", "none")
            .env_remove("OSBX_IMAGE")
            .env_remove("OSBX_GATEWAY")
            .env_remove("OSBX_DEBUG")
            .stdin(Stdio::null());
        c
    }

    fn osbx(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.osbx(args);
        assert!(o.status.success(), "osbx {args:?} failed: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    fn live_mounts(&self) {
        self.ok(&["gateway-config", "--bind-mounts"]);
    }

    fn ws(&self) -> PathBuf {
        std::fs::canonicalize(self.root.join("ws/my_proj")).unwrap()
    }

    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("log")).unwrap_or_default().lines().map(String::from).collect()
    }

    fn find(&self, prefix: &str) -> String {
        self.log().into_iter().rfind(|l| l.starts_with(prefix)).unwrap_or_else(|| panic!("no `{prefix}` in {:#?}", self.log()))
    }

    fn clear_log(&self) {
        let _ = std::fs::remove_file(self.root.join("log"));
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn p(x: &Path) -> String {
    x.display().to_string()
}

#[test]
fn run_mounts_cwd_at_host_path_and_execs_agent() {
    let e = Env::new("run");
    e.live_mounts();
    let docs = std::fs::canonicalize(e.root.join("ws/docs")).unwrap();
    let ro = format!("{}:ro", p(&docs));
    e.ok(&["run", "claude", ".", &ro, "-m", "8g", "--cpus", "0", "-e", "A=1", "--", "-c"]);
    let create = e.find("sandbox create");
    assert!(create.contains("--name claude-my-proj --from osbx/gpu-agent:latest --detach"), "{create}");
    assert!(create.contains("--memory 8Gi"), "{create}");
    assert!(!create.contains("--cpu"), "{create}");
    assert!(!create.contains("--gpu"), "{create}");
    assert!(create.contains("--env A=1"), "{create}");
    let ws = p(&e.ws());
    assert!(create.contains(&format!(r#""source":"{ws}","target":"{ws}","type":"bind""#)), "{create}");
    assert!(create.contains(&format!(r#""read_only":true,"source":"{}","target":"{}""#, p(&docs), p(&docs))), "{create}");
    // The rendered policy grants the workspace paths.
    let pol = std::fs::read_to_string(e.root.join("state/osbx/policies/claude-my-proj.yaml")).unwrap();
    assert!(pol.contains(&ws) && pol.contains(&p(&docs)) && pol.contains("api.anthropic.com"), "{pol}");
    let exec = e.find("sandbox exec");
    assert_eq!(exec, format!("sandbox exec --name claude-my-proj --workdir {ws} --env A=1 -- claude --dangerously-skip-permissions -c"));
    // Not detached: the sandbox stops when the session ends (sbx).
    assert_eq!(e.find("sandbox stop"), "sandbox stop claude-my-proj");
}

#[test]
fn agent_policy_scopes_device_and_system_access() {
    let e = Env::new("agent-fs");
    e.ok(&["create", "--name", "agent-fs", "antigravity", "."]);
    let policy = e.ok(&["policy", "show", "agent-fs"]);
    let policy: serde_json::Value = serde_yaml::from_str(&policy).unwrap();
    let fs = &policy["filesystem_policy"];
    let read_only = fs["read_only"].as_array().unwrap();
    let writable = fs["read_write"].as_array().unwrap();
    for path in [
        "/dev/zero",
        "/dev/random",
        "/sys/devices/system/cpu",
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory.high",
        "/sys/fs/cgroup/memory.current",
    ] {
        assert!(read_only.iter().any(|entry| entry == path), "missing {path} in {read_only:?}");
        assert!(!writable.iter().any(|entry| entry == path), "{path} should be read-only");
    }
    for path in ["/dev/ptmx", "/dev/pts", "/dev/tty", "/dev/full", "/var/tmp"] {
        assert!(writable.iter().any(|entry| entry == path), "missing {path} in {writable:?}");
    }
    for path in ["/dev", "/sys", "/sys/fs/cgroup", "/sys/bus/pci/devices"] {
        assert!(!read_only.iter().chain(writable).any(|entry| entry == path), "unexpected access to {path}");
    }
}

#[test]
fn run_reattaches_by_name_without_agent() {
    let e = Env::new("reattach");
    e.live_mounts();
    e.ok(&["create", "--name", "my.proj", "shell", "."]);
    let id = e.find("sandbox create").split_whitespace().nth(3).unwrap().to_string();
    assert!(id.starts_with("my-proj-") && id.len() <= 19, "{id}");
    e.clear_log();
    e.ok(&["run", "--name", "my.proj", "--", "-c", "echo hi"]);
    assert!(!e.log().iter().any(|l| l.starts_with("sandbox create")), "{:?}", e.log());
    assert!(e.find("sandbox exec").ends_with("-- bash -l -c echo hi"), "{}", e.find("sandbox exec"));
    // Names map consistently on every command.
    e.ok(&["stop", "my.proj"]);
    assert_eq!(e.find("sandbox stop"), format!("sandbox stop {id}"));
    // A mismatched agent is refused.
    assert!(!e.osbx(&["run", "claude", "--name", "my.proj"]).status.success());
}

#[test]
fn env_run_detached_starts_t3_and_keeps_a_reused_sandbox_running() {
    let e = Env::new("env-t3");
    e.ok(&["create", "--name", "dev", "shell", "."]);
    std::fs::write(e.ws().join("sbxenv.yaml"), "schemaVersion: \"1\"\nagent: t3\nname: dev\nworkspace: .\n").unwrap();
    let mut ssh = Command::new("sh").args(["-c", "read -r line", "ssh"]).stdin(Stdio::piped()).spawn().unwrap();
    let path = e.root.join("state/osbx/sandboxes/dev.json");
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["agent"] = "t3".into();
    record["detached"] = false.into();
    record["ports"] = serde_json::json!([{
        "host_ip":"127.0.0.1", "host_port":4773, "sandbox_port":3773, "proto":"tcp4", "pid":ssh.id()
    }]);
    std::fs::write(&path, record.to_string()).unwrap();
    e.clear_log();
    let output = e.osbx(&["env", "run", "-d"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.stdout, b"dev\n");
    assert!(String::from_utf8_lossy(&output.stderr).contains("T3 Code: http://127.0.0.1:3773/pair#test"));
    let log = e.log().join("\n");
    assert!(log.contains("http://127.0.0.1:4773") && log.contains("t3 --no-browser"));
    assert!(!log.contains("sandbox create"));
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record["detached"], true);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("From another device"));

    // An address that is already forwarded is reused and gets its own link.
    let mut lan = record["ports"][0].clone();
    lan["host_ip"] = "192.0.2.7".into();
    record["ports"].as_array_mut().unwrap().push(lan);
    std::fs::write(&path, record.to_string()).unwrap();
    let output = e.osbx(&["env", "run", "-d", "--expose=192.0.2.7"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("From another device (unencrypted HTTP): http://192.0.2.7:4773/pair#test"), "{stderr}");
    assert!(!e.osbx(&["env", "run", "--expose"]).status.success()); // needs -d
    assert!(!e.osbx(&["env", "run", "-d", "--expose=0.0.0.0"]).status.success());
    ssh.wait().unwrap();
}

#[test]
fn detached_tailcat_survives_t3_exit_and_reuses_the_forward_until_stop() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let e = Env::new("tailcat");
    let bin = e.root.join("bin");
    let tailcat = bin.join("tailcat");
    std::fs::write(&tailcat, r#"#!/bin/sh
echo '# forwarding 127.0.0.1:45678 -> remote localhost:3774' >&2
exec sleep 30
"#).unwrap();
    std::fs::set_permissions(&tailcat, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Stand in for a live SSH port forward without binding a host port.
    let mut ssh = Command::new("sh").args(["-c", "read -r line", "ssh"]).stdin(Stdio::piped()).spawn().unwrap();
    e.ok(&["create", "--name", "dev", "shell"]);
    let path = e.root.join("state/osbx/sandboxes/dev.json");
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["agent"] = "t3".into();
    record["ports"] = serde_json::json!([{
        "host_ip":"127.0.0.1", "host_port":3773, "sandbox_port":3773, "proto":"tcp4", "pid":ssh.id()
    }]);
    std::fs::write(path, record.to_string()).unwrap();
    std::fs::write(e.ws().join("sbxenv.yaml"), "schemaVersion: \"1\"\nagent: t3\nname: dev\nworkspace: .\n").unwrap();
    let args = ["env", "run", "-d", "--tailcat"];
    std::fs::write(e.root.join("t3-running"), "").unwrap();
    let conflict = e.osbx(&args);
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("osbx stop dev"));
    assert!(!e.log().iter().any(|entry| entry.starts_with("sandbox stop")));
    std::fs::remove_file(e.root.join("t3-running")).unwrap();
    let mut child = e.cmd(&args)
        .env("PATH", format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let address = "tcTemporaryTestAddressOnly1234567890";
    writeln!(child.stdin.take().unwrap(), "{address}").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(result.stdout, b"dev\n");
    let tunnel = e.root.join("state/osbx/sessions/dev/tailcat");
    let saved = std::fs::read_to_string(&tunnel).unwrap();
    assert!(!saved.contains(address));
    assert!(!e.log().join("\n").contains(address));
    assert_eq!(e.ok(&args), "dev\n"); // No address on stdin this time.
    assert_eq!(e.ok(&["run", "-d", "--tailcat", "--name", "dev"]), "dev\n");
    assert!(e.osbx(&["env", "run", "--tailcat"]).status.success());
    assert!(!e.osbx(&["env", "run", "-d"]).status.success());
    assert_eq!(std::fs::read_to_string(&tunnel).unwrap(), saved);
    e.ok(&["stop", "dev"]);
    assert!(!tunnel.exists());
    ssh.wait().unwrap();
}

#[test]
fn proxy_request_streams_small_sse_chunks_immediately_and_sets_connection_close() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Duration;

    let e = Env::new("proxy-sse");
    let cfg = e.root.join("config/osbx");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("cliproxy.token"), "test-secret\n").unwrap();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        let mut tmp = [0u8; 4096];
        while !req.windows(b"gpt-6.2-sol".len()).any(|w| w == b"gpt-6.2-sol") {
            let n = sock.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&tmp[..n]);
        }
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: first\n\n").unwrap();
        sock.flush().unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(5));
        let _ = sock.write_all(b"data: second\n\n");
        let _ = sock.flush();
    });

    let mut child = e.cmd(&["proxy", "request", "--direct-port", &port.to_string()])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let body = r#"{"model":"gpt-6.2-sol"}"#;
        write!(
            stdin,
            "POST /codex/v1/responses HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        stdin.flush().unwrap();
    }

    let mut stdout = child.stdout.take().unwrap();
    let (first_tx, first_rx) = mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        let mut collected = String::new();
        let mut buf = [0u8; 4096];
        let mut notified = false;
        loop {
            let n = stdout.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            collected.push_str(&String::from_utf8_lossy(&buf[..n]));
            if !notified && collected.contains("data: first\n\n") {
                notified = true;
                let _ = first_tx.send(collected.clone());
            }
        }
        collected
    });

    let first = first_rx.recv_timeout(Duration::from_secs(2))
        .expect("first small SSE chunk must arrive before upstream sends the rest or closes");
    assert!(first.to_ascii_lowercase().contains("\r\nconnection: close\r\n"), "missing Connection: close: {first:?}");
    release_tx.send(()).unwrap();
    let full = reader.join().unwrap();
    assert!(full.contains("data: second\n\n"), "missing second chunk: {full:?}");
    assert!(child.wait().unwrap().success());
    server.join().unwrap();
}

#[test]
fn detached_tailcat_forward_and_serve_survive_later_stderr_writes() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let e = Env::new("tailcat-sigpipe");
    let cfg = e.root.join("config/osbx");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("cliproxy.token"), "test-secret\n").unwrap();
    let bin = e.root.join("bin");
    let tailcat = bin.join("tailcat");
    let address = "tcTemporaryServeAddressOnly1234567890";
    std::fs::write(&tailcat, format!(r#"#!/usr/bin/env bash
set -e
if [ "$1" = "serve" ]; then
  if [ -n "${{TAILCAT_ADDR_FILE:-}}" ]; then
    hostport=${{TAILCAT_ADDR_FILE#tcp:}}
    host=${{hostport%:*}}
    port=${{hostport##*:}}
    exec 3<>"/dev/tcp/$host/$port"
    printf '%s\n' "{address}" >&3
    exec 3>&-
  else
    printf '# Server listening with new address: %s\n' "{address}" >&2
  fi
  sleep 0.3
  printf 'late serve stderr\n' >&2
  exec sleep 30
else
  printf '# forwarding 127.0.0.1:45679 -> remote localhost:3774\n' >&2
  sleep 0.3
  printf 'late forward stderr\n' >&2
  exec sleep 30
fi
"#)).unwrap();
    std::fs::set_permissions(&tailcat, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Detached proxy serve must survive later stderr writes without storing the address.
    let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = upstream.local_addr().unwrap().port();
    let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let serve = e.cmd(&["proxy", "serve", "--tailcat", "-d", "--direct-port", &port.to_string()])
        .env("PATH", &path_env).output().unwrap();
    assert!(serve.status.success(), "{}", String::from_utf8_lossy(&serve.stderr));
    assert_eq!(String::from_utf8_lossy(&serve.stdout).trim(), address);
    std::thread::sleep(Duration::from_millis(600));
    let proxy_dir = e.root.join("state/osbx/proxy");
    let serve_state: serde_json::Value = serde_json::from_slice(&std::fs::read(proxy_dir.join("tailcat")).unwrap()).unwrap();
    let serve_pid = serve_state["pid"].as_u64().unwrap();
    assert!(std::path::Path::new(&format!("/proc/{serve_pid}")).exists(), "detached tailcat serve died after stderr write");
    for entry in std::fs::read_dir(&proxy_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            assert!(!text.contains(address), "secret tailcat address leaked into {}", p.display());
        }
    }
    e.ok(&["proxy", "stop"]);

    // 2. Detached tailcat forward must also survive later stderr writes.
    let mut ssh = Command::new("sh").args(["-c", "read -r line", "ssh"]).stdin(Stdio::piped()).spawn().unwrap();
    e.ok(&["create", "--name", "dev", "shell"]);
    let rec_path = e.root.join("state/osbx/sandboxes/dev.json");
    let mut record: serde_json::Value = serde_json::from_slice(&std::fs::read(&rec_path).unwrap()).unwrap();
    record["agent"] = "t3".into();
    record["ports"] = serde_json::json!([{
        "host_ip":"127.0.0.1", "host_port":3773, "sandbox_port":3773, "proto":"tcp4", "pid":ssh.id()
    }]);
    std::fs::write(&rec_path, record.to_string()).unwrap();
    std::fs::write(e.ws().join("sbxenv.yaml"), "schemaVersion: \"1\"\nagent: t3\nname: dev\nworkspace: .\n").unwrap();
    let mut child = e.cmd(&["env", "run", "-d", "--tailcat"])
        .env("PATH", &path_env)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    writeln!(child.stdin.take().unwrap(), "{address}").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    std::thread::sleep(Duration::from_millis(600));
    // Re-running without stdin only succeeds if the detached forward process survived.
    assert_eq!(e.ok(&["env", "run", "-d", "--tailcat"]), "dev\n");
    e.ok(&["stop", "dev"]);
    ssh.wait().unwrap();
}

#[test]
fn create_without_path_has_no_workspace() {
    let e = Env::new("nows");
    let out = e.ok(&["create", "codex"]);
    assert_eq!(out.trim(), "codex-sandbox");
    let create = e.find("sandbox create");
    assert!(!create.contains("--driver-config-json") && !create.contains("upload"), "{create}");
    e.ok(&["exec", "codex-sandbox", "pwd"]);
    assert!(e.find("sandbox exec").contains("--workdir /sandbox --no-tty -- pwd"));
}

#[test]
fn copy_mode_without_bind_mounts() {
    let e = Env::new("copy");
    std::fs::create_dir(e.ws().join(".git")).unwrap();
    std::fs::write(e.ws().join(".git/HEAD"), "ref").unwrap();
    std::fs::write(e.ws().join("main.rs"), "v1").unwrap();
    let skill = e.root.join("data/osbx/skills/my-skill");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(skill.join("SKILL.md"), "---\nname: my-skill\ndescription: test\n---\n").unwrap();
    // Run from elsewhere: the upload must not depend on the caller's directory.
    let path = p(&e.ws());
    let result = e.cmd(&["create", "claude", &path]).current_dir(&e.root).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let remote = e.root.join("uploaded/sandbox/my_proj");
    assert!(remote.join(".git/HEAD").is_file());
    assert_eq!(std::fs::read_to_string(remote.join("main.rs")).unwrap(), "v1");
    std::fs::write(e.ws().join("main.rs"), "v2").unwrap();
    e.ok(&["sync", "push", "claude-my-proj"]);
    assert_eq!(std::fs::read_to_string(remote.join("main.rs")).unwrap(), "v2");
    assert!(e.root.join("uploaded/sandbox/.claude/skills/my-skill/SKILL.md").is_file());
    assert!(!remote.join("my_proj").exists(), "workspace nested inside itself");
}

#[test]
fn pull_filters_ignored_builds_before_transfer_and_accepts_a_destination() {
    let e = Env::new("pull");
    e.ok(&["create", "shell", "."]);
    let remote = e.root.join("remote");
    std::fs::create_dir_all(remote.join("target/debug/build")).unwrap();
    let git = |args: &[&str]| assert!(Command::new("git").current_dir(&remote).args(args).status().unwrap().success());
    git(&["init", "-q"]);
    std::fs::write(remote.join(".gitignore"), "/target/\n").unwrap();
    std::fs::write(remote.join("target/debug/build/large.rmeta"), "exceeds quota").unwrap();
    std::fs::write(remote.join("target/tracked"), "tracked").unwrap();
    std::fs::write(remote.join("deleted"), "old").unwrap();
    git(&["add", "-f", "target/tracked", "deleted"]);
    std::fs::remove_file(remote.join("deleted")).unwrap();
    std::fs::write(remote.join("new file"), "from sandbox").unwrap();
    std::fs::write(e.ws().join("deleted"), "local").unwrap();

    e.ok(&["sync", "pull", "shell-my-proj"]);
    assert_eq!(std::fs::read_to_string(e.ws().join("target/tracked")).unwrap(), "tracked");
    assert_eq!(std::fs::read_to_string(e.ws().join("deleted")).unwrap(), "local");
    assert!(!e.ws().join("target/debug").exists());
    assert!(!e.ws().join(".git").exists());
    let into = e.root.join("ws/docs");
    std::fs::write(remote.join("new file"), "second copy").unwrap();
    let result = e.cmd(&["sync", "pull", "shell-my-proj", "."]).current_dir(&into).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert_eq!(std::fs::read_to_string(into.join("new file")).unwrap(), "second copy");
    assert_eq!(std::fs::read_to_string(e.ws().join("new file")).unwrap(), "from sandbox");

    e.ok(&["sync", "pull", "shell-my-proj", "export", "--no-git-ignore", "--exclude", "target"]);
    assert!(e.ws().join("export/new file").is_file());
    assert!(!e.ws().join("export/target").exists());
    assert!(!e.ws().join("export/.git").exists());
    e.ok(&["sync", "pull", "shell-my-proj", "full", "--with-git", "--no-git-ignore"]);
    assert!(e.ws().join("full/.git/HEAD").is_file());
    assert!(e.ws().join("full/target/debug/build/large.rmeta").is_file());

    std::fs::write(e.root.join("fail-transfer"), "").unwrap();
    assert!(!e.osbx(&["sync", "pull", "shell-my-proj"]).status.success());
    assert_eq!(std::fs::read_to_string(e.ws().join("new file")).unwrap(), "from sandbox");
}

#[test]
fn sandbox_skills_are_bundled_and_can_be_disabled() {
    let e = Env::new("skills");
    e.ok(&["create", "codex", "."]);
    assert!(e.log().iter().any(|line| line.ends_with("-- sh -s -- /sandbox/.codex/skills")));
    let script = e.root.join("install-skills.sh");
    let contents = std::fs::read_to_string(&script).unwrap();
    assert!(contents.contains("install_skill osbx-network-credentials "));
    assert!(!e.root.join("data/osbx/skills").exists());
    std::fs::remove_file(&script).unwrap();

    e.ok(&["create", "claude", ".", "--skills", "off"]);
    assert!(!script.exists());
    assert!(e.log().iter().any(|line| line.ends_with(" /sandbox/.claude/CLAUDE.md")));
}

#[test]
fn exec_docker_style() {
    let e = Env::new("exec");
    e.ok(&["create", "shell"]);
    e.ok(&["exec", "-it", "-e", "X=1", "shell-sandbox", "bash", "-c", "echo $X"]);
    assert_eq!(e.find("sandbox exec"), "sandbox exec --name shell-sandbox --workdir /sandbox --tty --env X=1 -- bash -c echo $X");
    // Exit status is the command's.
    std::fs::write(e.root.join("exit"), "3").unwrap();
    assert_eq!(e.osbx(&["exec", "shell-sandbox", "false"]).status.code(), Some(3));
    // 125 when the sandbox does not exist; root is refused.
    assert_eq!(e.osbx(&["exec", "nope", "true"]).status.code(), Some(125));
    assert_eq!(e.osbx(&["exec", "-u", "root", "shell-sandbox", "id"]).status.code(), Some(125));
}

#[test]
fn ls_stop_rm_prune() {
    let e = Env::new("ls");
    e.ok(&["create", "shell"]);
    e.ok(&["create", "--name", "two", "codex"]);
    assert_eq!(e.ok(&["ls", "-q"]), "shell-sandbox\ntwo\n");
    let v: serde_json::Value = serde_json::from_str(&e.ok(&["ls", "--json"])).unwrap();
    assert_eq!(v[1]["name"], "two");
    assert_eq!(v[1]["status"], "running");
    e.ok(&["stop", "two"]);
    assert!(e.ok(&["ls"]).lines().any(|l| l.starts_with("two") && l.contains("stopped")));
    // rm needs confirmation: non-interactive without --force fails.
    assert!(!e.osbx(&["rm", "shell-sandbox"]).status.success());
    assert!(e.ok(&["prune", "--dry-run"]).contains("two"));
    e.ok(&["prune", "-f"]);
    assert_eq!(e.ok(&["ls", "-q"]), "shell-sandbox\n");
    e.ok(&["rm", "-f", "shell-sandbox"]);
    assert_eq!(e.ok(&["ls", "-q"]), "");
}

#[test]
fn ports_and_flags_are_validated() {
    let e = Env::new("flags");
    assert!(!e.osbx(&["create", "claude", "-m", "256m"]).status.success());
    assert!(!e.osbx(&["create", "--name", "bad_name", "claude"]).status.success());
    assert!(!e.osbx(&["create", "claude", "-p", "9090/udp"]).status.success());
    assert!(!e.osbx(&["run", "nope"]).status.success());
    let o = e.osbx(&["--cloud", "ls"]);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("Cloud"));
    assert!(!e.osbx(&["create", "claude", "--kit", "./k"]).status.success());
}

#[test]
fn policy_rules_render_into_running_sandboxes() {
    let e = Env::new("policy");
    e.ok(&["create", "shell"]);
    let ids = e.ok(&["policy", "allow", "network", "api.example.com,*.cdn.example.com"]);
    assert_eq!(ids.lines().count(), 2);
    assert!(e.find("policy set").starts_with("policy set shell-sandbox --policy "));
    let pol = std::fs::read_to_string(e.root.join("state/osbx/policies/shell-sandbox.yaml")).unwrap();
    assert!(pol.contains("api.example.com") && pol.contains("*.cdn.example.com"), "{pol}");
    // sbx deny adds a rule; the opposite rule in the same scope is refused.
    assert!(!e.osbx(&["policy", "deny", "network", "api.example.com"]).status.success());
    e.ok(&["policy", "deny", "network", "--sandbox", "shell-sandbox", "x.cdn.example.com"]);
    let pol = std::fs::read_to_string(e.root.join("state/osbx/policies/shell-sandbox.yaml")).unwrap();
    assert!(pol.contains("deny_rules"), "{pol}");
    assert_eq!(e.osbx(&["policy", "check", "network", "--sandbox", "shell-sandbox", "x.cdn.example.com"]).status.code(), Some(1));
    assert_eq!(e.ok(&["policy", "check", "network", "https://api.example.com/v1"]).trim(), "allowed");
    assert!(e.ok(&["policy", "ls", "--wide"]).contains("api.example.com"));
    e.ok(&["policy", "rm", "network", "--resource", "api.example.com"]);
    assert!(!e.ok(&["policy", "ls", "--json"]).contains("\"api.example.com\""));
}

#[test]
fn secret_value_never_on_argv() {
    let e = Env::new("secret");
    let mut c = e.cmd(&["secret", "set", "anthropic", "-t", "sk-test-123"]);
    assert!(c.status().unwrap().success());
    let create = e.find("provider create");
    assert_eq!(create, "provider create --name osbx-anthropic --type osbx-anthropic --credential ANTHROPIC_API_KEY");
    assert!(!e.log().iter().any(|l| l.contains("sk-test-123")));
    assert_eq!(std::fs::read_to_string(e.root.join("env")).unwrap().trim(), "ANTHROPIC_API_KEY=sk-test-123");
    assert_eq!(e.ok(&["secret", "ls", "-q"]).trim(), "anthropic");
    // New sandboxes get global secrets.
    e.ok(&["create", "claude"]);
    assert!(e.find("sandbox create").contains("--provider osbx-anthropic"));
}

#[test]
fn dry_run_changes_nothing() {
    let e = Env::new("dry");
    let o = e.osbx(&["--osbx-dry-run", "create", "claude", "."]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("+ "));
    assert!(!e.log().iter().any(|l| l.starts_with("sandbox create")));
    assert!(!e.root.join("state/osbx/sandboxes").exists());
}

// Exercise the kernel's actual bind-mount view. The docker wrapper routes
// gateway inspection and restart to this test's disposable container only.
#[test]
#[ignore = "requires local Linux Docker and a cached alpine image"]
fn replaced_docker_socket() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let e = Env::new("socket");
    let cfg = e.root.join("state/osbx/gateway/gateway.toml");
    std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    std::fs::write(&cfg, "[openshell.gateway]\nbind_address = \"127.0.0.1:17680\"\n").unwrap();
    let sock = e.root.join("docker.sock");
    let original = UnixListener::bind(&sock).unwrap();
    let out = Command::new("docker")
        .args(["run", "--rm", "-d", "--network", "none", "--pull", "never", "-v"])
        .arg(format!("{}:/var/run/docker.sock", sock.display()))
        .args(["alpine", "sleep", "90"])
        .output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    struct Container(String);
    impl Drop for Container {
        fn drop(&mut self) {
            let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
        }
    }
    let container = Container(String::from_utf8(out.stdout).unwrap().trim().into());
    let wrapper = e.root.join("bin/docker");
    std::fs::write(&wrapper, r#"#!/bin/sh
export PATH="$ORIGINAL_PATH"
case "$*" in
  *"container inspect"*)
    pid=$(docker inspect -f '{{.State.Pid}}' "$TEST_CONTAINER") || exit 1
    printf '{"Id":"%s","State":{"Status":"running","Pid":%s},"Mounts":[{"Source":"%s","Destination":"/etc/openshell/gateway.toml"},{"Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock"}]}\n' "$TEST_CONTAINER" "$pid" "$TEST_CONFIG" ;;
  *"restart $TEST_CONTAINER")
    echo restart >> "$TEST_LOG"
    exec docker restart -t 1 "$TEST_CONTAINER" ;;
  *) exit 1 ;;
esac
"#).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        let path = std::env::var("PATH").unwrap();
        e.cmd(args)
            .env("ORIGINAL_PATH", &path)
            .env("PATH", format!("{}:{path}", e.root.join("bin").display()))
            .env("TEST_CONTAINER", &container.0)
            .env("TEST_CONFIG", &cfg)
            .env("TEST_LOG", e.root.join("log"))
            .output().unwrap()
    };
    let status = || run(&["daemon", "status", "--json"]);
    let healthy = status();
    assert!(healthy.status.success());
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&healthy.stdout).unwrap()["docker_socket"], "current");
    drop(original);
    std::fs::remove_file(&sock).unwrap();
    let _replacement = UnixListener::bind(&sock).unwrap();
    let stale = status();
    assert_eq!(stale.status.code(), Some(1));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&stale.stdout).unwrap()["docker_socket"], "stale");
    let checks = run(&["diagnose", "--json"]);
    assert!(String::from_utf8_lossy(&checks.stdout).contains("stale Docker socket"));
    assert!(run(&["--osbx-dry-run", "create", "shell"]).status.success());
    assert!(run(&["--gateway", "remote", "daemon", "status"]).status.success());
    assert!(!e.log().iter().any(|line| line == "restart"));

    // Both clients must see a working gateway after a single restart.
    std::thread::scope(|scope| {
        let other = scope.spawn(|| run(&["create", "shell", "--name", "other"]));
        for created in [run(&["create", "shell"]), other.join().unwrap()] {
            assert!(created.status.success(), "{}", String::from_utf8_lossy(&created.stderr));
        }
    });
    assert!(status().status.success());
    assert_eq!(e.log().iter().filter(|line| *line == "restart").count(), 1);
    assert_eq!(e.log().iter().filter(|line| line.starts_with("sandbox create")).count(), 2);

    // Simulate Docker replacing the socket after the preflight check.
    e.clear_log();
    let _next = UnixListener::bind(e.root.join("replacement.sock")).unwrap();
    let retried = run(&["create", "shell", "--name", "race", "--no-progress"]);
    assert!(retried.status.success(), "{}", String::from_utf8_lossy(&retried.stderr));
    assert_eq!(e.log().iter().filter(|line| *line == "restart").count(), 1);
    assert_eq!(e.log().iter().filter(|line| line.starts_with("sandbox create")).count(), 2);
}

#[test]
fn settings_and_completion() {
    let e = Env::new("settings");
    e.ok(&["settings", "set", "sandbox.image", "my/img:1"]);
    assert_eq!(e.ok(&["settings", "get", "sandbox.image"]).trim(), "my/img:1");
    e.ok(&["create", "shell"]);
    assert!(e.find("sandbox create").contains("--from my/img:1"));
    e.ok(&["settings", "unset", "sandbox.image"]);
    assert!(e.ok(&["completion", "bash"]).contains("osbx"));
}

#[test]
fn env_file_creates_and_removes() {
    let e = Env::new("envfile");
    std::fs::write(
        e.ws().join("sbxenv.yaml"),
        r#"schemaVersion: "1"
agent: codex
workspace: .
args:
  level: { default: low }
env: { LEVEL: "${{ env.args.level }}" }
sandboxOptions: { memory: 1g, cpus: 2 }
secrets:
  openai: { value: sk-env }
lifecycle:
  postCreate:
    - command: echo "$SBX_LIFECYCLE_PHASE $SBX_SANDBOX_NAME" > hook.txt
  preRemove:
    - command: echo removed >> hook.txt
"#,
    )
    .unwrap();
    assert!(!e.osbx(&["env", "run", "--tailcat", "--force"]).status.success());
    assert!(!e.osbx(&["env", "create"]).status.success(), "needs --force without a terminal");
    e.ok(&["env", "create", "-f", "--env-arg", "level=high"]);
    let create = e.find("sandbox create");
    assert!(create.contains("--name codex-my-proj") && create.contains("--cpu 2 --memory 1Gi"), "{create}");
    assert!(create.contains("--env LEVEL=high"), "{create}");
    assert_eq!(e.find("provider create"), "provider create --name osbx-openai--codex-my-proj --type osbx-openai --credential OPENAI_API_KEY");
    assert_eq!(std::fs::read_to_string(e.ws().join("hook.txt")).unwrap().trim(), "postCreate codex-my-proj");
    e.ok(&["env", "exec", "--env-arg", "level=high", "--", "ls", "-la"]);
    assert!(e.find("sandbox exec").ends_with("-- ls -la"));
    e.ok(&["env", "rm", "-f", "--env-arg", "level=high"]);
    assert_eq!(e.find("sandbox delete"), "sandbox delete codex-my-proj");
    assert!(std::fs::read_to_string(e.ws().join("hook.txt")).unwrap().contains("removed"));
}
