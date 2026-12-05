# osbx

A drop-in replacement for Docker's [`sbx`](https://docs.docker.com/reference/cli/sbx/)
(Docker Sandboxes) that runs coding agents in
[NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) sandboxes, with access
to the host's NVIDIA GPUs.

`osbx` takes sbx's command lines, flags, exit codes and output formats, so you
can alias it and keep your habits and scripts:

```sh
alias sbx=osbx
sbx run claude                      # agent in a sandbox on the current directory, with every local GPU
sbx exec -it claude-my-proj bash
sbx policy allow network api.example.com
sbx port publish claude-my-proj 3000:8080
sbx ls --json
```

It is one static Rust binary with the CUDA image Dockerfile, the base sandbox
policy and the gateway configuration compiled in. At runtime it needs
`openshell` (CLI ≥ 0.1.11) and Docker; for GPUs, the NVIDIA driver and a CDI
spec.

```text
host ── osbx ── openshell CLI ── OpenShell gateway ── Docker (+CDI) ── sandbox
                                                                         ├─ /dev/nvidia*  (CDI)
                                                                         ├─ workspace at its host path (live bind mount)
                                                                         ├─ Landlock + seccomp, non-root
                                                                         └─ deny-by-default egress proxy (credentials injected)
```

## Quick start

```sh
cargo install --path .           # or scripts/build-static.sh → dist/osbx-<arch>-linux-musl
osbx setup                       # gateway (Docker container), CUDA agent image, secrets from your env
osbx run claude                  # or: codex, copilot, cursor, devin, docker-agent, droid, kiro, opencode, shell
```

`osbx setup` runs `osbx daemon start` (a local OpenShell gateway with live
workspace mounts), builds the image (`osbx image build`), sets the balanced
network policy and offers to import `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
`GH_TOKEN`, … as secrets. `osbx diagnose` checks the chain. For an OpenShell
installed from its package (systemd gateway), use
`osbx setup --package-gateway`.

## GPUs

GPUs are the one thing osbx adds to sbx. Every sandbox gets all local GPUs by
default; choose with `--gpus` (Docker syntax) or the `sandbox.gpus` setting:

| `--gpus`        | OpenShell request                                                   |
|-----------------|---------------------------------------------------------------------|
| `all` (default) | `--gpu N`, where N is the number of local GPUs (`nvidia-smi -L`)    |
| `default`       | `--gpu` (the driver picks one)                                      |
| `2`             | `--gpu 2`                                                           |
| `device=0,2`    | `--gpu 2` + CDI devices `nvidia.com/gpu=0`, `nvidia.com/gpu=2`      |
| `none`          | no GPU                                                              |

The host needs the NVIDIA driver, a CDI spec
(`sudo nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml`; on NixOS
`hardware.nvidia-container-toolkit.enable = true`) and Docker CDI (on by
default in recent Docker). `osbx gpu` lists GPUs and CDI devices; `osbx gpu test`
runs `nvidia-smi` in a throwaway sandbox. Inside the sandbox OpenShell grants
only the `/dev/nvidia*` nodes; the non-root user, Landlock, seccomp and the
egress proxy stay in place.

## sbx command reference

Every sbx command exists in osbx. Commands marked "same" take sbx's
arguments, flags and `--format table|json|yaml` / `--json` / `-q` options.

| sbx command | osbx | How it maps onto OpenShell |
|---|---|---|
| `run [AGENT\|SANDBOX] [PATH...] [-- ARGS]` | same | creates the sandbox if needed, then runs the agent with sbx's argument rules. `--name` re-attaches without an agent. `-d`, `--rm`, `-w`, `-e KEY[=VAL]`, `--env-file`, `-m 8g`, `--cpus`, `-p`, `-t`, `--pull`, `--clone`, `--deny-network`, `--skills`, `--static-mcp`. Sandboxes not started with `-d` stop when the last session ends |
| `create AGENT [PATH...]` | same | no PATH means no workspace, as in sbx |
| `exec [-it] [-e] [-w] [-u] SANDBOX CMD` | same | starts a stopped sandbox. Exit 125 if it can't run, 127 for a missing command. `-u` accepts only the sandbox user (OpenShell never runs commands as root) |
| `ls` / `stop` / `rm [-f] [--all]` / `prune [--dry-run] [--filter until=]` | same | `rm` and `prune` ask for confirmation, or need `-f` without a terminal |
| `inspect SANDBOX` | same | |
| `cp SRC DST` (`SANDBOX:/abs/path`) | same | tar streams over `sandbox exec`, with cp semantics for any path |
| `port ls\|publish\|unpublish SANDBOX [[IP:]HOST:]PORT[/tcp]` | same | SSH forwards (`openshell sandbox ssh-config`), so host and sandbox ports can differ. Ports persist across stop/start |
| `policy allow\|deny network [--sandbox] HOSTS` | same | an osbx rule store (global and per-sandbox rules, deny wins), rendered into each sandbox's OpenShell policy and applied live |
| `policy rm network --id\|--resource`, `ls [--wide]`, `inspect`, `check network\|http`, `log`, `init`, `reset`, `refresh` | same | `log` aggregates OpenShell's network events |
| `policy approval ls\|inspect\|respond` | same | OpenShell's drafted rules. Options: `allow`, `allow-global`, `deny`, `dismiss` |
| `secret set\|set-custom\|ls\|rm\|import` | same | OpenShell providers. The sandbox sees a placeholder; the proxy substitutes the real value only for the service's hosts. `--ref` and `--command` are resolved once when stored. `secret set openai --oauth` runs the ChatGPT sign-in (or reuses `~/.codex/auth.json`); the gateway refreshes the token and Codex in the sandbox gets placeholder handles |
| `template save\|load\|ls\|rm\|prune` | same | Docker images. `save` includes the sandbox home |
| `skills add\|import\|ls\|rm\|update` | same | shared store, linked read-only into the agent's skills directory |
| `mcp add\|ls\|inspect\|rm\|load\|unload\|auth [status\|rm]` | same | registered in the agent's own MCP configuration (claude, codex, gemini). The server's host is allowed in the sandbox policy. OAuth servers are authorized on the host (RFC 9728/8414 discovery, dynamic client registration, PKCE); the gateway keeps and refreshes the token and the agent gets a placeholder `Authorization` header |
| `env create\|run\|exec\|rm\|plan` | same | `sbxenv.yaml` with args, merging, workspaces, kits, mounts, env, `sandboxOptions`, secrets, registries, MCP, ports and lifecycle commands |
| `run\|create KIT`, `--kit`, `--kit-arg`, `--kit-args-file`, `--mount`, `kit.shortcuts.<agent>` | same | see [Kits](#kits) |
| `kit add\|inspect\|validate\|pack\|pull\|push\|sign\|verify\|provenance\|builder` | same | v3 kits are images (built with the `docker/sandbox-kit:3` BuildKit frontend, pushed and pulled with Docker). v1/v2 kits are OCI artifacts in sbx's wire format, which osbx reads and writes itself (Docker credential store). Signing uses cosign. `kit add` recreates the sandbox and keeps its home directory |
| `settings get\|ls\|set\|unset` | same | osbx's settings (`osbx settings ls`) |
| `daemon start\|stop\|restart\|status\|logs\|log-level` | same | the OpenShell gateway running as a Docker container |
| `setup`, `setup ssh [remove]` | same | `ssh <sandbox>.sbx` works after `setup ssh` |
| `diagnose`, `version`, `df`, `tui`, `completion`, `reset`, `logout` | same | `tui` is `openshell term`. `logout` stops running sandboxes |
| `login` | accepted | no sign-in needed |
| `--cloud`, `attach`, `move`, `schedule`, `ttl`, `volume` | error | Docker Cloud Sandboxes features; there is no cloud backend |

osbx extras: `--gpus`, `osbx gpu [test]`, `osbx image build`, `osbx start`,
`osbx shell`, `osbx logs`, `osbx sync pull|push` (copy-mode workspaces) and
`osbx policy show SANDBOX` (the rendered OpenShell policy). Global `-D`
prints every `openshell` command.

## Kits

osbx runs sbx sandbox kits: v3 kits ([Docker Sandbox Kit
Specification](https://github.com/docker/sandbox-kit-spec)), and v1/v2
`spec.yaml` kits. References can be local directories, ZIP files,
`git+https://…#ref=…&dir=…` URLs or OCI references (subject to
`kit.allowedSources`, `kit.allowLocalKits` and `kit.requireSignature`).

```sh
osbx run claude --kit ./my-mixin --kit-arg version=1.2      # mixin on a built-in agent
osbx run ./my-agent-kit --kit org/tools:1                    # workload kit
osbx kit inspect ghcr.io/org/kit:1
```

osbx builds source kits with the official frontend, assembles one image per
sandbox (workload, mixin overlays, static files, root install hooks) and
applies the capabilities itself:

- network policy (both versions): sandbox-scoped rules, with install-phase
  rules open only while in-sandbox install hooks run;
- credentials: stored secrets (kit-declared services work with
  `osbx secret set SERVICE`);
- lifecycle: install hooks (root hooks while assembling the image, agent-user
  hooks inside the sandbox), files, startup hooks on every start, and the
  interactive tail;
- agent context, ports, host ports, host mounts (`--mount`), volumes,
  resources, GPU, git identity, long-running;
- host interaction through a per-sandbox host bridge: `open-url` (an
  `xdg-open`/`$BROWSER` helper; URLs are validated on the host),
  `clipboard` (`wl-paste`, `wl-copy`, `xclip`, `xsel`, `pbpaste`, `pbcopy`,
  `clip.exe` helpers with the kit's media-type filters), `ssh-agent`
  (`SSH_AUTH_SOCK` relayed to your agent; only identity listing and signing,
  with `sign` namespaces and `authenticate` servers enforced through verified
  session bindings and your `known_hosts`), and `display` (a nested Xephyr
  window on your display, after you authorize it or set
  `display.autoApprove`).

Kit workload images get the host user's UID (for bind-mounted workspaces),
`/sandbox` as their working directory and home, and `/home/agent` as an
alias for it.

## Behavior that differs from sbx

What remains comes from OpenShell's sandbox contract (cap_drop ALL,
no-new-privileges, default seccomp, non-root workload with
`network_mode = none` behind a TCP proxy, CDI devices limited to GPUs) or
from Docker's hosted service:

- **`policy init allow-all` / `**`:** OpenShell's DNS answers only names that
  appear in the policy, and sandbox processes cannot reach its proxy
  directly. osbx turns on OpenShell's automatic approval: the first
  connection to a new public host is blocked, the drafted rule is approved
  within seconds, and retries succeed. Deny rules still win. IP-literal
  connections are allowed at once.
- **UDP:** no UDP egress. UDP rules are stored but have no effect, and
  `-p .../udp` is refused.
- **`exec -u root`:** refused; sandboxes are always non-root.
- **Kits:** `privileged`, `dockerd`, `kvm`, `fuse`, `usb-device` and
  `docker-auth` are refused when required and skipped (with a warning) when
  optional. Root install hooks run while osbx assembles the image, with the
  host's network and without install-phase credentials. Kit host ports need
  `socat` or `python3` in the image, or a static osbx build.
- **Cloud:** `--cloud`, `attach`, `move`, `schedule`, `ttl` and `volume` need
  Docker's hosted service and exit with an error.

Smaller differences:

- **Hosts without a port:** a rule like `example.com` allows ports 80 and 443
  (443 only for hosts that receive credentials). Name other ports explicitly.
- **Sandbox names:** sbx names are kept; OpenShell's 19-character limit is
  handled by an internal ID that every command also accepts.
- **Workspaces without bind mounts** (a package-installed gateway without
  `osbx setup --package-gateway`) are copied to `/sandbox/<dir>`;
  `osbx sync pull` brings changes back.
- **Registry credentials** are for host pulls only.
- OpenShell ignores an image's `ENV`; osbx passes it to the sandbox itself.

## Configuration

`osbx settings ls` shows every setting, its value and its source. Environment
variables take precedence over `osbx settings set`:

| Setting | Env | Default |
|---|---|---|
| `sandbox.image` | `OSBX_IMAGE` | `osbx/gpu-agent:latest` |
| `sandbox.gpus` | `OSBX_GPUS` | `all` |
| `sandbox.driver` | `OSBX_DRIVER` | `docker` |
| `skills.defaultMode` | `OSBX_SKILLS_DEFAULT_MODE` | `readonly` |
| `daemon.port` / `daemon.logLevel` / `daemon.bindMounts` | | `17680` / `info` / `true` |

Other environment variables: `OSBX_OPENSHELL` (the CLI) and `OSBX_GATEWAY` (a
named OpenShell gateway, for remote or shared deployments).

State lives in `$XDG_STATE_HOME/osbx` (sandbox records, policy rules, rendered
policies, SSH configs), `$XDG_CONFIG_HOME/osbx` (settings, MCP registry) and
`$XDG_DATA_HOME/osbx` (skills). `osbx reset` removes all of it.

## Development

```sh
cargo test                  # unit tests + CLI tests against a fake, stateful `openshell`
cargo clippy --all-targets
scripts/build-static.sh     # static musl binary in dist/
```
