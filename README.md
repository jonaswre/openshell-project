# osbx

**Run coding agents in GPU-enabled, policy-controlled sandboxes, using the same CLI as Docker's `sbx`.**

osbx is a drop-in replacement for Docker's
[`sbx`](https://docs.docker.com/reference/cli/sbx/) (Docker Sandboxes) built on
[NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell). It keeps sbx's
commands, flags, exit codes and output formats, so existing habits and
scripts keep working. It also adds one thing sbx lacks: **access to the
host's NVIDIA GPUs from inside the sandbox**.

```sh
alias sbx=osbx

sbx run claude                          # Claude Code on the current directory, with every local GPU
sbx exec -it claude-my-proj nvidia-smi
sbx policy allow network api.example.com
sbx port publish claude-my-proj 3000:8080
sbx ls --json
```

osbx is a single static Rust binary. The CUDA agent image, the base sandbox
policy and the gateway configuration are compiled in.

---

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [GPUs](#gpus)
- [Everyday usage](#everyday-usage)
- [Kits](#kits)
- [sbx compatibility](#sbx-compatibility)
- [Configuration](#configuration)
- [Agent skills](#agent-skills)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [License](#license)

## Features

- **sbx-compatible CLI:** every sbx command, with the same arguments, flags,
  `--format table|json|yaml` / `--json` / `-q` output and exit codes.
- **GPU passthrough:** NVIDIA GPUs through CDI, chosen with Docker's
  `--gpus` syntax. Every sandbox gets all GPUs by default.
- **Ready-made agents:** `claude`, `codex`, `copilot`, `cursor`, `devin`,
  `docker-agent`, `droid`, `gemini`, `kiro`, `opencode` and a plain `shell`,
  all in one CUDA image.
- **Isolation:** non-root workloads, Landlock, seccomp, no Linux
  capabilities, and an egress proxy that blocks all traffic by default.
- **Secrets never enter the sandbox:** the agent sees a placeholder; the
  proxy substitutes the real key only on requests to that service's hosts.
  Includes ChatGPT sign-in for Codex and OAuth for MCP servers.
- **Live workspaces:** your project is bind-mounted at its host path, so
  changes are visible on both sides at once.
- **sbx kits:** v1, v2 and v3 kits from directories, ZIP files, git or OCI
  registries, including the host-bridge capabilities (open URLs, clipboard,
  SSH agent, display).
- **Environments:** `sbxenv.yaml` files for reproducible, multi-part setups.
- **Agent instructions:** like sbx, every sandbox's `CLAUDE.md` / `AGENTS.md`
  tells the agent how the sandbox works and which kits it has.

## How it works

```text
host ── osbx ── openshell CLI ── OpenShell gateway ── Docker (+CDI) ── sandbox
                                                                         ├─ /dev/nvidia*  (CDI)
                                                                         ├─ workspace at its host path (live bind mount)
                                                                         ├─ Landlock + seccomp, non-root
                                                                         └─ deny-by-default egress proxy (credentials injected)
```

osbx translates each sbx command into OpenShell operations. It keeps its own
state next to OpenShell's: sandbox records, network rules, kits and MCP
servers. Its network rules are rendered into each sandbox's OpenShell policy
and applied live.

## Requirements

| Component | Notes |
|---|---|
| Linux, x86_64 or aarch64 | |
| Docker | runs the OpenShell gateway and the sandboxes |
| [OpenShell CLI](https://github.com/NVIDIA/OpenShell) ≥ 0.1.11 | `openshell` on `PATH`, or set `OSBX_OPENSHELL` |
| NVIDIA driver + CDI spec | only for GPUs; see [GPUs](#gpus) |
| `cosign` | only for kit signing and `kit.requireSignature` |
| Rust ≥ 1.85 | only to build from source |

## Installation

### Easy install

```sh
curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh | sh
```

The script builds osbx from source and installs it to `~/.local/bin`. It
needs `git` and either Rust (`cargo`) or Docker; without Rust it builds a
static binary in a `rust:alpine` container. Either way it takes a few
minutes. You can change its behavior with environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `OSBX_INSTALL_DIR` | `~/.local/bin` | where to install the binary |
| `OSBX_REF` | `main` | branch, tag or commit to build |
| `OSBX_BUILD` | `cargo` if installed, else `docker` | how to build |

```sh
curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh \
  | OSBX_INSTALL_DIR="$HOME/bin" sh
```

Then install the runtime dependencies if you don't have them yet,
[Docker](https://docs.docker.com/engine/install/) and the
[OpenShell CLI](https://github.com/NVIDIA/OpenShell), and run
`osbx setup` (see [Quick start](#quick-start)).

Optionally, add `alias sbx=osbx` to your shell profile.

### With Cargo

```sh
cargo install --locked --git https://github.com/jonaswre/openshell-project
```

### From a checkout

```sh
cargo install --path .           # into ~/.cargo/bin
scripts/build-static.sh          # or a static binary: dist/osbx-<arch>-linux-musl
```

## Quick start

```sh
osbx setup          # start the gateway, build the agent image, set the network policy, import secrets
osbx diagnose       # check Docker, OpenShell, the gateway, GPUs and the image
osbx run claude     # start Claude Code in a sandbox on the current directory
```

`osbx setup`:

1. starts a local OpenShell gateway as a Docker container (`osbx daemon start`)
   with live workspace mounts;
2. builds the CUDA agent image (`osbx image build`);
3. applies the *balanced* network policy;
4. offers to import `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GH_TOKEN` and
   similar variables from your environment as secrets.

If OpenShell was installed from its package with a systemd-managed gateway,
use `osbx setup --package-gateway` instead.

## GPUs

Every sandbox gets all local GPUs unless you choose otherwise with `--gpus`
(Docker's syntax) or the `sandbox.gpus` setting:

| `--gpus`        | Result |
|-----------------|--------|
| `all` (default) | every local GPU (counted with `nvidia-smi -L`) |
| `default`       | one GPU, chosen by the driver |
| `2`             | two GPUs |
| `device=0,2`    | the CDI devices `nvidia.com/gpu=0` and `nvidia.com/gpu=2` |
| `none`          | no GPU |

```sh
osbx run claude --gpus device=0
osbx gpu            # list GPUs and CDI devices
osbx gpu test       # run nvidia-smi in a throwaway sandbox
```

**Host setup.** Install the NVIDIA driver and generate a CDI spec:

```sh
sudo nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml
```

On NixOS, set `hardware.nvidia-container-toolkit.enable = true`. Recent
Docker versions support CDI by default.

Inside the sandbox, OpenShell grants only the `/dev/nvidia*` device nodes.
The non-root user, Landlock, seccomp and the egress proxy stay in place.

## Everyday usage

### Sandboxes

```sh
osbx run codex ~/src/app                 # create (if needed) and attach
osbx run -d claude                       # start detached
osbx run --name claude-app               # re-attach to an existing sandbox
osbx exec -it claude-app bash            # run a command in a sandbox
osbx cp ./data.csv claude-app:/tmp/      # copy files in or out
osbx ls                                  # list sandboxes
osbx stop claude-app && osbx rm claude-app
```

A sandbox started without `-d` stops when its last session ends.
After `osbx setup ssh`, `ssh <sandbox>.sbx` works.

### Network policy

Sandboxes can only reach hosts the policy allows.

```sh
osbx policy allow network api.example.com
osbx policy deny network tracker.example.com
osbx policy allow network --sandbox claude-app registry.internal:5000
osbx policy ls
osbx policy log                          # recent allowed and blocked connections
osbx policy approval ls                  # blocked requests waiting for a decision
osbx policy show claude-app              # the rendered OpenShell policy
```

Deny rules always win. A host without a port allows ports 80 and 443.

### Secrets

```sh
osbx secret set anthropic                # prompts for the key
osbx secret set openai --oauth           # ChatGPT sign-in for Codex
osbx secret set-custom --name my-api --host api.example.com
osbx secret ls
```

The sandbox only ever sees a placeholder. The proxy substitutes the real
value on requests to that service's hosts.

### Ports

```sh
osbx port publish claude-app 3000:8080   # host 3000 → sandbox 8080
osbx port ls claude-app
```

Published ports survive a stop and start.

### MCP servers, skills and templates

```sh
osbx mcp add notion --url https://mcp.notion.com/mcp
osbx mcp auth notion                     # OAuth on the host; the agent gets a placeholder token
osbx mcp load --sandbox claude-app notion

osbx skills add https://github.com/org/skills
osbx template save claude-app my-env:1   # snapshot a sandbox as an image
osbx run claude -t my-env:1
```

### Agent instructions

Like sbx, osbx writes an instructions file into every sandbox, at the path
the agent reads at startup:

| Agent | File |
|---|---|
| claude | `~/.claude/CLAUDE.md` |
| codex | `~/.codex/AGENTS.md` |
| gemini | `~/.gemini/GEMINI.md` |
| opencode | `~/.config/opencode/AGENTS.md` |
| copilot | `~/.copilot/copilot-instructions.md` |
| droid | `~/.factory/AGENTS.md` |
| kiro | `~/.kiro/steering/AGENTS.md` |
| others | `~/AGENTS.md` |

The file holds, between sbx's `<!-- sbx:… start -->` / `<!-- sbx:… end -->`
markers:

- **guidance** about the sandbox: its name (also in `$SANDBOX_NAME`), what
  to do when the network blocks a request, placeholder secrets, no root,
  ports, GPUs, how the workspace reaches the host, and the persistent
  environment file `~/.sandbox-persistent.sh` (loaded by every bash and
  before each Claude Code Bash call);
- **kit instructions** (`agent-context@1`/`@2`): workload and
  `delivery: inline` bodies in full, and a **Kits** index pointing to each
  mixin's guide in `kits-agent-context/`, which the agent reads on demand.
  A kit that declares its own profile (`directory` and `filename`) gets one
  too, with the same content.

Anything you write outside the markers is kept when osbx rewrites the file,
for example after `osbx kit add`.

### Environments

An `sbxenv.yaml` describes a whole setup: agent, workspaces, kits, mounts,
env, secrets, MCP servers, ports and lifecycle commands.

```sh
osbx env plan       # show what would be created
osbx env create
osbx env run
```

## Kits

osbx runs sbx sandbox kits:
[v3 kits](https://github.com/docker/sandbox-kit-spec) and v1/v2 `spec.yaml`
kits. A kit can come from a local directory, a ZIP file, a
`git+https://…#ref=…&dir=…` URL or an OCI reference.

```sh
osbx run claude --kit ./my-mixin --kit-arg version=1.2   # add a mixin to a built-in agent
osbx run ./my-agent-kit --kit org/tools:1                 # run a workload kit
osbx run docker.io/sbx/code-server-kit:latest
osbx kit inspect ghcr.io/org/kit:1
osbx kit validate ./my-kit
osbx kit push ./my-kit ghcr.io/org/kit:1
```

osbx builds source kits with the official `docker/sandbox-kit:3` BuildKit
frontend. It then assembles one image per sandbox (workload, mixin overlays,
static files, root install hooks) and applies the kit's capabilities:

- **network policy** (v1 and v2), with install-phase rules that are open only
  while install hooks run;
- **credentials**, from stored secrets (`osbx secret set SERVICE` also works
  for services a kit declares);
- **lifecycle**: install hooks, files, startup hooks on every start, and the
  interactive command;
- **agent context** (see [Agent instructions](#agent-instructions)), **ports, host ports, host mounts** (`--mount`), **volumes,
  resources, GPU, git identity** and **long-running** sandboxes;
- **host interaction**, through a per-sandbox bridge:
  - `open-url`: `xdg-open` and `$BROWSER` open URLs on the host, after the
    host checks them;
  - `clipboard`: `wl-paste`, `wl-copy`, `xclip`, `xsel`, `pbpaste`, `pbcopy`
    and `clip.exe` read and write the host clipboard, filtered by the kit's
    media types;
  - `ssh-agent`: `SSH_AUTH_SOCK` is relayed to your agent. Only listing keys
    and signing are allowed, and the kit's signature namespaces and allowed
    servers are enforced;
  - `display`: the sandbox's windows open in a nested Xephyr window on your
    display, after you approve it (or set `display.autoApprove`).

Remote kits must match `kit.allowedSources` (default: `docker.io/`). You can
turn off local kits with `kit.allowLocalKits` and require cosign signatures
with `kit.requireSignature`.

## sbx compatibility

Every sbx command exists in osbx. "Same" means it takes sbx's arguments,
flags and output options.

| sbx command | osbx | Notes |
|---|---|---|
| `run`, `create` | same | `-d`, `--rm`, `-w`, `-e`, `--env-file`, `-m`, `--cpus`, `-p`, `-t`, `--pull`, `--clone`, `--deny-network`, `--skills`, `--static-mcp`, `--kit`, `--kit-arg`, `--kit-args-file`, `--mount` |
| `exec` | same | exit 125 if the sandbox can't run the command, 127 if it's missing; `-u` accepts only the sandbox user |
| `ls`, `stop`, `rm`, `prune`, `inspect` | same | `rm` and `prune` ask for confirmation, or need `-f` without a terminal |
| `cp` | same | works for any path in the sandbox |
| `port ls\|publish\|unpublish` | same | host and sandbox ports can differ |
| `policy allow\|deny\|rm\|ls\|inspect\|check\|log\|init\|reset\|refresh` | same | |
| `policy approval ls\|inspect\|respond` | same | `allow`, `allow-global`, `deny`, `dismiss` |
| `secret set\|set-custom\|ls\|rm\|import` | same | `--ref` and `--command` are resolved once, when stored |
| `template save\|load\|ls\|rm\|prune` | same | `save` includes the sandbox's home directory |
| `skills add\|import\|ls\|rm\|update` | same | |
| `mcp add\|ls\|inspect\|rm\|load\|unload\|auth` | same | configures claude, codex and gemini |
| `env create\|run\|exec\|rm\|plan` | same | |
| `kit add\|inspect\|validate\|pack\|pull\|push\|sign\|verify\|provenance\|builder` | same | `kit add` recreates the sandbox and keeps its home directory |
| `settings get\|ls\|set\|unset` | same | |
| `daemon start\|stop\|restart\|status\|logs\|log-level` | same | manages the OpenShell gateway container |
| `setup`, `setup ssh`, `diagnose`, `version`, `df`, `tui`, `completion`, `reset`, `logout` | same | `tui` opens `openshell term` |
| `login` | accepted | no sign-in needed |
| `--cloud`, `attach`, `move`, `schedule`, `ttl`, `volume` | error | need Docker's hosted Cloud Sandboxes service |

**osbx-only commands:** `--gpus`, `osbx gpu [test]`, `osbx image build`,
`osbx start`, `osbx shell`, `osbx logs`, `osbx sync pull|push` and
`osbx policy show`. The global `-D` flag prints every `openshell` command
osbx runs.

### Differences from sbx

These follow from OpenShell's sandbox model (no Linux capabilities,
no privilege escalation, a non-root workload whose only network is a TCP
proxy, and only GPUs as passthrough devices) or from Docker's hosted
service:

- **`policy init allow-all`:** OpenShell's DNS only resolves names that
  appear in the policy. osbx turns on automatic approval, so the first
  connection to a new host is blocked and a retry a few seconds later
  succeeds. Deny rules still win, and connections to IP addresses work
  immediately.
- **UDP:** no UDP traffic leaves the sandbox. UDP rules are stored but have
  no effect, and `-p …/udp` is refused.
- **Root:** `exec -u root` is refused; sandboxes never run as root.
- **Kit capabilities:** `privileged`, `dockerd`, `kvm`, `fuse`, `usb-device`
  and `docker-auth` are refused when a kit requires them, and skipped with a
  warning when they are optional. Root install hooks run while the image is
  assembled, with the host's network and without install-phase credentials.
- **Cloud:** `--cloud`, `attach`, `move`, `schedule`, `ttl` and `volume`
  exit with an error.

Smaller differences:

- Hosts that receive credentials are allowed on port 443 only.
- Sandbox names longer than OpenShell's 19-character limit are mapped to an
  internal ID; every command accepts both.
- Without workspace bind mounts (a package-installed gateway set up without
  `--package-gateway`), workspaces are copied to `/sandbox/<dir>`;
  `osbx sync pull` brings changes back.
- Registry credentials are used for pulls on the host only.

## Configuration

`osbx settings ls` lists every setting with its value and where it comes
from. Environment variables take precedence over `osbx settings set`.

| Setting | Env | Default | Description |
|---|---|---|---|
| `sandbox.image` | `OSBX_IMAGE` | `osbx/gpu-agent:latest` | image used when `-t` is not given |
| `sandbox.gpus` | `OSBX_GPUS` | `all` | default `--gpus` |
| `sandbox.driver` | `OSBX_DRIVER` | `docker` | OpenShell compute driver (`docker` or `podman`) |
| `skills.defaultMode` | `OSBX_SKILLS_DEFAULT_MODE` | `readonly` | default `--skills` mode (`off`, `readonly`, `readwrite`) |
| `secret.custom.defaultHeaders` | | `Authorization`, `X-Api-Key`, … | headers a custom secret goes into when `--header` is omitted |
| `daemon.port` | `OSBX_DAEMON_PORT` | `17680` | port of the local gateway |
| `daemon.logLevel` | `OSBX_DAEMON_LOG_LEVEL` | `info` | gateway log level |
| `daemon.bindMounts` | | `true` | mount workspaces live (off: copy them) |
| `kit.allowLocalKits` | | `true` | allow kits from directories and ZIP files |
| `kit.allowedSources` | | `["docker.io/"]` | prefixes remote kits must match |
| `kit.requireSignature` | | `false` | require a valid cosign signature on remote kits |
| `kit.shortcuts.<agent>` | | | workload kit that `osbx run <agent>` uses instead of the built-in agent |
| `display.autoApprove` | | `false` | approve kit display requests without asking |
| `ports.defaultHostIP` | | loopback | host address for published ports |

Other environment variables:

| Variable | Purpose |
|---|---|
| `OSBX_OPENSHELL` | path to the `openshell` CLI |
| `OSBX_GATEWAY` | a named OpenShell gateway, for remote or shared deployments |
| `OSBX_DEBUG` | same as `-D`: print every `openshell` command |

**Files.** osbx keeps its state in:

- `$XDG_STATE_HOME/osbx`: sandbox records, policy rules, rendered policies
  and SSH configs;
- `$XDG_CONFIG_HOME/osbx`: settings and the MCP registry;
- `$XDG_DATA_HOME/osbx`: skills.

`osbx reset` removes all of it, together with the gateway's data.

## Agent skills

The [`skills/`](skills) folder holds [Agent Skills](https://agentskills.io)
that teach coding agents to drive osbx, in the same layout as Docker's
skills for sbx:

| Skill | Teaches |
|---|---|
| [`osbx-lifecycle`](skills/osbx-lifecycle/SKILL.md) | creating sandboxes headlessly, `exec`, `cp`, ports, workspaces, cleanup |
| [`osbx-network-credentials`](skills/osbx-network-credentials/SKILL.md) | unblocking requests, policy rules and approvals, secrets without seeing their values |
| [`osbx-gpu`](skills/osbx-gpu/SKILL.md) | choosing GPUs, the CUDA image, fixing sandboxes without a GPU |
| [`osbx-kits`](skills/osbx-kits/SKILL.md) | using, writing and publishing kits |

Install them for the agent on your machine:

```sh
npx skills add jonaswre/openshell-project            # Claude Code, Codex, Cursor, Copilot, Gemini CLI, …
```

or as a Claude Code plugin (in the Claude Code prompt):

```text
/plugin marketplace add jonaswre/openshell-project
/plugin install osbx-skills@osbx
```

To make them available to agents inside sandboxes too, add them to osbx's
shared skill store:

```sh
osbx skills add jonaswre/openshell-project
```

## Troubleshooting

- **Start with `osbx diagnose`.** It checks each link in the chain: Docker,
  the OpenShell CLI, the gateway, the image and GPUs.
- **See what osbx does:** run any command with `-D`.
- **A request is blocked:** check `osbx policy log` and
  `osbx policy approval ls`, then `osbx policy allow network HOST`.
- **No GPU in the sandbox:** run `osbx gpu` to see whether CDI devices are
  found, and `osbx gpu test` to try one. A missing CDI spec is the usual
  cause.
- **Gateway problems:** `osbx daemon status` and `osbx daemon logs`.

## Development

```sh
cargo test                     # unit tests, plus CLI tests against a fake, stateful `openshell`
cargo clippy --all-targets
scripts/build-static.sh        # static musl binary in dist/
```

Project layout:

| Path | Contents |
|---|---|
| `src/main.rs`, `src/cli.rs` | command dispatch and the clap command tree |
| `src/sandbox.rs` | sandbox lifecycle: `run`, `create`, `exec`, `cp`, `port`, … |
| `src/openshell.rs`, `src/gateway.rs` | the OpenShell CLI wrapper and the gateway container |
| `src/netpolicy.rs` | network rule store and policy rendering |
| `src/secrets.rs`, `src/oauth.rs`, `src/mcp.rs` | secrets, OAuth sign-ins and MCP servers |
| `src/kits.rs`, `src/kitrun.rs`, `src/oci.rs`, `src/bridge.rs` | kit loading and assembly, kit runtime, registry client, host bridge |
| `src/envfile.rs` | `sbxenv.yaml` environments |
| `src/gpu.rs` | GPU detection and `--gpus` |
| `assets/` | the agent image Dockerfile, base policy and gateway configuration (compiled in) |
| `tests/cli.rs` | end-to-end CLI tests |
| `skills/`, `.claude-plugin/` | agent skills and their Claude Code plugin manifests |

## License

Apache-2.0, as declared in `Cargo.toml`.
