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
- [Use from T3 Code and other tools](#use-from-t3-code-and-other-tools)
- [Agent skills](#agent-skills)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [License](#license)

## Features

- **sbx-compatible CLI:** every sbx command, with the same arguments, flags,
  `--format table|json|yaml` / `--json` / `-q` output and exit codes.
- **GPU passthrough:** NVIDIA GPUs through CDI, chosen with Docker's
  `--gpus` syntax. Every sandbox gets all GPUs by default.
- **Ready-made agents:** `claude`, `codex`, `antigravity`, `copilot`, `cursor`, `devin`,
  `docker-agent`, `droid`, `gemini`, `kiro`, `opencode` and a plain `shell`,
  all in one CUDA image. Run [T3 Code inside the sandbox](#t3-code-inside-the-sandbox)
  to manage Claude Code, Codex and Antigravity from one browser window.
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
- **Project toolchains with mise:** a workspace's `mise.toml` or
  `.tool-versions` is installed in the sandbox when it is created, so the
  agent gets the Node, Python, Go or Rust versions the project pins. See
  [Developer tools (mise)](#developer-tools-mise).
- **Environments:** `sbxenv.yaml` files for reproducible, multi-part setups.
- **Agent instructions:** like sbx, every sandbox's `CLAUDE.md` / `AGENTS.md`
  tells the agent how the sandbox works and which kits it has.
- **Agent shims for other tools:** point T3 Code (or any tool that starts
  `claude` or `codex` itself) at an osbx shim and each project's agent runs
  in its own sandbox. See [Use from T3 Code and other tools](#use-from-t3-code-and-other-tools).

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
| `OSBX_GUI` | unset | `1` also installs the [desktop app](gui/README.md), `only` installs just the app |
| `OSBX_GUI_VERSION` | `OSBX_REF` if it is a `v*` tag, else the latest release | which release to download the app from |

```sh
curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh \
  | OSBX_INSTALL_DIR="$HOME/bin" sh
```

The desktop app, `osbx-gui`, is not built: the script downloads it from the
latest GitHub release (x86_64 or aarch64) and checks it against the release's
`SHA256SUMS`. It needs glibc 2.35 or newer and a desktop's usual libraries
(Vulkan, Wayland or X11, xkbcommon, fontconfig); the script lists any that are
missing.

```sh
curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh \
  | OSBX_GUI=1 sh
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

### T3 Code inside the sandbox

With the updated osbx CLI, rebuild an older image once and start a new
sandbox in your project directory.

```sh
osbx image build
osbx run --name dev t3 .
```

Open the URL T3 prints in the terminal. The server registers the current
workspace and enables Claude Code, Codex and Antigravity. Sign in under
**Settings → Providers**. All three agents share the sandbox's files, GPUs
and network policy. Use `osbx stop dev` from another terminal to stop the
server and sandbox. Run `osbx run --name dev` to resume with saved sessions.

osbx forwards the server to `127.0.0.1:3773` through SSH and picks a free
port if 3773 is busy. To choose a port when creating the sandbox, use
`osbx run -e T3CODE_PORT=4773 t3 .`.

To run Antigravity directly, use `osbx run antigravity`. Its command inside
the image is `agy`. If an older saved network policy blocks Antigravity,
allow its API for the sandbox with
`osbx policy allow network --sandbox dev daily-cloudcode-pa.googleapis.com`.

#### Use a trusted CLIProxyAPI server from a temporary GPU host

Install osbx and [Tailcat 0.8 or newer](https://github.com/tailscale/tailcat/releases)
on both machines. Only the GPU host needs OpenShell, Docker and the CUDA
image. Tailcat creates a temporary point-to-point tunnel without a Tailscale
account. Your provider logins and CLIProxyAPI client key stay on the trusted
server.

On the **trusted server**, the default command connects to the T3 CLIProxyAPI
router at `127.0.0.1:3774` with its `/claude`, `/codex` and `/antigravity`
routes. It recognizes the existing T3 router credential. For a standalone
CLIProxyAPI service, use `osbx proxy serve --tailcat --direct-port 8317`
with its local port.

```sh
python3 setup.py          # reuse the router key or securely enter a client key
python3 setup.py --check  # read-only validation
osbx proxy serve --tailcat -d
```

Copy the printed `tc…` address. Anyone holding it can use the model
endpoints until you run `osbx proxy stop` on the trusted server. The
detached server prints the address once. Each start generates a new one.
The proxy accepts model discovery and inference routes, filters each
harness (`/claude`, `/codex`, `/antigravity`) to its native provider
models, enforces per-harness model guards, and rejects management
requests.

On the **GPU host**, run these commands from your project with the gateway
running and the updated image built.

```sh
osbx run -d --name dev t3 --tailcat
```

Paste the address at the hidden prompt. Once T3 is ready, osbx prints a
local pairing link on stderr and the sandbox name on stdout. You can close
both terminals. The tunnel stays up even if T3 exits.
osbx also accepts the address over stdin. It passes the address to the local
Tailcat process as a command argument, so other users who can inspect its
process arguments can see it. The sandbox receives a local endpoint and
placeholder values. All three agents use the tunnel automatically.

Run `osbx run -d --name dev --tailcat` again to get a new pairing link or
restart T3 over the same tunnel. `osbx stop dev` and `osbx rm -f dev` close
the GPU host's tunnel. After a stop or reboot, supply the address again.
Omit `-d` on either machine to run that side in the foreground.

T3 keeps the tunnel's settings and history in `/sandbox/.t3-tailcat`,
separate from ordinary T3 sessions. On a live USB, that history lasts as
long as the sandbox storage does.

### Developer tools (mise)

The image is provisioned with [mise](https://mise.jdx.dev). Its system config,
`/etc/mise/config.toml` (embedded in osbx, see `osbx image build`), declares
the apt packages, the NodeSource repository and the system files under
`[bootstrap]`, and the image's own tools (`uv`, `docker-agent`) under
`[tools]`. The build runs `mise bootstrap`, then installs the tools read-only
under `/usr/local/share/mise`. The other agent CLIs are not managed by mise:
OpenShell's provider profiles expect Claude Code and Codex at fixed paths, and
Cursor, Droid, Kiro and Devin only ship install scripts.

#### Your own image provisioning

Add your own packages, apt repositories, system files and tools to the image
with a mise config of your own. It goes into `/etc/mise/conf.d/` and is
provisioned in the same steps as the image's config:

```toml
# ~/.config/osbx/image/mise/team.toml
[tools]
"aqua:sharkdp/hyperfine" = "1.19.0"

[bootstrap.packages]
"apt:postgresql-client" = "latest"

[bootstrap.files."/etc/profile.d/team.sh"]
content = '''
export PGHOST=db.internal
'''
```

```sh
osbx image build                               # includes ~/.config/osbx/image/mise/*.toml
osbx image build --mise-config ./ml-tools.toml # add one more (repeatable)
```

Every `*.toml` in `~/.config/osbx/image/mise/` is included, in name order,
then each `--mise-config`. A file that isn't valid TOML stops the build.
Its `[tools]` are installed read-only for every sandbox.

When a sandbox is created and its workspace has a `mise.toml`, `.mise.toml`,
`.config/mise.toml` or `.tool-versions` at the top, osbx provisions it there:
- `mise install` puts the project's pinned tools in the sandbox home
  (`/sandbox/.local/share/mise`, kept across restarts). With a `mise.lock`
  it installs `--locked`, falling back to a plain install when the lockfile
  has no downloads for Linux (one written on a Mac, say).
- `mise bootstrap --only task` runs the project's `bootstrap` task. Other
  bootstrap parts (packages, accounts, services) need root and are skipped.
- mise's [MCP server](https://mise.jdx.dev/mcp.html) (`mise --cd <workspace>
  mcp`) is added to Claude Code, Codex or Gemini, so the agent can list the
  project's tools, tasks and environment and run tasks. A server named `mise`
  loaded with `osbx mcp` takes precedence.

```toml
# mise.toml in your project
[tools]
node = "20"
python = "3.12"
go = "1.24"

[tasks.bootstrap]
run = "npm ci"
```

Inside the sandbox, every bash, including each command an agent runs, starts
with the tools and `[env]` variables of the mise config for its directory, as
in [mise's setup for agents](https://mise.jdx.dev/agents.html):
non-interactive shells run `mise hook-env` through `BASH_ENV`
(`/etc/osbx/bash-env.sh`), and interactive shells run `mise activate`. Other
programs go through mise's shims on `PATH`, which fall back to the image's
tools (`/usr/bin/node`, `python3`) where nothing is pinned. Every directory in
the sandbox is trusted, so there's no `mise trust` prompt. Agents are told to
add tools with `mise use`. After `mise.toml` changes, run
`osbx exec <sandbox> mise install` or let the agent do it.

The *balanced* policy covers the usual download hosts (GitHub, nodejs.org,
PyPI, the Go and Rust mirrors) and mise's version index. With *deny-all*, or
for a tool hosted elsewhere, allow its host with `osbx policy allow network`.
`osbx policy log <sandbox>` shows what was blocked. A failed install or task
only prints a warning, and the sandbox still starts.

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
| gemini, antigravity | `~/.gemini/GEMINI.md` |
| t3 | `~/AGENTS.md` and the Claude Code, Codex and Antigravity profiles above |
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

For an environment with `agent: t3` and the built-in entrypoint, choose how
to launch T3 from the project directory.

```sh
osbx env run -d                   # start T3 in the background
osbx env run --tailcat            # use the trusted CLIProxyAPI server
osbx env run -d --tailcat         # run T3 and its tunnel in the background
osbx env run -d --expose          # also open T3 to your local network
```

`--expose` adds a forward on the host's LAN address and prints a second
pairing link for other devices. Use `--expose=IP` to pick an address, e.g.
`--expose=$(tailscale ip -4)` for your tailnet only. The connection is
unencrypted HTTP, and anyone who pairs can run agents and terminals in the
sandbox, so use it on networks you trust. The host firewall must allow the
port. The forward returns after a stop and start until you remove it with
`osbx port unpublish NAME IP:HOST_PORT:SANDBOX_PORT`.

With `-d`, osbx waits for T3's discovery endpoint, prints the local pairing
link on stderr and the sandbox name on stdout. Repeat the same command to
get a fresh link for the running server. `osbx stop NAME` stops the server
and tunnel. For the first Tailcat launch, use the temporary address from
the [trusted server](#use-a-trusted-cliproxyapi-server-from-a-temporary-gpu-host)
at the hidden prompt.

An existing sandbox keeps its image even if an initialization command
builds another one. To switch images, set `sandboxOptions.template` and
choose a new name, e.g. `osbx env run -d --name dev-cu13`. In copy mode,
pull the latest work back to the host before creating the new sandbox.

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
  for services a kit declares). The sandbox remembers what its kits ask for:
  `osbx inspect` lists each requested secret as provided, missing or optional,
  and the [desktop app](gui/README.md) lets you provide them;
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
`osbx start`, `osbx shell`, `osbx logs`, `osbx sync pull|push`,
`osbx shim` and `osbx policy show`. The global `-D` flag prints every `openshell` command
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
- Without workspace bind mounts, workspaces are copied to `/sandbox/<dir>`.
  `osbx sync pull NAME` merges files into the original workspace.
  `osbx sync pull NAME .` merges into the current directory. Matching files
  can be overwritten. Use a fresh directory to review changes separately.
  In a Git workspace with Git and Bash, pulls skip ignored files before
  transfer. Use `--no-git-ignore` to include them, `--with-git` to include
  `.git`, or `--exclude target` to skip build output even outside Git.
  Set `TMPDIR` to choose where to stage the transfer.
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

## Use from T3 Code and other tools

Tools such as [T3 Code](https://github.com/pingdotgg/t3code), editors and the
Claude Agent SDK start the `claude` or `codex` CLI themselves and talk to it
over stdin and stdout. osbx can stand in for those CLIs: started under the
name `claude` or `codex` (through a symlink, a *shim*), osbx runs that agent
in the sandbox for the current directory instead.

```sh
osbx shim install       # ~/.local/share/osbx/shims/{claude,codex}

# T3 Code: also give sandboxed agents T3's tools, filtered (see below), and
# let them start other agents on the sandboxed provider instance only.
osbx shim install --t3 --t3-instance claudeOsbx
```

Then set the agent's binary path to the shim. In T3 Code: **Settings →
Providers**, add a Claude Code instance (or edit one) and set its binary path
to `~/.local/share/osbx/shims/claude` (as an absolute path). Pass that
instance's ID (e.g. `claudeOsbx`) as `--t3-instance`. Threads that use
that instance run sandboxed; T3 shows their edits, diffs and checkpoints as
usual, because the workspace is mounted live at its host path.

What a shim does on every start:

1. Finds the sandbox for the working directory (a sandbox for the same agent
   whose workspace is that directory, including ones you created yourself),
   or creates one: the directory mounted live, the main repository's git
   directory when the directory is a git worktree, and every `--add-dir`
   directory (read-only; T3 Code's attachments folder) at the same paths.
   Runs that persist nothing (`--no-session-persistence`, as T3 Code uses to
   check the login) and runs outside a project share one sandbox without a
   workspace, `claude-shim` / `codex-shim`.
2. Starts the sandbox if it is stopped.
3. Stores the agent's API credentials as secrets of that sandbox, so the
   agent only sees placeholders: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`,
   `CLAUDE_CODE_OAUTH_TOKEN` (for Claude) or `OPENAI_API_KEY` /
   `CODEX_API_KEY` (for Codex), from the caller's environment, Claude's
   `~/.claude/settings.json` `env` block or Codex's `~/.codex/auth.json`. With
   `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` set, the credential goes to that
   host only (on port 443), and the sandbox may reach it.
4. Passes on the agent's own environment variables (`CLAUDE_CODE_*`,
   `ANTHROPIC_*`, `CODEX_*`, `OPENAI_*`, ...), without secrets and without
   host-only ones such as `CLAUDE_CONFIG_DIR` or `CODEX_HOME`.
5. Replaces itself with `openshell sandbox exec`, so input, output, signals
   and the exit code pass straight through.

`claude --version` and `--help` are answered from the image without creating
a sandbox.

### T3 Code's tools

T3 Code gives each agent its own MCP tools (`mcp__t3-code__*`) over HTTP on
T3's port. Many of them act outside any sandbox: starting threads on any
provider (including unsandboxed ones) or on other machines, messaging other
threads, driving the host browser and devices, scheduling work. With `--t3`,
sandboxes reach T3 only through a filtering proxy on the host (`osbx
shim-filter`, started on demand), relayed to the sandbox's
`127.0.0.1:<T3 port>`, so T3's configuration works unchanged:

- **Allowed:** T3's own read-only tool set (thread, project, worktree and
  environment listings, `t3_thread_wait`, `html_render`, ...), and tools that
  only touch the calling thread (`t3_thread_read`, `task_status`,
  `task_cancel`, pull-request links and watches).
- **Allowed on sandboxed instances only:** `delegate_task`,
  `t3_thread_launch` and `create_threads` pass when they start the agent on a
  `--t3-instance` provider instance, or name none and so inherit the caller's.
  A target that names another instance, or a model or provider without an
  instance, is refused with a message that tells the agent what to pass. Other
  machines (`environmentId`) are refused. Without `--t3-instance` these tools
  are hidden.
- **Everything else** is removed from the tool list and refused if called
  anyway. Allow more with `--t3-allow-tool NAME` (repeatable; `preview_*`
  allows a prefix), knowing the tool then acts outside the sandbox.

Subagents that Claude Code starts with its own `Agent` tool run inside the
same sandbox: they are part of the agent's process tree. Children started
through T3 (`delegate_task`, ...) are new agent processes that T3 starts
through the shim again, so they run sandboxed too: in the project's sandbox,
or in a sandbox of their own for a worktree.

`--host-port PORT` instead relays any host loopback port to the same port on
the sandbox's `127.0.0.1`, unfiltered.

`osbx shim install` records the `openshell` binary, the gateway and its
options in `~/.local/state/osbx/shim/config.json`, because tools started by
a service often have a smaller `PATH`:

| Option | Environment override | Meaning |
| --- | --- | --- |
| `--openshell PATH` | `OSBX_OPENSHELL` | `openshell` binary |
| `--gateway NAME` | `OSBX_GATEWAY` | OpenShell gateway |
| `--create-args "..."` | `OSBX_SHIM_CREATE_ARGS` | extra `osbx create` arguments, e.g. `--gpus none` or `--kit ./mykit` |
| `--host-port PORT` | | host loopback ports to relay, unfiltered |
| `--t3`, `--t3-port`, `--t3-instance`, `--t3-allow-tool` | | T3 Code's tools through the filter (port: `$T3CODE_PORT` or 3773) |
| | `OSBX_SHIM_SANDBOX` | use this sandbox instead of the one for the directory |
| | `OSBX_SHIM_ENV` | more variable names to pass on (comma-separated) |

T3 Code can set environment variables per provider instance, so one instance
can, for example, use a GPU sandbox and another not.

Things to know:

- Sessions are stored in the sandbox (`/sandbox/.claude`), so resuming a
  thread works as long as it keeps its sandbox; removing the sandbox removes
  its sessions.
- Each git worktree gets its own sandbox (T3 Code's worktree threads, for
  example).
- A subscription login (`claude auth login`) on the host is not passed on;
  use an API key or token, or sign in inside the sandbox once
  (`osbx exec -it claude-<project> claude auth login`).
- The shim log is `~/.local/state/osbx/shim/shim.log` (it also notes every
  T3 tool call the filter refuses); `osbx shim ls` shows the settings.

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

The CLI bundles these four skills and installs them when creating a sandbox,
including on gateways that copy workspaces. T3 gets a copy for each of Claude
Code, Codex and Antigravity. Agents use the sandbox name in their startup
instructions to suggest scoped host commands for capabilities they need.

The shared store (`osbx skills ls`) supplies additional skills and overrides
bundled skills with matching names. With `--skills readwrite`, the provider
directories mount that store directly, so it also receives the bundled
skills. Use `--skills off` or `sandboxOptions.skills: "off"` to skip skill
installation. Sandbox instructions still load.

## Troubleshooting

- **Start with `osbx diagnose`.** It checks each link in the chain: Docker,
  the OpenShell CLI, the gateway, the image and GPUs.
- **See what osbx does:** run any command with `-D`.
- **`open /dev/ptmx: permission denied` when an agent runs a shell command.**
  Update the osbx CLI and run `osbx policy refresh` while the sandbox is
  running. This updates all running sandboxes. Save your work, run
  `osbx stop <name>`, then repeat your original `osbx run` command.
  OpenShell applies the new terminal permissions at sandbox startup.
- **A request is blocked:** check `osbx policy log` and
  `osbx policy approval ls`, then `osbx policy allow network HOST`.
- **No GPU in the sandbox:** run `osbx gpu` to see whether CDI devices are
  found, and `osbx gpu test` to try one. A missing CDI spec is the usual
  cause.
- **Gateway problems.** Use `osbx daemon status` and `osbx daemon logs`.
  If Docker replaces its socket while the local gateway keeps running,
  `osbx daemon status --json` reports `"docker_socket": "stale"` and exits
  with status 1. The next sandbox operation restarts the managed gateway
  and verifies the new mount. If the socket changes during a lifecycle
  request, osbx retries that request once. Agent commands run only once.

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
| `gui/` | `osbx-gui`, a desktop window for managing sandboxes (gpui; separate package, see `gui/README.md`) |

## License

Apache-2.0, as declared in `Cargo.toml`.
