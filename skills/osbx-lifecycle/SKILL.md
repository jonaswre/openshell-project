---
name: osbx-lifecycle
description: Use when running work in an osbx sandbox (the OpenShell-based, sbx-compatible CLI), even if the user just says "run this in a sandbox", "isolate the agent", "give it a GPU box" or "clean up sandboxes". Covers creating and reattaching (`osbx run`/`create`), running commands non-interactively (`osbx exec`), copying files (`osbx cp`), ports, workspaces, `osbx ls --json`, and stopping or removing sandboxes.
license: Apache-2.0
compatibility: osbx 0.1 with the OpenShell CLI ≥ 0.1.11. Accepts sbx command lines; where sbx and osbx differ, this skill follows osbx.
---

# osbx: sandbox lifecycle

osbx runs coding agents and commands in OpenShell sandboxes: non-root
containers with Landlock, seccomp, a deny-by-default egress proxy and,
optionally, NVIDIA GPUs. Its CLI is Docker `sbx`'s, so sbx habits carry over.
Network rules and secrets live in `osbx-network-credentials`, GPUs in
`osbx-gpu`, kits in `osbx-kits`.

## Inside a sandbox

When `SANDBOX_NAME` is set, run project commands directly. For host
operations, explain what the task needs and give the user the exact
`osbx` command with the actual name in place of `app-box`. For example,
request `osbx port publish app-box 8080` for a development server or
`osbx cp ./data.csv app-box:/sandbox/data.csv` for a missing file.

Use the startup instructions to identify the workspace mode. Save work
from a private clone, copied workspace or sandbox home before requesting
a replacement sandbox.

## On the host

- **Stay headless.** `osbx run AGENT` without `-d` opens an interactive agent
  session and blocks your shell. Create with `osbx run -d …` or
  `osbx create …`, then drive the sandbox with `osbx exec`.
- **Pass `--no-input`** on every call. Commands that would prompt then fail
  with the exact command the user should run, instead of hanging.
- **Read state as JSON:** `osbx ls --json` gives `name`, `id`, `agent`,
  `status`, `ports`, `workspace`, `workspaces` and `gpus` per sandbox.
- **Confirm before removing.** `osbx rm` and `osbx prune` delete the
  sandbox's home directory and anything written outside the workspace. Ask
  the user before running them with `-f`.

## Create

```sh
osbx --no-input create shell ~/src/app --name app-box          # a bare shell sandbox on a workspace
osbx --no-input run -d claude ~/src/app                        # an agent sandbox, started detached
osbx --no-input create shell . --gpus all -m 16g --cpus 8 -e HF_HOME=/sandbox/.hf
```

- The first positional is an agent: `t3`, `claude`, `codex`, `antigravity`, `copilot`, `cursor`,
  `devin`, `docker-agent`, `droid`, `gemini`, `kiro`, `opencode`, or `shell`
  for a plain bash sandbox. Use `shell` for running your own commands.
- Workspaces follow: `PATH[:TARGET][:ro]`, repeatable; the first is primary.
  Without a path, `run` uses the current directory; `create` uses none.
- The default name is `<agent>-<directory>`; set `--name` when you will
  refer to the sandbox again.
- **Creation flags stick.** `--gpus`, `-m`, `--cpus`, `-t`, `-e`, `--kit`
  and workspaces apply only when the sandbox is created. `osbx run` on an
  existing name reattaches and ignores them. To change them, remove and
  recreate the sandbox.
- `--clone` gives the agent a private git clone instead of the live
  workspace. `--rm` removes the sandbox when the session ends.

### Workspaces

The primary workspace is bind-mounted live at **its host path**: a file
written in the sandbox at `/home/me/src/app/out.txt` is immediately at the
same host path. Everything else the sandbox writes (its home `/sandbox`,
`/tmp`) stays inside it.

When the gateway cannot bind-mount (a package-installed OpenShell gateway, or
`--workspace-mode copy`), the workspace is copied to `/sandbox/<dir>`.
Bring results back with `osbx sync pull SANDBOX`, or use
`osbx sync pull SANDBOX .` from a separate host directory to review a copy.
Pulls merge matching files and skip Git-ignored output in Git workspaces
with Bash and Git. Use `--exclude target` to skip Rust build outputs,
`--no-git-ignore` to include ignored files and `--with-git` for Git metadata.
Push host edits with `osbx sync push SANDBOX`.

### T3 Code environments

For `agent: t3` in `sbxenv.yaml`, use `osbx env run -d` to start the server
in the background. Add `--tailcat` to use the trusted CLIProxyAPI server.
The user enters the temporary Tailcat address at the host prompt. Keep
the address and pairing link private. Repeat the command to reconnect.
Add `--expose` to `-d` only when the user asks to reach T3 from another
device. It opens T3 on the host's LAN address over plain HTTP.
Use `osbx port ls SANDBOX` to find the host port. Check
`/.well-known/t3/environment` on that port for HTTP 200 to verify T3 is ready.

## Run commands

```sh
osbx --no-input exec app-box bash -lc 'cd ~/src/app && pytest -q'
osbx --no-input exec -w /home/me/src/app -e CI=1 app-box make test
```

- `exec` starts a stopped sandbox first.
- Exit codes: the command's own status; **125** when osbx could not run it
  (unknown or broken sandbox); **127** when the command does not exist.
- Use `-it` only when a human is at the terminal.
- `-u` accepts only the sandbox user. There is no root in a sandbox: install
  packages into user space (`mise use`, `pip install --user`, `uv`, `npm`
  prefixes) or
  bake them into an image or kit.

## Move files and reach services

```sh
osbx cp ./data.csv app-box:/sandbox/data.csv       # host → sandbox (any absolute path)
osbx cp app-box:/sandbox/results ./results          # sandbox → host
osbx port publish app-box 8888                      # sandbox 8888 on a free host port
osbx port publish app-box 3000:8080                 # host 3000 → sandbox 8080
osbx port ls app-box --json                         # which host port each one got
```

Files inside the live workspace need no copying. Published ports listen on
the host's loopback address, are TCP only and survive stop and start.

## Inspect, stop, remove

```sh
osbx ls --json
osbx inspect app-box
osbx logs app-box
osbx stop app-box                  # keeps everything; exec or `osbx start` resumes it
osbx rm -f app-box                 # after the user agreed
osbx prune --dry-run               # list stopped sandboxes prune would remove
```

## When something fails

- `osbx diagnose` checks Docker, the OpenShell CLI, the gateway, the image
  and GPUs, and names the failing link.
- Add `-D` to any command to print every `openshell` call it makes.
- A network request failing inside the sandbox is a policy question: load
  `osbx-network-credentials`.

## Differences from sbx that change what you do

- No root, no Docker daemon inside, no UDP, no `privileged`/`kvm`/`fuse`
  devices. Build images on the host (`docker build`, then `-t IMAGE`).
- `--cloud`, `attach`, `move`, `schedule`, `ttl` and `volume` exit with an
  error: there is no cloud backend.
- Sandbox names longer than 19 characters map to an internal ID; both work in
  every command.
