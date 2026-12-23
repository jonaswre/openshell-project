---
name: osbx-kits
description: Use when adding, writing, checking or publishing sandbox kits for osbx (sbx-compatible kits), even if the user just says "add a tool to every sandbox", "package this setup as a kit", "run code-server in a sandbox" or "push my kit to the registry". Covers kit references, `--kit`/`--kit-arg`, `osbx kit add|inspect|validate|pack|push|pull|sign|verify`, kit capabilities, and the ones OpenShell cannot provide.
license: Apache-2.0
compatibility: osbx 0.1. Runs sbx kits (v3 descriptors, v1/v2 spec.yaml) and reads and writes sbx's OCI kit artifacts. Building v3 kits needs Docker Buildx.
---

# osbx: kits

A kit packages a sandbox setup: either a **workload** (the sandbox's main
program and image) or a **mixin** layered onto an agent or workload (tools,
files, network rules, credentials, hooks). osbx runs the same kits as sbx;
the format is the [Docker Sandbox Kit
Specification](https://github.com/docker/sandbox-kit-spec). Sandbox
lifecycle lives in `osbx-lifecycle`, network and secrets in
`osbx-network-credentials`.

## Inside a sandbox

When `SANDBOX_NAME` is set, prepare project files in the workspace.
Explain which capability the task needs and how to verify it. Ask the user
to apply the change on the host, substituting the actual sandbox name for
`app-box`. For example, to allow a dependency host, add
`.sbx/network/spec.yaml` or merge the host into its existing allow list.

```yaml
schemaVersion: "2"
kind: mixin
name: network
permissions:
  network:
    allow: [packages.example.org]
```

List `./.sbx/network` under `kits` in the project's `sbxenv.yaml` for new
environments. Once the files are on the host, the user can run
`osbx kit validate ./.sbx/network` and `osbx kit add app-box ./.sbx/network`.
Adding a kit restarts processes. For live network access, see
`osbx-network-credentials`. Choose a base image with `sandboxOptions.template`
in `sbxenv.yaml` or `sandbox.image` in a workload kit.

## Use a kit on the host

```sh
osbx --no-input run -d claude --kit ./tools-mixin --kit-arg version=1.2
osbx --no-input run -d docker.io/sbx/code-server-kit:latest ~/src/app    # a workload kit
osbx --no-input kit add app-box ghcr.io/org/tools:1                       # add a mixin later
osbx kit inspect ghcr.io/org/tools:1                                      # args, capabilities, files
```

- References: a local directory, a `.zip`, `git+https://host/repo#ref=TAG&dir=PATH`,
  or an OCI reference.
- Remote kits must match `kit.allowedSources` (default `docker.io/`). Tell
  the user when a kit is outside it; widening it is their decision
  (`osbx settings set kit.allowedSources '["docker.io/","ghcr.io/org/"]'`).
- `--kit-arg name=value` (or `kit.name=value` to target one kit) fills the
  kit's declared args; `osbx kit inspect` lists them.
- `osbx kit add` recreates the sandbox with the mixin and keeps its home
  directory and workspaces. Running processes restart.
- `osbx settings set kit.shortcuts.claude ghcr.io/org/claude-kit:1` makes
  `osbx run claude` run that workload kit instead of the built-in agent.

## Write a kit

Start from the spec and validate as you go:

```sh
osbx kit validate ./my-kit --json          # schema, args, capabilities
osbx run -d shell --name kit-test --kit ./my-kit   # try it as a mixin
osbx exec kit-test bash -lc 'which mytool'
```

- Declare what the kit needs as capabilities: network rules (sandbox-scoped,
  with install-phase rules open only during install hooks), credentials
  (services the user stores with `osbx secret set SERVICE`), lifecycle hooks
  and files, agent context, ports, host ports, host mounts, volumes,
  resources, GPU, git identity.
- Host-interaction capabilities run through a per-sandbox bridge on the
  host: `open-url` (sandbox `xdg-open`/`$BROWSER` opens host URLs),
  `clipboard`, `ssh-agent` (key listing and signing only) and `display` (a
  nested X window, after the user approves).
- **Root install hooks** run while osbx assembles the image, with the host's
  network and without credentials. Put anything that needs a secret in an
  agent-user hook.
- The workload runs as the host user's UID in `/sandbox`; `/home/agent` is an
  alias for it.

### Capabilities OpenShell cannot provide

`privileged`, `dockerd`, `kvm`, `fuse`, `usb-device` and `docker-auth`.
A kit that **requires** one is refused; an optional one is skipped with a
warning. Design kits without them: no Docker daemon inside, no FUSE mounts,
no device passthrough except GPUs, no UDP.

## Publish

```sh
osbx kit pack ./my-kit -o my-kit.zip                  # share as a file
osbx kit push ./my-kit ghcr.io/org/my-kit:1           # build and push (v3 via Buildx; v1/v2 as sbx OCI artifacts)
osbx kit sign ghcr.io/org/my-kit:1 --key cosign.key   # cosign-compatible; omit --key for keyless
osbx kit verify ghcr.io/org/my-kit:1
osbx kit pull ghcr.io/org/my-kit:1
```

Pushing uses the host's Docker registry credentials. Signing and verifying
need `cosign` on the host; `kit.requireSignature` makes every remote kit
need a valid signature.
