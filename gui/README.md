# osbx-gui

A desktop window for managing sandboxes, built with [gpui](https://gpui.rs)
(Zed's UI framework). It runs the `osbx` CLI for every action and reads its
`--json` output, so it shows the same state as `osbx ls` and `osbx inspect`.

- List every sandbox with its status, agent and workspace (refreshes every 5 s).
- See a sandbox's details: image, GPUs, CPUs, memory, workspace mode, workspaces, secrets.
- Start, stop and remove sandboxes. Removing asks for confirmation.
- Publish and unpublish ports.
- Provide the secrets the sandbox's kits ask for (`credentials:` in a kit),
  if you want to: each shows whether it is stored, missing or optional, which
  kit wants it and the hosts it goes to. The value is typed into a masked
  field and sent to `osbx secret set --password-stdin` on stdin, for this
  sandbox or for all of them. The sandbox only ever sees a placeholder.
- Manage the network policy in the **Network** view, for every sandbox or one:
  - switch the preset (`allow-all`, `balanced`, `deny-all`; this resets added rules),
  - answer requests waiting for approval (a badge in the header counts them),
  - list, filter, add and remove rules, including HTTP rules (methods and path),
  - check whether a host or URL is allowed and by which rule,
  - read recent activity and allow a blocked host with one click,
  - save rules to the project (below).
- Read its logs.
- Find what fills its disk: a tree of directories, largest first, with the
  filesystem's free space. Delete files and directories, or empty one (a
  cache, say). Each needs a confirmation click. Entries inside a bind-mounted
  workspace are marked "host": deleting them deletes the files on the host.
- Open the agent (`osbx run NAME`) or a shell (`osbx shell NAME`) in a terminal.
- Create a sandbox: choose the agent, workspace, name, GPUs, memory and ports.

## Install

The installer downloads the prebuilt app from the latest GitHub release,
next to `osbx` in `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh | OSBX_GUI=1 sh
```

`OSBX_GUI=only` installs just the app. The binaries are built for x86_64 and
aarch64 Linux with glibc 2.35 or newer.

## Build and run

gpui needs Vulkan, Wayland or X11, fontconfig and xkbcommon. `shell.nix`
provides them on NixOS; on other distributions, install the development
packages for those libraries.

```sh
nix-shell gui/shell.nix --run 'cargo build --release --manifest-path gui/Cargo.toml'
nix-shell gui/shell.nix --run 'gui/target/release/osbx-gui'
cargo test --manifest-path gui/Cargo.toml
```

The GUI is a separate Cargo package with its own lockfile, so it doesn't
affect the static `osbx` build.

## Files tab

Each directory is scanned when you open it: `osbx exec NAME sh -c SCRIPT sh DIR`
runs `du -xsk` on its entries, and `df` for the filesystem. Sizes count only
the entry's own filesystem, and pseudo filesystems such as `/proc` show `—`.
The tab is shown only for running sandboxes, because `exec` would start a
stopped one. Commands run as the sandbox user, so deleting outside its
writable directories fails with the `rm` error. Scans of large directories
(`/usr` in the CUDA image) take a few seconds.

## Project network rules

Docker sbx has no network field in `sbxenv.yaml`, but a kit can declare
`permissions.network.allow/deny`, and `sbxenv.yaml` lists kits. The Network
view's **Project** section uses that: "Save to project" (in Add rule) and
"→ Project" (on a live rule) write the rule into a mixin kit at
`<project>/.sbx/network/spec.yaml`. "Add to sbxenv.yaml" lists it as
`./.sbx/network` in the project's `sbxenv.yaml`, or creates a minimal one.
Commit both files: sandboxes created from the project (`osbx env create`,
`osbx run --kit ./.sbx/network`, or Docker sbx) get the rules, scoped to that
sandbox.

Project rules only reach a sandbox when it is created. "Apply to SANDBOX
now" adds them to a running one. The project folder defaults to the scoped
sandbox's workspace. Kit rules use tcp for allow and tcp+udp for deny, and
can't hold HTTP query conditions.

## Configuration

| Variable | Effect |
|---|---|
| `OSBX_GUI_CLI` | CLI to run. Default: an `osbx` next to `osbx-gui`, else `osbx` on `$PATH` |
| `TERMINAL` | Terminal emulator for "Open agent" and "Shell". Default: the first of `x-terminal-emulator`, `kgx`, `gnome-terminal`, `konsole`, `foot`, `alacritty`, `kitty`, `wezterm`, `xterm` on `$PATH`. Without one, the command is copied to the clipboard |

Keys: `Ctrl+R` or `F5` refreshes, `Ctrl+N` opens the create form,
`Ctrl+Q` quits. `Enter` in a field submits its form.

## Layout

| Path | Contents |
|---|---|
| `src/cli.rs` | runs the CLI and parses `ls --json` / `inspect --json` (unit-tested) |
| `src/main.rs` | the window: list, details, files tree, create form, actions |
| `src/network.rs` | the Network view (`osbx policy …`) |
| `src/project.rs` | the project's network kit (`.sbx/network/spec.yaml`) and its `sbxenv.yaml` reference (tested on real files) |
| `src/files.rs` | the disk usage, delete and empty scripts run in the sandbox (`osbx exec`), and their parser (tested against a real directory) |
| `src/input.rs` | single-line text input, adapted from gpui's `examples/input.rs` |
| `src/theme.rs` | colours |
| `patches/xattr` | xattr 0.2.3 patched to build with current libc (see `patches/README.md`) |
