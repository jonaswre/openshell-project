#!/bin/sh
# Install osbx, and optionally the osbx-gui desktop app.
#
#   curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh | OSBX_GUI=1 sh
#
# Builds osbx from source: with cargo when it is installed, otherwise as a
# static binary in a rust:alpine Docker container. Downloads the prebuilt
# osbx-gui from the GitHub release and checks it against SHA256SUMS. Installs
# to $OSBX_INSTALL_DIR (default: ~/.local/bin).
#
# Environment:
#   OSBX_INSTALL_DIR  where to put the binaries (default: ~/.local/bin)
#   OSBX_REF          git branch, tag or commit to build (default: main)
#   OSBX_REPO         git repository (default: the GitHub repository)
#   OSBX_BUILD        cargo or docker (default: cargo when available)
#   OSBX_GUI          1: also install osbx-gui; only: install just osbx-gui
#                     (default: osbx only)
#   OSBX_GUI_VERSION  release tag of osbx-gui, e.g. v0.1.0 (default: OSBX_REF
#                     when it is a v* tag, otherwise the latest release)
set -eu

repo=${OSBX_REPO:-https://github.com/jonaswre/openshell-project}
ref=${OSBX_REF:-main}
dest=${OSBX_INSTALL_DIR:-$HOME/.local/bin}
gui=${OSBX_GUI:-0}

say() { printf 'osbx-install: %s\n' "$*"; }
die() { say "error: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "$(uname -s)" = Linux ] || die "osbx runs on Linux only"
case $gui in
  0|1|only) ;;
  *) die "OSBX_GUI must be 1 or only" ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/osbx-install.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
mkdir -p "$dest"

# Downloads $1 to $2.
fetch() {
  if have curl; then curl -fsSL -o "$2" "$1"
  elif have wget; then wget -q -O "$2" "$1"
  else die "curl or wget is required to download osbx-gui"
  fi
}

install_gui() {
  case $(uname -m) in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) die "no osbx-gui build for $(uname -m)" ;;
  esac
  version=${OSBX_GUI_VERSION:-}
  if [ -z "$version" ]; then
    case $ref in v*) version=$ref ;; esac
  fi
  if [ -n "$version" ]; then base="${repo%.git}/releases/download/$version"
  else base="${repo%.git}/releases/latest/download"
  fi
  name=osbx-gui-$arch-linux
  say "downloading $name (${version:-latest release})"
  fetch "$base/$name.tar.gz" "$work/$name.tar.gz" || die "could not download $base/$name.tar.gz"
  if have sha256sum; then
    fetch "$base/SHA256SUMS" "$work/SHA256SUMS" || die "could not download $base/SHA256SUMS"
    grep " $name.tar.gz\$" "$work/SHA256SUMS" > "$work/gui.sum" || die "$name.tar.gz is not in SHA256SUMS"
    (cd "$work" && sha256sum -c --quiet gui.sum) || die "$name.tar.gz does not match SHA256SUMS"
  else
    say "warning: sha256sum not found, not verifying the download"
  fi
  tar -xzf "$work/$name.tar.gz" -C "$work"
  install -m 0755 "$work/$name/osbx-gui" "$dest/osbx-gui"
  say "installed $dest/osbx-gui"
  if have ldd; then
    missing=$(ldd "$dest/osbx-gui" 2>/dev/null | awk '/not found/ { print $1 }' | tr '\n' ' ')
    [ -z "$missing" ] || say "osbx-gui needs these libraries, install them with your package manager: $missing"
  fi
}

if [ "$gui" = only ]; then
  install_gui
  have osbx || say "osbx-gui runs the osbx CLI; install it with this script without OSBX_GUI=only"
  exit 0
fi

have git || die "git is required"

build=${OSBX_BUILD:-}
if [ -z "$build" ]; then
  if have cargo; then build=cargo
  elif have docker; then build=docker
  else die "install Rust (https://rustup.rs) or Docker to build osbx"
  fi
fi

say "fetching $repo ($ref)"
git clone --quiet --depth 1 --branch "$ref" "$repo" "$work/src" 2>/dev/null || {
  git clone --quiet "$repo" "$work/src" && git -C "$work/src" checkout --quiet "$ref"
} || die "could not fetch $ref from $repo"

case $build in
  cargo)
    say "building with cargo (a few minutes)"
    CARGO_TARGET_DIR="$work/target" cargo build --quiet --release --locked --manifest-path "$work/src/Cargo.toml"
    bin="$work/target/release/osbx"
    ;;
  docker)
    say "building a static binary in Docker (a few minutes)"
    docker run --rm -u "$(id -u):$(id -g)" \
      -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/src/target \
      -v "$work/src:/src" -w /src "${RUST_IMAGE:-rust:1-alpine}" \
      cargo build --quiet --release --locked
    bin="$work/src/target/release/osbx"
    ;;
  *) die "OSBX_BUILD must be cargo or docker" ;;
esac

install -m 0755 "$bin" "$dest/osbx"
say "installed $dest/osbx ($("$dest/osbx" --version 2>/dev/null | head -n1 || echo osbx))"

[ "$gui" = 0 ] || install_gui

case ":$PATH:" in
  *":$dest:"*) ;;
  *) say "add $dest to your PATH, e.g.: echo 'export PATH=\"$dest:\$PATH\"' >> ~/.profile" ;;
esac

have openshell || say "next: install the OpenShell CLI (https://github.com/NVIDIA/OpenShell)"
have docker || say "next: install Docker"
say "then run: osbx setup"
say "agent skills for osbx: npx skills add jonaswre/openshell-project"
