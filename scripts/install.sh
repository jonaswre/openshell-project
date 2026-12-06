#!/bin/sh
# Install osbx.
#
#   curl -fsSL https://raw.githubusercontent.com/jonaswre/openshell-project/main/scripts/install.sh | sh
#
# Builds osbx from source: with cargo when it is installed, otherwise as a
# static binary in a rust:alpine Docker container. Installs to
# $OSBX_INSTALL_DIR (default: ~/.local/bin).
#
# Environment:
#   OSBX_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#   OSBX_REF          git branch, tag or commit to build (default: main)
#   OSBX_REPO         git repository (default: the GitHub repository)
#   OSBX_BUILD        cargo or docker (default: cargo when available)
set -eu

repo=${OSBX_REPO:-https://github.com/jonaswre/openshell-project}
ref=${OSBX_REF:-main}
dest=${OSBX_INSTALL_DIR:-$HOME/.local/bin}

say() { printf 'osbx-install: %s\n' "$*"; }
die() { say "error: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

[ "$(uname -s)" = Linux ] || die "osbx runs on Linux only"
have git || die "git is required"

build=${OSBX_BUILD:-}
if [ -z "$build" ]; then
  if have cargo; then build=cargo
  elif have docker; then build=docker
  else die "install Rust (https://rustup.rs) or Docker to build osbx"
  fi
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/osbx-install.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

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

mkdir -p "$dest"
install -m 0755 "$bin" "$dest/osbx"
say "installed $dest/osbx ($("$dest/osbx" --version 2>/dev/null | head -n1 || echo osbx))"

case ":$PATH:" in
  *":$dest:"*) ;;
  *) say "add $dest to your PATH, e.g.: echo 'export PATH=\"$dest:\$PATH\"' >> ~/.profile" ;;
esac

have openshell || say "next: install the OpenShell CLI (https://github.com/NVIDIA/OpenShell)"
have docker || say "next: install Docker"
say "then run: osbx setup"
say "agent skills for osbx: npx skills add jonaswre/openshell-project"
