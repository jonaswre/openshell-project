#!/bin/sh
# Build a fully static (musl) osbx binary in a rust:alpine container.
# Output: dist/osbx-<arch>-linux-musl
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
arch=$(uname -m)
image=${RUST_IMAGE:-rust:1-alpine}
mkdir -p "$root/dist"
docker run --rm -u "$(id -u):$(id -g)" \
  -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/src/target/musl \
  -v "$root:/src" -w /src "$image" \
  sh -c 'cargo build --release --locked'
cp "$root/target/musl/release/osbx" "$root/dist/osbx-$arch-linux-musl"
echo "built $root/dist/osbx-$arch-linux-musl"
