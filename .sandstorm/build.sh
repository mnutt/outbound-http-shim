#!/bin/bash
set -euo pipefail
# spktool runs builds in the sandstorm group. The shared virtiofs mount cannot
# create files with that guest-only group; build as the user's primary group.
primary_group=$(id -gn "$(id -un)")
if [[ "$(id -gn)" != "$primary_group" ]]; then
  exec sg "$primary_group" -c /opt/app/.sandstorm/build.sh
fi
cd /opt/app
export RUSTUP_HOME=/usr/local/rustup
export CARGO_HOME="${XDG_CACHE_HOME:-$HOME/.cache}/outbound-http-shim/cargo"
export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/outbound-http-shim/target"
export PATH="/usr/local/cargo/bin:$PATH"
cargo build --locked --release
mkdir -p target/release
cp "$CARGO_TARGET_DIR/release/outbound-http-shim" target/release/outbound-http-shim.new
mv target/release/outbound-http-shim.new target/release/outbound-http-shim
