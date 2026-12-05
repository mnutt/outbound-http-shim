#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y build-essential capnproto libcapnp-dev ca-certificates curl
# Install Rust inside the development VM, not on the host.
if ! test -x /usr/local/cargo/bin/cargo; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/shim-rustup.sh
  RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo sh /tmp/shim-rustup.sh -y --profile minimal
fi
if test -f /opt/sandstorm/sandstorm.conf; then
  sed -i 's/^UPDATE_CHANNEL=.*/UPDATE_CHANNEL=none/' /opt/sandstorm/sandstorm.conf
  service sandstorm restart
fi
