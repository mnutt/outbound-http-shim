#!/bin/bash
# Run inside the development VM, after .sandstorm/build.sh.
set -euo pipefail
cd /opt/app/.sandstorm
spk pack --keyring=/host-dot-sandstorm/sandstorm-keyring \
  --pkg-def=compat-pkgdef.capnp:pkgdef /tmp/outbound-http-shim-0.1.0-dev.spk
spk verify --details /tmp/outbound-http-shim-0.1.0-dev.spk
cp /tmp/outbound-http-shim-0.1.0-dev.spk /opt/app/outbound-http-shim-0.1.0-dev.spk
