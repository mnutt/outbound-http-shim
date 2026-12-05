#!/bin/bash
set -euo pipefail
umask 077
cd /opt/app
exec target/release/outbound-http-shim
