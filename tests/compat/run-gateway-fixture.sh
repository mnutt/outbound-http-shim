#!/bin/bash
# Run in the v310 VM with /opt/app mounted. Ctrl-C tears down the dev mount and origin.
set -euo pipefail
cd /opt/app
work=$(mktemp -d)
origin=
cleanup() {
  if [[ -n "$origin" ]]; then kill "$origin" 2>/dev/null || true; wait "$origin" 2>/dev/null || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
export PATH="/usr/local/cargo/bin:$PATH" RUSTUP_HOME=/usr/local/rustup
export CARGO_HOME="${XDG_CACHE_HOME:-$HOME/.cache}/outbound-http-shim/cargo"
mkdir "$work/source"
cp -R Cargo.toml Cargo.lock src vendor public xtask "$work/source/"
cp tests/compat/fixture_transport.rs "$work/source/src/"
printf '\nmod fixture_transport;\n' >> "$work/source/src/lib.rs"
# Redirect only this copy of the session entry point. Fail if it changes upstream.
grep -Fq 'transport::connect_https' "$work/source/src/session.rs"
sed -i 's/transport::connect_https/fixture_transport::connect_https/' "$work/source/src/session.rs"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=v310 fixture CA' \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj '/CN=gateway-fixture.test' \
  -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:gateway-fixture.test\nextendedKeyUsage=serverAuth\n' > "$work/extensions"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -days 1 -extfile "$work/extensions" -out "$work/server.pem" 2>/dev/null
openssl x509 -in "$work/ca.pem" -outform DER -out "$work/source/src/fixture-ca.der"
target="${XDG_CACHE_HOME:-$HOME/.cache}/outbound-http-shim/fixture-target"
cargo build --manifest-path "$work/source/Cargo.toml" --locked --release --target-dir "$target"
/opt/sandstorm/latest/bin/node tests/compat/gateway-origin.cjs "$work/server.pem" "$work/server.key" &
origin=$!
for attempt in {1..30}; do
  kill -0 "$origin"
  if curl --silent --noproxy '*' --cacert "$work/ca.pem" --resolve gateway-fixture.test:18443:127.0.0.1 \
    --fail -X POST https://gateway-fixture.test:18443/complete/v1/responses >/dev/null; then break; fi
  if [[ $attempt == 30 ]]; then exit 1; fi
  sleep 0.2
done
mkdir -p "$work/stage/opt/fixture"
cp "$target/release/outbound-http-shim" "$work/stage/opt/fixture/shim"
cat > "$work/pkgdef.capnp" <<'MANIFEST'
@0xbfffed59977d0623;
using Spk = import "/sandstorm/package.capnp";
const pkgdef :Spk.PackageDefinition = (
  id = "5ag1rj66rdy7s2s8jjja94tgdktr1ff7dwwmymw5g42pep7fq4kg",
  manifest = (appTitle = (defaultText = "Gateway fixture connector"), appVersion = 1,
    appMarketingVersion = (defaultText = "fixture"), continueCommand = .command,
    actions = [(title = (defaultText = "New fixture connector"), command = .command)]),
  sourceMap = (searchPath = [(sourcePath = "stage"), (sourcePath = "/", hidePaths = ["home","tmp","opt","proc","sys","etc/passwd","etc/hosts","etc/resolv.conf"])]));
const command :Spk.Manifest.Command = (argv = ["/opt/fixture/shim"],
  environ = [(key = "SHIM_ALLOW_UNVERIFIED_NETWORK", value = "1")]);
MANIFEST
cd "$work"
spk dev --pkg-def=pkgdef.capnp:pkgdef
