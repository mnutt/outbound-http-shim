# Outbound HTTP shim

Outbound HTTP shim connects Sandstorm apps to HTTPS APIs through a dedicated
connector grain. It provides the [OutboundHttpSession capability](vendor/sandstorm/schema/outbound-http-session.capnp)
on installations without a native provider. Each app requests a connection to a
specific API, and a grain manager approves its scope and supplies its credential.

![Connector dashboard showing network access, DNS and destination settings, and two example connections](.sandstorm/assets/outbound-http-shim-connections-screenshot.png)

## Connect an app

1. Create a connector grain and open it as a manager. Select **Request TCP Network Access (Administrator)**.
   **A Sandstorm administrator must grant this capability** before the connector can make requests.
2. In the consuming app, request an outbound HTTP connection and select the connector grain in Powerbox.
3. Review the HTTPS endpoint and allowed methods. Enter the bearer token or API
   key in the connector’s approval form, or approve without a credential if the
   API uses anonymous access.

The **Connections** table shows each grant’s status, request count, last request,
and uploaded and downloaded bytes. **Revoke** cancels that grant’s active requests
and removes its stored credential. **Disconnect** does this for every grant and
removes the connector’s network access. To rotate a credential, revoke the grant
and reconnect the app with the new credential. Invalidate the old key at the API
provider if needed.

## DNS and destination access

The connector allows public IP addresses by default. For a hostname, it checks
both IPv4 and IPv6 DNS answers before dialing a validated numeric address. TLS
certificate verification and the HTTP Host header use the approved endpoint’s
identity. IP literals go through the same address policy.

- **Configure DNS** selects the DNS-over-HTTPS resolver for this grain. Cloudflare
  is the default. Google Public DNS, AdGuard DNS, and custom HTTPS URLs are also
  supported. A custom resolver must accept DNS wire-format queries over HTTP/1.1
  and needs a public bootstrap IP when its URL contains a hostname. The resolver
  receives the API hostname. Validated answers are cached for up to 30 seconds,
  bounded by the shortest applicable DNS TTL.
- **Destination access** lets a manager allow exact IPs, CIDR networks, inclusive
  IP ranges, or exact hostnames. **Exceptions can expose internal services.**
  A hostname exception permits all addresses returned for that hostname. Every
  non-public answer must match an exception before the connection proceeds.
  Changing either setting clears the DNS cache for subsequent requests.

## Transport and limits

The grain uses the granted Sandstorm TCP capability for network access. Rustls
verifies certificates using embedded Mozilla roots from `webpki-roots`, and Hyper
handles HTTP/1.1. The shim supports buffered requests and streaming uploads and
responses. Consumers handle redirects, retries, and decompression.

| Limit | Value |
| --- | --- |
| Active grants / concurrent operations per grain | 256 / 8 |
| Upload / response body | 16 MiB / 64 MiB |
| Upload RPC chunk / response chunk | 1 MiB / 64 KiB |
| Request headers | 64 headers, 32 KiB total |
| HTTP response header buffer | 64 KiB |
| Connection setup / response headers / response idle | 20 s / 30 s / 30 s |
| Overall request deadline, including SSE | 5 min |

Each Powerbox request must specify one descriptor with one outbound tag.
Credentials are stored per grant in the grain’s private `/var/shim/state.json`
(mode `0600`). Grain backups contain these credentials in plaintext. The shim
omits them from the management UI state and persistent object IDs.

## Sandstorm v310 compatibility

On v310, a completed upload flush means the TCP driver accepted the writes.
Consumers should wait for the response stream’s `done()` to distinguish a complete
body from one truncated after headers arrived. For administrator revocation of
the **upstream TCP capability**, the tested procedure is to revoke the token and
stop the connector grain so its live network clients are discarded. Individual
connection revocation inside the shim takes effect immediately. See the
[live test results](docs/v310-results.md) and [compatibility checklist](docs/compatibility.md).

Upgrading from state versions 1 and 2 revokes old grants and removes the legacy
shared credential. Consumers must reconnect and enter credentials again. An
existing plain TCP grant can be reused. Grains that saved a legacy Sandstorm TLS
network require a new connector grain with plain TCP access.

## Development and packaging

With Rust, Cargo, and the Cap’n Proto compiler installed, run the workspace checks:

```sh
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

The tests use local capability implementations and dummy credentials. To build
a signed SPK on Linux, install Sandstorm’s `spk` tool, Bash, `ldd`, and Bubblewrap,
then run:

```sh
cargo xtask package
```

The packaging task builds the release executable, stages its runtime libraries,
checks them in Bubblewrap, and signs and verifies `build/outbound-http-shim.spk`.
It uses the existing app identity in `~/.sandstorm/sandstorm-keyring`. To select
another keyring, use `cargo xtask package --keyring /path/to/keyring`. To repeat
the staged runtime checks, use `cargo xtask test-package`.

For an upgrade release, update `appVersion` and `appMarketingVersion` in the
[package manifest](.sandstorm/sandstorm-pkgdef.capnp) and update the
[changelog](.sandstorm/changelog.md). The [marketplace metadata](.sandstorm/metadata.capnp)
references the listing text, screenshot, icon, and author proof.
