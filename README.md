# Outbound HTTP shim

Rust compatibility spike for a separately packaged Sandstorm driver grain. Target:
**Sandstorm v310 without a native OutboundHttpSession provider**. The basic
Powerbox/RPC/persistence path and Rust-managed TLS have been exercised on an
isolated v310 server with unchanged OpenAI Gateway. This is not a release-ready
driver. See [the investigation results](docs/v310-results.md).

The app implements the current outbound interface and uses a user-granted
plain `IpNetwork`, `IpRemoteHost`, and `TcpPort.connect()` for transport. Rustls
handles TLS, SNI, and hostname/certificate verification inside the grain, then
Hyper parses HTTP/1.1 over that encrypted stream. The app does not open
internet sockets, follow redirects, retry requests, decompress responses, or pool
connections across grants.

Implemented:

- Raw supervisor RPC bootstrap on fd 3, Powerbox discovery and request UI.
- Explicit `manageConnector` permission for network claims, grants, and revocation.
- Plain TCP network request, claim with required permissions, and durable network token.
- Rustls TLS with embedded Mozilla roots, SNI, and HTTP/1.1 ALPN; no plaintext fallback.
- Exact vendored outbound schema, including authentication declarations.
- HTTPS endpoint/path scope, method and header restrictions; bearer, API-key header,
  and explicit anonymous authentication. Unsupported declarations fail closed.
- Independent scopes and credentials per grant; fresh credential entry for every approval.
- Private per-grant credentials in versioned atomic storage, AppPersistent save and
  MainView.restore. Disabled/unknown IDs cannot recreate authority.
- Buffered requests and streamed uploads/responses, bounded queues, deadlines,
  length checks, early response headers, and local grant cancellation.

## Development

Requires Rust/Cargo and the Cap'n Proto compiler. The bindings use capnp/capnp-rpc
0.25, matching the local OpenAI Gateway project. `Cargo.lock` is included.

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

Tests use local capability implementations, not real network authority or provider
keys. The separate live v310 investigation is described in docs/v310-results.md.

Build and package directly on a Linux host (no VM):

```sh
cargo xtask package
```

Requires Rust/Cargo, Cap'n Proto, the Sandstorm `spk` tool, `ldd`, Bash,
and Bubblewrap (`bwrap`). The task builds the release executable, stages its
shared libraries and launcher, checks library resolution inside Bubblewrap,
then signs and verifies `build/outbound-http-shim.spk`. It uses the existing app
identity and `~/.sandstorm/sandstorm-keyring`; override with
`cargo xtask package --keyring /path/to/keyring`. No key is generated.

`cargo xtask test-package` repeats the staged runtime library checks. These
checks validate loading, not live Sandstorm RPC behavior. Package metadata comes
from `.sandstorm/sandstorm-pkgdef.capnp` and `.sandstorm/metadata.capnp`, including
the author proof. Increment `appVersion` and
`appMarketingVersion` in that manifest for an upgrade release.
Packaging does not upload or publish the SPK.

The older VM scripts remain available for compatibility investigations.

Open the shim grain as a manager and request TCP network access through Powerbox.
An administrator must grant that capability before the connector can use it.
Then request OutboundHttpSession from a consumer, select the shim grain, inspect
the read-only endpoint/methods, and enter the credential inside the shim frame.
Each new grant requires its own credential; matching an existing endpoint never
reuses another grant’s credential. Revoking a grant removes its stored credential
and cancels its active requests. Disconnecting the shim revokes all grants and
forgets all their credentials.

State versions 1 and 2 used one shared credential. On upgrade to version 3, all
old grants are revoked and the legacy credential files are removed. The network
grant is retained, but consumers must reconnect and enter credentials again.

## TLS and existing grains

Trust roots come from `webpki-roots` and are embedded in the binary. The grain
needs no CA files and does not read host trust-store or TLS environment overrides.
Refresh roots by updating the dependency and rebuilding the package. TLS session
resumption is disabled so connections do not share TLS sessions across grants.
The 20-second connection deadline includes both TCP setup and the TLS handshake.

Old version-1 grains saved a **Sandstorm TLS network**. Their tokens are preserved
but cannot be used by the new transport. Create a new connector grain, grant it
plain TCP access, enter its credential, and reconnect the consumer through
Powerbox. There is no automatic credential/token migration or double TLS wrapping.
Version-2 state explicitly records `network_mode: "plain_tcp"`. Old or missing
mode metadata fails closed.

## Current limits and deviations

- Only one descriptor with one outbound tag is accepted. Alternatives and
  conjunctions are rejected, never merged into broader authority.
- Credentials are stored as plaintext per grant in private `/var/shim/state.json`
  with mode 0600; they are excluded from UI state and persistent object IDs.
  They are separate from grant records and object IDs. A grain backup contains
  them; this is not the native credential store.
- For DNS endpoints the shim sends A and AAAA queries over HTTPS using the granted TCP
  capability. Cloudflare is the default. Grain managers can select Google Public
  DNS, AdGuard DNS, or a custom DNS-over-HTTPS URL under **Configure DNS**. A custom
  hostname requires a public bootstrap IP. Custom resolvers must accept DNS wire-format queries over HTTP/1.1. The selected resolver receives the
  approved hostname. The choice is saved in `/var/shim/dns.json` and applies
  to subsequent requests from existing connections. The shim caches validated A and AAAA results together for up to 30 seconds,
  bounded by the shortest DNS TTL. Changing resolvers clears the cache.
  Each lookup checks both answer sets, rejects mixed or
  special-purpose addresses, and dials a validated numeric IP. IP literals go
  through the same policy. TLS and HTTP retain the approved endpoint identity.
  Under **Destination access**, a manager can opt into exceptions for exact IPs,
  CIDR networks, inclusive IP ranges, or exact hostnames. This can expose internal
  services. Hostname exceptions cover all addresses returned for that hostname.
  Every non-public answer must match an exception before dialing. Saving access
  settings clears cached DNS results for subsequent requests.
  Site-specific private routes within public address space require host egress
  rules. Live grain verification and transitive revocation testing remain open.
- Eight active operations per grain, 16 MiB uploads, 64 MiB responses, 1 MiB upload
  RPC chunks, 64 KiB response/network chunks, a one-chunk upload queue,
  64 request headers/32 KiB header data, 256 active grants. When the table is full, a new grant can replace a revoked row. The shim retains the revoked ID so that restoring an old connection still reports revocation. HTTP header
  parsing is bounded to 64 KiB. Connection/header/idle deadlines are 20/30/30
  seconds; the overall request deadline is five minutes (including SSE).
- Streaming upload `done()` waits for the final HTTP framing to flush through
  TLS to the TCP capability. Response headers can arrive independently. On v310
  the driver can acknowledge writes while Node still buffers bytes. End-to-end
  verification with a slow receiver remains open.
- A failed response never calls `done()`. Subsequent `getResponse()` calls report
  failure, but failures after headers have been returned still need consumer-side
  lifecycle validation, particularly for buffered `request()`.
- Text response headers are preserved, including repeated fields. Non-UTF-8
  header values fail explicitly. Trailers are not exposed by the outbound schema.
- URL validation is conservative (e.g. rejects nested percent escapes); full
  parity with native URL/header regression fixtures is pending.
- Raw RPC decoding has a traversal bound, but platform/RPC outstanding-call
  limits and per-grant fairness still require hardening.

Revoking a grant cancels its active operations and erases its stored credential.
Restoring a known revoked ID returns a session that rejects requests and saves
with “Grant revoked. Reconnect the provider.” Unknown IDs fail restoration. Revocation does
not revoke the provider credential, another grant, or a credential an API echoed
back to a consumer. Credential rotation requires a new grain in this spike.
