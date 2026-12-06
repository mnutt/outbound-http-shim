# v310 compatibility investigation — 2026-11-04

## Rust-managed TLS follow-up

Implemented `tokio-rustls` over the existing capability stream and changed the
Powerbox request to plain TCP. The transport sends SNI for DNS names, verifies
the endpoint with bundled Mozilla roots, and negotiates only HTTP/1.1. It never
falls back to plaintext or disables verification. Version-1 TLS-network tokens
are preserved but refused; new grains save explicit plain-network mode in
version-2 records. Stale UI network claims without the new mode marker are rejected.

On the same isolated v310 server, a new connector obtained the plain network
Powerbox grant. Unchanged llm-proxy connected to it and sent a deliberately invalid
OpenAI key. Instead of the old TLS reset, the response was **HTTP 400**, with
`error.type = invalid_request_error` and `error.code = invalid_api_key`.
The same result was observed after restarting both new grains. This establishes
the TLS and HTTP error-response path; it is not a successful model-call test and
no real provider credential was used. The observed status was 400, not the 401
originally anticipated in the smoke-test plan.

Restarting an old TLS-network grain displayed the migration message requiring a
new connector. Local tests additionally verify that legacy token files are not
rewritten or reinterpreted as plain TCP, even if misleading mode metadata appears
on a version-1 record.

All 12 tests pass. The HTTP contract tests now use a real rustls test peer over
mock Cap'n Proto capabilities. Added coverage verifies SNI and encrypted wire
bytes, wrong-host/untrusted/expired certificate rejection before any HTTP bytes,
TLS abrupt-close errors, plain-network descriptors, and legacy-mode rejection.
These TLS peer tests use a test-only root; production uses bundled public roots.

The following sections record the **earlier platform-TLS investigation**, whose
SNI finding motivated this change. Its remaining address-policy, lifecycle,
backpressure, and packaging limitations still apply.

## Original result

The app-defined capability architecture works on the tested v310 installation.
The existing `llm-proxy` executable discovered the shim, supplied its authentication
declaration, received and saved its outbound capability, uploaded a request,
received the response body, and repeated the request after both grains restarted.

**The current TLS IpNetwork transport does not work with api.openai.com.** The
v310 driver omits SNI. A credential-free handshake to that endpoint was reset
without SNI and succeeded with it. Continue with **plain IpNetwork plus verified
TLS inside the grain**, preserving the original hostname for SNI and certificate
validation. Never wrap a saved TLS-network capability in a second TLS layer;
network mode must be explicit and existing test grains must reconnect or be replaced.

This verifies a specific protocol path, not production support or native security
parity. No paid-provider credentials were used.

## Installation and artifacts

- Isolated Lima VM: `sandstorm-outbound-http-shim-26664bac`.
- Server reports `Sandstorm version 310`; bundled Node reports `v14.21.4`.
- Bundle SHA-256: `718e48f8f1b355479a109e2846eda50f11347f66bcb0dc438c7cb2ab329ee0b0`.
- Source reference: commit `5c7c29c16` in the local Sandstorm repository, whose
  changelog records release 0.310. `tests/compat/ip-v310.js` is its unchanged IP
  driver source, including license. Source SHA-256:
  `e3e74c8c37e388642ac9664d582482057a3fc6dd109a3673b9146b0793eb44ed`.
- Consumer: existing `/home/michael/p/personal/llm-proxy/target/release/llm-proxy`,
  unchanged. SHA-256:
  `e2ae7972ba664298b5136b3ba32dae4c91a04080108b5cf2a052e3471cab2f42`.
  Its executable and public assets were staged under ignored
  `tests/compat/consumer/`; its existing bridge configuration was retained.
- External shell URL: `http://local.sandstorm.io:6190`. Guest port: 6090.
  Auto-updates are disabled. Port 6090 on the host was already occupied; early
  browser observations there were discarded and are not included as evidence.
- Shim uses raw supervisor RPC, not the HTTP bridge. Test-only package definition:
  `.sandstorm/compat-pkgdef.capnp`, which at the time enabled a development-only
  network claim flag. The shim has since removed that flag.

## Live supervisor and Powerbox observations

| Check | Observed result |
| --- | --- |
| Raw Rust RPC bootstrap / WebSession | Shim grain boots and serves its UI on v310. |
| TLS IpNetwork discovery and claim | v310 offers “all outgoing network access (encrypted with TLS)”; claim and SandstormApi.save succeed. |
| Unknown outbound interface discovery | llm-proxy's Powerbox request offers the shim. No native outbound option was offered. |
| Descriptor preservation | Approval UI receives `https://api.openai.com/v1`, GET/POST, bearer; a second request receives `https://httpbin.org/anything/v1`, GET/POST, bearer. |
| Fulfillment and consumer save | Approval closes Powerbox and unchanged llm-proxy reports the provider connected. |
| HTTP and inherited upload methods | llm-proxy uses requestStreaming, inherited expectSize/write/done, and getResponse. Echo request succeeds with HTTP 200. |
| Response and injection | Echo reports POST to `/anything/v1/responses`, expected JSON, Content-Length 110 on the initial test, and the exact dummy bearer value. No real credential was used. |
| Restart/restore | Restarted both the HTTPBin shim and consumer via Sandstorm's grain Restart control. A subsequent request succeeds with the expected URL, method, dummy authentication, and new input. This exercises saved outbound grant and upstream network restoration. |
| Read-only sharing | A separate anonymous session using a `{none: null}` share receives `manage: false`. Direct POSTs to network, grant, and revoke are rejected by the server with `connector management permission required`. Current response status is 500; denial should become a structured 403. |
| Local grant revocation | The OpenAI test grant changes to revoked and cannot subsequently be used. The consumer surfaces an invalid-capability-pointer panic rather than a clean error; investigate before release. |

The initial and post-restart echo request used public `httpbin.org`, not an
app-owned fixture. It returned the deliberately public dummy bearer value, which
also demonstrates why credential custody does not prevent a cooperating endpoint
from echoing a credential to a consumer. This is not an OpenAI API semantics test.

The OpenAI invalid-key smoke request failed during TLS setup; an expected 401 has
**not** been observed. No claim is made that Gateway currently works against
OpenAI through the TLS-network shim.

## v310 driver probe

`driver-probe.cjs` evaluates the unmodified driver classes with real local TCP/TLS
sockets using v310's own Node executable. Framework registration and persistence
are stubbed. Thus these results are driver/runtime evidence, not independent
supervisor-revocation evidence:

```json
{
  "node": "v14.21.4",
  "loopbackAllowed": true,
  "writeReturnsNoBackpressurePromise": true,
  "validTrustedHostnameAccepted": true,
  "wrongHostnameRejected": true,
  "hostnameError": "ERR_TLS_CERT_ALTNAME_INVALID",
  "sniSent": false,
  "erroredCloseCallsDone": true
}
```

Reproduce inside the VM:

```sh
bash tests/compat/make-certs.sh /tmp/shim-certs
NODE_EXTRA_CA_CERTS=/tmp/shim-certs/ca.crt \
  /opt/sandstorm/latest/bin/node tests/compat/driver-probe.cjs /tmp/shim-certs
/opt/sandstorm/latest/bin/node tests/compat/remote-tls-probe.cjs
```

The remote probe sends no HTTP request or credential. Its result was:

```json
[
  { "sni": false, "error": "ECONNRESET" },
  { "sni": true, "authorized": true }
]
```

Source also shows downstream `write()` promises are ignored, and no destination
address filtering is performed before Node connects. The controlled probe proves
loopback access, not exhaustive private-range/DNS-rebinding behavior. A bounded
queue inside the shim does not bound buffering in the old platform driver.

## Remaining work and limits of this evidence

- Implement TLS in the grain over an explicitly plain network capability, then
  rerun hostname, untrusted/expired certificate, SNI, abrupt-close, and OpenAI
  invalid-key 401 checks. Do not disable certificate verification.
- Decide how to enforce public-address policy at connection time without a DNS
  check/connect race. Neither tested network mode is evidence of SSRF protection.
- Test upstream network revocation and manager-permission removal, including
  already-derived TCP capabilities and active connections. Read-only enforcement
  and local grant revocation do not establish these transitive guarantees.
- Test active response cancellation, receiver failure/backpressure, timeouts,
  early-response uploads, chunked framing, and truncation across the supervisor.
  Existing local Rust tests cover some cases; the live test covers a small,
  known-length upload and a completed JSON response.
- Exercise buffered `request()` live separately. Gateway currently uses
  `requestStreaming()` even when collecting a buffered JSON response.
- Fix the mismatch between Gateway's upload writes (up to 1 MiB per RPC) and the
  shim's 64 KiB incoming-write limit, retaining a bounded queue and total limit.
- Investigate the consumer runtime panic after local revocation:
  `MessageContainsInvalidCapabilityPointer` from a `Result::unwrap()`. The RPC
  path stopped, but error handling is not acceptable yet. No consumer source
  change was made during this investigation.
- Finish done()/flush and post-header failure semantics, plus revocation isolation
  with multiple live grants on the old server.
- Package and verify SPKs; these runs used development packages. Initial spk
  shutdown encountered a file-list write error on the shared mount, so package
  dependency tracing and inclusion still need verification.

The only shim behavior change required to reach the tested flow was replacing
`crypto.randomUUID()` with `crypto.getRandomValues()`-based request IDs, because
this development server uses an HTTP origin where randomUUID is unavailable.

### Disconnect compatibility

Dropping the shim's app-provided session from llm-proxy exposed the supervisor
error `Supervisor can only drop wakelocks for now.` Its `Supervisor.drop` does
not forward app references to `MainView.drop`. Both apps now persist local
disconnection before best-effort token cleanup, report a cleanup warning, and
bound the cleanup wait to five seconds. The shim also revokes all its grants
and cancels their active requests. Local disconnection does not establish that
Sandstorm deleted the token or that a consumer's already-running requests were
revoked. Use provider-side revocation for that guarantee.

A shim regression test simulates this exact rejection and verifies that local
revocation and token removal survive reopening the state file.

### Per-grant credential correction

State version 3 replaces the original shared grain credential with a private
credential on each grant. New approvals must supply their own credentials, even
when another grant has the same endpoint. Revocation removes that grant's stored
credential and clears its live credential reference while cancelling requests;
disconnect does this for every grant. No native provider changes are needed.

Versions 1 and 2 migrate by revoking all existing grants and deleting the legacy
credential files. Network authority is retained. Consumers must reconnect and
enter credentials again. Tests cover independent same-endpoint credentials,
rejection of implicit reuse, revocation isolation, restart, and legacy migration.

## Slow receivers and post-header failure — 2026-12-05

The paused loopback receiver in `tests/compat/driver-probe.cjs` ran inside the
isolated v310 VM using its bundled Node v14.21.4. After 2,686,976 bytes offered,
Node returned false from the underlying socket write with 65,536 bytes queued.
The driver returned immediately with no drain promise. These counts describe
one run. A successful shim upload flush means the driver accepted the writes;
the driver can still hold unsent data.

The Rust contract test `slow_receiver_observes_headers_then_completion_or_truncation`
holds a response write pending after HTTP 200 for both request methods. The
operation retains its permit until the receiver resumes. A complete body
receives done. A short Content-Length body releases the receiver without done
and returns the permit. A subsequent streaming getResponse reports an error.
The gateway's separate `streaming_rpc_delivers_headers_with_bounded_backpressure_and_requires_done`
test also passed. These RPC fixture tests run independently of the v310
supervisor; they do not exercise a deployed gateway-to-shim grain pair.

## Self-hosted HTTPS fixture and gateway grains — 2026-12-05

Run `bash /opt/app/tests/compat/run-gateway-fixture.sh` inside the v310 VM.
The harness dev-mounts a separate connector and serves HTTPS on guest loopback
until interrupted. Only the temporary shim build routes gateway-fixture.test
on port 18443 there and trusts the CA generated for that run. In the gateway
use the provider base URL `https://gateway-fixture.test:18443/complete/v1`
and a dummy bearer token. Use separate grants for the truncate and hold paths.

| Live grain-pair check | Observation |
| --- | --- |
| Complete response | Gateway returned HTTP 200 including the response.completed event. |
| Truncation after headers and partial output | Gateway returned HTTP 500 with “Provider response stream ended without done().” |
| Revoke during held response | After 273 bytes of this response arrived, revocation ended the call within 2.2 seconds of request start. The fixture's hold was 20 seconds. |
| Independent grant | The complete grant still returned HTTP 200 after revocation and after the denied call. |
| Reuse revoked connection | Gateway returned HTTP 500 and reported a runtime task panic with MessageContainsInvalidCapabilityPointer. The revoked grant's request count stayed at two. |
| Confirmed consumer restart | Guest process replacement was verified. Gateway still displayed Connected while the connector displayed Revoked. The failed request above preceded this independently confirmed restart. A fresh post-restart request was not verified. |

The consumer needs to handle an unusable saved capability gracefully. The
gateway UI's saved connection status alone does not demonstrate successful
restoration.

### Revoked-session compatibility check

After a cold start of the same v310 VM and grains, the unchanged gateway used
the saved revoked connection against the updated shim. The gateway returned
HTTP 500 with the shim's message “Grant revoked. Reconnect the provider.”
The connector's request count for that grant stayed at two. The independent
saved connection returned HTTP 200 with the response.completed event. The
fixture and both dev mounts were shut down after the check.

## Installed release candidate on the local Sandstorm server

Package `a7a5fa244863b4c3ada780e91c94975b` (0.1.0-rc.1, version 4)
was installed on `sandstorm.localhost:6080`. An upgraded connector reopened
with its network capability and one saved grant. A fresh connector claimed TCP
access through Powerbox. Conversation Gateway used the fresh connector to list
OpenAI models and received the expected HTTP 401 for a dummy credential. After
a connector restart, the same grant received HTTP 401 again and its request
count advanced from one to two. Disconnecting the test connector revoked the grant.

### Installed RC1 destination policy

On the local server at `sandstorm.localhost:6080`, a fresh Conversation Gateway
grain requested a model list through the installed RC1 connector. Each negative
case used a separate Powerbox grant and a TCP listener on the test machine at
an ephemeral port. A direct control connection reached each listener before
its counter was reset.

| Destination literal | Shim requests | TCP connections observed | Downloaded bytes |
| --- | ---: | ---: | ---: |
| IPv4 loopback (127.0.0.1) | 1 | 0 | 0 |
| IPv6 loopback (::1) | 1 | 0 | 0 |
| Private IPv4 (192.168.1.0/24) | 1 | 0 | 0 |
| Unique-local IPv6 (fd00::/8) | 1 | 0 | 0 |

In all four cases the gateway displayed “upload stopped before flush.” The
listener counters independently confirm that no TCP connection reached a test
endpoint. As a positive control the same grains requested the public OpenAI
model list with a dummy bearer token and received HTTP 401 with 253 body bytes.
The connector was disconnected and all listeners were closed. This run covered
IP literals and ordinary public DNS. Mixed DNS answers and rebinding are
covered separately by the transport contract tests.

### Manager permission and upstream network revocation

On the local RC1 installation, an owner-issued manager share initially reported
`manage: true`. Downgrading that share to read-only removed the management
controls in its open session. Reopening it reported `manage: false`, while the
owner retained management access. The temporary share was revoked after the check.

On a separate fresh RC1 connector, the gateway's initial model-list request
received HTTP 401 from the public provider using a dummy credential. After the
admin network-capabilities screen acknowledged revocation of that connector's
TCP capability, the next model-list request still reported provider HTTP 401.
The connector recorded two requests and 502 downloaded bytes across the run.
Immediate upstream revocation therefore failed this release check. The test
connector was disconnected afterward. The duration and cause are undetermined.

On the isolated stock v310 server, the admin network-capabilities page exposed
no matching row for the dev-mounted test connector. The controlled in-flight
TCP revocation case remains unverified there. The fixture and VM were stopped.

### Source trace of the immediate upstream revocation result

The local server bundle reports Sandstorm revision
`2e3b0bf61a18986a202df902194b568bd87e5a08`. In that revision the admin
action marks the selected saved token revoked. The core checks this flag on
restore. For an IP network it returns a driver capability; the driver does
not consult the saved token on each connection. On the shim side,
`State::capability` caches the restored network client in the live grant, and
`RequestStream::start` clones that client for each operation. A second request
on the same live grant therefore does not cause a new upstream token check.
This explains the observation from source; restore calls
were not instrumented during the installed-package test.

### Revocation followed by a shim restart

RC1 keeps the live upstream capability per consumer grant. To invalidate those
in-memory capabilities, the revocation flow must revoke the upstream token and
successfully stop the shim grain. On the local RC1 installation, the baseline
model-list request received the expected HTTP 401 and downloaded 251 bytes.
After the admin screen acknowledged revocation, the owner's grain shutdown
completed and the connector was reopened. The unchanged gateway made one new
request on its saved grant. The restarted shim recorded zero downloaded bytes,
and the gateway returned HTTP 500 (“upload stopped before flush”). The test
connector was disconnected afterward.

This exercised the two steps explicitly. Automatic orchestration in the new
revocation UI and cancellation during a live response were not tested here.

### Installed connector: private-IP allowlist round trip — 2026-12-06

On local Sandstorm, a fresh Conversation Gateway grain used the same approved
connection and dummy credential for three model-list requests. The HTTPS
fixture listened on 127.0.0.1 at an OS-assigned port. Its URL used
`shim-check.localhost.direct` and a publicly trusted development certificate.
The installed connector used its default DNS provider and ordinary TLS verification.

| Destination access saved in the grain UI | Gateway result | Listener TCP connections | Listener HTTP requests |
| --- | --- | ---: | ---: |
| Default (only public IPs) | HTTP 500 | 0 | 0 |
| Enable exceptions and enter only `127.0.0.1` | HTTP 200, model `allowlist-canary` | 1 | 1 |
| Disable exceptions again | HTTP 500 | 0 | 0 |

The connector's request counter advanced once per probe. The fixture received
one `GET /v1/models` in total. Removing the exception took effect on the next
request without restarting the grain or reconnecting the consumer. The test
connector was disconnected and the listener stopped afterward.
