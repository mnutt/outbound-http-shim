# v310 compatibility gate

Live investigation results are recorded in [v310-results.md](v310-results.md).
The basic Powerbox/RPC/persistence path passed. The confirmed v310 TLS-network
SNI problem is now handled by Rust-managed TLS over plain IpNetwork. The checklist below remains the full release gate.

Target selected by the user: **v310**, with the native outbound HTTP provider
absent. No older-version support claim is made. A broader claim about servers
without the native interface requires testing their Powerbox, persistence, and
network drivers individually.

Source contract: `/tmp/sandstorm-api-session-powerbox-auth/docs/developing/shim-plan.md`.
Outbound and IP schemas copied from that tree at commit
`786b553b9aa96c654c58f870021e141a2d56c523` (the outbound schema is unmodified).
Other Rust bindings originate from the local OpenAI Gateway's vendored Sandstorm
crate. The standard persistent annotation has been renamed with its original
explicit ID to avoid a Rust module-name collision; its wire ID is unchanged.

## Observed locally

The Rust application compiles against capnp/capnp-rpc 0.25. Controlled capability
tests exercise inherited ByteStream dispatch, pipelined host/port lookup,
HTTP parsing, error responses, repeated headers, authentication injection,
restricted paths/headers/methods, early upload responses, size mismatch,
truncation without successful completion, local revocation, and disk grant
restoration. Those unit tests are local Rust-to-Rust evidence. Separate live supervisor evidence is recorded in v310-results.md.

The shim now requests plain TCP and verifies TLS itself. The current transport validates DNS answers and pins numeric destinations.
The full installed-grain run and old driver buffering/revocation checks remain open. Live v310 tests have now run; see the results above. No paid-provider credentials were used.

## Required isolated installation run

1. Record the exact v310 build and verify that Powerbox has no native outbound
   provider. Build the shim as a raw RPC app, plus a consumer using the exact
   vendored outbound schema. Enable the development opt-in only here.
2. Open the shim grain directly as a connector manager. Request a plain IpNetwork
   as an administrator, save it, restart the grain, and exercise its restored
   network. A read-only share must not claim or replace it.
3. From the consumer request HTTPS endpoint `/v1`, POST, bearer auth. Verify
   unknown-interface discovery and receipt of the exact tag/auth payload. Reject
   omitted auth, unsupported auth, compound descriptors, and read-only users.
4. Approve with a controlled test secret. Call `request()` and
   `requestStreaming()`, save the capability through SandstormApi, restart both
   grains, and restore it. Confirm `AppPersistent.save` and `MainView.restore`
   execute, and that no secret is in object IDs or consumer-visible metadata.
5. Run an HTTPS fixture with valid/invalid hostname, expired/untrusted certificate,
   redirects, 401/429 bodies, repeated headers, gzip bytes, SSE, chunked and fixed
   uploads, early rejection, truncated bodies, and stalled upload/response sinks.
   Record SNI, trust roots, and hostname validation. Never accept plaintext fallback.
6. Check private IPv4/IPv6, loopback, link-local, mixed public/private DNS answers,
   and rebinding. The transport must enforce destination policy at connection
   time; a separate DNS pre-check is insufficient. Resolve this before release.
7. Save two independent grants. Revoke one during an active response; new calls
   through both existing and restored sessions must fail while the other grant works. Revoke manager permission
   and upstream network authority, including already-derived TCP capabilities,
   and record exactly which active operations stop.
8. Test cancellation by releasing the request stream, dropping getResponse calls,
   failing the response receiver, and disconnecting the consumer. Verify memory,
   outstanding RPCs, and slots are reclaimed, including post-header failures.
9. Run OpenAI Gateway unchanged with a deliberately invalid test key and verify
   the expected 401. Do not use a paid provider credential without explicit
   authorization and a usage bound.

## Blocking release work

Record test evidence above; verify public-address enforcement and TLS in the installed grain;
finish upload flush and post-header failure propagation semantics; extract and
run native conformance fixtures; add robust old-server end-to-end harnesses;
verify package file inclusion, restart persistence, and permission revocation.
Remove the development gate only after these requirements pass. Switching to a
native provider requires a fresh Powerbox connection, not credential migration.
