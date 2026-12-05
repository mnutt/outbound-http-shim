# 0.1.0-dev.1

- Add the app icon, connection-management screenshot, and package listing metadata.
- Store credentials independently for every grant; require fresh credential entry
  for each approval and forget credentials when their grants are revoked.
- Revoke legacy shared-credential grants on upgrade. Existing consumers must
  reconnect and enter their credentials again; network access is retained.
- Display aggregate request counts, last-request times, and HTTP body usage.
- Support local disconnect when older Sandstorm supervisors reject token cleanup.
- Provide Rust-managed TLS with SNI and certificate verification over IpNetwork.
