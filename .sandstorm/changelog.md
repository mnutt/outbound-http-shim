# 0.1.0-rc.1

- Validate public destination addresses before opening HTTPS connections.
- Accept administrator-approved TCP network access through Powerbox.
- Acknowledge completed uploads after flushing to the TCP capability.
- Report revoked saved connections to consumers with a reconnect instruction.

# 0.1.0-dev.1

- Add the app icon, connection-management screenshot, and package listing metadata.
- Store credentials independently for every grant; require fresh credential entry
  for each approval and forget credentials when their grants are revoked.
- Revoke legacy shared-credential grants on upgrade. Existing consumers must
  reconnect and enter their credentials again; network access is retained.
- Display aggregate request counts, last-request times, and HTTP body usage.
- Support local disconnect when older Sandstorm supervisors reject token cleanup.
- Provide Rust-managed TLS with SNI and certificate verification over IpNetwork.
