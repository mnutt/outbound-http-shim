Connect Sandstorm apps to HTTPS APIs through a dedicated connector grain.
Outbound HTTP shim provides the OutboundHttpSession capability on installations
without a native outbound HTTP provider, with compatibility tested on Sandstorm v310.

- Approve the destination and HTTP methods requested by each app through Powerbox.
- Enter a separate bearer token or API key for each connection, or approve an API
  that needs no authentication.
- View connection status, request counts, recent activity, and uploaded/downloaded
  HTTP body totals.
- Revoke individual connections and forget their stored credentials, or disconnect
  network access and revoke all connections.
- Stream requests and responses over HTTPS with certificate verification handled
  inside the grain.

An administrator must first grant TCP network access to the connector. The connector
uses Cloudflare DNS over HTTPS to resolve API hostnames and accepts public IP addresses only. Consumers
must support OutboundHttpSession; this app is not a general browser or HTTP proxy.

This is a development compatibility build. Use an isolated installation and test
credentials while destination-address policy and older-server lifecycle behavior
are being verified. Local revocation does not invalidate an API key at its provider.
