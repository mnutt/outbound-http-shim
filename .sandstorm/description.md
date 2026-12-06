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

**A Sandstorm administrator must first grant TCP network access to the connector.**

The connector
resolves API hostnames using DNS over HTTPS (Cloudflare by default, configurable by the grain manager) and accepts only public IP addresses by default. Grain managers can explicitly allow listed non-public destinations, which can expose internal services. Consumers
must support OutboundHttpSession; this app is not a general browser or HTTP proxy.

This is a development compatibility build. Use an isolated installation and test
credentials while destination-address policy and older-server lifecycle behavior
are being verified. Local revocation does not invalidate an API key at its provider.
