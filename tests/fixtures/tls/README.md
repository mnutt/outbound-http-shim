# Public TLS test fixtures

These are deliberately public test certificates and a test-only private key.
Never use them for a real service or add this CA to a production trust store.
`generate.sh` regenerates them using OpenSSL. They contain no production secrets.

The leaf is signed by the test root for the simulated API and resolver names `example.com` and `cloudflare-dns.com`. TLS tests use a
fixed verification time in 2030 (and 2200 for the expiration case), so certificate
expiry does not depend on the test runner's clock. Tests explicitly trust this
root; the application trusts only the bundled public Mozilla roots.
