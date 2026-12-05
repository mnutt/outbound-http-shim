# OpenAI Gateway should recover from a revoked Sandstorm connection

When a provider grant becomes unusable, show **Reconnect provider** and let the user authorize a replacement through Powerbox. Model refresh and chat should return an actionable error. A user should be able to recover without first disconnecting or recreating the gateway grain.

## Observed on Sandstorm v310

With the original shim, using a revoked grant produced HTTP 500 with a gateway task panic containing `MessageContainsInvalidCapabilityPointer`. The shim recorded no additional request. After a gateway restart its UI still said **Connected**. The panic site has not been established.

The updated shim can restore a known revoked ID as a session with no network authority. After a cold restart, the unchanged gateway received an RPC error on use: “Grant revoked. Reconnect the provider.” The gateway surfaced it as HTTP 500 with RPC prefixes. A second grant still completed a request. Both behaviors matter because a provider or supervisor can also reject restoration directly. [Live observations](v310-results.md#self-hosted-https-fixture-and-gateway-grains--2026-12-05)

## Gateway changes

1. **Handle denial at restore and at first use.** In the gateway checkout, trace `restore_saved_outbound_session` and the first outbound RPC used by `list_models` and chat in `src/conversation/mod.rs`. The current restore helper in `src/main.rs` already propagates decode errors. Identify the failing boundary in the gateway version that exhibited the panic before changing it. Return a handled application error such as `provider_reconnect_required` with the message “Provider authorization is no longer usable. Reconnect the provider.” Keep a generic task failure distinct from confirmed loss of authorization.
2. **Expose connection status independently of token presence.** The bootstrap response currently derives `network.savedToken` from whether a token is stored. In `public/app.js` this both displays **Connected** and hides the connect action. Show **Authorization saved** for an unverified saved connection. On a definitive denial, expose **Reconnect required** and the Powerbox action; preserve this state across reloads. If the RPC error is ambiguous, offer retry and optional reconnect. A timeout, provider HTTP error, or incomplete response can occur on a valid grant and should leave it available.
3. **Replace the grant through the existing claim flow.** Reuse `api_network_claim`, which saves the new grant before retiring the old one. Canceling Powerbox should leave the prior state intact. Apply failure or success updates only if the operation used the currently saved grant; a late result from an older request must never invalidate its replacement. Keep tokens out of client-visible status and errors.

## Acceptance checks

- Cover a rejected restore and a successful restore followed by an explicit revoked-session error. Exercise model refresh and chat. Both paths should report a handled error without a runtime task panic.
- In the v310 fixture, authorize two grants, revoke one, then restart the affected gateway. Its first request should offer reconnect, leave the revoked grant's request count unchanged, and allow the independent grant to complete.
- Reauthorize from the displayed reconnect action and repeat the failed operation successfully. Confirm that a late failure on the old grant leaves the replacement usable.
- Interrupt a response after headers or simulate a temporary supervisor outage. A later retry with the same valid grant should succeed without another Powerbox prompt.
