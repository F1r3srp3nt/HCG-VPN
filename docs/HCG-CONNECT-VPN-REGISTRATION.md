# HCG VPN — central HCG registration requirements

**For the HCG owner. Nothing here is registered, issued or invented.** HCG VPN reuses central HCG Connect identity
and ERP App Access exactly like HCG Server does (`docs/HCG-CONNECT-SERVER-REGISTRATION.md` in HCG-Server). It never
establishes its own identity authority. Until the items below exist, production gateways cannot start and the TEST
environment uses a clearly labelled local administrator token.

## What HCG VPN is in HCG Connect's terms

- The **gateway is a resource server.** It verifies HCG Connect access tokens (ES256 via JWKS, issuer, audience
  `authenticated`, expiry, and `client_id` ∈ trusted clients) and asks ERP App Access
  (`POST {apiBaseUrl}/api/public/ecosystem/v1/check` with the caller's own token, `org_id`, `product_id`,
  `feature_key`) for every permission. Anything other than an explicit `allowed: true` denies; outages deny and are
  never cached; allows are cached ≤ 60 s.
- The **HCG VPN apps are public PKCE clients** (macOS app now; Windows/iOS later). Each needs its own client ID from
  the app registration template. No client secret is ever embedded.

## Requests

### 1. Product

```text
Proposal (not registered): Product ID hcg.vpn — "HCG VPN"
```

### 2. Feature keys (identifiers only)

| VPN permission | Allows | Proposed feature key |
| --- | --- | --- |
| `vpn.connect` | Enroll a device in a workspace and connect | `vpn.connect` |
| `vpn.devices.manage` | List and revoke devices in a workspace | `vpn.devices.manage` |
| `vpn.collaborators.invite` | Invite collaborators; remove a collaborator (revokes all their devices) | `vpn.collaborators.invite` |
| `vpn.gateways.admin` | Gateway health, audit log | `vpn.gateways.admin` |

Each is checked **per workspace**, against that workspace's HCG organisation (`orgId` in `gateway.json`). A person
with `vpn.connect` in the Unimatch organisation gains nothing in HCG Internal.

### 3. Organisations

One HCG Connect organisation ID per workspace: HCG Internal, HCG Development, Unimatch Collaborators, and each future
authorized organization. A workspace without `orgId` denies every permission.

### 4. Trusted app clients

| App | Needed |
| --- | --- |
| HCG VPN for macOS | `client_id` (UUID) → `{"clientId": "<issued>", "app": "hcg.vpn"}` |
| HCG administration tools that manage VPN workspaces (if any) | their `client_id` |

### 5. Confirmations

| # | Question |
| --- | --- |
| C1 | Is per-organisation authorization (`org_id` = workspace organisation) the intended boundary for collaborators? |
| C2 | Should the invitation `subject` be the HCG account UUID (`sub`) or the email? Both are accepted today; UUID is stronger |
| C3 | Can ERP notify (webhook) on permission revocation, so gateways revoke devices without waiting for the next check? |

## Configuration once issued

```json
"authority": {
  "mode": "hcg-connect",
  "hcgConnect": {
    "contractVersion": "hcg.vpn.connect/1",
    "trustedClients": [{"clientId": "<issued UUID>", "app": "hcg.vpn"}],
    "permissions": {
      "vpn.connect": {"productId": "hcg.vpn", "featureKey": "vpn.connect"},
      "vpn.devices.manage": {"productId": "hcg.vpn", "featureKey": "vpn.devices.manage"},
      "vpn.collaborators.invite": {"productId": "hcg.vpn", "featureKey": "vpn.collaborators.invite"},
      "vpn.gateways.admin": {"productId": "hcg.vpn", "featureKey": "vpn.gateways.admin"}
    }
  }
}
```

Issuer, JWKS and API base default to the same verified HCG endpoints HCG Server uses. The macOS app's HCG Connect
sign-in (system browser + PKCE) is **not implemented** until a client ID exists.

## HCG UEM (device trust)

HCG UEM currently has no API (its repository contains only a README). HCG VPN therefore:

- defines the adapter boundary `uem.DeviceTrust` and the enrollment field `uem: {deviceId, attestation}`;
- lets a workspace require device trust (`requireDeviceTrust: true`); with no UEM adapter, such a workspace refuses
  every enrollment (and the configuration is flagged);
- offers a TEST-only static allowlist;
- reserves `uem.mode: "hcg-uem"`, which refuses until HCG UEM publishes a verifiable attestation format (signed by a
  UEM key the gateway can pin) and a revocation signal.

Needed from HCG UEM: an attestation format and verification key, a device-status query or push (enrolled /
compliant / retired), and the identifier the device app can read locally.
