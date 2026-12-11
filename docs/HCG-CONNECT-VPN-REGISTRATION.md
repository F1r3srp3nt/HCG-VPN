# HCG VPN — central HCG registration requirements

**For the HCG owner. Nothing here is registered, issued or invented.** HCG VPN reuses central HCG Connect identity
and ERP App Access; it never establishes its own issuer, user store or client configuration. It follows the HCG
identity migration contract **`hcg.migration.contract@1.0.4`** (F1r3srp3nt/HCG-Migration, branch
`claude/hcg-lovable-migration-xxtd28`, `docs/migration/contract/v1/`, read at commit `adc1cbd`). Until the items
below exist, production gateways cannot start and the TEST environment uses a clearly labelled local administrator
token.

## Issuer: pinned per environment, no defaults

HCG's identity backend is being migrated and the token issuer changes at cutover. Therefore:

- **HCG VPN has no built-in issuer.** `authority.hcgConnect.issuer` must be set explicitly for each environment,
  copied from the migration contract. It is never taken from a token, a request or a discovery document.
- **The pre-migration issuer is refused in every environment** (contract §3.4: never for a new production
  configuration; after cutover, by nothing). HCG VPN's registration is made against the post-migration issuer only.
- **Production issuer: pending.** The contract publishes it in version **1.1.0** after qualification. Until then a
  production gateway cannot be configured (its `issuer` is empty and `check-config` refuses it).
- **TEST** may pin the contract's staging issuer (`https://pkpbtkucqecpuphcwouz.supabase.co/auth/v1`, synthetic data
  only) with **staging** clients; staging and production never share clients or tokens (contract §2, §4.2).
- **Discovery is validated against the pinned issuer before any token is accepted** (contract §3.2; a Go port of the
  website's `trusted-issuer.server.ts`):
  - `issuer` equals the pinned value exactly; `authorization_endpoint`, `token_endpoint` and `jwks_uri` are
    `<issuer>/oauth/authorize`, `<issuer>/oauth/token`, `<issuer>/.well-known/jwks.json` (and `userinfo_endpoint`,
    `registration_endpoint` at their paths when present);
  - PKCE `S256`, grants `authorization_code` and `refresh_token`, scope `openid`, asymmetric ID-token algorithms;
  - the key set holds only public EC P-256 / RSA (≥ 2048-bit) signing keys with unique `kid`, no private or
    symmetric material; at most 20 keys;
  - https only (loopback http only outside production); redirects are not followed;
  - **production:** dynamic client registration must be off (no `registration_endpoint`).

  Anything else fails closed: the gateway keeps its tunnels running, but refuses every HCG Connect sign-in and
  administration call until the issuer validates. Keys are re-validated with discovery every 10 minutes or on an
  unknown `kid`. Check it any time with `hcg-vpnd check-issuer`.
- **Access tokens** must carry `iss` = the pinned issuer, `aud` containing `authenticated`, an account-UUID `sub`,
  a trusted `client_id`, an unexpired `exp`, and — when present — `role` = `authenticated`; signatures ES256 or
  RS256 by `kid`. The user's token is forwarded unchanged to ERP App Access; HCG VPN never substitutes its own
  identity (contract §4.8).

## What HCG VPN is in HCG Connect's terms

- The **gateway is a resource server.** It verifies HCG Connect access tokens against the pinned issuer (above) and
  asks ERP App Access
  (`POST {apiBaseUrl}/api/public/ecosystem/v1/check` with the caller's own token, `org_id`, `product_id`,
  `feature_key`) for every permission. Anything other than an explicit `allowed: true` denies; outages deny and are
  never cached; allows are cached ≤ 60 s.
- The **HCG VPN apps are public PKCE clients** (macOS app now; Windows/iOS later): `token_endpoint_auth_method:
  none`, PKCE **S256 only**, scopes `openid profile email`, exact callbacks. Each client is registered **only by the
  Owner through HCG Connect (ERP › HCG Connect)** against the post-migration issuer — never by dynamic registration
  and never by HCG VPN itself. No client secret is ever embedded.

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
    "contractVersion": "hcg.vpn.connect/2",
    "issuer": "<the issuer hcg.migration.contract 1.1.0 publishes for production>",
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

There is no `jwksEndpoint` setting: signing keys come only from the pinned issuer's validated discovery. The ERP API
origin (`apiBaseUrl`) defaults to `https://beta.hakmicapitalgroup.com`, which the contract keeps unchanged across the
cutover; TEST against staging sets it to `https://migration.hakmicapitalgroup.com`. Then:

```bash
sudo hcg-vpnd check-config --config /etc/hcg-vpn/gateway.json
```

```bash
sudo hcg-vpnd check-issuer --config /etc/hcg-vpn/gateway.json
```

The macOS app's HCG Connect sign-in (system browser + PKCE) is **not implemented** until a client ID exists; when it
is, it pins the same one issuer per environment and validates discovery by the same rules.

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
