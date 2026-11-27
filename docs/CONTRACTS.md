# HCG VPN wire contracts (`hcg.vpn/1`)

This page is the single source of truth for every format that crosses a process or machine boundary. The Go
implementation lives in `internal/contracts` (Go) and the macOS implementation in
`macos/HCGVPNApp/Sources/HCGVPNKit` (Swift). Both must follow this page; tests on both sides use the fixtures in
`testdata/contracts/`.

Product ID: `hcg.vpn`. Version: `0.1.0-dev`. Protocol label: `hcg.vpn/1`.

## Encodings

| Value | Encoding |
| --- | --- |
| WireGuard private / public key | Standard base64 **with** padding of the 32 raw bytes (44 characters), exactly as `wg genkey` / `wg pubkey` print them |
| Ed25519 profile signing public key | Standard base64 with padding of the 32 raw bytes |
| `keyId` | Lowercase hex SHA-256 of the 32 raw Ed25519 public key bytes (64 characters) |
| TLS fingerprint (`fp`, `tlsFingerprint`) | Lowercase hex SHA-256 of the DER `SubjectPublicKeyInfo` of the management API's TLS certificate. Same scheme as HCG Server device fingerprints |
| Signed payloads, invitations | base64url **without** padding (RFC 4648 §5) |
| Times | RFC 3339 in UTC, e.g. `2026-11-27T12:00:00Z` |

Private keys never appear in any format on this page except the local helper `connect` request (in memory, over a
root-owned local socket, never written to disk by the helper).

## Error body

Every HTTP error from the management API:

```json
{"error": "human readable message", "code": "stable_code", "protocol": "hcg.vpn/1"}
```

Stable codes used by clients: `invalid_request`, `unauthorized`, `forbidden`, `not_found`, `invitation_invalid`,
`invitation_expired`, `invitation_used`, `device_untrusted`, `subject_mismatch`, `workspace_full`, `device_revoked`,
`rate_limited`, `hcg_connect_not_configured`, `permission_not_configured`, `permission_denied`, `hcg_unavailable`,
`internal`.

## Invitation (`hcgvpn1:`)

An administrator creates an invitation for one person in one workspace. It is shown once, expires (15 minutes by
default, at most 24 hours) and works once.

```
hcgvpn1:<base64url(JSON)>
```

```json
{
  "v": 1,
  "api": "https://192.0.2.1:7443",
  "code": "Q7RM-4KXP-9TDA-H2WC",
  "fp": "<64 hex: SHA-256 SPKI of the management TLS certificate>",
  "ws": "unimatch",
  "wsName": "Unimatch Collaborators",
  "exp": "2026-11-27T12:15:00Z"
}
```

Clients must:

1. refuse anything but `v == 1`, an `https` `api`, a 64-hex `fp`, and an `exp` in the future;
2. connect to `api` with TLS **pinned to `fp`** (the certificate is self-signed; chain validation is replaced by the
   pin, never disabled without one);
3. never log `code`.

## Enrollment

`POST {api}/v1/enroll` (pinned TLS, no bearer token in local-administration mode; an HCG Connect access token in
`Authorization: Bearer …` once HCG Connect is configured).

Request:

```json
{
  "code": "Q7RM-4KXP-9TDA-H2WC",
  "publicKey": "<WireGuard public key generated on this device>",
  "deviceName": "Example MacBook Pro",
  "platform": "macos",
  "clientVersion": "0.1.0-dev",
  "uem": {"deviceId": "", "attestation": ""}
}
```

`platform` is one of `macos`, `linux`, `windows`, `ios`, `ipados`. `uem` is optional; it is required only when the
workspace sets `requireDeviceTrust` and an HCG UEM adapter is configured.

Response `201`:

```json
{
  "device": { "...": "Device, below" },
  "signingKey": "<base64 Ed25519 public key>",
  "profile": { "...": "SignedProfile, below" }
}
```

The client pins `signingKey` (by `keyId`) for this workspace. Later profile imports for the workspace must verify
against a pinned key.

## Device

```json
{
  "id": "dev_5b0c2f9e1a7d4c33",
  "workspace": "unimatch",
  "subject": "collaborator@example.com",
  "name": "Example MacBook Pro",
  "platform": "macos",
  "publicKey": "<WireGuard public key>",
  "address": "10.62.0.2",
  "status": "active",
  "createdAt": "2026-11-27T12:01:00Z",
  "revokedAt": null,
  "revokedReason": "",
  "lastHandshakeAt": null
}
```

`status` is `active` or `revoked`. A revoked device is never re-activated; the person enrolls a new key.

## Profile (`hcg.vpn.profile/1`) and signed profile (`hcg.vpn.signed-profile/1`)

A profile is everything a client needs to connect **except** its private key. It is safe to export and back up.

```json
{
  "format": "hcg.vpn.profile/1",
  "product": "hcg.vpn",
  "profileId": "prf_0d1e…",
  "issuedAt": "2026-11-27T12:01:00Z",
  "workspace": {"id": "unimatch", "name": "Unimatch Collaborators"},
  "device": {"id": "dev_5b0c…", "name": "Example MacBook Pro", "publicKey": "<device WG public key>"},
  "interface": {"addresses": ["10.62.0.2/32"], "mtu": 1420},
  "dns": {"servers": ["10.62.0.1"], "matchDomains": ["unimatch.hcg-vpn.internal"]},
  "gateway": {
    "id": "gw-test-1",
    "publicKey": "<gateway WG public key for this workspace>",
    "endpoint": "192.0.2.1:51822",
    "persistentKeepalive": 25
  },
  "routes": {"mode": "split", "allowedIPs": ["10.62.0.1/32", "10.30.0.0/24"]},
  "mailRoute": {"allowedIPs": []},
  "management": {"api": "https://192.0.2.1:7443", "tlsFingerprint": "<64 hex>"}
}
```

Rules:

- `routes.mode` is always `split` in 0.1.0. Clients must refuse `0.0.0.0/0` and `::/0` in `allowedIPs` (full
  tunnel is not offered).
- `mailRoute.allowedIPs` is a subset of `routes.allowedIPs`: destinations an administrator approved for HCG Mail.
- `dns.matchDomains` are the only names a client sends to `dns.servers` (split DNS). All other lookups use the
  system resolver.

Signed profile:

```json
{
  "format": "hcg.vpn.signed-profile/1",
  "keyId": "<64 hex>",
  "payload": "<base64url(profile JSON bytes)>",
  "signature": "<base64url(Ed25519 signature over the exact payload bytes after base64url decoding)>"
}
```

Verification: decode `payload` to bytes `P`; require `sha256(signingKey) == keyId` for a pinned key; verify the
Ed25519 signature over `P`; then parse `P` as a profile and require `format == "hcg.vpn.profile/1"`. The
signature covers the bytes, so clients never re-serialize before verifying.

An exported profile file (`.hcgvpn`) is the signed profile JSON.

## Status (`hcg.vpn.status/1`)

Written by the client to the status file and returned by the helper. It never contains traffic contents, DNS
queries, private keys or invitation codes.

```json
{
  "format": "hcg.vpn.status/1",
  "product": "hcg.vpn",
  "version": "0.1.0-dev",
  "state": "connected",
  "detail": "",
  "workspace": {"id": "unimatch", "name": "Unimatch Collaborators"},
  "deviceId": "dev_5b0c…",
  "interface": "utun7",
  "addresses": ["10.62.0.2/32"],
  "gateway": {"endpoint": "192.0.2.1:51822", "publicKey": "…"},
  "lastHandshakeAt": "2026-11-27T12:02:10Z",
  "rxBytes": 1234,
  "txBytes": 5678,
  "routes": ["10.62.0.1/32", "10.30.0.0/24"],
  "dns": {"servers": ["10.62.0.1"], "matchDomains": ["unimatch.hcg-vpn.internal"]},
  "mailRoute": {"active": false, "allowedIPs": []},
  "updatedAt": "2026-11-27T12:02:11Z"
}
```

`state`: `disconnected`, `connecting` (interface up, no handshake yet), `connected` (handshake within 180 s),
`degraded` (interface up, last handshake older than 180 s), `error`.

Status file locations (read-only for other apps such as HCG Mail):

| Platform | Path |
| --- | --- |
| macOS | `/Library/Application Support/HCG VPN/status.json` |
| Linux | `/run/hcg-vpn/status.json` |

## Diagnostics report (`hcg.vpn.diagnostics/1`)

```json
{
  "format": "hcg.vpn.diagnostics/1",
  "generatedAt": "2026-11-27T12:03:00Z",
  "checks": [
    {"id": "tunnel.handshake", "title": "Gateway handshake", "result": "pass", "detail": "last handshake 12 s ago"}
  ]
}
```

`result`: `pass`, `warn`, `fail`, `skip`. Check IDs in 0.1.0: `profile.signature`, `tunnel.interface`,
`tunnel.handshake`, `gateway.endpoint`, `routes.split`, `dns.match`, `management.tls`, `hcg-server.identity`.

## Local helper control socket

The connection itself needs root (creating a `utun`/TUN device and routes). The macOS app and the CLI talk to the
`hcg-vpn helper` daemon over a Unix socket:

| Platform | Socket |
| --- | --- |
| macOS | `/var/run/hcg-vpn/helper.sock` |
| Linux | `/run/hcg-vpn/helper.sock` |

The socket is owned by root, mode `0660`, group `admin` (macOS) / `hcg-vpn` (Linux). Newline-delimited JSON, one
request and one response per line.

| Request | Response |
| --- | --- |
| `{"op":"status"}` | `{"ok":true,"status":Status}` |
| `{"op":"connect","signedProfile":SignedProfile,"signingKey":"<base64 Ed25519>","privateKey":"<base64 WG private key>"}` | `{"ok":true,"status":Status}` |
| `{"op":"disconnect"}` | `{"ok":true,"status":Status}` |
| `{"op":"diagnose"}` | `{"ok":true,"report":DiagnosticsReport}` |
| anything invalid | `{"ok":false,"error":"…","code":"…"}` |

The helper verifies the signed profile against `signingKey` before using it, keeps the private key only in memory
for the lifetime of the tunnel and never logs it.

## Management administration API

All under the management API base URL, pinned TLS, `Authorization: Bearer <token>` where the token is either the
local administrator token (TEST environment, `local-administration` authority) or an HCG Connect access token.

| Method and path | Permission | Body / result |
| --- | --- | --- |
| `GET /v1/health` | none | `{"status":"ok","product":"hcg.vpn","version":"0.1.0-dev","protocol":"hcg.vpn/1"}` |
| `GET /v1/admin/whoami` | any | `{"subject","authority","permissions":{"<ws>":["vpn.connect",…]}}` |
| `GET /v1/admin/workspaces` | `vpn.devices.manage` (filtered per workspace) | `{"workspaces":[Workspace]}` |
| `GET /v1/admin/workspaces/{ws}/devices` | `vpn.devices.manage` | `{"devices":[Device]}` |
| `POST /v1/admin/workspaces/{ws}/invitations` | `vpn.collaborators.invite` | `{"subject","ttlMinutes"}` → `{"id","invitation","expiresAt"}` |
| `POST /v1/admin/devices/{id}/revoke` | `vpn.devices.manage` | `{"reason"}` → `{"device":Device}` |
| `POST /v1/admin/workspaces/{ws}/members/{subject}/remove` | `vpn.collaborators.invite` | → `{"revokedDevices":[id…]}` |
| `GET /v1/admin/gateway/health` | `vpn.gateways.admin` | GatewayHealth |
| `GET /v1/admin/audit?limit=N` | `vpn.gateways.admin` | `{"events":[AuditEvent]}` |

Workspace (public view):

```json
{"id":"unimatch","name":"Unimatch Collaborators","subnet":"10.62.0.0/24","gatewayAddress":"10.62.0.1",
 "listenPort":51822,"dnsDomain":"unimatch.hcg-vpn.internal","allowPeerToPeer":false,"requireDeviceTrust":false,
 "resources":[{"name":"unimatch-dev","cidr":"10.30.0.0/24","protocol":"tcp","ports":[80,443],"purpose":"service"}],
 "activeDevices":1,"revokedDevices":0}
```

GatewayHealth:

```json
{"format":"hcg.vpn.gateway-health/1","gatewayId":"gw-test-1","status":"ok","checkedAt":"…",
 "ipForwarding":true,"firewall":{"backend":"nftables","loaded":true,"rulesetSha256":"…"},
 "interfaces":[{"workspace":"unimatch","name":"hcgv-unimatch","up":true,"listenPort":51822,"peers":1,
   "peersWithRecentHandshake":1,"dnsListening":true}],
 "problems":[]}
```

AuditEvent: `{"at","actor","action","workspace","target","detail"}`. Actions: `invitation.created`,
`device.enrolled`, `device.enroll_refused`, `device.revoked`, `member.removed`, `gateway.reconciled`,
`gateway.started`. Never contains invitation codes, keys other than public keys, or traffic.

## Clarifications (normative)

These rules were settled while implementing both sides; Go (`internal/profile`, `internal/mgmt`) and Swift
(`HCGVPNKit`) both follow them.

1. **Arrays may be `null`.** Go encodes empty lists as `null` in some places and omits `omitempty` fields. Readers
   treat `null` and a missing list as empty. Writers of profiles always emit `[]` for `mailRoute.allowedIPs`.
2. **Times may carry fractional seconds** (RFC 3339 with nanoseconds). A disconnected status may carry the zero time
   `0001-01-01T00:00:00Z` in fields that are not meaningful.
3. **Profile validation** (both sides refuse a profile that breaks any rule): `format` and `product`
   (`hcg.vpn`) match; workspace and device IDs present; device and gateway keys are valid WireGuard public keys;
   `gateway.endpoint` is `host:port`; at least one interface address and one route, all valid prefixes; no route is
   a `/0` (any family); `routes.mode == "split"`; every `mailRoute.allowedIPs` entry is **covered by** a route (not
   necessarily listed verbatim); MTU is 0 (default 1420) or 1280–1500; keepalive 0–600; DNS servers are IP
   addresses; match domains are valid DNS names.
4. **Importing a profile for a workspace that is not pinned.** The `.hcgvpn` file carries only the `keyId`. The
   importer must be given the base64 signing key (CLI: `hcg-vpn import FILE --signing-key B64`; macOS app: paste
   field), check that `sha256(key) == keyId`, verify the signature, show the `keyId` for out-of-band confirmation
   with an administrator, and only then pin it. A different existing pin is never replaced silently.
5. **Signing-key rotation** is not offered in 0.1.0. A rebuilt gateway has a new signing key; devices forget the
   workspace and enroll again.
6. **Success codes:** `POST …/invitations` → `201`; `POST /v1/enroll` → `201`; revoke and member removal → `200`.
   Member removal takes no body. Clients accept any `2xx`.
7. **`whoami` permissions** are listed per workspace; there is no wildcard permission.
8. **Gateway health:** `problems` is a list of human-readable strings. `environment` (`test`/`production`) and the
   optional `hcgServer` object (`configured`, `reachable`, `identityVerified`, `deviceLink`, `detail`) are part of
   the contract. `interfaces[].up` means the UDP listen port is bound in the kernel's socket table.
9. **Mail view** (`hcg-vpn mail-status`, format `hcg.vpn.mail-view/1`) is derived from the status file; it is a
   convenience for HCG Mail and not a separate API.
