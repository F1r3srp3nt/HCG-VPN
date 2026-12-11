# HCG VPN threat model (0.1.0-dev)

## Scope and assets

| Asset | Why it matters |
| --- | --- |
| HCG internal services and administrative systems (incl. HCG Server) | Must be reachable only by authorized HCG staff devices |
| Each organization's workspace (e.g. Unimatch) | Must not reach, or be reached by, other organizations |
| Device private keys | Possession = network access as that device |
| Gateway keys (per-workspace WireGuard keys, Ed25519 profile-signing key, management TLS key, TEST admin token) | Compromise = impersonating the gateway or issuing profiles |
| Invitation codes | Single-use enrollment credential |
| Metadata (who connected when, from where) | Privacy of staff and collaborators |

## Adversaries

1. **Network attacker** on the path between device and gateway (café Wi-Fi, ISP).
2. **Unauthorized device** that knows the gateway's address and public key.
3. **Authorized collaborator** (or compromised collaborator device) trying to reach beyond its grants.
4. **Former collaborator / lost device** after removal or revocation.
5. **Host on the gateway's own networks** trying to use it as a router.
6. **Someone who obtains an exported profile, an invitation string, or a log file.**
7. **Malicious local process** on a device.
8. **Compromised gateway host** (out of scope to prevent; in scope to limit).

## Threats and mitigations

| # | Threat | Mitigation | Verified by |
| --- | --- | --- | --- |
| T1 | Eavesdropping/tampering on the wire | WireGuard (authenticated encryption); no private addresses or payloads appear on the underlay | acceptance §1 (packet capture) |
| T2 | Unknown device connects | Gateway knows only enrolled public keys; WireGuard never answers an unknown key's handshake | acceptance §4 |
| T3 | Source-address spoofing inside the tunnel | AllowedIPs = device `/32`; firewall requires source ∈ active device set | acceptance §3/§4 |
| T4 | Collaborator reaches internal/admin services or other workspaces | Config refuses such grants; per-workspace interface + firewall chain ending in drop; tampered client still blocked | acceptance §3, unit tests |
| T5 | Lateral movement between devices | Peer-to-peer denied unless the workspace enables it | acceptance §3 |
| T6 | Using the gateway as a router from non-VPN networks | `allowOtherForwarding: false` drops all non-HCG-VPN forwarding on a dedicated host | acceptance §6 |
| T7 | Revoked/removed user keeps access | Peer removed and address dropped immediately; persisted; re-enrollment with a revoked key refused; pending invitations voided | acceptance §9, §11, §12; unit tests |
| T8 | Invitation theft or guessing | 80-bit codes, single use, 15 min default (≤ 24 h), stored hashed, rate-limited (10 failures / 10 min per address), bound to a subject; with HCG Connect the signed-in account must match | unit tests |
| T9 | MITM during enrollment | TLS 1.3 pinned to the SPKI fingerprint carried in the invitation | unit tests (wrong pin refused) |
| T10 | Forged or altered profile (e.g. extra routes) | Ed25519 signature over exact payload bytes, key pinned at enrollment; helper re-verifies; full tunnel refused | unit tests (Go + Swift) |
| T11 | Stolen exported profile | Profiles contain no private key; helper refuses a key that does not match the profile | acceptance §4 |
| T12 | Private key disclosure | Keys generated on device; Keychain (macOS) or 0600 file in 0700 dir (Linux); never in JSON/logs (type refuses implicit serialization, redacted `String`); private key passed to helper only in memory over a root-owned socket | unit tests, acceptance (logs/state scanned) |
| T13 | DNS leaks / DNS as a side channel | Split DNS only for the workspace domain; resolvers refuse other domains and never recurse; other workspaces' resolvers unreachable | acceptance §5 |
| T14 | Accidental full-tunnel or overbroad routing | Profiles may not contain `/0`; resources must be private, ≥ /8 and port-scoped | unit tests, acceptance §6 |
| T15 | Admin API abuse | Bearer token (TEST) or HCG Connect + ERP per workspace (production); constant-time compare; rate limit; audit log | unit tests |
| T16 | Running production without oversight | `environment: production` refused without recorded owner approval, HCG Connect authority and nftables | unit tests |
| T17 | Secret in configuration | `gateway.json` with secret-looking keys is refused | unit tests |
| T18 | Gateway restart drops isolation | Firewall table persists across process restarts and is re-applied before peers on start; self-heals within 30 s if removed | acceptance §8, §11 |
| T19 | Local process drives the helper | Socket mode 0660, group `admin`/`hcg-vpn`; helper verifies every profile; cannot widen routes beyond the signed profile | design |
| T20 | Mail interception via VPN | HCG VPN never proxies or terminates TLS; certificate validation unchanged | acceptance §7 |
| T21 | Token issuer substitution (a forged or wrong issuer, moved endpoints, injected or private keys, the pre-migration issuer after cutover) | One issuer pinned per environment, no defaults; discovery validated against it (exact issuer and endpoint paths, S256, asymmetric public keys only, no redirects, no dynamic registration in production); pre-migration issuer always refused; any failure refuses all HCG Connect tokens while tunnels keep running (`hcg.migration.contract@1.0.4` §3) | unit tests |

## Privacy

Logged: administrative events (who invited/enrolled/revoked whom, device public keys and tunnel addresses), gateway
start/reconcile events. **Not logged:** traffic contents, destinations of individual connections, DNS queries,
invitation codes, private keys, tokens. WireGuard handshake times and byte counters are visible to administrators
(transparency of connection state). Firewall drop counters are aggregate.

## Residual risks and open items

- **Compromised gateway host** can read gateway keys and all forwarded (decrypted) traffic. Mitigate operationally:
  dedicated host, minimal access, disk encryption, prompt patching. Keys are files, not in an HSM.
- **Compromised device** with an active key has that device's grants until revoked. Device posture (HCG UEM) is not
  available yet.
- **TEST administrator token** is a single shared secret on the gateway; production must use HCG Connect.
- **No signing-key rotation** in 0.1.0; a rebuilt gateway requires re-enrollment.
- **IPv6** inside the tunnel is not offered; devices' own IPv6 traffic is untouched (split tunnel by design).
- **Endpoint metadata**: the gateway necessarily sees devices' public IP addresses.
- **macOS helper** runs as root; it has not yet been reviewed on a real Mac. Network Extension (sandboxed) is the
  long-term path (Phase 3).
- **Denial of service** on UDP ports or the management API is only mitigated by WireGuard's cookie mechanism and
  the API rate limit; upstream filtering is an operator concern.
