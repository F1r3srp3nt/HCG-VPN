# HCG VPN architecture

## Principles

1. **Established cryptography only.** WireGuard (Noise IK, Curve25519, ChaCha20-Poly1305) via its reference
   implementations; Ed25519, ECDSA P-256, TLS 1.3 and SHA-256 from the Go standard library / Apple CryptoKit. HCG VPN
   writes no cryptographic primitive or protocol.
2. **Isolation is enforced by the gateway, never trusted to clients.** A client's own configuration only decides
   what it *tries* to send; the gateway decides what is forwarded.
3. **Everything is interchangeable.** Every external dependency sits behind a small interface with more than one
   implementation (table below), so the WireGuard engine, firewall, identity authority, device-trust source, secret
   storage and integrations can be swapped without touching the rest.
4. **Fail closed.** Missing configuration, an unreachable HCG Connect, an unconfigured UEM, an unknown key — all deny.

## Modules

```
                         ┌───────────────────────── HCG VPN Gateway (Linux, hcg-vpnd) ─────────────────────────┐
 device                  │                                                                                     │
 ┌──────────────┐ UDP    │  workspace "hcg-int"  hcgv-hcg-int :51820  10.60.0.1/24  DNS int.hcg-vpn.internal  │   private networks
 │ HCG VPN      │ WG     │  workspace "hcg-dev"  hcgv-hcg-dev :51821  10.61.0.1/24  DNS dev.hcg-vpn.internal  │  ┌──────────────────┐
 │ Client       │══════▶ │  workspace "unimatch" hcgv-unimatch:51822 10.62.0.1/24  DNS unimatch.…           │─▶│ HCG Server :7610 │
 │ (CLI / macOS │        │        │ WireGuard backend (userspace | kernel)                                     │  │ admin console    │
 │  app + root  │ HTTPS  │        │ Firewall backend (nftables): per-workspace allow-lists, drop by default    │  │ Unimatch dev app │
 │  helper)     │──────▶ │  Management API :7443 (TLS 1.3, pinned) — enroll, revoke, health, audit            │  │ mail server      │
 └──────────────┘ pinned │        │ Authority: HCG Connect (prod) | local admin (TEST)                         │  └──────────────────┘
                         │        │ Device trust: HCG UEM (pending) | static (TEST) | not configured            │
                         │  Store: state.json (0600) · keys/ (0700): WG keys, Ed25519 signing key, TLS key     │
                         └─────────────────────────────────────────────────────────────────────────────────────┘
```

| Requested module | Implementation |
| --- | --- |
| **HCG VPN Core** | `internal/contracts`, `profile`, `wgkey`, `model`, `ipam`, `store`, `secretfile`, `version` |
| **HCG VPN Gateway** | `cmd/hcg-vpnd`, `internal/gateway` (reconciler), `firewall`, `dnsserver`, `wg`, `netcfg` |
| **HCG VPN Client** | `cmd/hcg-vpn`, `internal/client` (store, enrollment, helper), `macos/HCGVPNApp` |
| **HCG VPN Management** | `internal/mgmt` (API), `identity`, `uem`, `hcg-vpnd admin`, the app's Administration section |
| **HCG VPN Diagnostics** | client `diagnose` (helper), gateway health, audit log, `hcg-vpn server-check` |
| **Integration adapters** | `internal/hcgserver`, `internal/hcgmail`, `internal/identity` (HCG Connect), `internal/uem` (HCG UEM) |

## Interchangeable parts

| Interface | Implementations | Selected by |
| --- | --- | --- |
| `wg.Backend` | `Userspace` (embedded wireguard-go: Linux TUN, macOS utun), `Kernel` (Linux module + `wg`) | `wireguard.mode` |
| `firewall.Backend` | `NFT` (atomic nftables transaction), `None` (TEST only; refused in production) | `firewall.backend` |
| `identity.Authorizer` | `HCGConnect` (one pinned issuer per environment, validated discovery and keys, ES256/RS256, ERP App Access), `LocalAdmin` (TEST only) | `authority.mode` |
| `uem.DeviceTrust` | `NotConfigured`, `Static` (TEST), `Pending` (HCG UEM API slot) | `uem.mode` |
| `netcfg` | Linux (`ip`, `resolvectl`), macOS (`ifconfig`, `route`, `/etc/resolver`) | build target |
| Device key storage | protected files (Linux CLI), macOS Keychain (app) | platform |
| Profile transport | management API, `.hcgvpn` file export/import (signed, no private key) | user |

## Data flows

**Invitation and enrollment**

1. An administrator with `vpn.collaborators.invite` creates an invitation for one subject in one workspace. The
   gateway stores only `sha256(code)`; the `hcgvpn1:` string (API URL, code, TLS SPKI fingerprint, workspace,
   expiry) is shown once.
2. The device parses it, generates a WireGuard key locally, connects to the API **pinned to the fingerprint**, and
   sends only the public key (+ HCG Connect token in production, + UEM evidence where required).
3. The gateway checks the code (constant time, single use, unexpired, subject not removed since), identity and
   `vpn.connect` (production), device trust (if the workspace requires it), allocates an address, adds the peer,
   reconciles, and returns an **Ed25519-signed profile** and its signing key, which the device pins.

**Connection.** The client (CLI or app) hands the signed profile, pinned signing key and private key to the root
helper over a local socket. The helper re-verifies the signature, checks the key matches the profile, creates the
interface, installs only the profile's routes (split tunnel) and split-DNS for the workspace domain, and publishes
`status.json`.

**Reconciliation.** `gateway.Reconcile` derives WireGuard peers (active devices only, one `/32` each) and the
nftables ruleset (allow-sets of active device addresses, per-workspace grant chains) from `state.json`, applies the
firewall first, then converges peers incrementally (no `replace_peers`, so other sessions are untouched). It runs at
start, after each change, and every 30 s (self-healing a flushed firewall or removed peer).

**Revocation.** Mark revoked → persist → reconcile: the peer disappears from WireGuard (its packets are no longer
even decrypted) and its address leaves the firewall allow-set. Member removal does this for every device of the
subject and voids pending invitations.

## Isolation, in layers

| Layer | Mechanism |
| --- | --- |
| Configuration | Collaborator workspaces cannot reference `internal`/`administrative` resources; subnets cannot overlap; resources cannot overlap any device subnet; only private ranges; tcp/udp grants need explicit ports |
| WireGuard | Separate interface and key per workspace; each peer's AllowedIPs is its single `/32` (cryptokey routing drops spoofed sources) |
| Firewall (`inet hcg_vpn`) | Per workspace: source must be an active device of that workspace; destination must match a grant; replies only towards devices; no peer-to-peer unless the workspace allows it; gateway itself answers only DNS and ping; on a dedicated host nothing else is forwarded |
| DNS | One authoritative resolver per workspace on its own address; refuses other domains; no recursion |
| Client | Split routes and split DNS only; refuses full-tunnel profiles |

## State and secrets on the gateway

| Path | Content | Protection |
| --- | --- | --- |
| `/etc/hcg-vpn/gateway.json` | configuration; refused if it contains secret-looking keys | 0644 root |
| `/var/lib/hcg-vpn/state.json` | devices (public keys), invitation hashes, removals, audit | 0600 root |
| `/var/lib/hcg-vpn/keys/` | per-workspace WireGuard keys, Ed25519 profile-signing seed, management TLS key, TEST admin token | dir 0700, files 0600; looser permissions are refused |

## Platforms

| Component | Linux | macOS | Windows | iOS/iPadOS |
| --- | --- | --- | --- | --- |
| Gateway | ✅ (userspace tested; kernel mode implemented, untested here) | — | — | — |
| CLI + helper | ✅ tested | builds (cross-compiled); not run on a Mac yet | Phase 2 | — |
| Native app | — | SwiftUI app (library tested on Linux; app not yet compiled) | Phase 2 | Phase 3 (Network Extension) |
