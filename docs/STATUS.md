# HCG VPN status — 0.1.0-dev

| Area | Implemented | Verified how | Not yet verified / open |
| --- | --- | --- | --- |
| Linux gateway (`hcg-vpnd`) | Per-workspace WireGuard, nftables isolation, private DNS, reconciler, health, restart recovery | Acceptance suite (86/86), unit tests | Kernel WireGuard backend not exercised (no module in the build container); not run on a real VM or internet |
| Management API | Invitations, enrollment, signed profiles, revoke, member removal, health, audit, rate limit | Unit tests + acceptance | Load/abuse testing |
| Linux client + helper | Enroll, connect/disconnect, status file, diagnostics, export/import, HCG Server check, mail view | Acceptance suite | systemd-resolved split DNS path not exercised (container has no resolved) |
| macOS client CLI/helper | Same binary; utun, `ifconfig`/`route`, `/etc/resolver` split DNS | Cross-compiles for darwin arm64/amd64 | **Never run on a Mac** |
| macOS app (SwiftUI) | Connection, Profiles (invite → Keychain key → pinned enrollment → verified profile), Diagnostics, Administration, About; build script and packaging contract | `HCGVPNKit` builds and its 76 tests pass on Linux (Swift 6.1.3, swift-crypto), including Go-signed fixtures and a live helper | **App target not compiled** (no Xcode here); Keychain and pinned URLSession need Apple frameworks; helper install, signing, notarization not done |
| Organization isolation | Config rules + firewall + DNS + per-workspace interfaces | Acceptance (incl. tampered client), unit tests | — |
| HCG Connect | Resource-server verification against one pinned issuer per environment, discovery and key-set validation (`hcg.migration.contract@1.0.4` §3), ERP checks, fail closed | Unit tests against a fake issuer and ERP | No registration exists; the production issuer is pending (contract 1.1.0); `check-issuer` never run against a real issuer; app PKCE sign-in not implemented |
| HCG UEM | Adapter boundary, `requireDeviceTrust`, TEST allowlist | Unit tests (config) | HCG UEM has no API yet |
| HCG Server | Private route, pinned identity + Device Link probe, gateway health | Acceptance with the real agent | Hosting the gateway on HCG Server is not possible without changing HCG Server (see HCG-SERVER.md) |
| HCG Mail | Status file, mail route view, C# snippet | Acceptance (TLS with validation through mail route) | HCG Mail itself unchanged |
| Windows, iOS/iPadOS | — | — | Phases 2 and 3 |

## Deliberately not done (needs the owner)

- No production gateway deployed; no real collaborator enrolled; no real keys or credentials created outside the
  disposable TEST network.
- Nothing published to HCG Store or TestFlight; no signing or notarization.
- No HCG Connect product, feature keys, organisations or client IDs requested on your behalf
  ([HCG-CONNECT-VPN-REGISTRATION.md](HCG-CONNECT-VPN-REGISTRATION.md) lists them).
- The GitHub repository `F1r3srp3nt/HCG-VPN` is **public**; the brief asked for a private repository. Visibility
  was not changed automatically.

## Known limitations

- No signing-key rotation; rebuilding a gateway without its key backup requires re-enrollment.
- IPv4 only inside the tunnel. Full-tunnel mode is intentionally not offered.
- One gateway per workspace (no HA pair yet).
- In this container's kernel (no IPv6), wireguard-go reports its listen port as 0; health therefore checks the
  kernel socket table instead.
