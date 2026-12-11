# HCG VPN roadmap

| Phase | Scope | State |
| --- | --- | --- |
| **1** | Linux gateway; macOS management client; Linux CLI | Gateway + Linux client implemented and acceptance-tested; macOS app written, library tested, **app not yet built on a Mac** |
| **2** | Windows client | Not started |
| **3** | iOS and iPadOS (Apple Network Extension) | Not started; `HCGVPNKit` is UI-free so it can be reused |
| **4** | Further authorized devices and ecosystem integrations (HCG UEM trust, HCG Connect sign-in in apps, HCG Store distribution) | Adapter boundaries in place; waiting on central HCG |

## Next steps for Phase 1

1. Build and run the macOS app on a Mac (`scripts/build-macos-app.sh`); fix first-compile issues in the SwiftUI
   target; verify Keychain storage, TLS pinning, helper install, utun creation, routes and `/etc/resolver` split DNS
   against the TEST gateway.
2. Exercise the kernel WireGuard backend on a TEST VM.
3. After `hcg.migration.contract` 1.1.0 publishes the production issuer: HCG Connect registration by the Owner
   (product `hcg.vpn`, feature keys, organisations, macOS client ID); pin the issuer, run `hcg-vpnd check-issuer`;
   then PKCE sign-in in the app (same pinned-issuer rules) and enrollment with a token.
4. Owner approval before any production gateway.

## Platform entitlements and distribution (to verify with HCG's Apple Developer account)

These are the requirements as documented by the platform vendors; **none has been verified against HCG's
accounts yet**, and nothing will be uploaded to TestFlight or HCG Store automatically.

| Platform | Mechanism | Entitlement / requirement | Distribution notes |
| --- | --- | --- | --- |
| macOS (Phase 1, now) | Root helper (`hcg-vpn helper`, LaunchDaemon) + embedded wireguard-go on `utun` | None beyond code signing; installing a LaunchDaemon needs an administrator | Outside the Mac App Store: Developer ID signing + notarization. Not done |
| macOS (later) | Network Extension packet tunnel (system extension) | `com.apple.developer.networking.networkextension` = `packet-tunnel-provider-systemextension`, `com.apple.developer.system-extension.install` | Developer ID; user approves the system extension. Removes the root helper |
| macOS App Store (optional) | Network Extension app extension | `packet-tunnel-provider` | App Store review; sandbox |
| iOS / iPadOS (Phase 3) | Network Extension packet tunnel + WireGuardKit (wireguard-apple) | `com.apple.developer.networking.networkextension` = `packet-tunnel-provider`; App Group shared with the app | TestFlight / App Store or HCG's enterprise channel; each needs explicit owner action |
| Windows (Phase 2) | WireGuardNT or Wintun (signed by WireGuard LLC) via wireguard-go / embeddable DLL | Administrator rights for the driver/service | Authenticode signing of HCG binaries |
| Linux | Kernel module or wireguard-go + TUN | `CAP_NET_ADMIN` | Packages (deb/rpm) later |

Apple Developer Program membership (organization) is required for every signed Apple distribution path.
