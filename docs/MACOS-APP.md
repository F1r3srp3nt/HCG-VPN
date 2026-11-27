# HCG VPN for macOS

The macOS management client for HCG VPN (`hcg.vpn`, version `0.1.0-dev`). It joins workspaces with invitations,
keeps the device's WireGuard key in the Keychain, verifies signed profiles, connects and disconnects through the
`hcg-vpn helper` daemon, runs diagnostics, and gives gateway administrators the management API.

*PRIVATE NETWORKS. CONNECTED POSSIBILITIES.*

> **Status: development build.** The Swift app has **not** been built or run on a Mac yet. It was written in a
> Linux container without Xcode. The UI-free library `HCGVPNKit` was compiled and unit-tested on Linux with
> Swift 6.1.3; everything that needs Apple frameworks (SwiftUI app, Keychain, TLS pinning) was not compiled. See
> [What was and was not verified](#what-was-and-was-not-verified).

## Contents

- [Architecture](#architecture)
- [Build](#build)
- [Packaging contract](#packaging-contract)
- [Install the helper](#install-the-helper)
- [Use](#use)
- [Security design](#security-design)
- [Signing and notarization](#signing-and-notarization)
- [Entitlements](#entitlements)
- [Tests](#tests)
- [What was and was not verified](#what-was-and-was-not-verified)
- [Known limitations](#known-limitations)

## Architecture

```
HCG VPN.app (user, unprivileged)                         root
┌──────────────────────────────────────┐   Unix socket   ┌──────────────────────────────┐
│ HCGVPN (SwiftUI)                     │  /var/run/      │ hcg-vpn helper  (Go, launchd) │
│ HCGVPNKit                            │  hcg-vpn/       │  embedded userspace WireGuard │
│  • contracts, invitation parsing     │  helper.sock    │  (wireguard-go), utun, routes │
│  • device keys → Keychain            │ ───────────────▶│  split DNS for match domains  │
│  • pinned TLS → management API       │  NDJSON         │  writes status.json           │
│  • signed-profile verification       │                 └──────────────────────────────┘
└──────────────────────────────────────┘
```

| Piece | Where | What it is |
| --- | --- | --- |
| `HCGVPN` | `macos/HCGVPNApp/Sources/HCGVPN` | SwiftUI app (macOS 13+). Sections: Connection, Profiles, Diagnostics, Administration, Settings & About. Dark HCG appearance shared with HCG Server. |
| `HCGVPNKit` | `macos/HCGVPNApp/Sources/HCGVPNKit` | No UI. Every wire contract from [CONTRACTS.md](CONTRACTS.md) as Codable models; `Invitation.parse`; `WireGuardPrivateKey` (X25519, `wg genkey`-compatible); `KeychainStore`; `PinnedSession`; `ProfileVerifier`; `EnrollmentCoordinator`; `ManagementClient`; `HelperClient`; `ProfileStore`; `StatusFileReader`; `Redactor`. |
| `hcg-vpn` | `cmd/hcg-vpn` (Go) | The CLI and, as `hcg-vpn helper`, the root daemon. Built universal and copied to `HCG VPN.app/Contents/Helpers/hcg-vpn`. |

**Phase 1 (this build)** connects through the root helper, which embeds userspace WireGuard (wireguard-go) and
creates a `utun` interface and the profile's routes. The app itself never needs root and never asks for a
password.

**Network Extension is not used.** A packet-tunnel provider needs Apple's
`com.apple.developer.networking.networkextension` entitlement, which is granted per team through a provisioning
profile. It is planned for Phase 3 (iOS/iPadOS, where there is no other way to make a tunnel) and later for a macOS
App Store build. Until then the helper is the only tunnel path on macOS.

## Build

Requirements: macOS 13 or later, Xcode or the Command Line Tools (`xcode-select --install`), Go 1.24+.

```sh
./scripts/build-macos-app.sh
# or, with a different output directory
HCG_BUILD_DIR="$HOME/Desktop/hcg-vpn build" ./scripts/build-macos-app.sh
```

It produces `build/HCG VPN.app` and `build/HCG-VPN-0.1.0-dev-macOS.zip`. The script:

1. builds `./cmd/hcg-vpn` with `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64|amd64 go build -trimpath` and joins the
   two with `lipo` (`scripts/build-macos-app.sh --helper-only OUT` does only this step);
2. `swift build -c release --product HCGVPN --arch arm64 --arch x86_64`;
3. assembles the bundle (`Contents/MacOS/HCGVPN`, `Contents/Helpers/hcg-vpn`, the launchd plist template in
   `Contents/Resources`, `Info.plist` with `CFBundleShortVersionString` = `0.1.0` and `CFBundleVersion` = commit
   count);
4. signs ad hoc (helper first, then the app), and verifies: both binaries universal, `hcg-vpn version` reports
   `0.1.0-dev`, `codesign --verify --strict` passes, and **no entitlements** are present;
5. zips with `ditto`.

It refuses to run anywhere but macOS. It installs nothing.

For development you can also run the app unpackaged: `swift run --package-path macos/HCGVPNApp HCGVPN`. The
Swift package declares the app target only when the manifest is evaluated on macOS.

Version checks: `internal/version/version.go` (`Version`) is the source of truth. The script fails if
`HCGProductVersion` in `Resources/Info.plist` or `HCGVPNProduct.version` in `HCGVPNKit/Product.swift` differ from it.

## Packaging contract

`macos/HCGVPNApp/AppPackaging.json` (schema `hcg-app-packaging/1`, the same schema HCG Server uses) lists
everything the bundle needs beyond the SwiftPM product: the prebuild step, the `hcg-vpn` helper (required,
`arm64` + `x86_64`, signed before the app, checked with `version`) and the launchd plist resource. There is no app
icon yet; `bundle.icon` is optional in this script. `scripts/build-macos-app.sh` is the reference implementation.

## Install the helper

Connecting needs the helper running as root. In Phase 1 a developer or administrator installs it **by hand**.
There is no automatic privilege escalation: the app does not use `SMJobBless`, `SMAppService`, `AuthorizationExecuteWithPrivileges`
or AppleScript `with administrator privileges`, and it never asks for a password.

From the repository root, after building:

```sh
APP="build/HCG VPN.app"

# 1. the program (root-owned, not writable by your user)
sudo install -d -o root -g wheel -m 0755 /Library/PrivilegedHelperTools
sudo install -o root -g wheel -m 0755 "$APP/Contents/Helpers/hcg-vpn" /Library/PrivilegedHelperTools/hcg-vpn
/Library/PrivilegedHelperTools/hcg-vpn version     # HCG VPN 0.1.0-dev (hcg.vpn, hcg.vpn/1)

# 2. the launchd job
sudo install -o root -g wheel -m 0644 \
  "$APP/Contents/Resources/com.hakmicapitalgroup.hcgvpn.helper.plist" \
  /Library/LaunchDaemons/com.hakmicapitalgroup.hcgvpn.helper.plist
sudo plutil -lint /Library/LaunchDaemons/com.hakmicapitalgroup.hcgvpn.helper.plist

# 3. start it (and at every boot)
sudo launchctl bootstrap system /Library/LaunchDaemons/com.hakmicapitalgroup.hcgvpn.helper.plist

# 4. check
sudo launchctl print system/com.hakmicapitalgroup.hcgvpn.helper | grep -E 'state|pid'
ls -l /var/run/hcg-vpn/helper.sock                 # srw-rw----  root  admin
tail /var/log/hcg-vpn-helper.log
```

The socket is `root:admin`, mode `0660`, so only administrator accounts on this Mac can use the helper; for a
standard account the app shows "This account may not use the helper". The template is
`macos/HCGVPNApp/Resources/com.hakmicapitalgroup.hcgvpn.helper.plist`: it runs
`/Library/PrivilegedHelperTools/hcg-vpn helper` as root with `RunAtLoad` and `KeepAlive`.

Restart after replacing the binary: `sudo launchctl kickstart -k system/com.hakmicapitalgroup.hcgvpn.helper`.

Uninstall:

```sh
sudo launchctl bootout system/com.hakmicapitalgroup.hcgvpn.helper
sudo rm -f /Library/LaunchDaemons/com.hakmicapitalgroup.hcgvpn.helper.plist /Library/PrivilegedHelperTools/hcg-vpn
sudo rm -rf /var/run/hcg-vpn "/Library/Application Support/HCG VPN" /var/log/hcg-vpn-helper.log
```

The app bundle's copy is only the source for this install; the app never runs `Contents/Helpers/hcg-vpn` itself.

If macOS quarantines a downloaded zip, Gatekeeper blocks the ad-hoc signed app. For a build you made yourself,
`xattr -dr com.apple.quarantine "HCG VPN.app"` removes the flag.

## Use

**Connection.** Pick a verified profile and press Connect. The app loads the device key from the Keychain,
re-verifies the profile against the pinned signing key and sends `{"op":"connect",…}` to the helper. The status
panel shows state (`disconnected`, `connecting`, `connected`, `degraded`, `error`), workspace, `utun` interface,
addresses, gateway, last handshake and bytes received/sent, refreshed every 3 seconds. The routing panel lists the
exact destinations that use the tunnel, the DNS servers and match domains, and states that **all other traffic does
not use the VPN**. If the helper is missing, not running or not permitted, the app says which, and links to these
install steps. When the helper does not answer, the app falls back to reading
`/Library/Application Support/HCG VPN/status.json` and marks the status as "from status file".

**Profiles.**

- *Join with invitation*: paste the `hcgvpn1:` string. The app checks it (version 1, `https` API, 64-hex TLS
  fingerprint, not expired) and shows the workspace, management server, TLS fingerprint and expiry for you to
  confirm. Joining then generates a WireGuard key in the Keychain, `POST`s `/v1/enroll` over TLS pinned to the
  invitation's fingerprint, verifies the returned signed profile with the returned signing key, checks that it is
  for this key, this workspace and this server, pins the signing key for the workspace and saves the profile. On any
  failure the new key is deleted and nothing is pinned or saved. The device's public key and fingerprint are shown.
- Each profile shows whether its signature verifies, whether this Mac holds its key, the device public key and
  its SHA-256 fingerprint, addresses, gateway, management server and signing key ID.
- *Export* writes the signed profile (`.hcgvpn`, no private key). *Import* verifies against a pinned key; if the
  file is signed by a key this Mac has not pinned, you must paste the workspace signing public key, see its key ID
  compared with the file's, and confirm you checked it with your administrator. A key that is pinned can never be
  overridden. An imported profile cannot connect on a Mac that does not hold its device key.
- *Delete* asks for confirmation and removes the profile file **and** the device key from the Keychain.

Profiles live in `~/Library/Application Support/HCG VPN/profiles/<profileId>.hcgvpn`. Pinned signing keys (public)
are in the app's user defaults under `hcg.vpn.signingKeyPins`.

**Diagnostics.** Runs the helper's `diagnose` and shows each check (`profile.signature`, `tunnel.interface`,
`tunnel.handshake`, `gateway.endpoint`, `routes.split`, `dns.match`, `management.tls`, `hcg-server.identity`) as
pass / warn / fail / skip. *Copy redacted report* copies a text report in which WireGuard/Ed25519 keys, bearer
tokens, invitations and invitation codes are masked.

**Administration** (gateway administrators). Enter the management URL, its TLS fingerprint and the administrator
token; the token is saved in the Keychain for that URL. You can then list workspaces and their devices, revoke a
device (with confirmation and a reason), remove a collaborator (revokes all their devices), create an invitation
(shown once with a copy button; it cannot be shown again), and view gateway health and the audit log. Buttons are
disabled when `whoami` shows the permission is missing.

**Settings & About.** Version, product ID, protocol, local paths and the privacy statement: no traffic contents
are logged, there are no stealth or evasion features, and only split tunnelling is offered.

## Security design

| Topic | Implementation |
| --- | --- |
| Device keys | `WireGuardPrivateKey.generate()` uses CryptoKit `Curve25519.KeyAgreement.PrivateKey`, stores the raw 32 bytes with WireGuard clamping (`b[0] &= 248; b[31] = (b[31] & 127) \| 64`), base64 with padding — identical to `wg genkey` / `wg pubkey`. Never `Codable`; `description`, `debugDescription` and `dump` show only the public key. |
| Keychain | `kSecClassGenericPassword`, service `com.hakmicapitalgroup.hcgvpn`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `kSecAttrSynchronizable = false`. Accounts: `wg-device.<deviceId>`, `wg-pending.<uuid>` (during enrollment only), `admin-token.<api>`. |
| Data protection keychain | Not used by default. It enforces the accessibility class, but requires a signed app with an application identifier (`keychain-access-groups`); ad-hoc builds get `errSecMissingEntitlement` (-34018). `KeychainStore(useDataProtectionKeychain: true)` switches once the app is Developer ID signed with that entitlement. In the login keychain the accessibility attribute is stored but not enforced the same way. |
| TLS | `PinnedSession` replaces chain and host-name validation with the pin: SHA-256 of the leaf certificate's DER SubjectPublicKeyInfo, built from `SecCertificateCopyKey` + `SecKeyCopyExternalRepresentation` with the fixed P-256 header `3059301306072a8648ce3d020106082a8648ce3d030107034200` (P-384 also supported). Constant-time compare; any mismatch, other key type or other challenge cancels. Ephemeral session, no cache, no cookies, TLS ≥ 1.2. |
| Profiles | `ProfileVerifier`: base64url-decode payload P, require `sha256(signingKey) == keyId`, Ed25519-verify over P (never re-serialized), parse P, require `hcg.vpn.profile/1`, then the same rules as the Go validator: split mode only, any `/0` route refused (`0.0.0.0/0`, `::/0` and other spellings), mail routes inside tunnel routes, valid WireGuard keys, `host:port` endpoint, MTU 1280–1500, DNS servers are IPs, match domains valid, keepalive 0–600. |
| Helper | The private key leaves the Keychain only in the `connect` request on the root-owned socket; the request buffer is zeroed after sending (best effort — Swift's JSON encoder makes copies that cannot be wiped). |
| Secrets in UI and logs | The app writes no log file. Invitation codes, admin tokens and private keys have redacted descriptions; the diagnostics copy runs through `Redactor`. |

## Signing and notarization

**Not done.** Builds are ad-hoc signed (`codesign --sign -`), have no Team ID, no hardened runtime and are not
notarized. Gatekeeper will block them on other Macs. A release needs, as a separate explicit step:

1. a Developer ID Application certificate;
2. `codesign --force --options runtime --timestamp --sign "Developer ID Application: …"` on
   `Contents/Helpers/hcg-vpn`, then on the app;
3. `xcrun notarytool submit HCG-VPN-…-macOS.zip --wait`, then `xcrun stapler staple "HCG VPN.app"`;
4. a decision on the data-protection keychain (add `keychain-access-groups` and switch `KeychainStore`);
5. for the helper outside the bundle, the same signature applies after `install`; a signed installer package
   (`productbuild`) would replace the manual steps above.

## Entitlements

`scripts/build-macos-app.sh` verifies that the app and the helper carry **no** entitlements and fails otherwise.

| Entitlement / capability | This build | Needed for | Notes |
| --- | --- | --- | --- |
| `com.apple.security.app-sandbox` | not set | Mac App Store | A sandboxed app cannot reach `/var/run/hcg-vpn/helper.sock` without a temporary exception; App Store builds would use Network Extension instead of the helper. |
| `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) | not set | Phase 3 (iOS/iPadOS), later macOS App Store | Requires Apple to enable the capability for the team and a provisioning profile. Not used in Phase 1. |
| `keychain-access-groups` / application identifier | not set | data-protection keychain | Without it the login keychain is used (see Security design). |
| `com.apple.security.network.client` | not set | only if sandboxed | Unsandboxed apps make outgoing connections without it. |
| Hardened runtime (`--options runtime`) | off | notarization | Turned on with Developer ID signing. |
| `NSLocalNetworkUsageDescription` | not set | — | The management API is usually a public or private IP reached through normal routing; if macOS 15's local-network privacy prompt blocks a LAN-only gateway this key must be added (not verified). |

## Tests

```sh
swift test --package-path macos/HCGVPNApp
```

`Tests/HCGVPNKitTests` has 77 tests: 71 always run; 5 shared-fixture tests and 1 live-helper test skip when their
inputs are absent. They cover: invitation parsing (valid and every rejection: prefix,
base64url, JSON, version, non-https / user-info API, fingerprint, expiry, empty code/workspace) and redaction of
the code; X25519 keys against RFC 7748 §6.1 (Alice and Bob), clamping, `wg` encoding, round trips and redacted
printing; P-256/P-384 SPKI construction against CryptoKit's `derRepresentation`; signed-profile verification
(valid, tampered payload, whitespace-only change, tampered signature, wrong key, forged keyId, full tunnel in
several spellings, non-split mode, wrong formats, mail-route subset, Go-validator parity rules, pinned-key and
workspace binding); every contract document including Go-style `null` slices and nanosecond timestamps; the
helper socket protocol against an in-process Unix-socket server (status, connect request shape, disconnect,
diagnose, refusal, garbage reply, not installed, not running, path too long); enrollment end to end against a fake
management server (pinning, request body, key filed under the device id, signing key pinned, profile saved,
cleanup on every failure); management API paths, methods, bodies, auth header, percent-encoding and error bodies;
profile export/import with pinned and unpinned keys; the status file reader; routing statements.

Environment variables:

| Variable | Effect |
| --- | --- |
| `HCGVPN_CONTRACTS_DIR` | Directory of shared fixtures (default `testdata/contracts/` at the repository root): `invitation.txt`, `signed-profile.json`, `signing-key.txt`, `status.json`, `diagnostics.json`, optional `wg-pair.txt` (Go-generated private key line, then its public key). Each test skips when its file is missing. |
| `HCGVPN_LIVE_HELPER_SOCKET` | Runs `testLiveHelperIfConfigured` against a running `hcg-vpn helper`: `status`, `diagnose`, and a `connect` the helper must refuse (wrong signing key), so no tunnel is created. |

## What was and was not verified

Verified, in a Linux x86_64 container (Ubuntu 24.04) with the Swift 6.1.3 toolchain and swift-crypto 4.5.2 in
place of CryptoKit:

- `swift build --target HCGVPNKit` (no warnings) and `swift test`: 77 tests, 0 failures, 6 skipped (the 5
  shared-fixture tests, because `testdata/contracts/` was still empty, and the opt-in live-helper test).
- Cross-language: fixtures produced by the Go side's own code (`internal/profile.Sign`, `EncodeInvitation`,
  `wgkey.Generate`, zero-value `contracts.Status`, `contracts.DiagnosticsReport`) generated into a scratch
  directory and run through the fixture tests with `HCGVPN_CONTRACTS_DIR`: all 5 passed (the full suite then ran
  77 of 77 with no skips, together with the live-helper test below) (Go-signed profile
  verifies in Swift, Go invitation parses, Go key pair matches, Go `null`s decode).
- Against the real Go helper (`hcg-vpn helper -socket <scratch> -group root`, run as root in the container) with
  `HCGVPN_LIVE_HELPER_SOCKET`: `status` and `diagnose` decoded, and the helper refused a `connect` whose profile was
  signed by a different key.
- `scripts/build-macos-app.sh`: `bash -n` and `shellcheck` clean; it refuses to run on Linux. Its Go step
  (`CGO_ENABLED=0 GOOS=darwin GOARCH=arm64|amd64 go build ./cmd/hcg-vpn`) cross-compiles to Mach-O for both
  architectures.
- `Info.plist`, the launchd plist and `AppPackaging.json` parse (Python `plistlib` / `json`).

Not verified (no Mac, no Xcode in the container):

- The SwiftUI app target (`Sources/HCGVPN`) has **never been compiled**. Expect small compile fixes on first build.
- `KeychainStore`, `PinnedSession` and every `#if canImport(Security)` path were not compiled or run; the TLS pin
  was never exercised against a real certificate; App Transport Security behaviour with the pinned self-signed
  certificate is untested.
- The build script was never run end to end (`swift build` universal, `lipo`, `codesign`, `ditto`).
- The launchd job and the install steps were not run; connecting, the `utun` interface, routes and split DNS on
  macOS were not exercised.
- No UI review, accessibility check or screenshot.

## Known limitations

- No app icon; no menu-bar item; the window must stay open to see live status (the tunnel itself runs in the
  helper and does not depend on the app).
- Double-clicking a `.hcgvpn` file does not open the app yet (the type is declared but not handled).
- An ad-hoc signature changes on every rebuild, so the login keychain may ask "HCG VPN wants to use your
  confidential information" after rebuilding; choose *Always Allow* or rebuild with a stable signing identity.
- The admin token is stored per management URL; the app remembers only the last URL and fingerprint.
- Key rotation for profile signing keys: a newly enrolled key is pinned next to the existing ones for the workspace;
  there is no UI to unpin old keys yet.
