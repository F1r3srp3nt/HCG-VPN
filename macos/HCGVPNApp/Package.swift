// swift-tools-version:5.9
// HCG VPN for macOS.
//
//   HCGVPN      — the app (executable product; SwiftUI + AppKit). macOS only.
//   HCGVPNKit   — contracts, keys, Keychain, pinned TLS, profile verification,
//                 helper and management API clients (no UI; unit-tested).
//   hcg-vpn     — the privileged helper is Go (cmd/hcg-vpn) and is copied into
//                 the app bundle by scripts/build-macos-app.sh.
//
// HCGVPNKit uses Apple CryptoKit on macOS. On Linux (used only to compile-check
// and unit-test HCGVPNKit in CI containers) it uses swift-crypto, which exposes
// the same API under the module name `Crypto`. The swift-crypto package is
// declared only when the manifest is evaluated on Linux, so macOS builds do not
// fetch it. The SwiftUI app target is declared only on macOS.
import PackageDescription

var products: [Product] = [
    .library(name: "HCGVPNKit", targets: ["HCGVPNKit"]),
]
var dependencies: [Package.Dependency] = []
var cryptoDependency: [Target.Dependency] = []

#if os(Linux)
dependencies.append(.package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"))
cryptoDependency.append(.product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])))
#endif

var targets: [Target] = [
    .target(
        name: "HCGVPNKit",
        dependencies: cryptoDependency,
        path: "Sources/HCGVPNKit"
    ),
    .testTarget(
        name: "HCGVPNKitTests",
        dependencies: ["HCGVPNKit"] + cryptoDependency,
        path: "Tests/HCGVPNKitTests"
    ),
]

#if os(macOS)
// The executable product is declared explicitly so `swift package dump-package`
// lists it (scripts/build-macos-app.sh and other packagers read that output).
products.insert(.executable(name: "HCGVPN", targets: ["HCGVPN"]), at: 0)
targets.append(
    .executableTarget(
        name: "HCGVPN",
        dependencies: ["HCGVPNKit"],
        path: "Sources/HCGVPN"
    )
)
#endif

let package = Package(
    name: "HCGVPNApp",
    platforms: [.macOS(.v13)],
    products: products,
    dependencies: dependencies,
    targets: targets
)
