import HCGVPNKit
import SwiftUI

@MainActor
struct AboutSection: View {
    var body: some View {
        SectionPage(title: "Settings & About", subtitle: HCGVPNProduct.tagline) {
            Panel(title: "HCG VPN", systemImage: "shield.lefthalf.filled") {
                Field(label: "Version", value: AppModel.shared.version)
                Field(label: "Product ID", value: HCGVPNProduct.productID, mono: true)
                Field(label: "Protocol", value: HCGVPNProduct.protocolLabel, mono: true)
                Field(label: "Bundle ID", value: HCGVPNProduct.bundleIdentifier, mono: true)
                Field(label: "Build", value: "Development build: ad-hoc signed, not notarized.")
            }
            Panel(title: "Privacy", systemImage: "hand.raised") {
                statement("No traffic contents are logged.",
                          "Neither this app nor the helper records what you send or receive, or which names you look up. Status and diagnostics contain only connection state, addresses, routes and byte counters.")
                statement("Split tunnel only.",
                          "Only the workspace addresses listed in your signed profile use the VPN. Everything else leaves this Mac exactly as it would without HCG VPN. Profiles that route all traffic (0.0.0.0/0 or ::/0) are refused.")
                statement("No stealth or evasion features.",
                          "HCG VPN is a standard WireGuard connection to your organisation's gateway. It does not hide that it is a VPN, disguise traffic or bypass network policies.")
                statement("Your private key stays on this Mac.",
                          "Each device key is generated here and stored in your Keychain (this device only, never synced). Only the public key is sent to the server; exported profiles never contain it.")
                statement("Pinned servers only.",
                          "This app talks only to the management server whose TLS key fingerprint came with your invitation or that you entered, and accepts profiles only when they verify against the signing key pinned for the workspace.")
            }
            Panel(title: "Local files", systemImage: "folder") {
                Field(label: "Profiles", value: ProfileStore.defaultDirectory.path, mono: true)
                Field(label: "Status file", value: HCGVPNProduct.statusFilePath, mono: true)
                Field(label: "Helper socket", value: HCGVPNProduct.helperSocketPath, mono: true)
                Field(label: "Helper", value: HCGVPNProduct.helperInstallPath, mono: true)
                Field(label: "Keychain service", value: HCGVPNProduct.keychainService, mono: true)
            }
        }
    }

    private func statement(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.callout.weight(.semibold)).foregroundColor(HCG.text)
            Text(detail).font(.callout).foregroundColor(HCG.textDim).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 2)
    }
}
