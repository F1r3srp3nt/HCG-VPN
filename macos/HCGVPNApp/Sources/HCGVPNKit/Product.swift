import Foundation

/// Fixed identifiers for HCG VPN. Values that cross a process or machine
/// boundary are defined in docs/CONTRACTS.md; this file mirrors them.
public enum HCGVPNProduct {
    public static let productID = "hcg.vpn"
    public static let version = "0.1.0-dev"
    public static let protocolLabel = "hcg.vpn/1"
    public static let displayName = "HCG VPN"
    public static let tagline = "PRIVATE NETWORKS. CONNECTED POSSIBILITIES."

    /// App bundle identifier; also the Keychain service name.
    public static let bundleIdentifier = "com.hakmicapitalgroup.hcgvpn"
    public static let keychainService = "com.hakmicapitalgroup.hcgvpn"

    /// `platform` value sent at enrollment.
    public static let platform = "macos"

    /// macOS locations from docs/CONTRACTS.md.
    public static let helperSocketPath = "/var/run/hcg-vpn/helper.sock"
    public static let statusFilePath = "/Library/Application Support/HCG VPN/status.json"

    /// Where docs/MACOS-APP.md installs the helper and its launchd job.
    public static let helperInstallPath = "/Library/PrivilegedHelperTools/hcg-vpn"
    public static let helperLaunchdLabel = "com.hakmicapitalgroup.hcgvpn.helper"
    public static let helperLaunchdPlistPath = "/Library/LaunchDaemons/com.hakmicapitalgroup.hcgvpn.helper.plist"
}

/// `format` strings of the versioned documents in docs/CONTRACTS.md.
public enum ContractFormat {
    public static let profile = "hcg.vpn.profile/1"
    public static let signedProfile = "hcg.vpn.signed-profile/1"
    public static let status = "hcg.vpn.status/1"
    public static let diagnostics = "hcg.vpn.diagnostics/1"
    public static let gatewayHealth = "hcg.vpn.gateway-health/1"
}
