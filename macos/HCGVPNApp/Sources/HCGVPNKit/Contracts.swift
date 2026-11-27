import Foundation

// Codable mirrors of every document in docs/CONTRACTS.md. Field names match
// the JSON exactly; `protocol` (a Swift keyword) is mapped via CodingKeys.

// MARK: - error body

/// `{"error": "...", "code": "stable_code", "protocol": "hcg.vpn/1"}`
public struct APIErrorBody: Codable, Hashable, Sendable {
    public var error: String
    @Lenient public var code: String
    @Lenient public var protocolLabel: String

    enum CodingKeys: String, CodingKey {
        case error, code
        case protocolLabel = "protocol"
    }

    public init(error: String, code: String, protocolLabel: String = HCGVPNProduct.protocolLabel) {
        self.error = error
        self.code = code
        self.protocolLabel = protocolLabel
    }
}

/// Stable codes from the contract's error-body section.
public enum APIErrorCode {
    public static let invalidRequest = "invalid_request"
    public static let unauthorized = "unauthorized"
    public static let forbidden = "forbidden"
    public static let notFound = "not_found"
    public static let invitationInvalid = "invitation_invalid"
    public static let invitationExpired = "invitation_expired"
    public static let invitationUsed = "invitation_used"
    public static let deviceUntrusted = "device_untrusted"
    public static let subjectMismatch = "subject_mismatch"
    public static let workspaceFull = "workspace_full"
    public static let deviceRevoked = "device_revoked"
    public static let rateLimited = "rate_limited"
    public static let hcgConnectNotConfigured = "hcg_connect_not_configured"
    public static let permissionNotConfigured = "permission_not_configured"
    public static let permissionDenied = "permission_denied"
    public static let hcgUnavailable = "hcg_unavailable"
    public static let internalError = "internal"
}

// MARK: - enrollment

public struct UEMEvidence: Codable, Hashable, Sendable {
    public var deviceId: String
    public var attestation: String

    public init(deviceId: String = "", attestation: String = "") {
        self.deviceId = deviceId
        self.attestation = attestation
    }
}

/// `POST /v1/enroll` request. Its description never shows the invitation code.
public struct EnrollRequest: Codable, Hashable, Sendable, CustomStringConvertible {
    public var code: String
    public var publicKey: String
    public var deviceName: String
    public var platform: String
    public var clientVersion: String
    public var uem: UEMEvidence?

    public init(code: String, publicKey: String, deviceName: String,
                platform: String = HCGVPNProduct.platform,
                clientVersion: String = HCGVPNProduct.version,
                uem: UEMEvidence? = nil) {
        self.code = code
        self.publicKey = publicKey
        self.deviceName = deviceName
        self.platform = platform
        self.clientVersion = clientVersion
        self.uem = uem
    }

    public var description: String {
        "EnrollRequest(code: <redacted>, publicKey: \(publicKey), deviceName: \(deviceName), platform: \(platform), clientVersion: \(clientVersion))"
    }
}

/// `201` response of `POST /v1/enroll`.
public struct EnrollResponse: Codable, Hashable, Sendable {
    public var device: Device
    public var signingKey: String
    public var profile: SignedProfile
}

// MARK: - device

public enum DeviceStatus: String, Codable, Hashable, Sendable {
    case active, revoked, unknown

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        self = DeviceStatus(rawValue: s) ?? .unknown
    }
}

public struct Device: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var workspace: String
    @Lenient public var subject: String
    @Lenient public var name: String
    @Lenient public var platform: String
    public var publicKey: String
    @Lenient public var address: String
    public var status: DeviceStatus
    public var createdAt: Date?
    public var revokedAt: Date?
    @Lenient public var revokedReason: String
    public var lastHandshakeAt: Date?
}

// MARK: - profile

/// `hcg.vpn.profile/1`: everything needed to connect except the private key.
public struct Profile: Codable, Hashable, Sendable {
    public struct WorkspaceRef: Codable, Hashable, Sendable {
        public var id: String
        @Lenient public var name: String
        /// The name, or the id when the name is empty.
        public var displayName: String { name.isEmpty ? id : name }
    }

    public struct DeviceRef: Codable, Hashable, Sendable {
        public var id: String
        @Lenient public var name: String
        public var publicKey: String
    }

    public struct InterfaceConfig: Codable, Hashable, Sendable {
        @Lenient public var addresses: [String]
        @Lenient public var mtu: Int
    }

    public struct DNSConfig: Codable, Hashable, Sendable {
        @Lenient public var servers: [String]
        @Lenient public var matchDomains: [String]
    }

    public struct Gateway: Codable, Hashable, Sendable {
        @Lenient public var id: String
        public var publicKey: String
        public var endpoint: String
        @Lenient public var persistentKeepalive: Int
    }

    public struct Routes: Codable, Hashable, Sendable {
        public var mode: String
        @Lenient public var allowedIPs: [String]
    }

    public struct MailRoute: Codable, Hashable, Sendable {
        @Lenient public var allowedIPs: [String]
    }

    public struct Management: Codable, Hashable, Sendable {
        public var api: String
        public var tlsFingerprint: String
    }

    public var format: String
    @Lenient public var product: String
    public var profileId: String
    public var issuedAt: Date?
    public var workspace: WorkspaceRef
    public var device: DeviceRef
    public var interface: InterfaceConfig
    public var dns: DNSConfig
    public var gateway: Gateway
    public var routes: Routes
    public var mailRoute: MailRoute?
    public var management: Management
}

/// `hcg.vpn.signed-profile/1`. Also the content of an exported `.hcgvpn` file.
public struct SignedProfile: Codable, Hashable, Sendable {
    public var format: String
    public var keyId: String
    public var payload: String
    public var signature: String

    public init(format: String = ContractFormat.signedProfile, keyId: String, payload: String, signature: String) {
        self.format = format
        self.keyId = keyId
        self.payload = payload
        self.signature = signature
    }
}

// MARK: - status

public enum TunnelState: String, Codable, Hashable, Sendable {
    case disconnected, connecting, connected, degraded, error, unknown

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        self = TunnelState(rawValue: s) ?? .unknown
    }
}

/// `hcg.vpn.status/1`. Fields other than `format` and `state` may be absent
/// or empty while disconnected.
public struct VPNStatus: Codable, Hashable, Sendable {
    public struct Gateway: Codable, Hashable, Sendable {
        @Lenient public var endpoint: String
        @Lenient public var publicKey: String
    }

    public struct MailRouteStatus: Codable, Hashable, Sendable {
        @Lenient public var active: Bool
        @Lenient public var allowedIPs: [String]
    }

    public var format: String
    @Lenient public var product: String
    @Lenient public var version: String
    public var state: TunnelState
    @Lenient public var detail: String
    public var workspace: Profile.WorkspaceRef?
    @Lenient public var deviceId: String
    @Lenient public var interface: String
    @Lenient public var addresses: [String]
    public var gateway: Gateway?
    public var lastHandshakeAt: Date?
    @Lenient public var rxBytes: UInt64
    @Lenient public var txBytes: UInt64
    @Lenient public var routes: [String]
    public var dns: Profile.DNSConfig?
    public var mailRoute: MailRouteStatus?
    public var updatedAt: Date?
}

// MARK: - diagnostics

public enum CheckResult: String, Codable, Hashable, Sendable, CaseIterable {
    case pass, warn, fail, skip, unknown

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        self = CheckResult(rawValue: s) ?? .unknown
    }
}

/// `hcg.vpn.diagnostics/1`.
public struct DiagnosticsReport: Codable, Hashable, Sendable {
    public struct Check: Codable, Hashable, Sendable, Identifiable {
        public var id: String
        @Lenient public var title: String
        public var result: CheckResult
        @Lenient public var detail: String
    }

    /// Check IDs defined for 0.1.0.
    public static let knownCheckIDs = [
        "profile.signature", "tunnel.interface", "tunnel.handshake", "gateway.endpoint",
        "routes.split", "dns.match", "management.tls", "hcg-server.identity",
    ]

    public var format: String
    public var generatedAt: Date?
    @Lenient public var checks: [Check]
}

// MARK: - helper control socket

/// One response line from the helper.
public struct HelperResponse: Codable, Hashable, Sendable {
    public var ok: Bool
    public var status: VPNStatus?
    public var report: DiagnosticsReport?
    public var error: String?
    public var code: String?
}

// MARK: - management API

/// `GET /v1/health`
public struct ServiceHealth: Codable, Hashable, Sendable {
    public var status: String
    @Lenient public var product: String
    @Lenient public var version: String
    @Lenient public var protocolLabel: String

    enum CodingKeys: String, CodingKey {
        case status, product, version
        case protocolLabel = "protocol"
    }
}

/// `GET /v1/admin/whoami`
public struct WhoAmI: Codable, Hashable, Sendable {
    public var subject: String
    @Lenient public var authority: String
    /// Workspace id → permissions (`vpn.connect`, `vpn.devices.manage`, …).
    @Lenient public var permissions: [String: [String]]

    public func has(_ permission: String, in workspace: String) -> Bool {
        permissions[workspace]?.contains(permission) ?? false
    }

    /// True when the permission is granted for any workspace (or globally, `*`).
    public func hasAnywhere(_ permission: String) -> Bool {
        permissions.values.contains { $0.contains(permission) }
    }
}

public enum Permission {
    public static let connect = "vpn.connect"
    public static let devicesManage = "vpn.devices.manage"
    public static let collaboratorsInvite = "vpn.collaborators.invite"
    public static let gatewaysAdmin = "vpn.gateways.admin"
}

public struct Workspace: Codable, Hashable, Sendable, Identifiable {
    public struct Resource: Codable, Hashable, Sendable {
        @Lenient public var name: String
        public var cidr: String
        @Lenient public var protocolName: String
        @Lenient public var ports: [Int]
        @Lenient public var purpose: String

        enum CodingKeys: String, CodingKey {
            case name, cidr, ports, purpose
            case protocolName = "protocol"
        }
    }

    public var id: String
    @Lenient public var name: String
    @Lenient public var subnet: String
    @Lenient public var gatewayAddress: String
    @Lenient public var listenPort: Int
    @Lenient public var dnsDomain: String
    @Lenient public var allowPeerToPeer: Bool
    @Lenient public var requireDeviceTrust: Bool
    @Lenient public var resources: [Resource]
    @Lenient public var activeDevices: Int
    @Lenient public var revokedDevices: Int

    public var displayName: String { name.isEmpty ? id : name }
}

public struct WorkspaceList: Codable, Hashable, Sendable {
    @Lenient public var workspaces: [Workspace]
}

public struct DeviceList: Codable, Hashable, Sendable {
    @Lenient public var devices: [Device]
}

public struct InvitationCreateRequest: Codable, Hashable, Sendable {
    public var subject: String
    public var ttlMinutes: Int

    public init(subject: String, ttlMinutes: Int) {
        self.subject = subject
        self.ttlMinutes = ttlMinutes
    }
}

/// Response of creating an invitation. The invitation string is shown once;
/// the description redacts it.
public struct InvitationCreated: Codable, Hashable, Sendable, CustomStringConvertible {
    public var id: String
    public var invitation: String
    public var expiresAt: Date?

    public var description: String { "InvitationCreated(id: \(id), invitation: <redacted>)" }
}

public struct RevokeRequest: Codable, Hashable, Sendable {
    public var reason: String
    public init(reason: String) { self.reason = reason }
}

public struct RevokeResponse: Codable, Hashable, Sendable {
    public var device: Device
}

public struct MemberRemoveResponse: Codable, Hashable, Sendable {
    @Lenient public var revokedDevices: [String]
}

/// `hcg.vpn.gateway-health/1`
public struct GatewayHealth: Codable, Hashable, Sendable {
    public struct Firewall: Codable, Hashable, Sendable {
        @Lenient public var backend: String
        @Lenient public var loaded: Bool
        @Lenient public var rulesetSha256: String
    }

    public struct Interface: Codable, Hashable, Sendable {
        @Lenient public var workspace: String
        @Lenient public var name: String
        @Lenient public var up: Bool
        @Lenient public var listenPort: Int
        @Lenient public var peers: Int
        @Lenient public var peersWithRecentHandshake: Int
        @Lenient public var dnsListening: Bool
    }

    /// HCG Server as seen from the gateway (optional).
    public struct HCGServerHealth: Codable, Hashable, Sendable {
        @Lenient public var configured: Bool
        @Lenient public var reachable: Bool
        @Lenient public var identityVerified: Bool
        @Lenient public var deviceLink: Bool
        @Lenient public var detail: String
    }

    @Lenient public var format: String
    @Lenient public var gatewayId: String
    @Lenient public var environment: String
    public var status: String
    public var checkedAt: Date?
    @Lenient public var ipForwarding: Bool
    public var firewall: Firewall?
    @Lenient public var interfaces: [Interface]
    public var hcgServer: HCGServerHealth?
    /// The contract shows only `[]` (Go: `[]string`); objects are tolerated.
    @Lenient public var problems: [JSONValue]
}

public struct AuditEvent: Codable, Hashable, Sendable {
    public var at: Date?
    @Lenient public var actor: String
    public var action: String
    @Lenient public var workspace: String
    @Lenient public var target: String
    @Lenient public var detail: String
}

public struct AuditLog: Codable, Hashable, Sendable {
    @Lenient public var events: [AuditEvent]
}
