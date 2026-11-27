import Foundation

/// An `hcgvpn1:` invitation (docs/CONTRACTS.md, "Invitation").
///
/// The one-time `code` is a credential: `description` and `debugDescription`
/// never include it, and callers must not log it.
public struct Invitation: Codable, Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let prefix = "hcgvpn1:"

    public var v: Int
    public var api: String
    public var code: String
    public var fp: String
    public var ws: String
    @Lenient public var wsName: String
    public var exp: Date

    /// The management API base URL (validated by `parse`).
    public var apiURL: URL? { URL(string: api) }

    /// The pinned TLS fingerprint (validated by `parse`).
    public var tlsFingerprint: TLSFingerprint? { TLSFingerprint(hex: fp) }

    public var workspaceDisplayName: String { wsName.isEmpty ? ws : wsName }

    public var description: String {
        "Invitation(v: \(v), api: \(api), ws: \(ws), wsName: \(wsName), fp: \(fp), exp: \(RFC3339.format(exp)), code: <redacted>)"
    }

    public var debugDescription: String { description }

    /// Parses and validates an invitation string.
    ///
    /// Refuses anything but `v == 1`, an `https` `api` with a host, a 64-hex
    /// `fp` and an `exp` after `now`. Surrounding whitespace is ignored.
    public static func parse(_ string: String, now: Date = Date()) throws -> Invitation {
        let inv = try decode(string)
        try inv.validate(now: now)
        return inv
    }

    /// Decodes the envelope without the validation rules (for tests and tools
    /// that need to inspect a refused invitation). Use `parse` to accept one.
    public static func decode(_ string: String) throws -> Invitation {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(prefix) else { throw InvitationError.notAnInvitation }
        let body = String(trimmed.dropFirst(prefix.count))
        guard !body.isEmpty, let json = Base64URL.decode(body) else { throw InvitationError.badEncoding }
        do {
            return try HCGJSON.decoder().decode(Invitation.self, from: json)
        } catch {
            throw InvitationError.badJSON
        }
    }

    public func validate(now: Date = Date()) throws {
        guard v == 1 else { throw InvitationError.unsupportedVersion(v) }
        guard let url = URL(string: api), url.scheme == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil
        else { throw InvitationError.apiNotHTTPS }
        guard Hex.isLowercaseSHA256(fp) else { throw InvitationError.badFingerprint }
        guard !code.isEmpty else { throw InvitationError.missingField("code") }
        guard !ws.isEmpty else { throw InvitationError.missingField("ws") }
        guard exp > now else { throw InvitationError.expired(exp) }
    }

    /// The invitation string for this value (used by tests and tooling).
    public func encoded() throws -> String {
        Invitation.prefix + Base64URL.encode(try HCGJSON.encoder().encode(self))
    }

    public init(v: Int, api: String, code: String, fp: String, ws: String, wsName: String, exp: Date) {
        self.v = v
        self.api = api
        self.code = code
        self.fp = fp
        self.ws = ws
        self.wsName = wsName
        self.exp = exp
    }
}

public enum InvitationError: Error, Equatable, LocalizedError {
    case notAnInvitation
    case badEncoding
    case badJSON
    case unsupportedVersion(Int)
    case apiNotHTTPS
    case badFingerprint
    case missingField(String)
    case expired(Date)

    public var errorDescription: String? {
        switch self {
        case .notAnInvitation: return "This is not an HCG VPN invitation. Invitations start with \"hcgvpn1:\"."
        case .badEncoding: return "The invitation is damaged (it is not valid base64url). Copy it again in full."
        case .badJSON: return "The invitation is damaged (its contents could not be read). Copy it again in full."
        case .unsupportedVersion(let v): return "This invitation uses version \(v), which this app does not support."
        case .apiNotHTTPS: return "The invitation's management address is not an https:// URL, so it was refused."
        case .badFingerprint: return "The invitation's TLS fingerprint is not a 64-character SHA-256, so it was refused."
        case .missingField(let f): return "The invitation is missing its \"\(f)\" field."
        case .expired(let d): return "This invitation expired at \(RFC3339.format(d)). Ask your administrator for a new one."
        }
    }
}
