import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// An Ed25519 profile signing public key and its `keyId`.
public struct SigningKey: Hashable, Sendable, CustomStringConvertible {
    public let rawRepresentation: Data

    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == 32 else { throw ProfileVerificationError.badSigningKey }
        self.rawRepresentation = rawRepresentation
    }

    /// Standard base64 with padding of the 32 raw bytes.
    public init(base64: String) throws {
        guard let raw = StdBase64.decode(base64, length: 32) else { throw ProfileVerificationError.badSigningKey }
        try self.init(rawRepresentation: raw)
    }

    public var base64: String { rawRepresentation.base64EncodedString() }

    /// Lowercase hex SHA-256 of the 32 raw bytes.
    public var keyId: String { Hex.encode(SHA256.hash(data: rawRepresentation)) }

    public var description: String { "SigningKey(keyId: \(keyId))" }

    func isValidSignature(_ signature: Data, over payload: Data) -> Bool {
        guard let pk = try? Curve25519.Signing.PublicKey(rawRepresentation: rawRepresentation) else { return false }
        return pk.isValidSignature(signature, for: payload)
    }
}

/// A signed profile whose signature, format and routing rules were checked.
public struct VerifiedProfile: Hashable, Sendable {
    public let signed: SignedProfile
    public let profile: Profile
    /// The exact payload bytes the signature covers.
    public let payload: Data
    public let signingKey: SigningKey
}

public enum ProfileVerificationError: Error, Equatable, LocalizedError {
    case wrongFormat(String)
    case badKeyId
    case badSigningKey
    case badPayloadEncoding
    case badSignatureEncoding
    case keyIdMismatch(expected: String, signedWith: String)
    case unpinnedKey(keyId: String)
    case badSignature
    case badProfileJSON(String)
    case wrongProfileFormat(String)
    case wrongProduct(String)
    case notSplitTunnel(String)
    case fullTunnelRefused(String)
    case badRoute(String)
    case mailRouteNotSubset(String)
    case workspaceNotPinned(workspace: String, keyId: String)
    case invalidProfile(String)

    public var errorDescription: String? {
        switch self {
        case .wrongFormat(let f): return "Not an HCG VPN signed profile (format \"\(f)\")."
        case .badKeyId: return "The signed profile's keyId is not a 64-character SHA-256."
        case .badSigningKey: return "The signing key is not a 32-byte Ed25519 public key in base64."
        case .badPayloadEncoding: return "The signed profile's payload is not valid base64url."
        case .badSignatureEncoding: return "The signed profile's signature is not valid base64url."
        case .keyIdMismatch(let e, let s):
            return "The profile was signed by key \(Hex.grouped(String(s.prefix(16)))), not the expected key \(Hex.grouped(String(e.prefix(16))))."
        case .unpinnedKey(let k):
            return "The profile was signed by a key this Mac has not pinned (keyId \(Hex.grouped(String(k.prefix(16))))…)."
        case .badSignature: return "The profile's signature does not verify. It was changed after signing or signed by another key."
        case .badProfileJSON(let m): return "The signed profile's contents could not be read: \(m)"
        case .wrongProfileFormat(let f): return "The signed payload is not an HCG VPN profile (format \"\(f)\")."
        case .wrongProduct(let p): return "The profile is for product \"\(p)\", not hcg.vpn."
        case .notSplitTunnel(let m): return "The profile's routing mode is \"\(m)\". Only split tunnelling is supported."
        case .fullTunnelRefused(let r):
            return "The profile routes \(r) through the tunnel. HCG VPN never sends all traffic through the VPN, so it was refused."
        case .badRoute(let r): return "The profile contains an invalid route \"\(r)\"."
        case .mailRouteNotSubset(let r): return "The profile's mail route \(r) is not one of its tunnel routes."
        case .workspaceNotPinned(let ws, let k):
            return "Signing key \(Hex.grouped(String(k.prefix(16)))) is pinned for another workspace, not \"\(ws)\"."
        case .invalidProfile(let m): return "The profile is not valid: \(m)."
        }
    }
}

/// Verifies `hcg.vpn.signed-profile/1` documents (docs/CONTRACTS.md).
///
/// Order: decode `payload` to bytes P; require sha256(signingKey) == keyId;
/// verify Ed25519 over P; parse P; require `format == hcg.vpn.profile/1`;
/// then the 0.1.0 routing rules (split only, no `0.0.0.0/0` or `::/0`).
/// The payload is never re-serialized before verification.
public enum ProfileVerifier {
    public static func verify(_ sp: SignedProfile, signingKey: SigningKey) throws -> VerifiedProfile {
        guard sp.format == ContractFormat.signedProfile else { throw ProfileVerificationError.wrongFormat(sp.format) }
        guard Hex.isLowercaseSHA256(sp.keyId) else { throw ProfileVerificationError.badKeyId }
        guard let payload = Base64URL.decode(sp.payload), !payload.isEmpty else {
            throw ProfileVerificationError.badPayloadEncoding
        }
        guard let signature = Base64URL.decode(sp.signature), signature.count == 64 else {
            throw ProfileVerificationError.badSignatureEncoding
        }
        guard ConstantTime.equal(Array(signingKey.keyId.utf8), Array(sp.keyId.utf8)) else {
            throw ProfileVerificationError.keyIdMismatch(expected: signingKey.keyId, signedWith: sp.keyId)
        }
        guard signingKey.isValidSignature(signature, over: payload) else { throw ProfileVerificationError.badSignature }
        let profile = try decodeProfile(payload)
        try validate(profile)
        return VerifiedProfile(signed: sp, profile: profile, payload: payload, signingKey: signingKey)
    }

    /// Verifies against the keys pinned on this Mac. The key must be pinned
    /// for the workspace named inside the profile.
    public static func verify(_ sp: SignedProfile, pins: SigningKeyPins) throws -> VerifiedProfile {
        let candidates = pins.entries(forKeyId: sp.keyId)
        guard !candidates.isEmpty else { throw ProfileVerificationError.unpinnedKey(keyId: sp.keyId) }
        var lastError: Error = ProfileVerificationError.unpinnedKey(keyId: sp.keyId)
        for (workspace, key) in candidates {
            do {
                let v = try verify(sp, signingKey: key)
                guard v.profile.workspace.id == workspace else {
                    throw ProfileVerificationError.workspaceNotPinned(workspace: v.profile.workspace.id, keyId: sp.keyId)
                }
                return v
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// Decodes the payload **without** verifying it. Only for showing a
    /// preview before a person decides whether to trust a key.
    public static func unverifiedPreview(_ sp: SignedProfile) -> Profile? {
        guard let p = Base64URL.decode(sp.payload) else { return nil }
        return try? decodeProfile(p)
    }

    static func decodeProfile(_ payload: Data) throws -> Profile {
        let profile: Profile
        do {
            profile = try HCGJSON.decoder().decode(Profile.self, from: payload)
        } catch let DecodingError.keyNotFound(k, _) {
            throw ProfileVerificationError.badProfileJSON("missing field \"\(k.stringValue)\"")
        } catch {
            throw ProfileVerificationError.badProfileJSON("not valid profile JSON")
        }
        guard profile.format == ContractFormat.profile else {
            throw ProfileVerificationError.wrongProfileFormat(profile.format)
        }
        return profile
    }

    /// The 0.1.0 routing rules.
    public static func validate(_ profile: Profile) throws {
        guard profile.format == ContractFormat.profile else {
            throw ProfileVerificationError.wrongProfileFormat(profile.format)
        }
        if !profile.product.isEmpty, profile.product != HCGVPNProduct.productID {
            throw ProfileVerificationError.wrongProduct(profile.product)
        }
        guard !profile.workspace.id.isEmpty, !profile.device.id.isEmpty else {
            throw ProfileVerificationError.invalidProfile("the profile has no workspace or device")
        }
        guard (try? WireGuardPublicKey(base64: profile.gateway.publicKey)) != nil else {
            throw ProfileVerificationError.invalidProfile("the gateway public key is not a WireGuard key")
        }
        guard (try? WireGuardPublicKey(base64: profile.device.publicKey)) != nil else {
            throw ProfileVerificationError.invalidProfile("the device public key is not a WireGuard key")
        }
        guard validEndpoint(profile.gateway.endpoint) else {
            throw ProfileVerificationError.invalidProfile("the gateway endpoint must be host:port")
        }
        guard !profile.interface.addresses.isEmpty else {
            throw ProfileVerificationError.invalidProfile("the profile has no interface address")
        }
        for a in profile.interface.addresses where IPPrefix(a) == nil {
            throw ProfileVerificationError.badRoute(a)
        }
        guard profile.interface.mtu == 0 || (1280...1500).contains(profile.interface.mtu) else {
            throw ProfileVerificationError.invalidProfile("the MTU must be between 1280 and 1500")
        }
        guard profile.routes.mode == "split" else { throw ProfileVerificationError.notSplitTunnel(profile.routes.mode) }
        guard !profile.routes.allowedIPs.isEmpty else {
            throw ProfileVerificationError.invalidProfile("the profile routes nothing")
        }
        var routes: [IPPrefix] = []
        for r in profile.routes.allowedIPs {
            guard let p = IPPrefix(r) else { throw ProfileVerificationError.badRoute(r) }
            // Refuse 0.0.0.0/0 and ::/0 in any spelling (any /0 is a default route).
            if p.length == 0 { throw ProfileVerificationError.fullTunnelRefused(r) }
            routes.append(p)
        }
        for r in profile.mailRoute?.allowedIPs ?? [] {
            guard let p = IPPrefix(r) else { throw ProfileVerificationError.badRoute(r) }
            if p.length == 0 { throw ProfileVerificationError.fullTunnelRefused(r) }
            guard routes.contains(where: { $0.contains(p) }) else { throw ProfileVerificationError.mailRouteNotSubset(r) }
        }
        for server in profile.dns.servers where IPPrefix.parseIPv4(server) == nil && IPPrefix.parseIPv6(server) == nil {
            throw ProfileVerificationError.invalidProfile("DNS server \"\(server)\" is not an IP address")
        }
        for d in profile.dns.matchDomains where !validDomain(d) {
            throw ProfileVerificationError.invalidProfile("DNS match domain \"\(d)\" is not valid")
        }
        guard (0...600).contains(profile.gateway.persistentKeepalive) else {
            throw ProfileVerificationError.invalidProfile("persistent keepalive must be 0..600 seconds")
        }
    }

    /// `host:port` or `[v6]:port`, as the Go side accepts it.
    static func validEndpoint(_ e: String) -> Bool {
        if e.hasPrefix("[") {
            guard let close = e.firstIndex(of: "]") else { return false }
            let host = String(e[e.index(after: e.startIndex)..<close])
            let rest = e[e.index(after: close)...]
            guard rest.hasPrefix(":"), let port = Int(rest.dropFirst()), (1...65535).contains(port) else { return false }
            return IPPrefix.parseIPv6(host) != nil
        }
        guard let colon = e.lastIndex(of: ":") else { return false }
        let host = e[..<colon], port = e[e.index(after: colon)...]
        return !host.isEmpty && !port.isEmpty && !host.contains(":")
    }

    /// Lowercase DNS name with at least two labels (Go: `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`).
    static func validDomain(_ d: String) -> Bool {
        guard d.utf8.count <= 253 else { return false }
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, let tld = labels.last, (2...63).contains(tld.count),
              tld.unicodeScalars.allSatisfy({ ("a"..."z").contains($0) }) else { return false }
        for l in labels.dropLast() {
            guard (1...63).contains(l.count) else { return false }
            let u = Array(l.unicodeScalars)
            let ok = u.allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" }
            guard ok, u.first != "-", u.last != "-" else { return false }
        }
        return true
    }
}

/// An IPv4 or IPv6 prefix in CIDR form, normalized (host bits cleared).
public struct IPPrefix: Hashable, Sendable, CustomStringConvertible {
    public let isIPv6: Bool
    public let bytes: [UInt8]
    public let length: Int

    public init?(_ text: String) {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let len = Int(parts[1]), !parts[1].hasPrefix("+"), !parts[1].hasPrefix("-") else { return nil }
        let addr = String(parts[0])
        if let v4 = IPPrefix.parseIPv4(addr) {
            guard (0...32).contains(len) else { return nil }
            isIPv6 = false
            bytes = IPPrefix.mask(v4, len)
        } else if let v6 = IPPrefix.parseIPv6(addr) {
            guard (0...128).contains(len) else { return nil }
            isIPv6 = true
            bytes = IPPrefix.mask(v6, len)
        } else {
            return nil
        }
        length = len
    }

    /// True when every address in `other` is also in this prefix.
    public func contains(_ other: IPPrefix) -> Bool {
        guard isIPv6 == other.isIPv6, length <= other.length else { return false }
        return IPPrefix.mask(other.bytes, length) == bytes
    }

    public var description: String {
        if !isIPv6 { return bytes.map(String.init).joined(separator: ".") + "/\(length)" }
        var groups: [String] = []
        for i in stride(from: 0, to: 16, by: 2) {
            groups.append(String(UInt16(bytes[i]) << 8 | UInt16(bytes[i + 1]), radix: 16))
        }
        return groups.joined(separator: ":") + "/\(length)"
    }

    private static func mask(_ b: [UInt8], _ len: Int) -> [UInt8] {
        var out = b
        for i in out.indices {
            let bitsHere = max(0, min(8, len - i * 8))
            let m: UInt8 = bitsHere == 0 ? 0 : UInt8(truncatingIfNeeded: 0xff << (8 - bitsHere))
            out[i] &= m
        }
        return out
    }

    static func parseIPv4(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        for p in parts {
            guard !p.isEmpty, p.count <= 3, p.allSatisfy({ $0.isASCII && $0.isNumber }),
                  !(p.count > 1 && p.hasPrefix("0")), let v = UInt8(p) else { return nil }
            out.append(v)
        }
        return out
    }

    static func parseIPv6(_ s: String) -> [UInt8]? {
        guard s.contains(":") else { return nil }
        let halves = s.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }
        func groups(_ part: String) -> [UInt8]? {
            if part.isEmpty { return [] }
            var out: [UInt8] = []
            let items = part.split(separator: ":", omittingEmptySubsequences: false)
            for (idx, g) in items.enumerated() {
                if g.contains("."), idx == items.count - 1 {
                    guard let v4 = parseIPv4(String(g)) else { return nil }
                    out += v4
                    continue
                }
                guard !g.isEmpty, g.count <= 4, let v = UInt16(g, radix: 16) else { return nil }
                out += [UInt8(v >> 8), UInt8(v & 0xff)]
            }
            return out
        }
        guard let head = groups(halves[0]) else { return nil }
        if halves.count == 1 {
            return head.count == 16 ? head : nil
        }
        guard let tail = groups(halves[1]), head.count + tail.count <= 14 else { return nil }
        return head + [UInt8](repeating: 0, count: 16 - head.count - tail.count) + tail
    }
}
