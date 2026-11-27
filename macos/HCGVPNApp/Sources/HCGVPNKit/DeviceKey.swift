import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// A WireGuard (X25519) public key: 32 raw bytes, shown as standard base64
/// with padding exactly like `wg pubkey`.
public struct WireGuardPublicKey: Hashable, Sendable, CustomStringConvertible {
    public let rawRepresentation: Data

    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == 32 else { throw DeviceKeyError.badLength(rawRepresentation.count) }
        self.rawRepresentation = rawRepresentation
    }

    public init(base64: String) throws {
        guard let raw = StdBase64.decode(base64, length: 32) else { throw DeviceKeyError.badEncoding }
        try self.init(rawRepresentation: raw)
    }

    /// Standard base64 with padding (44 characters).
    public var base64: String { rawRepresentation.base64EncodedString() }

    /// Lowercase hex SHA-256 of the raw key, for people comparing devices.
    public var fingerprint: String { Hex.encode(SHA256.hash(data: rawRepresentation)) }

    /// The first 16 fingerprint characters in groups of four.
    public var shortFingerprint: String { Hex.grouped(String(fingerprint.prefix(16))) }

    public var description: String { base64 }
}

/// A WireGuard (X25519) private key.
///
/// The key is never printed: `description`, `debugDescription` and the mirror
/// used by `dump` show only the public key. It is not `Codable`, so it cannot
/// be serialized by accident; use the explicitly named export methods for the
/// Keychain and the helper `connect` request.
public struct WireGuardPrivateKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let key: Curve25519.KeyAgreement.PrivateKey

    /// A new random key, clamped like `wg genkey`.
    public static func generate() -> WireGuardPrivateKey {
        // A fresh CryptoKit key is 32 random bytes; clamping keeps the stored
        // form identical to `wg genkey` output (X25519 clamps internally, so
        // the public key is the same either way).
        let fresh = Curve25519.KeyAgreement.PrivateKey()
        // swiftlint:disable:next force_try
        return try! WireGuardPrivateKey(rawRepresentation: fresh.rawRepresentation)
    }

    /// Imports 32 raw bytes, applying WireGuard clamping
    /// (`b[0] &= 248; b[31] = (b[31] & 127) | 64`).
    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == 32 else { throw DeviceKeyError.badLength(rawRepresentation.count) }
        var b = [UInt8](rawRepresentation)
        defer { for i in b.indices { b[i] = 0 } }
        WireGuardPrivateKey.clamp(&b)
        key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b)
    }

    /// Imports a `wg genkey`-style base64 key.
    public init(base64: String) throws {
        guard let raw = StdBase64.decode(base64, length: 32) else { throw DeviceKeyError.badEncoding }
        try self.init(rawRepresentation: raw)
    }

    public static func clamp(_ b: inout [UInt8]) {
        precondition(b.count == 32)
        b[0] &= 248
        b[31] = (b[31] & 127) | 64
    }

    public var publicKey: WireGuardPublicKey {
        // swiftlint:disable:next force_try
        try! WireGuardPublicKey(rawRepresentation: key.publicKey.rawRepresentation)
    }

    /// The 32 clamped bytes, for storing in the Keychain only.
    public func exportRawRepresentationForKeychain() -> Data { key.rawRepresentation }

    /// Base64 (`wg genkey` form), for the helper `connect` request only.
    public func exportBase64ForHelper() -> String { key.rawRepresentation.base64EncodedString() }

    public var description: String { "WireGuardPrivateKey(<redacted>, public: \(publicKey.base64))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
}

public enum DeviceKeyError: Error, Equatable, LocalizedError {
    case badLength(Int)
    case badEncoding

    public var errorDescription: String? {
        switch self {
        case .badLength(let n): return "A WireGuard key must be 32 bytes (got \(n))."
        case .badEncoding: return "A WireGuard key must be 44 characters of standard base64."
        }
    }
}

/// The device name sent at enrollment.
public enum DeviceIdentity {
    public static func defaultName() -> String {
        #if os(macOS)
        if let n = Host.current().localizedName, !n.isEmpty { return n }
        #endif
        let h = ProcessInfo.processInfo.hostName
        return h.isEmpty ? "Mac" : h
    }
}
