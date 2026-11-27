import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// A TLS pin: lowercase hex SHA-256 of the DER `SubjectPublicKeyInfo` of the
/// management API's certificate (docs/CONTRACTS.md, "Encodings").
public struct TLSFingerprint: Hashable, Sendable, CustomStringConvertible {
    public let hex: String

    /// Accepts exactly 64 lowercase hex characters (whitespace trimmed).
    public init?(hex: String) {
        let t = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Hex.isLowercaseSHA256(t) else { return nil }
        self.hex = t
    }

    /// Accepts what people paste: upper or lower case, with spaces or colons.
    public init?(userInput: String) {
        let cleaned = userInput.lowercased().filter { !$0.isWhitespace && $0 != ":" }
        self.init(hex: cleaned)
    }

    public static func of(spkiDER: Data) -> TLSFingerprint {
        TLSFingerprint(hex: Hex.encode(SHA256.hash(data: spkiDER)))!
    }

    /// Constant-time comparison against a certificate's SPKI.
    public func matches(spkiDER: Data) -> Bool {
        let observed = Hex.encode(SHA256.hash(data: spkiDER))
        return ConstantTime.equal(Array(observed.utf8), Array(hex.utf8))
    }

    public var grouped: String { Hex.grouped(hex) }
    public var description: String { hex }
}

/// Builds DER `SubjectPublicKeyInfo` for EC public keys from the uncompressed
/// point that `SecKeyCopyExternalRepresentation` returns (`04 || X || Y`).
public enum SPKI {
    /// SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING (0 unused bits) … }
    public static let p256Header: [UInt8] = Array(Hex.decode("3059301306072a8648ce3d020106082a8648ce3d030107034200")!)
    /// Same for secp384r1.
    public static let p384Header: [UInt8] = Array(Hex.decode("3076301006072a8648ce3d020106052b81040022036200")!)

    public static func p256DER(uncompressedPoint point: Data) -> Data? {
        guard point.count == 65, point.first == 0x04 else { return nil }
        return Data(p256Header) + point
    }

    public static func p384DER(uncompressedPoint point: Data) -> Data? {
        guard point.count == 97, point.first == 0x04 else { return nil }
        return Data(p384Header) + point
    }

    /// The SPKI for an uncompressed EC point, choosing the curve by length.
    public static func ecDER(uncompressedPoint point: Data) -> Data? {
        p256DER(uncompressedPoint: point) ?? p384DER(uncompressedPoint: point)
    }
}
