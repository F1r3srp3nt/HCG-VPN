import Foundation
import XCTest
@testable import HCGVPNKit
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class DeviceKeyTests: XCTestCase {
    // RFC 7748 §6.1
    let alicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    let alicePublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    let bobPrivate = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
    let bobPublic = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"

    func testRFC7748KnownAnswer() throws {
        for (priv, pub) in [(alicePrivate, alicePublic), (bobPrivate, bobPublic)] {
            let key = try WireGuardPrivateKey(rawRepresentation: Hex.decode(priv)!)
            XCTAssertEqual(Hex.encode(key.publicKey.rawRepresentation), pub)
        }
    }

    func testClampingMatchesWgGenkey() throws {
        let key = try WireGuardPrivateKey(rawRepresentation: Hex.decode(alicePrivate)!)
        let raw = [UInt8](key.exportRawRepresentationForKeychain())
        var expected = [UInt8](Hex.decode(alicePrivate)!)
        expected[0] &= 248
        expected[31] = (expected[31] & 127) | 64
        XCTAssertEqual(raw, expected)
        // Clamping does not change the public key (X25519 clamps internally).
        XCTAssertEqual(Hex.encode(key.publicKey.rawRepresentation), alicePublic)
    }

    func testGeneratedKeysAreClampedAndWgFormatted() throws {
        for _ in 0..<32 {
            let key = WireGuardPrivateKey.generate()
            let raw = [UInt8](key.exportRawRepresentationForKeychain())
            XCTAssertEqual(raw.count, 32)
            XCTAssertEqual(raw[0] & 7, 0)
            XCTAssertEqual(raw[31] & 0x80, 0)
            XCTAssertEqual(raw[31] & 0x40, 0x40)
            let b64 = key.exportBase64ForHelper()
            XCTAssertEqual(b64.count, 44)
            XCTAssertTrue(b64.hasSuffix("="))
            XCTAssertEqual(key.publicKey.base64.count, 44)
            // Round trip through the stored form and the wg base64 form.
            let again = try WireGuardPrivateKey(base64: b64)
            XCTAssertEqual(again.publicKey, key.publicKey)
            XCTAssertEqual(try WireGuardPublicKey(base64: key.publicKey.base64), key.publicKey)
        }
    }

    func testPrivateKeyIsNeverPrinted() {
        let key = WireGuardPrivateKey.generate()
        let secret = key.exportBase64ForHelper()
        var dumped = ""
        dump(key, to: &dumped)
        for s in [key.description, String(reflecting: key), "\(key)", dumped] {
            XCTAssertFalse(s.contains(secret), s)
            XCTAssertFalse(s.contains(String(secret.prefix(12))), s)
        }
        XCTAssertTrue(key.description.contains("redacted"))
        let token = AdminToken("s3cr3t-token-value")!
        dumped = ""
        dump(token, to: &dumped)
        for s in [token.description, String(reflecting: token), "\(token)", dumped] {
            XCTAssertFalse(s.contains("s3cr3t"), s)
        }
        XCTAssertEqual(token.authorizationHeaderValue, "Bearer s3cr3t-token-value")
    }

    func testRejectsBadKeys() {
        XCTAssertThrowsError(try WireGuardPrivateKey(rawRepresentation: Data(count: 31)))
        XCTAssertThrowsError(try WireGuardPrivateKey(base64: "not base64"))
        XCTAssertThrowsError(try WireGuardPublicKey(base64: Data(count: 33).base64EncodedString()))
    }

    func testSecretStoreRoundTrip() throws {
        let store = InMemorySecretStore()
        let keys = DeviceKeyStore(secrets: store)
        let key = WireGuardPrivateKey.generate()
        try keys.save(key, account: SecretAccount.deviceKey(deviceId: "dev_1"))
        XCTAssertEqual(try keys.load(deviceId: "dev_1")?.publicKey, key.publicKey)
        try keys.delete(deviceId: "dev_1")
        XCTAssertNil(try keys.load(deviceId: "dev_1"))
        let token = AdminToken("  tok  ")!
        try token.save(to: store, api: "https://x")
        XCTAssertEqual(try AdminToken.load(from: store, api: "https://x"), AdminToken("tok"))
        XCTAssertNil(AdminToken("  "))
    }
}

final class TLSPinTests: XCTestCase {
    func testP256SPKIMatchesCryptoKitDER() throws {
        for _ in 0..<8 {
            let k = P256.Signing.PrivateKey().publicKey
            let built = SPKI.p256DER(uncompressedPoint: k.x963Representation)
            XCTAssertEqual(built, k.derRepresentation)
            XCTAssertEqual(built.map { TLSFingerprint.of(spkiDER: $0).hex },
                           Hex.encode(SHA256.hash(data: k.derRepresentation)))
        }
    }

    func testP384SPKIMatchesCryptoKitDER() throws {
        let k = P384.Signing.PrivateKey().publicKey
        XCTAssertEqual(SPKI.p384DER(uncompressedPoint: k.x963Representation), k.derRepresentation)
        XCTAssertEqual(SPKI.ecDER(uncompressedPoint: k.x963Representation), k.derRepresentation)
    }

    func testSPKIRejectsCompressedOrWrongLength() {
        XCTAssertNil(SPKI.p256DER(uncompressedPoint: Data(count: 65)))       // no 0x04 prefix
        XCTAssertNil(SPKI.p256DER(uncompressedPoint: Data([4] + [UInt8](repeating: 1, count: 32))))
        XCTAssertNil(SPKI.ecDER(uncompressedPoint: Data([4])))
    }

    func testFingerprintMatching() {
        let k = P256.Signing.PrivateKey().publicKey.derRepresentation
        let fp = TLSFingerprint.of(spkiDER: k)
        XCTAssertTrue(fp.matches(spkiDER: k))
        XCTAssertFalse(fp.matches(spkiDER: P256.Signing.PrivateKey().publicKey.derRepresentation))
        XCTAssertEqual(TLSFingerprint(userInput: Hex.grouped(fp.hex.uppercased(), group: 2).replacingOccurrences(of: " ", with: ":")), fp)
        XCTAssertNil(TLSFingerprint(hex: fp.hex.uppercased()))
        XCTAssertNil(TLSFingerprint(hex: "abc"))
    }
}
