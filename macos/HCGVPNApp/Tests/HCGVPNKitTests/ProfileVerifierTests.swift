import Foundation
import XCTest
@testable import HCGVPNKit
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class ProfileVerifierTests: XCTestCase {
    let signer = Curve25519.Signing.PrivateKey()
    let device = WireGuardPrivateKey.generate()

    func signed(_ payload: Data? = nil) throws -> SignedProfile {
        try TestData.sign(payload ?? TestData.profileJSON(devicePublicKey: device.publicKey.base64), with: signer)
    }

    func testValidSignedProfileVerifies() throws {
        let sp = try signed()
        let v = try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))
        XCTAssertEqual(v.profile.format, "hcg.vpn.profile/1")
        XCTAssertEqual(v.profile.workspace.id, "unimatch")
        XCTAssertEqual(v.profile.device.publicKey, device.publicKey.base64)
        XCTAssertEqual(v.profile.routes.allowedIPs, ["10.62.0.1/32", "10.30.0.0/24"])
        XCTAssertEqual(v.profile.dns.matchDomains, ["unimatch.hcg-vpn.internal"])
        XCTAssertEqual(v.profile.gateway.endpoint, "192.0.2.1:51822")
        XCTAssertEqual(v.profile.issuedAt, RFC3339.parse("2026-11-27T12:01:00Z"))
        XCTAssertEqual(sp.keyId, Hex.encode(SHA256.hash(data: signer.publicKey.rawRepresentation)))
        XCTAssertEqual(v.payload, Base64URL.decode(sp.payload))
    }

    func testTamperedPayloadIsRefused() throws {
        var sp = try signed()
        var bytes = Base64URL.decode(sp.payload)!
        let s = String(decoding: bytes, as: UTF8.self).replacingOccurrences(of: "10.30.0.0/24", with: "10.31.0.0/24")
        bytes = Data(s.utf8)
        sp.payload = Base64URL.encode(bytes)
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badSignature)
        }
    }

    func testReserializedButEquivalentPayloadIsRefused() throws {
        // The signature covers bytes, not JSON meaning: whitespace changes break it.
        var sp = try signed()
        let bytes = Base64URL.decode(sp.payload)!
        sp.payload = Base64URL.encode(bytes + Data(" ".utf8))
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badSignature)
        }
    }

    func testTamperedSignatureIsRefused() throws {
        var sp = try signed()
        var sig = [UInt8](Base64URL.decode(sp.signature)!)
        sig[10] ^= 0x01
        sp.signature = Base64URL.encode(Data(sig))
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badSignature)
        }
    }

    func testWrongKeyIsRefused() throws {
        let sp = try signed()
        let other = TestData.signingKey(Curve25519.Signing.PrivateKey())
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: other)) {
            guard case .keyIdMismatch? = $0 as? ProfileVerificationError else { return XCTFail("\($0)") }
        }
        // Another key claiming the right keyId still fails the signature.
        let evil = Curve25519.Signing.PrivateKey()
        var forged = try TestData.sign(Base64URL.decode(sp.payload)!, with: evil)
        forged.keyId = sp.keyId
        XCTAssertThrowsError(try ProfileVerifier.verify(forged, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badSignature)
        }
    }

    func testFullTunnelIsRefused() throws {
        for route in ["0.0.0.0/0", "::/0", "0::0/0", "10.0.0.0/0"] {
            let p = TestData.profileJSON(devicePublicKey: device.publicKey.base64, allowedIPs: ["10.62.0.1/32", route])
            XCTAssertThrowsError(try ProfileVerifier.verify(try signed(p), signingKey: TestData.signingKey(signer)), route) {
                XCTAssertEqual($0 as? ProfileVerificationError, .fullTunnelRefused(route), route)
            }
        }
        let mail = TestData.profileJSON(devicePublicKey: device.publicKey.base64, mailAllowedIPs: ["0.0.0.0/0"])
        XCTAssertThrowsError(try ProfileVerifier.verify(try signed(mail), signingKey: TestData.signingKey(signer)))
    }

    func testNonSplitModeIsRefused() throws {
        let p = TestData.profileJSON(devicePublicKey: device.publicKey.base64, mode: "full")
        XCTAssertThrowsError(try ProfileVerifier.verify(try signed(p), signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .notSplitTunnel("full"))
        }
    }

    func testWrongFormatsAreRefused() throws {
        var sp = try signed()
        sp.format = "hcg.vpn.signed-profile/2"
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .wrongFormat("hcg.vpn.signed-profile/2"))
        }
        let p = TestData.profileJSON(devicePublicKey: device.publicKey.base64, format: "hcg.vpn.profile/2")
        XCTAssertThrowsError(try ProfileVerifier.verify(try signed(p), signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .wrongProfileFormat("hcg.vpn.profile/2"))
        }
    }

    func testMailRouteMustBeInsideTunnelRoutes() throws {
        let ok = TestData.profileJSON(devicePublicKey: device.publicKey.base64, mailAllowedIPs: ["10.30.0.25/32"])
        XCTAssertNoThrow(try ProfileVerifier.verify(try signed(ok), signingKey: TestData.signingKey(signer)))
        let bad = TestData.profileJSON(devicePublicKey: device.publicKey.base64, mailAllowedIPs: ["10.99.0.25/32"])
        XCTAssertThrowsError(try ProfileVerifier.verify(try signed(bad), signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .mailRouteNotSubset("10.99.0.25/32"))
        }
    }

    func testBadEncodingsAreRefused() throws {
        var sp = try signed()
        sp.payload = "@@@"
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badPayloadEncoding)
        }
        sp = try signed()
        sp.signature = Base64URL.encode(Data(count: 10))
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badSignatureEncoding)
        }
        sp = try signed()
        sp.keyId = "ABC"
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badKeyId)
        }
    }

    func testPinnedVerification() throws {
        let pins = SigningKeyPins(defaults: nil)
        let sp = try signed()
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, pins: pins)) {
            XCTAssertEqual($0 as? ProfileVerificationError, .unpinnedKey(keyId: sp.keyId))
        }
        // Pinned for another workspace only: refused.
        pins.pin(TestData.signingKey(signer), workspace: "other")
        XCTAssertThrowsError(try ProfileVerifier.verify(sp, pins: pins)) {
            guard case .workspaceNotPinned? = $0 as? ProfileVerificationError else { return XCTFail("\($0)") }
        }
        pins.pin(TestData.signingKey(signer), workspace: "unimatch")
        XCTAssertEqual(try ProfileVerifier.verify(sp, pins: pins).profile.workspace.id, "unimatch")
        XCTAssertEqual(pins.key(forKeyId: sp.keyId), TestData.signingKey(signer))
        pins.unpin(keyId: sp.keyId, workspace: "unimatch")
        XCTAssertEqual(pins.keys(workspace: "unimatch"), [])
    }

    /// Rules the Go validator (internal/profile.Validate) also enforces.
    func testGoParityRules() throws {
        let key = TestData.signingKey(signer)
        func refused(_ mutate: (inout [String: Any]) -> Void, _ line: UInt = #line) throws {
            var obj = try JSONSerialization.jsonObject(with: TestData.profileJSON(devicePublicKey: device.publicKey.base64)) as! [String: Any]
            mutate(&obj)
            let payload = try JSONSerialization.data(withJSONObject: obj)
            XCTAssertThrowsError(try ProfileVerifier.verify(try signed(payload), signingKey: key), line: line)
        }
        func set(_ path: [String], _ v: Any) -> (inout [String: Any]) -> Void {
            { obj in
                var inner = obj[path[0]] as! [String: Any]
                inner[path[1]] = v
                obj[path[0]] = inner
            }
        }
        try refused(set(["routes", "allowedIPs"], [String]()))
        try refused(set(["interface", "addresses"], [String]()))
        try refused(set(["interface", "mtu"], 9000))
        try refused(set(["gateway", "publicKey"], "short"))
        try refused(set(["gateway", "endpoint"], "192.0.2.1"))
        try refused(set(["gateway", "persistentKeepalive"], 601))
        try refused(set(["dns", "servers"], ["not-an-ip"]))
        try refused(set(["dns", "matchDomains"], ["Bad_Domain"]))
        try refused(set(["workspace", "id"], ""))
        XCTAssertTrue(ProfileVerifier.validEndpoint("[2001:db8::1]:51822"))
        XCTAssertTrue(ProfileVerifier.validEndpoint("gw.example.com:51822"))
        XCTAssertFalse(ProfileVerifier.validEndpoint("2001:db8::1:51822"))
        XCTAssertTrue(ProfileVerifier.validDomain("unimatch.hcg-vpn.internal"))
        XCTAssertFalse(ProfileVerifier.validDomain("localhost"))
        XCTAssertFalse(ProfileVerifier.validDomain("-a.example.com"))
    }

    func testSigningKeyIdIsHexSHA256OfRawKey() throws {
        let raw = Data((0..<32).map { UInt8($0) })
        let k = try SigningKey(base64: raw.base64EncodedString())
        XCTAssertEqual(k.keyId, Hex.encode(SHA256.hash(data: raw)))
        XCTAssertEqual(k.keyId.count, 64)
        XCTAssertThrowsError(try SigningKey(base64: Data(count: 31).base64EncodedString()))
    }
}
