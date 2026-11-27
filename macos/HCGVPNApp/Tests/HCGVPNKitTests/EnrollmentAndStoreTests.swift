import Foundation
import XCTest
@testable import HCGVPNKit
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

final class EnrollmentTests: XCTestCase {
    let signer = Curve25519.Signing.PrivateKey()
    let now = RFC3339.parse("2026-11-27T12:00:00Z")!

    func invitation(ws: String = "unimatch") -> Invitation {
        Invitation(v: 1, api: "https://192.0.2.1:7443", code: "Q7RM-4KXP-9TDA-H2WC", fp: TestData.fp, ws: ws,
                   wsName: "Unimatch Collaborators", exp: RFC3339.parse("2026-11-27T12:15:00Z")!)
    }

    func makeLibrary() throws -> (ProfileLibrary, InMemorySecretStore, URL) {
        let dir = try TestData.tempDir()
        let secrets = InMemorySecretStore()
        let lib = ProfileLibrary(store: ProfileStore(directory: dir), pins: SigningKeyPins(defaults: nil), secrets: secrets)
        return (lib, secrets, dir)
    }

    /// A fake management server that enrolls whatever public key it receives.
    func server(profileWorkspace: String = "unimatch", substituteKey: String? = nil, fail: (Int, String)? = nil) -> FakeTransport {
        FakeTransport { req in
            if let fail { return (fail.0, Data(fail.1.utf8)) }
            let body = try JSONSerialization.jsonObject(with: req.httpBody ?? Data()) as! [String: Any]
            let pk = substituteKey ?? (body["publicKey"] as! String)
            let payload = TestData.profileJSON(devicePublicKey: pk, workspace: profileWorkspace)
            let sp = try TestData.sign(payload, with: self.signer)
            let resp = """
            {"device":{"id":"dev_5b0c2f9e1a7d4c33","workspace":"\(profileWorkspace)","subject":"c@example.com","name":"Mac",
              "platform":"macos","publicKey":"\(pk)","address":"10.62.0.2","status":"active","createdAt":"2026-11-27T12:01:00Z",
              "revokedAt":null,"revokedReason":"","lastHandshakeAt":null},
             "signingKey":"\(TestData.signingKey(self.signer).base64)",
             "profile":{"format":"\(sp.format)","keyId":"\(sp.keyId)","payload":"\(sp.payload)","signature":"\(sp.signature)"}}
            """
            return (201, Data(resp.utf8))
        }
    }

    func testEnrollEndToEnd() async throws {
        let (lib, secrets, _) = try makeLibrary()
        let fake = server()
        var pinnedWith: TLSFingerprint?
        let coord = EnrollmentCoordinator(library: lib) { pinnedWith = $0; return fake }
        let result = try await coord.enroll(invitation: invitation(), deviceName: "Test Mac", now: now)

        XCTAssertEqual(pinnedWith?.hex, TestData.fp, "enrollment must use TLS pinned to the invitation fp")
        let req = try XCTUnwrap(fake.requests.first)
        XCTAssertEqual(req.url?.absoluteString, "https://192.0.2.1:7443/v1/enroll")
        XCTAssertEqual(req.httpMethod, "POST")
        XCTAssertNil(req.value(forHTTPHeaderField: "Authorization"))
        let body = try JSONSerialization.jsonObject(with: req.httpBody!) as! [String: Any]
        XCTAssertEqual(body["code"] as? String, "Q7RM-4KXP-9TDA-H2WC")
        XCTAssertEqual(body["platform"] as? String, "macos")
        XCTAssertEqual(body["deviceName"] as? String, "Test Mac")
        XCTAssertNil(body["privateKey"])

        // Key filed under the device id; no pending key left behind.
        XCTAssertEqual(secrets.accounts, ["wg-device.dev_5b0c2f9e1a7d4c33"])
        XCTAssertEqual(try lib.keys.load(deviceId: "dev_5b0c2f9e1a7d4c33")?.publicKey, result.devicePublicKey)
        // Signing key pinned; profile saved and verifiable from disk.
        XCTAssertEqual(lib.pins.keys(workspace: "unimatch"), [TestData.signingKey(signer)])
        let stored = lib.profiles()
        XCTAssertEqual(stored.count, 1)
        XCTAssertTrue(stored[0].isVerified)
        XCTAssertTrue(lib.hasPrivateKey(stored[0]))
        let material = try lib.connectMaterial(for: stored[0])
        XCTAssertEqual(material.privateKey.publicKey, result.devicePublicKey)
        // The saved file has no private key in it.
        let file = String(decoding: try Data(contentsOf: stored[0].url), as: UTF8.self)
        XCTAssertFalse(file.contains(material.privateKey.exportBase64ForHelper()))

        // Delete removes the file and the key.
        try lib.delete(stored[0])
        XCTAssertEqual(lib.profiles().count, 0)
        XCTAssertEqual(secrets.accounts, [])
    }

    func testEnrollmentRefusedByServerLeavesNothing() async throws {
        let (lib, secrets, _) = try makeLibrary()
        let coord = EnrollmentCoordinator(library: lib) { _ in
            self.server(fail: (410, #"{"error":"invitation already used","code":"invitation_used","protocol":"hcg.vpn/1"}"#))
        }
        do {
            _ = try await coord.enroll(invitation: invitation(), deviceName: "Mac", now: now)
            XCTFail("expected failure")
        } catch let e as ManagementAPIError {
            XCTAssertEqual(e.httpStatus, 410)
            XCTAssertEqual(e.code, "invitation_used")
            XCTAssertTrue(e.enrollmentExplanation.contains("already used"))
        }
        XCTAssertEqual(secrets.accounts, [])
        XCTAssertEqual(lib.pins.workspaces, [])
        XCTAssertEqual(lib.profiles().count, 0)
    }

    func testEnrollmentRejectsProfileForAnotherKeyOrWorkspace() async throws {
        let (lib, secrets, _) = try makeLibrary()
        let other = WireGuardPrivateKey.generate().publicKey.base64
        let coord = EnrollmentCoordinator(library: lib) { _ in self.server(substituteKey: other) }
        do {
            _ = try await coord.enroll(invitation: invitation(), deviceName: "Mac", now: now)
            XCTFail("expected failure")
        } catch {
            XCTAssertEqual(error as? EnrollmentError, .profileForAnotherKey)
        }
        let coord2 = EnrollmentCoordinator(library: lib) { _ in self.server(profileWorkspace: "elsewhere") }
        do {
            _ = try await coord2.enroll(invitation: invitation(), deviceName: "Mac", now: now)
            XCTFail("expected failure")
        } catch {
            XCTAssertEqual(error as? EnrollmentError, .workspaceMismatch(expected: "unimatch", got: "elsewhere"))
        }
        XCTAssertEqual(secrets.accounts, [])
        XCTAssertEqual(lib.pins.workspaces, [])
    }

    func testExpiredInvitationIsNotSent() async throws {
        let (lib, _, _) = try makeLibrary()
        let fake = server()
        let coord = EnrollmentCoordinator(library: lib) { _ in fake }
        do {
            _ = try await coord.enroll(invitation: invitation(), deviceName: "Mac", now: RFC3339.parse("2026-11-28T00:00:00Z")!)
            XCTFail("expected expiry")
        } catch {
            guard case .expired? = error as? InvitationError else { return XCTFail("\(error)") }
        }
        XCTAssertTrue(fake.requests.isEmpty)
    }
}

final class ManagementClientTests: XCTestCase {
    func testPathsMethodsAndAuth() async throws {
        var seen: [(String, String, String?)] = []
        let fake = FakeTransport { req in
            seen.append((req.httpMethod ?? "", req.url!.absoluteString, req.httpBody.map { String(decoding: $0, as: UTF8.self) }))
            XCTAssertEqual(req.value(forHTTPHeaderField: "Authorization"), "Bearer tok")
            let path = req.url!.path
            switch path {
            case "/v1/admin/whoami": return (200, Data(#"{"subject":"admin","authority":"local-administration","permissions":{}}"#.utf8))
            case "/v1/admin/workspaces": return (200, Data(#"{"workspaces":[{"id":"unimatch"}]}"#.utf8))
            case "/v1/admin/workspaces/unimatch/devices": return (200, Data(#"{"devices":null}"#.utf8))
            case "/v1/admin/workspaces/unimatch/invitations": return (201, Data(#"{"id":"i","invitation":"hcgvpn1:x","expiresAt":"2026-11-27T12:15:00Z"}"#.utf8))
            case "/v1/admin/devices/dev_1/revoke": return (200, Data(#"{"device":{"id":"dev_1","workspace":"unimatch","publicKey":"k","status":"revoked"}}"#.utf8))
            case "/v1/admin/gateway/health": return (200, Data(#"{"status":"ok"}"#.utf8))
            case "/v1/admin/audit": return (200, Data(#"{"events":[]}"#.utf8))
            default:
                if path.hasPrefix("/v1/admin/workspaces/unimatch/members/") { return (200, Data(#"{"revokedDevices":["dev_1"]}"#.utf8)) }
                return (404, Data(#"{"error":"no such route","code":"not_found","protocol":"hcg.vpn/1"}"#.utf8))
            }
        }
        let c = try ManagementClient(baseURL: URL(string: "https://192.0.2.1:7443")!, transport: fake, token: AdminToken("tok"))
        _ = try await c.whoami()
        let workspaces = try await c.workspaces()
        XCTAssertEqual(workspaces.map(\.id), ["unimatch"])
        let devices = try await c.devices(workspace: "unimatch")
        XCTAssertEqual(devices, [])
        let inv = try await c.createInvitation(workspace: "unimatch", subject: "c@example.com", ttlMinutes: 15)
        XCTAssertEqual(inv.invitation, "hcgvpn1:x")
        let revoked = try await c.revokeDevice(id: "dev_1", reason: "lost")
        XCTAssertEqual(revoked.status, .revoked)
        let removed = try await c.removeMember(workspace: "unimatch", subject: "c@example.com")
        XCTAssertEqual(removed, ["dev_1"])
        _ = try await c.gatewayHealth()
        _ = try await c.audit(limit: 50)

        XCTAssertEqual(seen[3].0, "POST")
        XCTAssertEqual(seen[3].2, #"{"subject":"c@example.com","ttlMinutes":15}"#)
        XCTAssertEqual(seen[4].2, #"{"reason":"lost"}"#)
        XCTAssertEqual(seen[5].1, "https://192.0.2.1:7443/v1/admin/workspaces/unimatch/members/c@example.com/remove")
        XCTAssertEqual(seen[7].1, "https://192.0.2.1:7443/v1/admin/audit?limit=50")

        do {
            _ = try await c.devices(workspace: "nope")
            XCTFail("expected 404")
        } catch let e as ManagementAPIError {
            XCTAssertEqual(e.httpStatus, 404)
            XCTAssertEqual(e.code, "not_found")
        }
    }

    func testSegmentsArePercentEncoded() async throws {
        var url = ""
        let fake = FakeTransport { req in url = req.url!.absoluteString; return (200, Data(#"{"revokedDevices":[]}"#.utf8)) }
        let c = try ManagementClient(baseURL: URL(string: "https://h:1/")!, transport: fake, token: nil)
        _ = try await c.removeMember(workspace: "w", subject: "a/b?c#d e")
        XCTAssertEqual(url, "https://h:1/v1/admin/workspaces/w/members/a%2Fb%3Fc%23d%20e/remove")
    }

    func testRefusesPlainHTTP() {
        XCTAssertThrowsError(try ManagementClient(baseURL: URL(string: "http://h:1")!, transport: FakeTransport { _ in (200, Data()) }, token: nil))
    }
}

final class ProfileStoreTests: XCTestCase {
    let signer = Curve25519.Signing.PrivateKey()

    func testExportImportWithPinnedKey() throws {
        let dirA = try TestData.tempDir(), dirB = try TestData.tempDir()
        let pins = SigningKeyPins(defaults: nil)
        pins.pin(TestData.signingKey(signer), workspace: "unimatch")
        let storeA = ProfileStore(directory: dirA)
        let sp = try TestData.sign(TestData.profileJSON(devicePublicKey: WireGuardPrivateKey.generate().publicKey.base64), with: signer)
        try storeA.save(try ProfileVerifier.verify(sp, pins: pins))
        let stored = try XCTUnwrap(storeA.list(pins: pins).first)
        XCTAssertEqual(stored.url.lastPathComponent, "prf_0d1e.hcgvpn")
        let exported = dirA.appendingPathComponent("export.hcgvpn")
        try storeA.export(stored, to: exported)
        XCTAssertEqual(try HCGJSON.decoder().decode(SignedProfile.self, from: Data(contentsOf: exported)), sp)

        let storeB = ProfileStore(directory: dirB)
        let c = try storeB.prepareImport(from: exported, pins: pins)
        XCTAssertFalse(c.needsKeyConfirmation)
        try storeB.completeImport(c, pins: pins, confirmedSigningKey: nil)
        XCTAssertEqual(storeB.list(pins: pins).map(\.isVerified), [true])
    }

    func testImportWithUnpinnedKeyNeedsConfirmedKey() throws {
        let dir = try TestData.tempDir()
        let pins = SigningKeyPins(defaults: nil)
        let store = ProfileStore(directory: dir)
        let sp = try TestData.sign(TestData.profileJSON(devicePublicKey: WireGuardPrivateKey.generate().publicKey.base64), with: signer)
        let data = try HCGJSON.encoder().encode(sp)
        let c = try store.prepareImport(data: data, pins: pins)
        XCTAssertTrue(c.needsKeyConfirmation)
        XCTAssertEqual(c.keyId, TestData.signingKey(signer).keyId)
        XCTAssertEqual(c.preview?.workspace.id, "unimatch", "an unverified preview is available for display")

        XCTAssertThrowsError(try store.completeImport(c, pins: pins, confirmedSigningKey: nil))
        let wrong = TestData.signingKey(Curve25519.Signing.PrivateKey())
        XCTAssertThrowsError(try store.completeImport(c, pins: pins, confirmedSigningKey: wrong))
        XCTAssertEqual(pins.workspaces, [])

        try store.completeImport(c, pins: pins, confirmedSigningKey: TestData.signingKey(signer))
        XCTAssertEqual(pins.keys(workspace: "unimatch"), [TestData.signingKey(signer)])
        XCTAssertEqual(store.list(pins: pins).count, 1)
    }

    func testImportAgainstPinnedKeyCannotBeOverridden() throws {
        let pins = SigningKeyPins(defaults: nil)
        pins.pin(TestData.signingKey(signer), workspace: "unimatch")
        var sp = try TestData.sign(TestData.profileJSON(devicePublicKey: WireGuardPrivateKey.generate().publicKey.base64), with: signer)
        sp.payload = Base64URL.encode(TestData.profileJSON(devicePublicKey: "tampered"))
        let store = ProfileStore(directory: try TestData.tempDir())
        XCTAssertThrowsError(try store.prepareImport(data: try HCGJSON.encoder().encode(sp), pins: pins)) {
            XCTAssertEqual($0 as? ProfileVerificationError, .badSignature)
        }
    }

    func testImportRefusesNonProfiles() throws {
        let store = ProfileStore(directory: try TestData.tempDir())
        let pins = SigningKeyPins(defaults: nil)
        XCTAssertThrowsError(try store.prepareImport(data: Data("{}".utf8), pins: pins))
        XCTAssertThrowsError(try store.prepareImport(data: Data(#"{"format":"x","keyId":"a","payload":"b","signature":"c"}"#.utf8), pins: pins))
    }

    func testUnverifiedFilesAreListedWithAProblem() throws {
        let dir = try TestData.tempDir()
        let store = ProfileStore(directory: dir)
        let sp = try TestData.sign(TestData.profileJSON(devicePublicKey: "x"), with: signer)
        try ProfileStore.encodeFile(sp).write(to: dir.appendingPathComponent("a.hcgvpn"))
        let list = store.list(pins: SigningKeyPins(defaults: nil))
        XCTAssertEqual(list.count, 1)
        XCTAssertFalse(list[0].isVerified)
        XCTAssertNotNil(list[0].problem)
    }

    func testStatusFileReader() throws {
        let dir = try TestData.tempDir()
        let path = dir.appendingPathComponent("status.json").path
        XCTAssertNil(try StatusFileReader(path: path).read())
        try Data(#"{"format":"hcg.vpn.status/1","state":"degraded","detail":"no handshake for 200 s"}"#.utf8).write(to: URL(fileURLWithPath: path))
        XCTAssertEqual(try StatusFileReader(path: path).read()?.state, .degraded)
        try Data(#"{"format":"other","state":"degraded"}"#.utf8).write(to: URL(fileURLWithPath: path))
        XCTAssertThrowsError(try StatusFileReader(path: path).read())
    }

    func testRoutingSummaryFromProfile() throws {
        let sp = try TestData.sign(TestData.profileJSON(devicePublicKey: WireGuardPrivateKey.generate().publicKey.base64), with: signer)
        let v = try ProfileVerifier.verify(sp, signingKey: TestData.signingKey(signer))
        let r = RoutingSummary(profile: v.profile)
        XCTAssertEqual(r.tunnelRoutes, ["10.62.0.1/32", "10.30.0.0/24"])
        XCTAssertEqual(r.routesStatement, "Only these destinations go through the tunnel: 10.62.0.1/32, 10.30.0.0/24.")
        XCTAssertEqual(r.dnsStatement, "Only names under unimatch.hcg-vpn.internal are sent to 10.62.0.1. All other lookups use your normal DNS resolver.")
        XCTAssertTrue(RoutingSummary.everythingElseStatement.contains("does NOT use the VPN"))
    }
}
