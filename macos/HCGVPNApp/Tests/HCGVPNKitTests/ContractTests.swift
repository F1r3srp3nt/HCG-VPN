import Foundation
import XCTest
@testable import HCGVPNKit

/// Decodes the examples printed in docs/CONTRACTS.md, plus the shapes Go
/// produces in practice (null slices, omitted fields, nanosecond times).
final class ContractTests: XCTestCase {
    func decode<T: Decodable>(_ t: T.Type, _ s: String) throws -> T {
        try HCGJSON.decoder().decode(t, from: Data(s.utf8))
    }

    func testErrorBody() throws {
        let e = try decode(APIErrorBody.self, #"{"error": "human readable message", "code": "stable_code", "protocol": "hcg.vpn/1"}"#)
        XCTAssertEqual(e.code, "stable_code")
        XCTAssertEqual(e.protocolLabel, "hcg.vpn/1")
        let out = String(decoding: try HCGJSON.encoder().encode(e), as: UTF8.self)
        XCTAssertTrue(out.contains(#""protocol":"hcg.vpn/1""#))
    }

    func testDevice() throws {
        let d = try decode(Device.self, """
        {"id": "dev_5b0c2f9e1a7d4c33","workspace": "unimatch","subject": "collaborator@example.com",
         "name": "Example MacBook Pro","platform": "macos","publicKey": "AAAA","address": "10.62.0.2",
         "status": "active","createdAt": "2026-11-27T12:01:00Z","revokedAt": null,"revokedReason": "",
         "lastHandshakeAt": null}
        """)
        XCTAssertEqual(d.status, .active)
        XCTAssertNil(d.revokedAt)
        XCTAssertEqual(d.createdAt, RFC3339.parse("2026-11-27T12:01:00Z"))
        let revoked = try decode(Device.self, """
        {"id":"d","workspace":"w","publicKey":"k","status":"revoked","createdAt":"2026-11-27T12:01:00.123456789Z",
         "revokedAt":"2026-11-27T13:00:00+01:00"}
        """)
        XCTAssertEqual(revoked.status, .revoked)
        XCTAssertEqual(revoked.revokedAt, RFC3339.parse("2026-11-27T12:00:00Z"))
        XCTAssertEqual(revoked.revokedReason, "")
    }

    func testStatusExample() throws {
        let s = try decode(VPNStatus.self, """
        {
          "format": "hcg.vpn.status/1", "product": "hcg.vpn", "version": "0.1.0-dev", "state": "connected", "detail": "",
          "workspace": {"id": "unimatch", "name": "Unimatch Collaborators"}, "deviceId": "dev_5b0c", "interface": "utun7",
          "addresses": ["10.62.0.2/32"], "gateway": {"endpoint": "192.0.2.1:51822", "publicKey": "x"},
          "lastHandshakeAt": "2026-11-27T12:02:10Z", "rxBytes": 1234, "txBytes": 5678,
          "routes": ["10.62.0.1/32", "10.30.0.0/24"],
          "dns": {"servers": ["10.62.0.1"], "matchDomains": ["unimatch.hcg-vpn.internal"]},
          "mailRoute": {"active": false, "allowedIPs": []}, "updatedAt": "2026-11-27T12:02:11Z"
        }
        """)
        XCTAssertEqual(s.state, .connected)
        XCTAssertEqual(s.interface, "utun7")
        XCTAssertEqual(s.rxBytes, 1234)
        XCTAssertEqual(s.txBytes, 5678)
        XCTAssertEqual(s.routes, ["10.62.0.1/32", "10.30.0.0/24"])
        let summary = RoutingSummary(status: s)
        XCTAssertTrue(summary.routesStatement.contains("10.30.0.0/24"))
        XCTAssertTrue(summary.dnsStatement.contains("unimatch.hcg-vpn.internal"))
    }

    func testMinimalDisconnectedStatusWithGoNulls() throws {
        let s = try decode(VPNStatus.self, """
        {"format":"hcg.vpn.status/1","state":"disconnected","workspace":null,"addresses":null,"routes":null,
         "dns":null,"lastHandshakeAt":null,"gateway":null}
        """)
        XCTAssertEqual(s.state, .disconnected)
        XCTAssertEqual(s.addresses, [])
        XCTAssertNil(s.workspace)
        let unknown = try decode(VPNStatus.self, #"{"format":"hcg.vpn.status/1","state":"warp-speed"}"#)
        XCTAssertEqual(unknown.state, .unknown)
    }

    func testDiagnostics() throws {
        let r = try decode(DiagnosticsReport.self, """
        {"format": "hcg.vpn.diagnostics/1", "generatedAt": "2026-11-27T12:03:00Z",
         "checks": [{"id": "tunnel.handshake", "title": "Gateway handshake", "result": "pass", "detail": "last handshake 12 s ago"},
                    {"id": "dns.match", "title": "Split DNS", "result": "warn", "detail": ""},
                    {"id": "management.tls", "title": "Management TLS", "result": "fail"},
                    {"id": "hcg-server.identity", "title": "HCG Server", "result": "skip", "detail": "not configured"}]}
        """)
        XCTAssertEqual(r.checks.map(\.result), [.pass, .warn, .fail, .skip])
        let text = r.redactedText()
        XCTAssertTrue(text.contains("[PASS] Gateway handshake (tunnel.handshake): last handshake 12 s ago"))
        XCTAssertTrue(text.contains("1 pass, 1 warn, 1 fail, 1 skip"))
    }

    func testHelperResponses() throws {
        let ok = try decode(HelperResponse.self, #"{"ok":true,"status":{"format":"hcg.vpn.status/1","state":"connecting"}}"#)
        XCTAssertEqual(ok.status?.state, .connecting)
        let bad = try decode(HelperResponse.self, #"{"ok":false,"error":"profile signature invalid","code":"invalid_request"}"#)
        XCTAssertFalse(bad.ok)
        XCTAssertEqual(bad.code, "invalid_request")
    }

    func testWorkspace() throws {
        let w = try decode(Workspace.self, """
        {"id":"unimatch","name":"Unimatch Collaborators","subnet":"10.62.0.0/24","gatewayAddress":"10.62.0.1",
         "listenPort":51822,"dnsDomain":"unimatch.hcg-vpn.internal","allowPeerToPeer":false,"requireDeviceTrust":false,
         "resources":[{"name":"unimatch-dev","cidr":"10.30.0.0/24","protocol":"tcp","ports":[80,443],"purpose":"service"}],
         "activeDevices":1,"revokedDevices":0}
        """)
        XCTAssertEqual(w.resources.first?.protocolName, "tcp")
        XCTAssertEqual(w.resources.first?.ports, [80, 443])
        XCTAssertEqual(w.listenPort, 51822)
        let sparse = try decode(Workspace.self, #"{"id":"x","resources":null}"#)
        XCTAssertEqual(sparse.resources, [])
        XCTAssertEqual(sparse.displayName, "x")
    }

    func testGatewayHealth() throws {
        let g = try decode(GatewayHealth.self, """
        {"format":"hcg.vpn.gateway-health/1","gatewayId":"gw-test-1","status":"ok","checkedAt":"2026-11-27T12:03:00Z",
         "ipForwarding":true,"firewall":{"backend":"nftables","loaded":true,"rulesetSha256":"abc"},
         "interfaces":[{"workspace":"unimatch","name":"hcgv-unimatch","up":true,"listenPort":51822,"peers":1,
           "peersWithRecentHandshake":1,"dnsListening":true}],
         "problems":[]}
        """)
        XCTAssertEqual(g.interfaces.first?.name, "hcgv-unimatch")
        XCTAssertEqual(g.firewall?.backend, "nftables")
        let withProblems = try decode(GatewayHealth.self, #"{"status":"degraded","problems":["ip forwarding off",{"code":"dns","message":"resolver down"}]}"#)
        XCTAssertEqual(withProblems.problems.map(\.description), ["ip forwarding off", "dns: resolver down"])
        let nullProblems = try decode(GatewayHealth.self, #"{"status":"ok","problems":null,"interfaces":null}"#)
        XCTAssertEqual(nullProblems.problems, [])
    }

    func testAdminShapes() throws {
        let who = try decode(WhoAmI.self, #"{"subject":"admin@local","authority":"local-administration","permissions":{"unimatch":["vpn.connect","vpn.devices.manage"]}}"#)
        XCTAssertTrue(who.has(Permission.devicesManage, in: "unimatch"))
        XCTAssertFalse(who.has(Permission.gatewaysAdmin, in: "unimatch"))
        XCTAssertTrue(who.hasAnywhere(Permission.connect))
        let inv = try decode(InvitationCreated.self, #"{"id":"inv_1","invitation":"hcgvpn1:abc","expiresAt":"2026-11-27T12:15:00Z"}"#)
        XCTAssertFalse(inv.description.contains("hcgvpn1:abc"))
        let removed = try decode(MemberRemoveResponse.self, #"{"revokedDevices":null}"#)
        XCTAssertEqual(removed.revokedDevices, [])
        let audit = try decode(AuditLog.self, #"{"events":[{"at":"2026-11-27T12:00:00Z","actor":"admin","action":"device.revoked","workspace":"unimatch","target":"dev_1","detail":"lost laptop"}]}"#)
        XCTAssertEqual(audit.events.first?.action, "device.revoked")
        let health = try decode(ServiceHealth.self, #"{"status":"ok","product":"hcg.vpn","version":"0.1.0-dev","protocol":"hcg.vpn/1"}"#)
        XCTAssertEqual(health.protocolLabel, "hcg.vpn/1")
    }

    func testEnrollRequestEncoding() throws {
        let r = EnrollRequest(code: "Q7RM-4KXP-9TDA-H2WC", publicKey: "a/b+c=", deviceName: "Mac", uem: UEMEvidence())
        let obj = try JSONSerialization.jsonObject(with: try HCGJSON.encoder().encode(r)) as! [String: Any]
        XCTAssertEqual(obj["platform"] as? String, "macos")
        XCTAssertEqual(obj["clientVersion"] as? String, "0.1.0-dev")
        XCTAssertEqual(obj["publicKey"] as? String, "a/b+c=")
        XCTAssertEqual((obj["uem"] as? [String: String])?["deviceId"], "")
        let raw = String(decoding: try HCGJSON.encoder().encode(r), as: UTF8.self)
        XCTAssertTrue(raw.contains("a/b+c="), "slashes must not be escaped")
    }
}

final class EncodingTests: XCTestCase {
    func testBase64URL() {
        let data = Data([0xfb, 0xff, 0xfe, 0x00, 0x01])
        XCTAssertEqual(Base64URL.encode(data), "-__-AAE")
        XCTAssertEqual(Base64URL.decode("-__-AAE"), data)
        XCTAssertEqual(Base64URL.decode("-__-AAE="), data)
        XCTAssertNil(Base64URL.decode("+//+AAE"))
        XCTAssertNil(Base64URL.decode("A"))
        for n in 0..<40 {
            let d = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 37) })
            XCTAssertEqual(Base64URL.decode(Base64URL.encode(d)), d)
            XCTAssertFalse(Base64URL.encode(d).contains("="))
        }
    }

    func testRFC3339() {
        XCTAssertEqual(RFC3339.parse("1970-01-01T00:00:00Z")?.timeIntervalSince1970, 0)
        XCTAssertEqual(RFC3339.parse("2026-11-27T12:00:00Z")?.timeIntervalSince1970, 1_795_780_800)
        XCTAssertEqual(RFC3339.parse("2026-11-27T13:00:00+01:00"), RFC3339.parse("2026-11-27T12:00:00Z"))
        XCTAssertEqual(RFC3339.parse("2026-11-27T12:00:00.5Z")?.timeIntervalSince1970, 1_795_780_800.5)
        XCTAssertNotNil(RFC3339.parse("2026-11-27T12:00:00.123456789Z"))
        XCTAssertNotNil(RFC3339.parse("2024-02-29T00:00:00Z"))
        for bad in ["", "2026-11-27", "2026-11-27T12:00:00", "2026-13-01T00:00:00Z", "2025-02-29T00:00:00Z",
                    "2026-11-27T24:00:00Z", "2026-11-27T12:00:00.Z", "2026-11-27T12:00:00Zjunk"] {
            XCTAssertNil(RFC3339.parse(bad), bad)
        }
        XCTAssertEqual(RFC3339.format(Date(timeIntervalSince1970: 1_795_780_800.9)), "2026-11-27T12:00:00Z")
        XCTAssertEqual(RFC3339.format(Date(timeIntervalSince1970: 0)), "1970-01-01T00:00:00Z")
        XCTAssertEqual(RFC3339.format(RFC3339.parse("2000-02-29T23:59:59Z")!), "2000-02-29T23:59:59Z")
    }

    func testIPPrefix() {
        XCTAssertEqual(IPPrefix("10.30.0.7/24")?.description, "10.30.0.0/24")
        XCTAssertEqual(IPPrefix("::/0")?.length, 0)
        XCTAssertEqual(IPPrefix("fd00::1/64")?.isIPv6, true)
        XCTAssertEqual(IPPrefix("::ffff:10.0.0.1/128")?.isIPv6, true)
        for bad in ["10.0.0.1", "10.0.0.1/33", "10.0.0/8", "::/129", "10.0.0.01/32", "1:2:3:4:5:6:7:8:9/64", "x/1", "10.0.0.1/-1"] {
            XCTAssertNil(IPPrefix(bad), bad)
        }
        XCTAssertTrue(IPPrefix("10.30.0.0/24")!.contains(IPPrefix("10.30.0.9/32")!))
        XCTAssertFalse(IPPrefix("10.30.0.0/24")!.contains(IPPrefix("10.30.0.0/16")!))
        XCTAssertFalse(IPPrefix("10.30.0.0/24")!.contains(IPPrefix("::/128")!))
    }

    func testRedactor() {
        let key = WireGuardPrivateKey.generate().exportBase64ForHelper()
        let text = """
        private \(key) end
        invite hcgvpn1:eyJ2IjoxfQ and code Q7RM-4KXP-9TDA-H2WC
        Authorization: Bearer abc.def-123
        address 10.62.0.2/32 fp \(TestData.fp)
        """
        let r = Redactor.redact(text)
        XCTAssertFalse(r.contains(key))
        XCTAssertFalse(r.contains("eyJ2IjoxfQ"))
        XCTAssertFalse(r.contains("Q7RM"))
        XCTAssertFalse(r.contains("abc.def-123"))
        XCTAssertTrue(r.contains("10.62.0.2/32"))
        XCTAssertTrue(r.contains(TestData.fp), "fingerprints are not secret")
    }

    func testLenientDefaults() throws {
        struct T: Codable, Equatable {
            @Lenient var list: [String]
            @Lenient var text: String
            @Lenient var n: Int64
        }
        let t = try HCGJSON.decoder().decode(T.self, from: Data(#"{"list":null}"#.utf8))
        XCTAssertEqual(t, T(list: [], text: "", n: 0))
        XCTAssertThrowsError(try HCGJSON.decoder().decode(T.self, from: Data(#"{"list":"x"}"#.utf8)))
    }
}
