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

enum TestData {
    /// `testdata/contracts/` at the repository root (shared with the Go side).
    /// `HCGVPN_CONTRACTS_DIR` points the tests at another fixture directory.
    static var contractsDir: URL {
        if let dir = ProcessInfo.processInfo.environment["HCGVPN_CONTRACTS_DIR"], !dir.isEmpty {
            return URL(fileURLWithPath: dir, isDirectory: true)
        }
        return URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // HCGVPNKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // HCGVPNApp
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("testdata/contracts", isDirectory: true)
    }

    /// Contents of a shared fixture, or `XCTSkip` when it is not there yet.
    static func fixture(_ name: String) throws -> Data {
        let url = contractsDir.appendingPathComponent(name)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("shared fixture \(url.path) is not present")
        }
        return try Data(contentsOf: url)
    }

    static let fp = String(repeating: "ab", count: 32)

    /// The profile example from docs/CONTRACTS.md with real keys filled in.
    static func profileJSON(devicePublicKey: String, gatewayKey: String = Data(repeating: 7, count: 32).base64EncodedString(),
                            workspace: String = "unimatch",
                            allowedIPs: [String] = ["10.62.0.1/32", "10.30.0.0/24"],
                            mailAllowedIPs: [String] = [],
                            mode: String = "split", format: String = "hcg.vpn.profile/1",
                            deviceId: String = "dev_5b0c2f9e1a7d4c33", fp: String = TestData.fp) -> Data {
        func list(_ a: [String]) -> String { "[" + a.map { "\"\($0)\"" }.joined(separator: ",") + "]" }
        let s = """
        {
          "format": "\(format)",
          "product": "hcg.vpn",
          "profileId": "prf_0d1e",
          "issuedAt": "2026-11-27T12:01:00Z",
          "workspace": {"id": "\(workspace)", "name": "Unimatch Collaborators"},
          "device": {"id": "\(deviceId)", "name": "Example MacBook Pro", "publicKey": "\(devicePublicKey)"},
          "interface": {"addresses": ["10.62.0.2/32"], "mtu": 1420},
          "dns": {"servers": ["10.62.0.1"], "matchDomains": ["unimatch.hcg-vpn.internal"]},
          "gateway": {"id": "gw-test-1", "publicKey": "\(gatewayKey)", "endpoint": "192.0.2.1:51822", "persistentKeepalive": 25},
          "routes": {"mode": "\(mode)", "allowedIPs": \(list(allowedIPs))},
          "mailRoute": {"allowedIPs": \(list(mailAllowedIPs))},
          "management": {"api": "https://192.0.2.1:7443", "tlsFingerprint": "\(fp)"}
        }
        """
        return Data(s.utf8)
    }

    static func sign(_ payload: Data, with key: Curve25519.Signing.PrivateKey) throws -> SignedProfile {
        let sig = try key.signature(for: payload)
        let pub = try SigningKey(rawRepresentation: key.publicKey.rawRepresentation)
        return SignedProfile(keyId: pub.keyId, payload: Base64URL.encode(payload), signature: Base64URL.encode(sig))
    }

    static func signingKey(_ key: Curve25519.Signing.PrivateKey) -> SigningKey {
        try! SigningKey(rawRepresentation: key.publicKey.rawRepresentation)
    }

    static func tempDir() throws -> URL {
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("hcgvpn-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }
}

/// An HTTPTransport answering from a closure, recording requests.
final class FakeTransport: HTTPTransport, @unchecked Sendable {
    typealias Handler = (URLRequest) throws -> (Int, Data)
    var handler: Handler
    private(set) var requests: [URLRequest] = []

    init(_ handler: @escaping Handler) { self.handler = handler }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let (code, body) = try handler(request)
        let resp = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: "HTTP/1.1",
                                   headerFields: ["Content-Type": "application/json"])!
        return (body, resp)
    }
}
