import Foundation
import XCTest
@testable import HCGVPNKit
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// A one-shot fake helper: accepts `count` connections on a Unix socket,
/// records each request line and answers with `reply(request)`.
final class FakeHelper: @unchecked Sendable {
    let path: String
    private let fd: Int32
    private let lock = NSLock()
    private var _received: [String] = []
    private let done = DispatchSemaphore(value: 0)

    var received: [String] { lock.lock(); defer { lock.unlock() }; return _received }

    init(count: Int, reply: @escaping (String) -> String) throws {
        path = "/tmp/hcgvpn-\(UUID().uuidString.prefix(8)).sock"
        var addr = try UnixSocket.makeAddress(path)
        fd = socket(AF_UNIX, UnixSocket.streamType, 0)
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, size) } }
        guard rc == 0, listen(fd, 4) == 0 else { throw HelperError.io("bind/listen failed") }
        let listener = fd
        Thread.detachNewThread { [self] in
            for _ in 0..<count {
                let c = accept(listener, nil, nil)
                guard c >= 0 else { break }
                if let line = try? UnixSocket.readLine(c, limit: 1 << 20) {
                    let s = String(decoding: line, as: UTF8.self)
                    lock.lock(); _received.append(s); lock.unlock()
                    try? UnixSocket.writeAll(c, Data((reply(s) + "\n").utf8))
                }
                close(c)
            }
            done.signal()
        }
    }

    private var finished = false

    /// Waits for the server thread, then removes the socket. Idempotent.
    func finish() {
        lock.lock()
        let first = !finished
        finished = true
        lock.unlock()
        guard first else { return }
        _ = done.wait(timeout: .now() + 5)
        close(fd)
        unlink(path)
    }
}

final class HelperClientTests: XCTestCase {
    let statusJSON = #"{"format":"hcg.vpn.status/1","state":"connected","interface":"utun7","routes":["10.62.0.1/32"],"rxBytes":5}"#

    func testStatusDisconnectDiagnose() async throws {
        let helper = try FakeHelper(count: 3) { req in
            if req.contains("diagnose") {
                return #"{"ok":true,"report":{"format":"hcg.vpn.diagnostics/1","generatedAt":"2026-11-27T12:03:00Z","checks":[{"id":"routes.split","title":"Split routes","result":"pass","detail":""}]}}"#
            }
            return #"{"ok":true,"status":"# + self.statusJSON + "}"
        }
        defer { helper.finish() }
        let client = HelperClient(socketPath: helper.path, timeout: 5)
        XCTAssertTrue(client.socketExists)
        let s = try await client.status()
        XCTAssertEqual(s.state, .connected)
        XCTAssertEqual(s.interface, "utun7")
        _ = try await client.disconnect()
        let r = try await client.diagnose()
        XCTAssertEqual(r.checks.first?.id, "routes.split")
        helper.finish()
        XCTAssertEqual(helper.received, [#"{"op":"status"}"#, #"{"op":"disconnect"}"#, #"{"op":"diagnose"}"#])
    }

    func testConnectRequestShape() async throws {
        let helper = try FakeHelper(count: 1) { _ in #"{"ok":true,"status":"# + self.statusJSON + "}" }
        defer { helper.finish() }
        let signer = Curve25519.Signing.PrivateKey()
        let device = WireGuardPrivateKey.generate()
        let sp = try TestData.sign(TestData.profileJSON(devicePublicKey: device.publicKey.base64), with: signer)
        let client = HelperClient(socketPath: helper.path, timeout: 5)
        _ = try await client.connect(signedProfile: sp, signingKey: TestData.signingKey(signer), privateKey: device)
        helper.finish()
        let line = try XCTUnwrap(helper.received.first)
        XCTAssertFalse(line.contains("\n"))
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any])
        XCTAssertEqual(obj["op"] as? String, "connect")
        XCTAssertEqual(obj["signingKey"] as? String, TestData.signingKey(signer).base64)
        XCTAssertEqual(obj["privateKey"] as? String, device.exportBase64ForHelper())
        let spObj = try XCTUnwrap(obj["signedProfile"] as? [String: String])
        XCTAssertEqual(spObj["payload"], sp.payload)
        XCTAssertEqual(spObj["signature"], sp.signature)
        XCTAssertEqual(spObj["keyId"], sp.keyId)
        XCTAssertEqual(spObj["format"], "hcg.vpn.signed-profile/1")
    }

    func testHelperRefusal() async throws {
        let helper = try FakeHelper(count: 1) { _ in #"{"ok":false,"error":"profile signature invalid","code":"invalid_request"}"# }
        defer { helper.finish() }
        do {
            _ = try await HelperClient(socketPath: helper.path, timeout: 5).status()
            XCTFail("expected refusal")
        } catch let e as HelperError {
            XCTAssertEqual(e, .refused(code: "invalid_request", message: "profile signature invalid"))
        }
    }

    func testGarbageReply() async throws {
        let helper = try FakeHelper(count: 1) { _ in "this is not json" }
        defer { helper.finish() }
        do {
            _ = try await HelperClient(socketPath: helper.path, timeout: 5).status()
            XCTFail("expected protocol error")
        } catch let e as HelperError {
            guard case .protocolError = e else { return XCTFail("\(e)") }
        }
    }

    func testNotInstalled() async throws {
        let path = "/tmp/hcgvpn-missing-\(UUID().uuidString.prefix(8)).sock"
        let client = HelperClient(socketPath: path, timeout: 2)
        XCTAssertFalse(client.socketExists)
        do {
            _ = try await client.status()
            XCTFail("expected notInstalled")
        } catch let e as HelperError {
            XCTAssertEqual(e, .notInstalled(path: path))
            XCTAssertTrue(e.isUnavailable)
        }
    }

    func testNotRunning() async throws {
        // A socket file with no listener: bind, then close without listening.
        let path = "/tmp/hcgvpn-stale-\(UUID().uuidString.prefix(8)).sock"
        var addr = try UnixSocket.makeAddress(path)
        let fd = socket(AF_UNIX, UnixSocket.streamType, 0)
        _ = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        close(fd)
        defer { unlink(path) }
        do {
            _ = try await HelperClient(socketPath: path, timeout: 2).status()
            XCTFail("expected notRunning")
        } catch let e as HelperError {
            XCTAssertEqual(e, .notRunning(path: path))
        }
    }

    func testPathTooLong() async {
        let client = HelperClient(socketPath: "/tmp/" + String(repeating: "x", count: 200), timeout: 1)
        do {
            _ = try await client.status()
            XCTFail("expected pathTooLong")
        } catch {
            XCTAssertEqual(error as? HelperError, .pathTooLong)
        }
    }

    /// Opt-in: talks to a real `hcg-vpn helper` whose socket is named by
    /// `HCGVPN_LIVE_HELPER_SOCKET`. Only read-only ops plus a `connect` that the
    /// helper must refuse (signed with a key other than the one supplied), so
    /// no tunnel is created.
    func testLiveHelperIfConfigured() async throws {
        guard let path = ProcessInfo.processInfo.environment["HCGVPN_LIVE_HELPER_SOCKET"], !path.isEmpty else {
            throw XCTSkip("set HCGVPN_LIVE_HELPER_SOCKET to test against a running helper")
        }
        let client = HelperClient(socketPath: path, timeout: 20)
        let status = try await client.status()
        XCTAssertEqual(status.format, ContractFormat.status)
        let report = try await client.diagnose()
        XCTAssertEqual(report.format, ContractFormat.diagnostics)
        XCTAssertFalse(report.checks.isEmpty)
        for c in report.checks { XCTAssertNotEqual(c.result, .unknown, c.id) }

        let signer = Curve25519.Signing.PrivateKey()
        let device = WireGuardPrivateKey.generate()
        let sp = try TestData.sign(TestData.profileJSON(devicePublicKey: device.publicKey.base64), with: signer)
        let wrongKey = TestData.signingKey(Curve25519.Signing.PrivateKey())
        do {
            _ = try await client.connect(signedProfile: sp, signingKey: wrongKey, privateKey: device)
            XCTFail("the helper accepted a profile that does not verify")
        } catch let e as HelperError {
            guard case .refused = e else { return XCTFail("\(e)") }
        }
    }
}
