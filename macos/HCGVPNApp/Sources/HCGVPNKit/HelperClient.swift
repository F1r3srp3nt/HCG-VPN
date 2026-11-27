import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Client for the `hcg-vpn helper` control socket (docs/CONTRACTS.md, "Local
/// helper control socket"): newline-delimited JSON, one request and one
/// response per connection.
///
/// The `connect` request carries the WireGuard private key. It is encoded,
/// written to the root-owned local socket and the request buffer is zeroed;
/// it is never logged or written to disk by this client.
public final class HelperClient: @unchecked Sendable {
    public let socketPath: String
    public let timeout: TimeInterval
    /// Responses larger than this are refused.
    public static let maxResponseBytes = 4 << 20

    public init(socketPath: String = HCGVPNProduct.helperSocketPath, timeout: TimeInterval = 45) {
        self.socketPath = socketPath
        self.timeout = timeout
    }

    /// True when the socket file exists (the helper has been installed and
    /// has run at least once). It may still be refusing connections.
    public var socketExists: Bool { FileManager.default.fileExists(atPath: socketPath) }

    public func status() async throws -> VPNStatus {
        try requireStatus(try await send(Op(op: "status")))
    }

    public func disconnect() async throws -> VPNStatus {
        try requireStatus(try await send(Op(op: "disconnect")))
    }

    public func diagnose() async throws -> DiagnosticsReport {
        let r = try await send(Op(op: "diagnose"))
        guard let report = r.report else { throw HelperError.protocolError("diagnose response without \"report\"") }
        return report
    }

    public func connect(signedProfile: SignedProfile, signingKey: SigningKey,
                        privateKey: WireGuardPrivateKey) async throws -> VPNStatus {
        let req = ConnectRequest(signedProfile: signedProfile, signingKey: signingKey.base64,
                                 privateKey: privateKey.exportBase64ForHelper())
        return try requireStatus(try await send(req))
    }

    // MARK: - wire

    struct Op: Encodable { let op: String }

    struct ConnectRequest: Encodable {
        let op = "connect"
        let signedProfile: SignedProfile
        let signingKey: String
        let privateKey: String

        enum CodingKeys: String, CodingKey { case op, signedProfile, signingKey, privateKey }
    }

    private func requireStatus(_ r: HelperResponse) throws -> VPNStatus {
        guard let s = r.status else { throw HelperError.protocolError("response without \"status\"") }
        return s
    }

    func send<T: Encodable>(_ request: T) async throws -> HelperResponse {
        var encoded = try HCGJSON.encoder().encode(request)
        encoded.append(0x0a)
        let buffer = WipeableBuffer(encoded)
        encoded.resetBytes(in: 0..<encoded.count)
        let path = socketPath
        let timeout = timeout
        let raw: Data = try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                defer { buffer.wipe() }
                do {
                    cont.resume(returning: try HelperClient.exchange(path: path, line: buffer.data, timeout: timeout))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
        let resp: HelperResponse
        do {
            resp = try HCGJSON.decoder().decode(HelperResponse.self, from: raw)
        } catch {
            throw HelperError.protocolError("the helper's reply is not a valid response")
        }
        guard resp.ok else {
            throw HelperError.refused(code: resp.code ?? "", message: resp.error ?? "the helper refused the request")
        }
        return resp
    }

    /// One blocking request/response exchange on a fresh connection.
    static func exchange(path: String, line: Data, timeout: TimeInterval) throws -> Data {
        let fd = try UnixSocket.connect(path: path, timeout: timeout)
        defer { close(fd) }
        try UnixSocket.writeAll(fd, line)
        return try UnixSocket.readLine(fd, limit: maxResponseBytes)
    }
}

/// Holds a request that may contain the private key; zeroed after sending.
/// (Best effort: JSON encoding makes intermediate copies Swift cannot wipe.)
final class WipeableBuffer: @unchecked Sendable {
    private(set) var data: Data
    init(_ data: Data) { self.data = data }
    func wipe() { data.resetBytes(in: 0..<data.count) }
}

public enum HelperError: Error, LocalizedError, Equatable {
    /// The socket does not exist: the helper is not installed or never started.
    case notInstalled(path: String)
    /// The socket exists but nothing accepts connections.
    case notRunning(path: String)
    /// This user may not open the socket (macOS: not in the `admin` group).
    case permissionDenied(path: String)
    case timeout
    case pathTooLong
    case io(String)
    case protocolError(String)
    /// `{"ok":false,"error":…,"code":…}`
    case refused(code: String, message: String)

    public var errorDescription: String? {
        switch self {
        case .notInstalled(let p):
            return "The HCG VPN helper is not installed or not running (no control socket at \(p)). Install it as described in docs/MACOS-APP.md."
        case .notRunning(let p):
            return "The HCG VPN helper is installed but not running (nothing is listening on \(p)). Start it with: sudo launchctl kickstart -k system/\(HCGVPNProduct.helperLaunchdLabel)"
        case .permissionDenied(let p):
            return "This account may not use the HCG VPN helper (\(p) is limited to the admin group)."
        case .timeout: return "The HCG VPN helper did not answer in time."
        case .pathTooLong: return "The helper socket path is too long."
        case .io(let m): return "Talking to the HCG VPN helper failed: \(m)"
        case .protocolError(let m): return "The HCG VPN helper sent an unexpected reply: \(m)"
        case .refused(let code, let message): return code.isEmpty ? message : "\(message) (\(code))"
        }
    }

    /// True for the states where the helper is simply not available.
    public var isUnavailable: Bool {
        switch self {
        case .notInstalled, .notRunning, .permissionDenied: return true
        default: return false
        }
    }
}

/// Minimal blocking AF_UNIX stream socket helpers (Darwin and Glibc).
enum UnixSocket {
    #if canImport(Glibc)
    static let streamType = Int32(SOCK_STREAM.rawValue)
    static let sendFlags = Int32(MSG_NOSIGNAL)
    #else
    static let streamType = SOCK_STREAM
    static let sendFlags: Int32 = 0
    #endif

    static func errorString(_ e: Int32) -> String { String(cString: strerror(e)) }

    static func makeAddress(_ path: String) throws -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard !bytes.isEmpty, bytes.count < capacity else { throw HelperError.pathTooLong }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (i, b) in bytes.enumerated() { buf[i] = b }
            buf[bytes.count] = 0
        }
        #if canImport(Darwin)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        #endif
        return addr
    }

    static func setTimeouts(_ fd: Int32, _ timeout: TimeInterval) {
        var tv = timeval()
        tv.tv_sec = .init(Int(timeout))
        tv.tv_usec = .init(Int((timeout - floor(timeout)) * 1_000_000))
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        #if canImport(Darwin)
        var on: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        #endif
    }

    static func connect(path: String, timeout: TimeInterval) throws -> Int32 {
        var addr = try makeAddress(path)
        let fd = socket(AF_UNIX, streamType, 0)
        guard fd >= 0 else { throw HelperError.io("socket: \(errorString(errno))") }
        setTimeouts(fd, timeout)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                #if canImport(Darwin)
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                #else
                Glibc.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                #endif
            }
        }
        if rc != 0 {
            let e = errno
            close(fd)
            switch e {
            case ENOENT, ENOTDIR: throw HelperError.notInstalled(path: path)
            case ECONNREFUSED: throw HelperError.notRunning(path: path)
            case EACCES, EPERM: throw HelperError.permissionDenied(path: path)
            default: throw HelperError.io("connect: \(errorString(e))")
            }
        }
        return fd
    }

    static func writeAll(_ fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
            var off = 0
            while off < buf.count {
                let n = send(fd, buf.baseAddress! + off, buf.count - off, sendFlags)
                if n < 0 {
                    let e = errno
                    if e == EINTR { continue }
                    if e == EAGAIN || e == EWOULDBLOCK { throw HelperError.timeout }
                    throw HelperError.io("write: \(errorString(e))")
                }
                off += n
            }
        }
    }

    /// Reads up to and excluding the first newline (or EOF).
    static func readLine(_ fd: Int32, limit: Int) throws -> Data {
        var out = Data()
        var chunk = [UInt8](repeating: 0, count: 16 << 10)
        while true {
            let n = chunk.withUnsafeMutableBytes { recv(fd, $0.baseAddress!, $0.count, 0) }
            if n < 0 {
                let e = errno
                if e == EINTR { continue }
                if e == EAGAIN || e == EWOULDBLOCK { throw HelperError.timeout }
                throw HelperError.io("read: \(errorString(e))")
            }
            if n == 0 { break }
            if let nl = chunk[0..<n].firstIndex(of: 0x0a) {
                out.append(contentsOf: chunk[0..<nl])
                return out
            }
            out.append(contentsOf: chunk[0..<n])
            if out.count > limit { throw HelperError.protocolError("response larger than \(limit) bytes") }
        }
        guard !out.isEmpty else { throw HelperError.protocolError("the helper closed the connection without replying") }
        return out
    }
}
