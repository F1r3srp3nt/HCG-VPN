#if canImport(Security) && canImport(Darwin)
import Foundation
import Security

/// An HTTPS transport that accepts a server **only** when the SHA-256 of the
/// leaf certificate's DER SubjectPublicKeyInfo equals the pinned fingerprint.
///
/// The management API uses a self-signed ECDSA certificate, so chain and host
/// name validation are replaced by the pin (docs/CONTRACTS.md, "Invitation",
/// rule 2). There is no fallback: a mismatch, an unsupported key type, or any
/// other authentication challenge cancels the connection.
public final class PinnedSession: HTTPTransport, @unchecked Sendable {
    public let pin: TLSFingerprint
    private let delegate: PinningDelegate
    private let session: URLSession

    public init(pin: TLSFingerprint, timeout: TimeInterval = 20) {
        self.pin = pin
        delegate = PinningDelegate(pin: pin)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.urlCredentialStorage = nil
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout * 3
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        // The session retains its delegate until invalidated.
        session.finishTasksAndInvalidate()
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, resp) = try await session.data(for: request)
            guard let http = resp as? HTTPURLResponse else {
                throw ClientError.unexpectedResponse("not an HTTP response")
            }
            return (data, http)
        } catch {
            // A cancelled handshake after a pin failure: report the pin failure.
            if let failure = delegate.lastFailure, let code = (error as? URLError)?.code,
               [URLError.Code.cancelled, .secureConnectionFailed, .serverCertificateUntrusted].contains(code) {
                throw failure
            }
            throw error
        }
    }
}

public enum PinningError: Error, LocalizedError, Equatable {
    case mismatch(expected: String, observed: String)
    case unsupportedKey(String)
    case noCertificate

    public var errorDescription: String? {
        switch self {
        case .mismatch(let e, let o):
            return "The server's TLS key does not match the pinned fingerprint. Expected \(Hex.grouped(String(e.prefix(16))))…, got \(Hex.grouped(String(o.prefix(16))))…. The connection was refused."
        case .unsupportedKey(let k):
            return "The server's certificate uses an unsupported key (\(k)); HCG VPN pins ECDSA P-256 keys. The connection was refused."
        case .noCertificate:
            return "The server presented no certificate. The connection was refused."
        }
    }
}

final class PinningDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    let pin: TLSFingerprint
    private let lock = NSLock()
    private var _lastFailure: PinningError?

    var lastFailure: PinningError? {
        lock.lock(); defer { lock.unlock() }
        return _lastFailure
    }

    init(pin: TLSFingerprint) { self.pin = pin }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        switch Self.evaluate(trust: trust, pin: pin) {
        case .success:
            completionHandler(.useCredential, URLCredential(trust: trust))
        case .failure(let f):
            lock.lock(); _lastFailure = f; lock.unlock()
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    /// Computes the leaf certificate's SPKI fingerprint and compares it.
    static func evaluate(trust: SecTrust, pin: TLSFingerprint) -> Result<Void, PinningError> {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else {
            return .failure(.noCertificate)
        }
        guard let spki = spkiDER(of: leaf) else {
            return .failure(.unsupportedKey(keyDescription(leaf)))
        }
        if pin.matches(spkiDER: spki) { return .success(()) }
        return .failure(.mismatch(expected: pin.hex, observed: TLSFingerprint.of(spkiDER: spki).hex))
    }

    /// DER SubjectPublicKeyInfo for an EC P-256 (or P-384) certificate key.
    static func spkiDER(of cert: SecCertificate) -> Data? {
        guard let key = SecCertificateCopyKey(cert),
              let attrs = SecKeyCopyAttributes(key) as? [String: Any],
              let type = attrs[kSecAttrKeyType as String] as? String,
              type == (kSecAttrKeyTypeECSECPrimeRandom as String),
              let point = SecKeyCopyExternalRepresentation(key, nil) as Data?
        else { return nil }
        return SPKI.ecDER(uncompressedPoint: point)
    }

    static func keyDescription(_ cert: SecCertificate) -> String {
        guard let key = SecCertificateCopyKey(cert),
              let attrs = SecKeyCopyAttributes(key) as? [String: Any] else { return "unknown" }
        let type = attrs[kSecAttrKeyType as String] as? String ?? "?"
        let bits = attrs[kSecAttrKeySizeInBits as String].map { "\($0)" } ?? "?"
        if type == (kSecAttrKeyTypeRSA as String) { return "RSA \(bits)" }
        return "\(type) \(bits)"
    }
}
#endif
