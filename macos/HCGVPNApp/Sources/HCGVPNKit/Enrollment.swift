import Foundation

/// Joins a workspace with an invitation:
///
/// 1. re-check the invitation (version, https, fingerprint, expiry);
/// 2. generate a WireGuard key and keep it in the secret store;
/// 3. `POST /v1/enroll` over TLS pinned to the invitation's `fp`;
/// 4. verify the returned signed profile with the returned signing key and
///    check that it is for this key, this workspace and this server;
/// 5. pin the signing key for the workspace, file the key under the device id
///    and save the profile.
///
/// On any failure the generated key is deleted and nothing is pinned or saved.
public final class EnrollmentCoordinator {
    public typealias TransportFactory = (TLSFingerprint) -> HTTPTransport

    public let library: ProfileLibrary
    private let makeTransport: TransportFactory

    public init(library: ProfileLibrary, transport: @escaping TransportFactory) {
        self.library = library
        makeTransport = transport
    }

    #if canImport(Security) && canImport(Darwin)
    /// Production configuration: every enrollment uses a `PinnedSession`.
    public convenience init(library: ProfileLibrary) {
        self.init(library: library, transport: { PinnedSession(pin: $0) })
    }
    #endif

    public func enroll(invitation: Invitation, deviceName: String, accessToken: String? = nil,
                       uem: UEMEvidence? = nil, now: Date = Date()) async throws -> EnrollmentResult {
        try invitation.validate(now: now)
        guard let api = invitation.apiURL, let pin = invitation.tlsFingerprint else { throw InvitationError.apiNotHTTPS }

        let key = WireGuardPrivateKey.generate()
        let pending = SecretAccount.pendingDeviceKey(UUID())
        try library.keys.save(key, account: pending)
        var filedAs: String?
        do {
            let client = try EnrollmentClient(api: api, transport: makeTransport(pin), accessToken: accessToken)
            let resp = try await client.enroll(EnrollRequest(code: invitation.code, publicKey: key.publicKey.base64,
                                                             deviceName: deviceName, uem: uem))
            let signingKey = try SigningKey(base64: resp.signingKey)
            let v = try ProfileVerifier.verify(resp.profile, signingKey: signingKey)
            let p = v.profile
            guard p.device.publicKey == key.publicKey.base64 else { throw EnrollmentError.profileForAnotherKey }
            guard resp.device.publicKey == key.publicKey.base64 else { throw EnrollmentError.profileForAnotherKey }
            guard p.workspace.id == invitation.ws, resp.device.workspace == invitation.ws else {
                throw EnrollmentError.workspaceMismatch(expected: invitation.ws, got: p.workspace.id)
            }
            guard p.device.id == resp.device.id else { throw EnrollmentError.deviceMismatch }
            guard p.management.tlsFingerprint == invitation.fp else { throw EnrollmentError.serverMismatch }

            let account = SecretAccount.deviceKey(deviceId: resp.device.id)
            try library.keys.save(key, account: account)
            filedAs = account
            library.pins.pin(signingKey, workspace: invitation.ws)
            try library.store.save(v)
            try? library.secrets.deleteSecret(account: pending)
            return EnrollmentResult(device: resp.device, verified: v, devicePublicKey: key.publicKey)
        } catch {
            try? library.secrets.deleteSecret(account: pending)
            if let filedAs { try? library.secrets.deleteSecret(account: filedAs) }
            throw error
        }
    }
}

public struct EnrollmentResult {
    public let device: Device
    public let verified: VerifiedProfile
    public let devicePublicKey: WireGuardPublicKey
}

public enum EnrollmentError: Error, LocalizedError, Equatable {
    case profileForAnotherKey
    case workspaceMismatch(expected: String, got: String)
    case deviceMismatch
    case serverMismatch

    public var errorDescription: String? {
        switch self {
        case .profileForAnotherKey: return "The server returned a profile for a different device key. Nothing was saved."
        case .workspaceMismatch(let e, let g): return "The invitation is for workspace \"\(e)\" but the server enrolled this Mac in \"\(g)\". Nothing was saved."
        case .deviceMismatch: return "The server's device record and profile disagree. Nothing was saved."
        case .serverMismatch: return "The profile names a different management server fingerprint than the invitation. Nothing was saved."
        }
    }
}

extension ManagementAPIError {
    /// Plain-language text for enrollment refusals.
    public var enrollmentExplanation: String {
        switch code {
        case APIErrorCode.invitationExpired?: return "The invitation has expired. Ask your administrator for a new one."
        case APIErrorCode.invitationUsed?: return "The invitation was already used. Each invitation works once; ask for a new one."
        case APIErrorCode.invitationInvalid?: return "The server does not recognise this invitation."
        case APIErrorCode.workspaceFull?: return "The workspace has no free addresses for another device."
        case APIErrorCode.deviceUntrusted?: return "This workspace requires a managed (trusted) device, and this Mac did not qualify."
        case APIErrorCode.rateLimited?: return "Too many attempts. Wait a minute and try again."
        default: return errorDescription ?? "Enrollment failed."
        }
    }
}
