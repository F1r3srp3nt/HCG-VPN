import Foundation
import HCGVPNKit
import SwiftUI

/// Shared objects for the window.
@MainActor
final class AppModel {
    static let shared = AppModel()

    let secrets: SecretStore
    let pins: SigningKeyPins
    let library: ProfileLibrary
    let vpn: VPNController
    let profiles: ProfilesModel
    let admin: AdminModel
    let version: String

    private init() {
        secrets = KeychainStore()
        pins = SigningKeyPins(defaults: .standard)
        library = ProfileLibrary(store: ProfileStore(), pins: pins, secrets: secrets)
        vpn = VPNController(library: library)
        profiles = ProfilesModel(library: library)
        admin = AdminModel(secrets: secrets)
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        version = short.map { v in build.map { "\(v) (\($0))" } ?? v } ?? "\(HCGVPNProduct.version) (development build)"
    }
}

// MARK: - connection

/// Talks to the root helper over its control socket and keeps the live status.
@MainActor
final class VPNController: ObservableObject {
    enum Availability: Equatable {
        case unknown
        case available
        case unavailable(HelperError)
        case failed(String)
    }

    @Published private(set) var status: VPNStatus?
    /// True when `status` came from the status file because the helper did not answer.
    @Published private(set) var statusFromFile = false
    @Published private(set) var availability: Availability = .unknown
    @Published private(set) var busy = false
    @Published var lastError: String?
    @Published private(set) var report: DiagnosticsReport?
    @Published private(set) var diagnosing = false
    @Published var diagnoseError: String?

    let helper: HelperClient
    let statusFile: StatusFileReader
    let library: ProfileLibrary
    private var pollTask: Task<Void, Never>?

    init(library: ProfileLibrary, helper: HelperClient = HelperClient(), statusFile: StatusFileReader = StatusFileReader()) {
        self.library = library
        self.helper = helper
        self.statusFile = statusFile
    }

    func startPolling() {
        guard pollTask == nil else { return }
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }

    func refresh() async {
        do {
            status = try await helper.status()
            statusFromFile = false
            availability = .available
        } catch let e as HelperError where e.isUnavailable {
            availability = .unavailable(e)
            status = try? statusFile.read()
            statusFromFile = status != nil
        } catch {
            availability = .failed(Fmt.message(error))
        }
    }

    var isUp: Bool {
        guard let s = status?.state else { return false }
        return s == .connected || s == .connecting || s == .degraded
    }

    func connect(_ p: StoredProfile) async {
        busy = true
        defer { busy = false }
        do {
            let m = try library.connectMaterial(for: p)
            status = try await helper.connect(signedProfile: m.signedProfile, signingKey: m.signingKey, privateKey: m.privateKey)
            statusFromFile = false
            availability = .available
            lastError = nil
        } catch {
            note(error)
        }
    }

    func disconnect() async {
        busy = true
        defer { busy = false }
        do {
            status = try await helper.disconnect()
            statusFromFile = false
            lastError = nil
        } catch {
            note(error)
        }
    }

    func diagnose() async {
        diagnosing = true
        defer { diagnosing = false }
        do {
            report = try await helper.diagnose()
            diagnoseError = nil
        } catch {
            diagnoseError = Fmt.message(error)
            if let h = error as? HelperError, h.isUnavailable { availability = .unavailable(h) }
        }
    }

    private func note(_ error: Error) {
        lastError = Fmt.message(error)
        if let h = error as? HelperError, h.isUnavailable { availability = .unavailable(h) }
    }
}

// MARK: - profiles

@MainActor
final class ProfilesModel: ObservableObject {
    private static let selectedKey = "hcg.vpn.selectedProfile"

    @Published private(set) var profiles: [StoredProfile] = []
    @Published var selectedID: String? {
        didSet { UserDefaults.standard.set(selectedID, forKey: ProfilesModel.selectedKey) }
    }

    let library: ProfileLibrary

    init(library: ProfileLibrary) {
        self.library = library
        selectedID = UserDefaults.standard.string(forKey: ProfilesModel.selectedKey)
        reload()
    }

    func reload() {
        profiles = library.profiles()
        if selectedID == nil || !profiles.contains(where: { $0.id == selectedID }) {
            selectedID = profiles.first(where: { $0.isVerified })?.id
        }
    }

    var selected: StoredProfile? { profiles.first { $0.id == selectedID } }

    func hasKey(_ p: StoredProfile) -> Bool { library.hasPrivateKey(p) }

    func join(_ invitation: Invitation, deviceName: String) async throws -> EnrollmentResult {
        let coordinator = EnrollmentCoordinator(library: library)
        let result = try await coordinator.enroll(invitation: invitation, deviceName: deviceName)
        reload()
        selectedID = result.verified.profile.profileId
        return result
    }

    func delete(_ p: StoredProfile) throws {
        try library.delete(p)
        reload()
    }

    func export(_ p: StoredProfile, to url: URL) throws {
        try library.store.export(p, to: url)
    }

    func prepareImport(_ url: URL) throws -> ImportCandidate {
        try library.store.prepareImport(from: url, pins: library.pins)
    }

    func completeImport(_ c: ImportCandidate, confirmedKey: SigningKey?) throws {
        let v = try library.store.completeImport(c, pins: library.pins, confirmedSigningKey: confirmedKey)
        reload()
        selectedID = v.profile.profileId
    }
}

// MARK: - administration

@MainActor
final class AdminModel: ObservableObject {
    private static let apiKey = "hcg.vpn.admin.api"
    private static let fpKey = "hcg.vpn.admin.fp"

    @Published var apiText: String
    @Published var fpText: String
    @Published private(set) var client: ManagementClient?
    @Published private(set) var whoami: WhoAmI?
    @Published private(set) var workspaces: [Workspace] = []
    @Published var selectedWorkspace: String?
    @Published private(set) var devices: [Device] = []
    @Published private(set) var devicesError: String?
    @Published private(set) var health: GatewayHealth?
    @Published private(set) var healthError: String?
    @Published private(set) var audit: [AuditEvent] = []
    @Published private(set) var auditError: String?
    @Published var error: String?
    @Published var notice: String?
    @Published private(set) var loading = false

    let secrets: SecretStore

    init(secrets: SecretStore) {
        self.secrets = secrets
        apiText = UserDefaults.standard.string(forKey: AdminModel.apiKey) ?? ""
        fpText = UserDefaults.standard.string(forKey: AdminModel.fpKey) ?? ""
    }

    var isConnected: Bool { client != nil }

    var hasSavedToken: Bool {
        guard let url = normalizedAPI else { return false }
        return ((try? AdminToken.load(from: secrets, api: url.absoluteString)) ?? nil) != nil
    }

    private var normalizedAPI: URL? {
        let t = apiText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let u = URL(string: t), u.scheme?.lowercased() == "https", u.host?.isEmpty == false else { return nil }
        return u
    }

    /// Connects with a new token (saved to the Keychain) or the saved one.
    func connect(newToken: String) async {
        error = nil
        guard let url = normalizedAPI else {
            error = "The management address must be an https:// URL, for example https://192.0.2.1:7443."
            return
        }
        guard let pin = TLSFingerprint(userInput: fpText) else {
            error = "The TLS fingerprint must be the 64-character SHA-256 shown by the gateway (hcg-vpn admin fingerprint)."
            return
        }
        let token: AdminToken
        do {
            if let t = AdminToken(newToken) {
                try t.save(to: secrets, api: url.absoluteString)
                token = t
            } else if let saved = try AdminToken.load(from: secrets, api: url.absoluteString) {
                token = saved
            } else {
                error = "Enter the administrator token."
                return
            }
        } catch {
            self.error = Fmt.message(error)
            return
        }
        UserDefaults.standard.set(url.absoluteString, forKey: AdminModel.apiKey)
        UserDefaults.standard.set(pin.hex, forKey: AdminModel.fpKey)
        fpText = pin.hex
        loading = true
        defer { loading = false }
        do {
            let c = try ManagementClient(baseURL: url, transport: PinnedSession(pin: pin), token: token)
            whoami = try await c.whoami()
            client = c
            await refreshAll()
        } catch {
            client = nil
            whoami = nil
            self.error = Fmt.message(error)
        }
    }

    func disconnect(forgetToken: Bool) {
        if forgetToken, let url = normalizedAPI {
            try? secrets.deleteSecret(account: SecretAccount.adminToken(api: url.absoluteString))
        }
        client = nil
        whoami = nil
        workspaces = []
        devices = []
        health = nil
        audit = []
        selectedWorkspace = nil
    }

    func refreshAll() async {
        guard let c = client else { return }
        loading = true
        defer { loading = false }
        do {
            workspaces = try await c.workspaces()
            if selectedWorkspace == nil || !workspaces.contains(where: { $0.id == selectedWorkspace }) {
                selectedWorkspace = workspaces.first?.id
            }
        } catch {
            self.error = Fmt.message(error)
        }
        await loadDevices()
        do {
            health = try await c.gatewayHealth()
            healthError = nil
        } catch {
            health = nil
            healthError = Fmt.message(error)
        }
        do {
            audit = try await c.audit(limit: 200)
            auditError = nil
        } catch {
            audit = []
            auditError = Fmt.message(error)
        }
    }

    func loadDevices() async {
        guard let c = client, let ws = selectedWorkspace else {
            devices = []
            return
        }
        do {
            devices = try await c.devices(workspace: ws)
            devicesError = nil
        } catch {
            devices = []
            devicesError = Fmt.message(error)
        }
    }

    func revoke(_ d: Device, reason: String) async {
        guard let c = client else { return }
        do {
            _ = try await c.revokeDevice(id: d.id, reason: reason)
            notice = "Device \(d.name.isEmpty ? d.id : d.name) was revoked. It can no longer connect."
            await loadDevices()
        } catch {
            self.error = Fmt.message(error)
        }
    }

    func removeMember(subject: String) async {
        guard let c = client, let ws = selectedWorkspace else { return }
        do {
            let revoked = try await c.removeMember(workspace: ws, subject: subject)
            notice = "\(subject) was removed from \(ws); \(revoked.count) device\(revoked.count == 1 ? "" : "s") revoked."
            await loadDevices()
        } catch {
            self.error = Fmt.message(error)
        }
    }

    func createInvitation(subject: String, ttlMinutes: Int) async throws -> InvitationCreated {
        guard let c = client, let ws = selectedWorkspace else { throw ClientError.unexpectedResponse("not connected") }
        return try await c.createInvitation(workspace: ws, subject: subject, ttlMinutes: ttlMinutes)
    }

    func can(_ permission: String) -> Bool {
        guard let w = whoami else { return false }
        if let ws = selectedWorkspace, w.has(permission, in: ws) { return true }
        return w.has(permission, in: "*") || w.hasAnywhere(permission)
    }
}
