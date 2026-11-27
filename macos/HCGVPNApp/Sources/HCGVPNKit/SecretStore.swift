import Foundation

/// Storage for secrets: WireGuard private keys and the administrator token.
///
/// On macOS the implementation is `KeychainStore`. `InMemorySecretStore`
/// exists for tests. Implementations never log values.
public protocol SecretStore: AnyObject {
    func setSecret(_ data: Data, account: String) throws
    func secret(account: String) throws -> Data?
    func deleteSecret(account: String) throws
}

/// Keychain account names. They identify secrets but contain none.
public enum SecretAccount {
    /// A device key generated for an enrollment that has not finished yet.
    public static func pendingDeviceKey(_ id: UUID) -> String { "wg-pending.\(id.uuidString.lowercased())" }
    /// The WireGuard private key of an enrolled device.
    public static func deviceKey(deviceId: String) -> String { "wg-device.\(deviceId)" }
    /// The administrator bearer token for one management API.
    public static func adminToken(api: String) -> String { "admin-token.\(api)" }
}

public final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    private var items: [String: Data] = [:]
    private let lock = NSLock()

    public init() {}

    public func setSecret(_ data: Data, account: String) throws {
        lock.lock(); defer { lock.unlock() }
        items[account] = data
    }

    public func secret(account: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        return items[account]
    }

    public func deleteSecret(account: String) throws {
        lock.lock(); defer { lock.unlock() }
        items[account] = nil
    }

    /// Account names only (for tests).
    public var accounts: [String] {
        lock.lock(); defer { lock.unlock() }
        return items.keys.sorted()
    }
}

/// Typed access to device keys in a `SecretStore`.
public struct DeviceKeyStore {
    public let secrets: SecretStore

    public init(secrets: SecretStore) { self.secrets = secrets }

    public func save(_ key: WireGuardPrivateKey, account: String) throws {
        try secrets.setSecret(key.exportRawRepresentationForKeychain(), account: account)
    }

    public func load(account: String) throws -> WireGuardPrivateKey? {
        guard let raw = try secrets.secret(account: account) else { return nil }
        return try WireGuardPrivateKey(rawRepresentation: raw)
    }

    public func load(deviceId: String) throws -> WireGuardPrivateKey? {
        try load(account: SecretAccount.deviceKey(deviceId: deviceId))
    }

    public func delete(deviceId: String) throws {
        try secrets.deleteSecret(account: SecretAccount.deviceKey(deviceId: deviceId))
    }
}

/// An administrator bearer token. Never printed.
public struct AdminToken: Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let value: String

    public init?(_ value: String) {
        let t = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty, !t.contains(where: { $0.isNewline }) else { return nil }
        self.value = t
    }

    /// `Bearer <token>`, for the Authorization header only.
    public var authorizationHeaderValue: String { "Bearer \(value)" }

    public func save(to store: SecretStore, api: String) throws {
        try store.setSecret(Data(value.utf8), account: SecretAccount.adminToken(api: api))
    }

    public static func load(from store: SecretStore, api: String) throws -> AdminToken? {
        guard let d = try store.secret(account: SecretAccount.adminToken(api: api)) else { return nil }
        return AdminToken(String(decoding: d, as: UTF8.self))
    }

    public var description: String { "AdminToken(<redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
}
