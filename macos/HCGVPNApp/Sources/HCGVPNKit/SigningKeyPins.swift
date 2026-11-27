import Foundation

/// Profile signing keys pinned per workspace.
///
/// A key is pinned when enrollment returns it over the invitation-pinned TLS
/// connection, or when a person confirms its fingerprint while importing a
/// profile. Later profiles for the workspace must verify against a pinned key.
/// These are public keys, so `UserDefaults` is an acceptable store; pass
/// `defaults: nil` for an in-memory store (tests).
public final class SigningKeyPins: @unchecked Sendable {
    public static let defaultsKey = "hcg.vpn.signingKeyPins"

    private let defaults: UserDefaults?
    private let lock = NSLock()
    private var pins: [String: [String]] // workspace id → base64 keys

    public init(defaults: UserDefaults? = .standard) {
        self.defaults = defaults
        pins = (defaults?.dictionary(forKey: SigningKeyPins.defaultsKey) as? [String: [String]]) ?? [:]
    }

    /// Pins `key` for `workspace`. Keys already pinned stay pinned, so a
    /// rotated signing key is accepted next to the previous one.
    public func pin(_ key: SigningKey, workspace: String) {
        lock.lock()
        defer { lock.unlock() }
        var keys = pins[workspace] ?? []
        if !keys.contains(key.base64) { keys.append(key.base64) }
        pins[workspace] = keys
        save()
    }

    public func unpin(keyId: String, workspace: String) {
        lock.lock()
        defer { lock.unlock() }
        pins[workspace] = (pins[workspace] ?? []).filter { (try? SigningKey(base64: $0))?.keyId != keyId }
        if pins[workspace]?.isEmpty == true { pins[workspace] = nil }
        save()
    }

    public func keys(workspace: String) -> [SigningKey] {
        lock.lock()
        defer { lock.unlock() }
        return (pins[workspace] ?? []).compactMap { try? SigningKey(base64: $0) }
    }

    /// Every (workspace, key) whose keyId equals `keyId`.
    public func entries(forKeyId keyId: String) -> [(workspace: String, key: SigningKey)] {
        lock.lock()
        defer { lock.unlock() }
        var out: [(String, SigningKey)] = []
        for (ws, list) in pins.sorted(by: { $0.key < $1.key }) {
            for b in list {
                if let k = try? SigningKey(base64: b), k.keyId == keyId { out.append((ws, k)) }
            }
        }
        return out
    }

    /// The pinned key with this keyId, if any (for the helper `connect` request).
    public func key(forKeyId keyId: String) -> SigningKey? { entries(forKeyId: keyId).first?.key }

    public var workspaces: [String] {
        lock.lock()
        defer { lock.unlock() }
        return pins.keys.sorted()
    }

    private func save() {
        defaults?.set(pins, forKey: SigningKeyPins.defaultsKey)
    }
}
