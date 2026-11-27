#if canImport(Security)
import Foundation
import Security

/// Secrets in the macOS Keychain as generic passwords.
///
/// Every item is `kSecClassGenericPassword` with service
/// `com.hakmicapitalgroup.hcgvpn`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
/// and `kSecAttrSynchronizable = false` (never synced to iCloud Keychain).
///
/// `useDataProtectionKeychain` selects the data-protection keychain, where the
/// accessibility class is enforced. That keychain requires a signed app with
/// an application identifier (keychain-access-groups) entitlement; ad-hoc
/// development builds get `errSecMissingEntitlement` (-34018), so the default
/// is the login (file-based) keychain. See docs/MACOS-APP.md.
public final class KeychainStore: SecretStore, @unchecked Sendable {
    public let service: String
    public let useDataProtectionKeychain: Bool

    public init(service: String = HCGVPNProduct.keychainService, useDataProtectionKeychain: Bool = false) {
        self.service = service
        self.useDataProtectionKeychain = useDataProtectionKeychain
    }

    private func query(account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
        if useDataProtectionKeychain {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    public func setSecret(_ data: Data, account: String) throws {
        var add = query(account: account)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        add[kSecAttrLabel as String] = "HCG VPN"
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let update: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]
            let u = SecItemUpdate(query(account: account) as CFDictionary, update as CFDictionary)
            guard u == errSecSuccess else { throw KeychainError(status: u, operation: "update") }
        } else if status != errSecSuccess {
            throw KeychainError(status: status, operation: "add")
        }
    }

    public func secret(account: String) throws -> Data? {
        var q = query(account: account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        switch status {
        case errSecSuccess: return out as? Data
        case errSecItemNotFound: return nil
        default: throw KeychainError(status: status, operation: "read")
        }
    }

    public func deleteSecret(account: String) throws {
        let status = SecItemDelete(query(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status, operation: "delete")
        }
    }
}

public struct KeychainError: Error, LocalizedError, CustomStringConvertible {
    public let status: OSStatus
    public let operation: String

    public var description: String {
        let msg = (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
        return "Keychain \(operation) failed: \(msg) (\(status))"
    }

    public var errorDescription: String? { description }
}
#endif
