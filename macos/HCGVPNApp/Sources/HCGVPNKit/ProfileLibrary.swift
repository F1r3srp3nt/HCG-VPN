import Foundation

/// Profiles, their pinned signing keys and their device private keys,
/// managed together so that deleting a profile also deletes its key.
public final class ProfileLibrary {
    public let store: ProfileStore
    public let pins: SigningKeyPins
    public let secrets: SecretStore
    public var keys: DeviceKeyStore { DeviceKeyStore(secrets: secrets) }

    public init(store: ProfileStore, pins: SigningKeyPins, secrets: SecretStore) {
        self.store = store
        self.pins = pins
        self.secrets = secrets
    }

    public func profiles() -> [StoredProfile] { store.list(pins: pins) }

    /// True when this Mac holds the private key for the profile's device.
    public func hasPrivateKey(_ p: StoredProfile) -> Bool {
        guard let id = p.profile?.device.id else { return false }
        return ((try? secrets.secret(account: SecretAccount.deviceKey(deviceId: id))) ?? nil) != nil
    }

    /// Everything the helper `connect` request needs, re-verified now.
    public func connectMaterial(for p: StoredProfile) throws -> ConnectMaterial {
        let v = try ProfileVerifier.verify(p.signed, pins: pins)
        guard let key = try keys.load(deviceId: v.profile.device.id) else {
            throw LibraryError.noPrivateKey(deviceId: v.profile.device.id)
        }
        guard key.publicKey.base64 == v.profile.device.publicKey else {
            throw LibraryError.keyMismatch
        }
        return ConnectMaterial(verified: v, privateKey: key)
    }

    /// Removes the profile file and this device's private key from the Keychain.
    public func delete(_ p: StoredProfile) throws {
        if let id = p.profile?.device.id {
            try keys.delete(deviceId: id)
        }
        try store.delete(p)
    }
}

public struct ConnectMaterial {
    public let verified: VerifiedProfile
    public let privateKey: WireGuardPrivateKey
    public var signingKey: SigningKey { verified.signingKey }
    public var signedProfile: SignedProfile { verified.signed }
}

public enum LibraryError: Error, LocalizedError, Equatable {
    case noPrivateKey(deviceId: String)
    case keyMismatch

    public var errorDescription: String? {
        switch self {
        case .noPrivateKey(let id):
            return "This Mac has no private key for device \(id). Profiles imported from another computer cannot connect here; join the workspace with a new invitation instead."
        case .keyMismatch:
            return "The private key in the Keychain does not belong to this profile's device."
        }
    }
}
