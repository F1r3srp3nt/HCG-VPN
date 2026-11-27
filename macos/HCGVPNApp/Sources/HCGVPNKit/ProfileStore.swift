import Foundation

/// A signed profile on disk and what this Mac knows about it.
public struct StoredProfile: Hashable, Identifiable {
    public let url: URL
    public let signed: SignedProfile
    /// Set when the profile verifies against a pinned signing key.
    public let verified: VerifiedProfile?
    /// Why verification failed, when it did.
    public let problem: String?
    /// The decoded payload (verified, or an unverified preview when verification failed).
    public let profile: Profile?

    public var id: String { profile?.profileId ?? url.deletingPathExtension().lastPathComponent }
    public var workspaceName: String { profile?.workspace.displayName ?? "Unknown workspace" }
    public var isVerified: Bool { verified != nil }
}

/// Saves signed profiles as `.hcgvpn` files (the signed profile JSON, which
/// contains no private key) under
/// `~/Library/Application Support/HCG VPN/profiles/`.
public final class ProfileStore {
    public static let fileExtension = "hcgvpn"
    public let directory: URL

    public init(directory: URL = ProfileStore.defaultDirectory) {
        self.directory = directory
    }

    public static var defaultDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("HCG VPN", isDirectory: true).appendingPathComponent("profiles", isDirectory: true)
    }

    /// Writes a verified profile; replaces an earlier copy with the same profileId.
    @discardableResult
    public func save(_ v: VerifiedProfile) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = fileURL(profileId: v.profile.profileId)
        try ProfileStore.encodeFile(v.signed).write(to: url, options: [.atomic])
        return url
    }

    public func fileURL(profileId: String) -> URL {
        directory.appendingPathComponent(ProfileStore.safeFileName(profileId)).appendingPathExtension(ProfileStore.fileExtension)
    }

    /// All stored profiles, verified against `pins`, sorted by workspace name.
    public func list(pins: SigningKeyPins) -> [StoredProfile] {
        let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        return files
            .filter { $0.pathExtension == ProfileStore.fileExtension }
            .compactMap { url -> StoredProfile? in
                guard let data = try? Data(contentsOf: url),
                      let sp = try? HCGJSON.decoder().decode(SignedProfile.self, from: data) else { return nil }
                do {
                    let v = try ProfileVerifier.verify(sp, pins: pins)
                    return StoredProfile(url: url, signed: sp, verified: v, problem: nil, profile: v.profile)
                } catch {
                    return StoredProfile(url: url, signed: sp, verified: nil,
                                         problem: (error as? LocalizedError)?.errorDescription ?? "\(error)",
                                         profile: ProfileVerifier.unverifiedPreview(sp))
                }
            }
            .sorted { ($0.workspaceName, $0.id) < ($1.workspaceName, $1.id) }
    }

    public func delete(_ stored: StoredProfile) throws {
        if FileManager.default.fileExists(atPath: stored.url.path) {
            try FileManager.default.removeItem(at: stored.url)
        }
    }

    /// Writes the `.hcgvpn` export (the signed profile JSON) to `destination`.
    public func export(_ stored: StoredProfile, to destination: URL) throws {
        try ProfileStore.encodeFile(stored.signed).write(to: destination, options: [.atomic])
    }

    // MARK: - import

    /// Reads an `.hcgvpn` file and checks it against the pinned keys.
    public func prepareImport(from url: URL, pins: SigningKeyPins) throws -> ImportCandidate {
        let data = try Data(contentsOf: url)
        return try prepareImport(data: data, pins: pins)
    }

    public func prepareImport(data: Data, pins: SigningKeyPins) throws -> ImportCandidate {
        let sp: SignedProfile
        do {
            sp = try HCGJSON.decoder().decode(SignedProfile.self, from: data)
        } catch {
            throw ProfileVerificationError.wrongFormat("not a signed profile")
        }
        guard sp.format == ContractFormat.signedProfile else { throw ProfileVerificationError.wrongFormat(sp.format) }
        guard Hex.isLowercaseSHA256(sp.keyId) else { throw ProfileVerificationError.badKeyId }
        if !pins.entries(forKeyId: sp.keyId).isEmpty {
            // A pinned key exists: it must verify, there is no override.
            let v = try ProfileVerifier.verify(sp, pins: pins)
            return ImportCandidate(signed: sp, verified: v, preview: v.profile)
        }
        return ImportCandidate(signed: sp, verified: nil, preview: ProfileVerifier.unverifiedPreview(sp))
    }

    /// Finishes an import.
    ///
    /// When the candidate verified against a pinned key it is saved. Otherwise
    /// `confirmedSigningKey` is required: a key the person obtained from their
    /// administrator and whose keyId fingerprint they confirmed matches the
    /// one shown for the file. It must verify the signature; it is then pinned
    /// for the profile's workspace.
    @discardableResult
    public func completeImport(_ c: ImportCandidate, pins: SigningKeyPins, confirmedSigningKey: SigningKey?) throws -> VerifiedProfile {
        if let v = c.verified {
            try save(v)
            return v
        }
        guard let key = confirmedSigningKey else { throw ProfileVerificationError.unpinnedKey(keyId: c.signed.keyId) }
        let v = try ProfileVerifier.verify(c.signed, signingKey: key)
        pins.pin(key, workspace: v.profile.workspace.id)
        try save(v)
        return v
    }

    static func encodeFile(_ sp: SignedProfile) throws -> Data {
        var d = try HCGJSON.encoder(pretty: true).encode(sp)
        d.append(0x0a)
        return d
    }

    static func safeFileName(_ id: String) -> String {
        let ok = id.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || $0 == "_" || $0 == "-" }
        if ok && !id.isEmpty && id.count <= 128 { return id }
        return "profile-" + Hex.encode(Array(id.utf8)).prefix(64)
    }
}

/// A profile file read for import, before the person decides.
public struct ImportCandidate: Hashable, Identifiable {
    public let signed: SignedProfile
    /// Set when it verified against a key already pinned on this Mac.
    public let verified: VerifiedProfile?
    /// Decoded contents for display. **Unverified** when `verified` is nil.
    public let preview: Profile?

    public var id: String { signed.keyId + "." + signed.signature }
    public var keyId: String { signed.keyId }
    public var keyIdGrouped: String { Hex.grouped(signed.keyId) }
    public var needsKeyConfirmation: Bool { verified == nil }
}
