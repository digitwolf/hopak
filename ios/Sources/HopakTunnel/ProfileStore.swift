import Foundation
import Security

/// The profile in the extension's own Keychain, sealed with a non-exportable Secure Enclave
/// `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` key on iOS 26+ (`SecureEnclaveSeal`, falling back to
/// `SecureEnclave.P256` ECIES on iOS 17–25).
///
/// xtool gives each bundle its own access group, so the app cannot read this item; it hands the text over
/// once in the start options and the extension keeps it sealed here for every later start, manual or on
/// demand. One generic-password item holding the sealed envelope, readable after the first unlock and
/// never leaving this device.
enum ProfileStore {
    private static let service = "org.hopak.spoke-profile"
    private static let account = "profile"
    /// Application tag for the extension's permanent Secure Enclave wrapping key.
    private static let wrapKeyTag = Data("org.hopak.spoke-profile.se-wrap.v1".utf8)

    /// Spike S3's test item, which earlier builds left behind.
    private static let spikeProbeService = "org.hopak.s3-probe"

    private static var base: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    enum SaveResult {
        /// Stored; `accessGroup` is the one iOS chose, for the diagnostics.
        case stored(at: Date, accessGroup: String)
        /// Not stored; `previousKept` says whether an earlier profile is still there.
        case failed(OSStatus, previousKept: Bool)
    }

    enum LoadResult {
        case found(ProfileText, importedAt: Date?)
        case notFound
        /// `errSecInteractionNotAllowed`: an on-demand start before the first unlock after a restart.
        case locked
        case failed(OSStatus)
    }

    /// Seals `profile` with the Secure Enclave P-256 key (ECIES) and replaces the stored ciphertext in
    /// place (`SecItemUpdate`), or adds it when none is stored, so that a failure leaves the previous
    /// profile as it was rather than none. The item's modification date, which an update refreshes, is
    /// the import date.
    static func save(_ profile: ProfileText) -> SaveResult {
        let sealedEnvelope: Data
        switch profile.withData({ SecureEnclaveSeal.seal($0, keyTag: wrapKeyTag) }) {
        case .sealed(let envelope):
            sealedEnvelope = envelope
        case .locked:
            return .failed(errSecInteractionNotAllowed, previousKept: isStored())
        case .failed(let status):
            return .failed(status, previousKept: isStored())
        }

        let changes: [String: Any] = [
            kSecValueData as String: sealedEnvelope,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(base as CFDictionary, changes as CFDictionary)
        if status == errSecItemNotFound {
            var add = base
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            add[kSecValueData as String] = sealedEnvelope
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { return .failed(status, previousKept: isStored()) }
        // An update returns no attributes; read them back without the secret.
        let attributes = storedAttributes()
        return .stored(at: attributes?[kSecAttrModificationDate as String] as? Date ?? Date(),
                       accessGroup: attributes?[kSecAttrAccessGroup as String] as? String ?? "?")
    }

    /// The stored profile and when it was imported.
    ///
    /// Unwraps the Secure Enclave `ML-KEM-1024` (or `P-256` ECIES fallback) envelope and copies the
    /// decrypted bytes straight into `ProfileText`'s self-wiping buffer. Legacy plaintext items or
    /// classical `P-256` ECIES envelopes on iOS 26+ are transparently upgraded in place to `ML-KEM-1024`.
    static func load() -> LoadResult {
        var query = base
        query[kSecReturnData as String] = true
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess: break
        case errSecItemNotFound: return .notFound
        case errSecInteractionNotAllowed: return .locked
        default: return .failed(status)
        }
        guard let item = out as? NSDictionary, let data = item[kSecValueData as String] as? NSData else {
            return .failed(errSecDecode)
        }
        let importedAt = item[kSecAttrModificationDate as String] as? Date
        let raw = UnsafeRawBufferPointer(start: data.bytes, count: data.length)

        if SecureEnclaveSeal.isSealed(raw) {
            let upgradeNeeded = SecureEnclaveSeal.shouldUpgrade(raw)
            switch SecureEnclaveSeal.open(raw, keyTag: wrapKeyTag, consume: { ProfileText(bytes: $0) }) {
            case .opened(let profile):
                if upgradeNeeded {
                    _ = save(profile)
                }
                return .found(profile, importedAt: importedAt)
            case .locked:
                return .locked
            case .failed(let unwrapStatus):
                return .failed(unwrapStatus)
            }
        }

        // Legacy plaintext Keychain item from an earlier build: load and migrate in place.
        guard let profile = ProfileText(bytes: raw) else { return .failed(errSecDecode) }
        _ = save(profile)
        return .found(profile, importedAt: importedAt)
    }

    /// Whether a profile is stored, without reading its secret; for the report.
    static func isStored() -> Bool {
        var query = base
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnAttributes as String] = true
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        // Locked means present but unreadable for now.
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// The stored item's attributes, without its data.
    private static func storedAttributes() -> [String: Any]? {
        var query = base
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnAttributes as String] = true
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? [String: Any]
    }

    /// Deletes the stored profile ciphertext and its Secure Enclave wrapping key (cryptographic erasure);
    /// a missing item or key counts as deleted.
    @discardableResult
    static func delete() -> OSStatus {
        let rawItemStatus = SecItemDelete(base as CFDictionary)
        let itemStatus = rawItemStatus == errSecItemNotFound ? errSecSuccess : rawItemStatus
        let keyStatus = SecureEnclaveSeal.deleteKey(tag: wrapKeyTag)
        return itemStatus != errSecSuccess ? itemStatus : keyStatus
    }

    /// Removes spike S3's test item, if an earlier build left one.
    static func removeSpikeProbeItem() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: spikeProbeService,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// `SecCopyErrorMessageString` with the number, for messages and the log.
    static func describe(_ status: OSStatus) -> String {
        let text = SecCopyErrorMessageString(status, nil) as String? ?? "Keychain error"
        return "\(text) (\(status))"
    }
}
