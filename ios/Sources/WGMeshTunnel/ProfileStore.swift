import Foundation
import Security

/// The profile in the extension's own Keychain.
///
/// xtool gives each bundle its own access group, so the app cannot read this item; it hands the text over
/// once in the start options and the extension keeps it here for every later start, manual or on demand.
/// One generic-password item, readable after the first unlock and never leaving this device.
enum ProfileStore {
    private static let service = "org.wgmesh.spoke-profile"
    private static let account = "profile"

    /// Spike S3's test item, which earlier builds left behind.
    private static let spikeProbeService = "org.wgmesh.s3-probe"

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

    /// Replaces the stored profile with `profile` in place (`SecItemUpdate`), or adds it when none is stored,
    /// so that a failure leaves the previous profile as it was rather than none. The item's modification
    /// date, which an update refreshes, is the import date.
    static func save(_ profile: ProfileText) -> SaveResult {
        let status = profile.withData { data -> OSStatus in
            let changes: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            let updated = SecItemUpdate(base as CFDictionary, changes as CFDictionary)
            guard updated == errSecItemNotFound else { return updated }
            var add = base
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            add[kSecValueData as String] = data
            return SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { return .failed(status, previousKept: isStored()) }
        // An update returns no attributes; read them back without the secret.
        let attributes = storedAttributes()
        return .stored(at: attributes?[kSecAttrModificationDate as String] as? Date ?? Date(),
                       accessGroup: attributes?[kSecAttrAccessGroup as String] as? String ?? "?")
    }

    /// The stored profile and when it was imported.
    ///
    /// The bytes are copied once, straight from the `CFData` the Keychain returns into `ProfileText`'s
    /// buffer, without a Swift `Data` in between. That `CFData` is immutable and cannot be wiped; it goes
    /// away with the reply when this returns.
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
        guard let item = out as? NSDictionary, let data = item[kSecValueData as String] as? NSData,
              let profile = ProfileText(bytes: UnsafeRawBufferPointer(start: data.bytes, count: data.length))
        else { return .failed(errSecDecode) }
        return .found(profile, importedAt: item[kSecAttrModificationDate as String] as? Date)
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

    /// Deletes the stored profile; a missing one counts as deleted.
    @discardableResult
    static func delete() -> OSStatus {
        let status = SecItemDelete(base as CFDictionary)
        return status == errSecItemNotFound ? errSecSuccess : status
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
