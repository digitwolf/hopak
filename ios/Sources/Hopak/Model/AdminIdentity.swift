import Foundation
import Security
#if canImport(UIKit)
import UIKit
#endif

/// Scoped administrative permissions granted to an iOS mTLS admin certificate by the Hopak hub.
enum AdminPermission: String, Codable, CaseIterable, Sendable, Hashable, Identifiable {
    case read
    case devices
    case invites
    case nodes
    case policy
    case defense
    case certs
    case updates

    var id: String { rawValue }

    var title: String {
        switch self {
        case .read: "Read & Monitor"
        case .devices: "Devices & Spokes"
        case .invites: "Invites & Enrolment"
        case .nodes: "Members & Revocation"
        case .policy: "Access Policy"
        case .defense: "UDP Port Defense"
        case .certs: "Admin Certs & Users"
        case .updates: "Software Updates"
        }
    }

    var symbol: String {
        switch self {
        case .read: "eye"
        case .devices: "iphone.and.arrow.forward"
        case .invites: "person.badge.plus"
        case .nodes: "server.rack"
        case .policy: "checklist.checked"
        case .defense: "shield.lefthalf.filled"
        case .certs: "key.horizontal"
        case .updates: "arrow.down.circle"
        }
    }
}

/// Wire JSON payload inside an `hpkadm1.<base64url>` bundle emitted by `hopak web cert issue`
/// or the Hopak router web interface.
struct AdminBundlePayload: Codable, Sendable {
    let v: Int
    let hub_url: String
    let cert_id: String
    let name: String
    let spoke_name: String?
    let permissions: [String]
    let not_after: UInt64
    let ca_fingerprint: String
    let cert_fingerprint: String
    let ca_cert_der: String
    let client_cert_der: String
    let client_key_sec: String
}

/// Non-secret metadata persisted alongside the Keychain mTLS identity.
struct AdminCredentialMeta: Codable, Sendable, Equatable {
    var hubURL: String
    var certID: String
    var name: String
    var spokeName: String?
    var permissions: [AdminPermission]
    var notAfter: Date
    var caFingerprint: String
    var certFingerprint: String
    var importedAt: Date

    var isExpired: Bool { Date() > notAfter }
}

enum AdminIdentityError: LocalizedError, Sendable {
    case invalidFormat(String)
    case keychainFailure(OSStatus, String)

    var errorDescription: String? {
        switch self {
        case .invalidFormat(let msg): msg
        case .keychainFailure(let status, let op):
            "Keychain error during \(op) (OSStatus \(status))."
        }
    }
}

/// Manages importing, loading, and wiping the iOS spoke's Hub-CA-signed ECDSA P-256 mTLS
/// certificate, private key (`SecIdentity`), and pinned Hub Admin CA certificate in the Keychain.
enum AdminIdentityStore {
    static let bundlePrefix = "hpkadm1."
    private static let metaKey = "hopak.admin.credential.meta.v1"
    private static let keyTag = Data("org.hopak.admin.client.key.v1".utf8)
    private static let certLabel = "org.hopak.admin.client.cert.v1"
    private static let caService = "org.hopak.admin.ca.der.v1"
    private static let caAccount = "hub-admin-ca"

    /// Parses either an `hpkadm1.<base64url>` string or raw bundle JSON.
    static func parseBundle(_ rawText: String) throws -> AdminBundlePayload {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("[Interface]") || trimmed.contains("\nPrivateKey") {
            throw AdminIdentityError.invalidFormat(
                "This is a WireGuard VPN profile, not an Admin certificate. Import it on the Status tab first, "
                    + "then issue an admin certificate on your hub with sudo hopak web cert issue."
            )
        }
        if trimmed.hasPrefix("hpk1.") {
            throw AdminIdentityError.invalidFormat(
                "This is a Linux server join token (hpk1) for sudo hopak join, not an Admin certificate. "
                    + "Run sudo hopak web cert issue <name> --qr on your hub."
            )
        }
        var jsonData: Data
        if trimmed.hasPrefix(bundlePrefix) {
            let encoded = String(trimmed.dropFirst(bundlePrefix.count))
            guard let decoded = decodeBase64URL(encoded) else {
                throw AdminIdentityError.invalidFormat("Invalid base64url encoding in admin bundle.")
            }
            jsonData = decoded
        } else if trimmed.hasPrefix("{") {
            jsonData = Data(trimmed.utf8)
        } else {
            throw AdminIdentityError.invalidFormat(
                "Expected an \(bundlePrefix)... bundle or .hopak-admin JSON file."
            )
        }
        defer { jsonData.resetBytes(in: 0..<jsonData.count) }

        let payload: AdminBundlePayload
        do {
            payload = try JSONDecoder().decode(AdminBundlePayload.self, from: jsonData)
        } catch {
            throw AdminIdentityError.invalidFormat("Malformed admin certificate bundle JSON.")
        }
        guard payload.v == 1 else {
            throw AdminIdentityError.invalidFormat("Unsupported admin bundle version \(payload.v).")
        }
        guard payload.hub_url.hasPrefix("https://"), URL(string: payload.hub_url) != nil else {
            throw AdminIdentityError.invalidFormat("Bundle hub_url must be a valid https:// URL.")
        }
        return payload
    }

    /// Imports an `hpkadm1` bundle into the iOS Keychain (replacing any prior admin identity).
    static func importBundle(_ rawText: String) throws -> AdminCredentialMeta {
        let payload = try parseBundle(rawText)

        guard let caDer = Data(base64Encoded: payload.ca_cert_der),
              let caCert = SecCertificateCreateWithData(nil, caDer as CFData) else {
            throw AdminIdentityError.invalidFormat("Bundle contains an invalid Hub Admin CA certificate.")
        }
        _ = caCert

        guard let clientDer = Data(base64Encoded: payload.client_cert_der),
              let clientCert = SecCertificateCreateWithData(nil, clientDer as CFData) else {
            throw AdminIdentityError.invalidFormat("Bundle contains an invalid client certificate.")
        }

        guard var keyRaw = Data(base64Encoded: payload.client_key_sec),
              keyRaw.count == 97,
              keyRaw.first == 0x04 else {
            throw AdminIdentityError.invalidFormat(
                "Bundle contains an invalid ECDSA P-256 private key (expected 97-byte Apple SecKey format)."
            )
        }
        defer { keyRaw.resetBytes(in: 0..<keyRaw.count) }

        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var cfError: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(keyRaw as CFData, keyAttrs as CFDictionary, &cfError) else {
            let reason = cfError?.takeRetainedValue().localizedDescription ?? "unknown key error"
            throw AdminIdentityError.invalidFormat("Could not parse P-256 private key: \(reason)")
        }

        removeAll()

        // 1. Store P-256 private key in Keychain (accessible only while unlocked on this device).
        let addKeyQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: secKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrLabel as String: certLabel,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let keyStatus = SecItemAdd(addKeyQuery as CFDictionary, nil)
        guard keyStatus == errSecSuccess else {
            throw AdminIdentityError.keychainFailure(keyStatus, "saving client private key")
        }

        // 2. Store matching X.509 client certificate so iOS automatically pairs a SecIdentity.
        let addCertQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: clientCert,
            kSecAttrLabel as String: certLabel,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let certStatus = SecItemAdd(addCertQuery as CFDictionary, nil)
        guard certStatus == errSecSuccess else {
            removeAll()
            throw AdminIdentityError.keychainFailure(certStatus, "saving client certificate")
        }

        // 3. Store Hub Admin CA certificate DER in Keychain for strict server trust pinning.
        let addCAQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: caService,
            kSecAttrAccount as String: caAccount,
            kSecValueData as String: caDer,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let caStatus = SecItemAdd(addCAQuery as CFDictionary, nil)
        guard caStatus == errSecSuccess else {
            removeAll()
            throw AdminIdentityError.keychainFailure(caStatus, "saving Hub Admin CA certificate")
        }

        // 4. Verify that iOS resolves the paired SecIdentity cleanly.
        guard loadIdentity() != nil else {
            removeAll()
            throw AdminIdentityError.invalidFormat(
                "Client certificate and private key did not pair into an iOS SecIdentity."
            )
        }

        let perms = payload.permissions.compactMap(AdminPermission.init(rawValue:))
        let meta = AdminCredentialMeta(
            hubURL: payload.hub_url,
            certID: payload.cert_id,
            name: payload.name,
            spokeName: payload.spoke_name,
            permissions: perms,
            notAfter: Date(timeIntervalSince1970: TimeInterval(payload.not_after)),
            caFingerprint: payload.ca_fingerprint,
            certFingerprint: payload.cert_fingerprint,
            importedAt: Date()
        )
        saveMeta(meta)
        return meta
    }

    static func loadMeta() -> AdminCredentialMeta? {
        guard let data = UserDefaults.standard.data(forKey: metaKey) else { return nil }
        return try? JSONDecoder().decode(AdminCredentialMeta.self, from: data)
    }

    static func saveMeta(_ meta: AdminCredentialMeta) {
        if let data = try? JSONEncoder().encode(meta) {
            UserDefaults.standard.set(data, forKey: metaKey)
        }
    }

    static func updateHubURL(_ newURL: String) -> AdminCredentialMeta? {
        guard var meta = loadMeta() else { return nil }
        let trimmed = newURL.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard trimmed.hasPrefix("https://"), URL(string: trimmed) != nil else { return nil }
        meta.hubURL = trimmed
        saveMeta(meta)
        return meta
    }

    /// Loads the Keychain-synthesized `SecIdentity` pairing the client P-256 key and X.509 cert.
    static func loadIdentity() -> SecIdentity? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecAttrLabel as String: certLabel,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let ref = result else { return nil }
        return (ref as! SecIdentity)
    }

    /// Loads the pinned Hub Admin CA certificate from Keychain.
    static func loadCACertificate() -> SecCertificate? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: caService,
            kSecAttrAccount as String: caAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let der = result as? Data else { return nil }
        return SecCertificateCreateWithData(nil, der as CFData)
    }

    /// Wipes all stored admin credentials (private key, client cert, CA cert, metadata).
    static func removeAll() {
        let deleteKey: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
        ]
        SecItemDelete(deleteKey as CFDictionary)

        let deleteCert: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: certLabel,
        ]
        SecItemDelete(deleteCert as CFDictionary)

        let deleteCA: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: caService,
            kSecAttrAccount as String: caAccount,
        ]
        SecItemDelete(deleteCA as CFDictionary)

        UserDefaults.standard.removeObject(forKey: metaKey)
    }

    /// Clears `UIPasteboard.general` locally (never broadcasting via Universal Clipboard) after
    /// importing a sensitive `hpkadm1.` bundle so the private key does not linger on the clipboard.
    #if canImport(UIKit)
    @MainActor
    static func clearSensitivePasteboard() {
        UIPasteboard.general.setItems([], options: [.localOnly: true])
    }
    #endif

    private static func decodeBase64URL(_ input: String) -> Data? {
        var b64 = input
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: b64)
    }
}
