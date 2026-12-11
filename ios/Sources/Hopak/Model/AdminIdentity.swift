import CryptoKit
import Foundation
import HopakShared
import Security
#if canImport(UIKit)
import UIKit
#endif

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
    let ca_fingerprint: String?
    let cert_fingerprint: String?
    let ca_cert_der: String
    let client_cert_der: String
    let client_key_sec: String
}

/// Wire JSON payload inside a private-key-free `hpkadm2.<base64url>` CSR enrollment token
/// emitted by `hopak web cert invite` or `POST /api/v1/admin/certs/invite`.
///
/// Compact QR tokens omit `ca_cert_der`, `spoke_name`, `permissions`, and `expires_at` and pin
/// TLS bootstrap via the 256-bit `ca_fingerprint`; legacy tokens carrying those fields remain
/// fully supported.
struct AdminEnrollTokenPayload: Codable, Sendable {
    let v: Int
    let hub_url: String
    let invite_id: String
    let secret: String
    let name: String?
    let spoke_name: String?
    let permissions: [String]?
    let expires_at: UInt64?
    let ca_fingerprint: String?
    let ca_cert_der: String?
}

private struct AdminCsrEnrollRequest: Encodable, Sendable {
    let enroll_token: String
    let csr_pem: String
}

private struct AdminCsrEnrollResponse: Decodable, Sendable {
    struct Record: Decodable, Sendable {
        let cert_id: String
        let name: String
        let spoke_name: String?
        let fingerprint: String
        let permissions: [String]
        let not_after: UInt64
    }

    let record: Record
    let cert_der_b64: String
    let ca_cert_der_b64: String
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

/// Manages Keychain CSR enrollment (`hpkadm2.`), offline bundle import (`hpkadm1.`), loading,
/// and wiping of the iOS spoke's `ECDSA P-521` (or legacy `P-256`) mTLS `SecIdentity` and
/// pinned Hub Admin CA + hardcoded `Hopak Classical Root CA E1` trust anchors.
enum AdminIdentityStore {
    static let bundlePrefix = "hpkadm1."
    static let enrollPrefix = "hpkadm2."

    /// Hardcoded DER (base64) of `Hopak Classical Root CA E1` (`ECDSA P-521 + SHA-512`),
    /// matching `crates/hopak-pki/roots/hopak-root-e1-p521.der`.
    static let officialRootE1P521Base64 =
        "MIICFjCCAXigAwIBAgIQARfIw6krh8qXMru7pHd0hTAKBggqhkjOPQQDBDAlMSMwIQYDVQQDDBpIb3BhayBDbGFzc2ljYWwgUm9vdCBDQSBFMTAgFw0yNjEyMDYwMDAwMDBaGA8yMDUxMTEzMDAwMDAwMFowJTEjMCEGA1UEAwwaSG9wYWsgQ2xhc3NpY2FsIFJvb3QgQ0EgRTEwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAHUWKqhMMrYKa21tTwtwbFpZVBM52zJiCT+tRaEcNr1L1I0y/0X1336cDvLVRNwsXQUSkdq6xeVbRZ9LACFVwl6qwCnSfz7tvWSgEoXiEqQEqCWZflC0yrc6rnXJOsVYRVIjNZhOYSVGmpHDWjasdcTEjUE+VlT3lsI1uGRpW5NuqXxKKNFMEMwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIqImCpLSWYEshfMPQUDjOxM7cWMAoGCCqGSM49BAMEA4GLADCBhwJCANO3O6r5ZlnJIhQHFsrwG4aMRB8GbGEdQGlyxCiA/q4F/kXmST+6QqdYsBimNxJT8udFTyA3vKdWp0hlDa6imXv9AkEixfjnCE5RcYCVFTWEq4TP26ArZC5FbxkvkzxOQabztLdSavPpnh3wJzy8v4xsc2llei9QrMHdQ4mS8ptYX74VQQ=="

    private static let metaKey = "hopak.admin.credential.meta.v1"
    private static let keyTag = Data("org.hopak.admin.client.key.v1".utf8)
    private static let certLabel = "org.hopak.admin.client.cert.v1"
    private static let caService = "org.hopak.admin.ca.der.v1"
    private static let caAccount = "hub-admin-ca"

    /// Dispatches `hpkadm2.` CSR enrollment tokens to on-device Keychain key generation + CSR
    /// redemption and `hpkadm1.` bundles to offline Keychain import.
    static func importOrEnroll(_ rawText: String) async throws -> AdminCredentialMeta {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix(enrollPrefix)
            || (trimmed.hasPrefix("{") && trimmed.contains("\"invite_id\"")) {
            return try await enrollWithToken(trimmed)
        }
        return try importBundle(trimmed)
    }

    /// Parses an `hpkadm2.<base64url>` CSR enrollment token.
    static func parseEnrollToken(_ rawText: String) throws -> (String, AdminEnrollTokenPayload) {
        let trimmed = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
        let jsonData: Data
        let canonicalToken: String
        if trimmed.hasPrefix(enrollPrefix) {
            let encoded = String(trimmed.dropFirst(enrollPrefix.count))
            guard let decoded = decodeBase64URL(encoded) else {
                throw AdminIdentityError.invalidFormat("Invalid base64url encoding in hpkadm2 enrollment token.")
            }
            jsonData = decoded
            canonicalToken = trimmed
        } else if trimmed.hasPrefix("{") {
            jsonData = Data(trimmed.utf8)
            canonicalToken = enrollPrefix + encodeBase64URL(jsonData)
        } else {
            throw AdminIdentityError.invalidFormat("Expected an \(enrollPrefix)... enrollment token.")
        }
        let payload: AdminEnrollTokenPayload
        do {
            payload = try JSONDecoder().decode(AdminEnrollTokenPayload.self, from: jsonData)
        } catch {
            throw AdminIdentityError.invalidFormat("Malformed hpkadm2 enrollment token JSON.")
        }
        guard payload.v == 2 else {
            throw AdminIdentityError.invalidFormat("Unsupported enrollment token version \(payload.v).")
        }
        guard payload.hub_url.hasPrefix("https://"), URL(string: payload.hub_url) != nil else {
            throw AdminIdentityError.invalidFormat("Enrollment token hub_url must be a valid https:// URL.")
        }
        return (canonicalToken, payload)
    }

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
              keyRaw.first == 0x04,
              keyRaw.count == 199 || keyRaw.count == 97 else {
            throw AdminIdentityError.invalidFormat(
                "Bundle contains an invalid ECDSA private key (expected 199-byte P-521 or 97-byte P-256 SecKey)."
            )
        }
        let keyBits = keyRaw.count == 199 ? 521 : 256
        defer { keyRaw.resetBytes(in: 0..<keyRaw.count) }

        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: keyBits,
        ]
        var cfError: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(keyRaw as CFData, keyAttrs as CFDictionary, &cfError) else {
            let reason = cfError?.takeRetainedValue().localizedDescription ?? "unknown key error"
            throw AdminIdentityError.invalidFormat("Could not parse ECDSA P-\(keyBits) private key: \(reason)")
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

        let caFp = (payload.ca_fingerprint?.isEmpty == false)
            ? payload.ca_fingerprint!
            : sha256UpperHex(caDer)
        let certFp = (payload.cert_fingerprint?.isEmpty == false)
            ? payload.cert_fingerprint!
            : sha256UpperHex(clientDer)
        let perms = payload.permissions.compactMap(AdminPermission.init(rawValue:))
        let meta = AdminCredentialMeta(
            hubURL: payload.hub_url,
            certID: payload.cert_id,
            name: payload.name,
            spokeName: payload.spoke_name,
            permissions: perms,
            notAfter: Date(timeIntervalSince1970: TimeInterval(payload.not_after)),
            caFingerprint: caFp,
            certFingerprint: certFp,
            importedAt: Date()
        )
        saveMeta(meta)
        return meta
    }

    /// Generates a fresh `ECDSA P-521` private key directly inside the iOS Keychain (the private
    /// key never leaves the device), signs an RFC 2986 PKCS#10 CSR with SHA-512, redeems the
    /// one-time `hpkadm2.` invite over pinned TLS 1.3, and pairs the returned X.509 certificate.
    static func enrollWithToken(_ rawText: String) async throws -> AdminCredentialMeta {
        let (canonicalToken, payload) = try parseEnrollToken(rawText)

        var anchors: [SecCertificate] = []
        let expectedCaFp: String
        if let caB64 = payload.ca_cert_der, !caB64.isEmpty {
            guard let pinnedCaDer = Data(base64Encoded: caB64),
                  let pinnedCaCert = SecCertificateCreateWithData(nil, pinnedCaDer as CFData) else {
                throw AdminIdentityError.invalidFormat("Enrollment token contains an invalid Hub CA certificate.")
            }
            let derivedFp = sha256UpperHex(pinnedCaDer)
            if let declaredFp = payload.ca_fingerprint?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
               !declaredFp.isEmpty {
                guard constantTimeEqualHex(declaredFp, derivedFp) else {
                    throw AdminIdentityError.invalidFormat("Enrollment token CA fingerprint does not match CA certificate.")
                }
                expectedCaFp = declaredFp
            } else {
                expectedCaFp = derivedFp
            }
            anchors.append(pinnedCaCert)
        } else {
            let fp = (payload.ca_fingerprint ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .uppercased()
            guard fp.count == 64, fp.allSatisfy(\.isHexDigit) else {
                throw AdminIdentityError.invalidFormat(
                    "Enrollment token must include a valid 64-character SHA-256 Hub CA fingerprint."
                )
            }
            expectedCaFp = fp
        }

        // Generate ephemeral-until-paired P-521 key in memory first, then persist atomically on success.
        let keyGenAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 521,
        ]
        var cfErr: Unmanaged<CFError>?
        guard let privKey = SecKeyCreateRandomKey(keyGenAttrs as CFDictionary, &cfErr) else {
            let reason = cfErr?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw AdminIdentityError.invalidFormat("Failed to generate ECDSA P-521 keypair: \(reason)")
        }

        let cnLabel = (payload.name?.isEmpty == false) ? payload.name! : "mobile-admin"
        let csrPem = try buildP521CsrPem(privateKey: privKey, commonName: "hopak-admin:\(cnLabel)")
        let hubBase = payload.hub_url.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let enrollURL = URL(string: "\(hubBase)/api/v1/admin/certs/enroll") else {
            throw AdminIdentityError.invalidFormat("Invalid Hub enrollment URL.")
        }

        if let officialRoot = loadOfficialRootE1Certificate() {
            anchors.append(officialRoot)
        }
        let enrollDelegate = PinnedServerTrustDelegate(
            anchors: anchors,
            pinnedCAFingerprint: expectedCaFp
        )
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 30
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv13
        let session = URLSession(configuration: cfg, delegate: enrollDelegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        var req = URLRequest(url: enrollURL)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("1", forHTTPHeaderField: "X-Hopak-Request")
        req.httpBody = try JSONEncoder().encode(
            AdminCsrEnrollRequest(enroll_token: canonicalToken, csr_pem: csrPem)
        )

        let (respData, urlResp) = try await session.data(for: req)
        guard let http = urlResp as? HTTPURLResponse else {
            throw AdminIdentityError.invalidFormat("No HTTP response received during CSR enrollment.")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw AdminIdentityError.invalidFormat(
                "Hub rejected CSR enrollment (HTTP \(http.statusCode)). Check that the invite has not expired."
            )
        }
        let enrolled: AdminCsrEnrollResponse
        do {
            enrolled = try JSONDecoder().decode(AdminCsrEnrollResponse.self, from: respData)
        } catch {
            throw AdminIdentityError.invalidFormat("Malformed CSR enrollment response from hub.")
        }

        guard let certDer = Data(base64Encoded: enrolled.cert_der_b64),
              let clientCert = SecCertificateCreateWithData(nil, certDer as CFData),
              let caDer = Data(base64Encoded: enrolled.ca_cert_der_b64),
              SecCertificateCreateWithData(nil, caDer as CFData) != nil else {
            throw AdminIdentityError.invalidFormat("Hub returned invalid X.509 DER during CSR enrollment.")
        }
        let returnedCaFp = sha256UpperHex(caDer)
        guard constantTimeEqualHex(returnedCaFp, expectedCaFp) else {
            throw AdminIdentityError.invalidFormat(
                "Hub returned a CA certificate whose SHA-256 fingerprint does not match the QR code pin."
            )
        }

        removeAll()

        let addKeyQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: privKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrLabel as String: certLabel,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let keyStatus = SecItemAdd(addKeyQuery as CFDictionary, nil)
        guard keyStatus == errSecSuccess else {
            throw AdminIdentityError.keychainFailure(keyStatus, "saving enrolled P-521 private key")
        }

        let addCertQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: clientCert,
            kSecAttrLabel as String: certLabel,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let certStatus = SecItemAdd(addCertQuery as CFDictionary, nil)
        guard certStatus == errSecSuccess else {
            removeAll()
            throw AdminIdentityError.keychainFailure(certStatus, "saving enrolled client certificate")
        }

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
            throw AdminIdentityError.keychainFailure(caStatus, "saving Hub CA certificate")
        }

        guard loadIdentity() != nil else {
            removeAll()
            throw AdminIdentityError.invalidFormat(
                "Enrolled certificate and P-521 private key did not pair into an iOS SecIdentity."
            )
        }

        let perms = enrolled.record.permissions.compactMap(AdminPermission.init(rawValue:))
        let meta = AdminCredentialMeta(
            hubURL: hubBase,
            certID: enrolled.record.cert_id,
            name: enrolled.record.name,
            spokeName: enrolled.record.spoke_name,
            permissions: perms,
            notAfter: Date(timeIntervalSince1970: TimeInterval(enrolled.record.not_after)),
            caFingerprint: sha256UpperHex(caDer),
            certFingerprint: enrolled.record.fingerprint,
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

    /// Loads the hardcoded `Hopak Classical Root CA E1` (`ECDSA P-521`) trust anchor.
    static func loadOfficialRootE1Certificate() -> SecCertificate? {
        guard let der = Data(base64Encoded: officialRootE1P521Base64) else { return nil }
        return SecCertificateCreateWithData(nil, der as CFData)
    }

    /// Loads both the pinned Hub Admin CA certificate and Hopak's hardcoded `E1` Root CA anchor.
    static func loadAnchorCertificates() -> [SecCertificate] {
        var anchors: [SecCertificate] = []
        if let hubCA = loadCACertificate() {
            anchors.append(hubCA)
        }
        if let rootE1 = loadOfficialRootE1Certificate() {
            anchors.append(rootE1)
        }
        return anchors
    }

    /// Evaluates server TLS trust against `anchors` (strict Hopak PKI pinning on mesh/LAN IPs and
    /// `.internal`/`.local` names, plus system WebPKI trust fallback for public ACME FQDNs).
    static func evaluateServerTrust(_ trust: SecTrust, host: String, anchors: [SecCertificate]) -> Bool {
        SecTrustSetAnchorCertificates(trust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var err: CFError?
        if SecTrustEvaluateWithError(trust, &err) {
            return true
        }
        if isPublicDNSName(host) {
            SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, false)
            var sysErr: CFError?
            return SecTrustEvaluateWithError(trust, &sysErr)
        }
        return false
    }

    private static func isPublicDNSName(_ host: String) -> Bool {
        let lower = host.lowercased()
        if lower.isEmpty || lower == "localhost" || lower.contains(":")
            || lower.hasSuffix(".internal") || lower.hasSuffix(".local") {
            return false
        }
        let labels = lower.split(separator: ".")
        guard labels.count >= 2 else { return false }
        let allNumeric = labels.allSatisfy { part in
            !part.isEmpty && part.allSatisfy(\.isNumber)
        }
        return !allNumeric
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

    private static func encodeBase64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func sha256UpperHex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02X", $0) }.joined()
    }

    static func constantTimeEqualHex(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    /// Builds and signs a canonical RFC 2986 PKCS#10 `CertificationRequest` PEM using an on-device
    /// `ECDSA P-521` `SecKey` (`ecdsa-with-SHA512`).
    private static func buildP521CsrPem(privateKey: SecKey, commonName: String) throws -> String {
        guard let pubKey = SecKeyCopyPublicKey(privateKey) else {
            throw AdminIdentityError.invalidFormat("Could not derive public key from P-521 SecKey.")
        }
        var pubErr: Unmanaged<CFError>?
        guard let pubCF = SecKeyCopyExternalRepresentation(pubKey, &pubErr) else {
            let reason = pubErr?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw AdminIdentityError.invalidFormat("Could not export P-521 public key: \(reason)")
        }
        let pubRaw = pubCF as Data
        guard pubRaw.count == 133, pubRaw.first == 0x04 else {
            throw AdminIdentityError.invalidFormat("Unexpected P-521 public key size (\(pubRaw.count)).")
        }

        // SubjectPublicKeyInfo: id-ecPublicKey (1.2.840.10045.2.1) + secp521r1 (1.3.132.0.35)
        let oidEcPub = derTLV(0x06, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
        let oidSecp521r1 = derTLV(0x06, [0x2B, 0x81, 0x04, 0x00, 0x23])
        let spkiAlg = derTLV(0x30, oidEcPub + oidSecp521r1)
        let spkiBits = derTLV(0x03, [0x00] + Array(pubRaw))
        let spki = derTLV(0x30, spkiAlg + spkiBits)

        // Subject: CN=<commonName>
        let oidCN = derTLV(0x06, [0x55, 0x04, 0x03])
        let cnVal = derTLV(0x0C, Array(commonName.utf8))
        let subject = derTLV(0x30, derTLV(0x31, derTLV(0x30, oidCN + cnVal)))

        // CertificationRequestInfo: version=0, subject, spki, attributes=[0] IMPLICIT SET {}
        let versionZero: [UInt8] = [0x02, 0x01, 0x00]
        let emptyAttrs: [UInt8] = [0xA0, 0x00]
        let criDer = Data(derTLV(0x30, versionZero + subject + spki + emptyAttrs))

        var sigErr: Unmanaged<CFError>?
        guard let sigCF = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA512,
            criDer as CFData,
            &sigErr
        ) else {
            let reason = sigErr?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw AdminIdentityError.invalidFormat("Failed signing PKCS#10 CSR with P-521 key: \(reason)")
        }
        let sigDer = Array(sigCF as Data)

        // ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
        let sigAlg = derTLV(0x30, derTLV(0x06, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04]))
        let sigBits = derTLV(0x03, [0x00] + sigDer)
        let csrDer = Data(derTLV(0x30, Array(criDer) + sigAlg + sigBits))

        let b64 = csrDer.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE REQUEST-----\n\(b64)\n-----END CERTIFICATE REQUEST-----\n"
    }

    private static func derTLV(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [tag]
        let len = body.count
        if len < 0x80 {
            out.append(UInt8(len))
        } else if len <= 0xFF {
            out.append(0x81)
            out.append(UInt8(len))
        } else {
            out.append(0x82)
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        }
        out.append(contentsOf: body)
        return out
    }
}

private final class PinnedServerTrustDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let anchors: [SecCertificate]
    private let pinnedCAFingerprint: String?

    init(anchors: [SecCertificate], pinnedCAFingerprint: String? = nil) {
        self.anchors = anchors
        self.pinnedCAFingerprint = pinnedCAFingerprint?.uppercased()
        super.init()
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        var effectiveAnchors = anchors
        if let expectedFp = pinnedCAFingerprint,
           let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] {
            for cert in chain {
                let der = SecCertificateCopyData(cert) as Data
                let fp = AdminIdentityStore.sha256UpperHex(der)
                if AdminIdentityStore.constantTimeEqualHex(fp, expectedFp) {
                    effectiveAnchors.append(cert)
                    break
                }
            }
        }
        if AdminIdentityStore.evaluateServerTrust(
            trust,
            host: challenge.protectionSpace.host,
            anchors: effectiveAnchors
        ) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}
