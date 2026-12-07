import CryptoKit
import Foundation
import Security

/// Wraps and unwraps secret blobs inside the extension's Keychain using Apple Secure Enclave
/// post-quantum cryptography on iOS 26+ (`SecureEnclave.MLKEM1024` + `HKDF-SHA384` + `AES-256-GCM`),
/// with automatic fallback to `SecureEnclave.P256` ECIES on iOS 17–25 or pre-PQC Secure Enclave silicon.
///
/// Storing the sealed envelope inside the extension's Keychain
/// (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) provides two independent hardware layers:
/// 1. Outer layer: iOS Keychain Data Protection (256-bit symmetric AES hardware UID key).
/// 2. Inner layer: non-exportable `SecureEnclave.MLKEM1024` private key (CNSA 2.0 256-bit PQ KEM)
///    whose decapsulation runs strictly inside the Secure Enclave co-processor.
///
/// Envelope formats:
/// - **Version 2 (`HPKPQ1\0\0`, default on iOS 26+):**
///   - `0..<8`: magic `"HPKPQ1\0\0"`
///   - `8..<10`: big-endian `UInt16` length of `ML-KEM-1024` `encapsulated` ciphertext (1568 bytes)
///   - `10..<(10 + encapLen)`: `ML-KEM-1024` encapsulated key
///   - `(10 + encapLen)...`: `AES.GCM.SealedBox.combined` (`12B nonce || ciphertext || 16B tag`)
///     keyed via `HKDF<SHA384>` (`salt = encapsulated`, `info = "hopak/v1/ios-se-mlkem1024\0" || keyTag`)
///     and authenticating `header || keyTag || encapsulated` as AEAD associated data.
/// - **Version 1 (`HPKSE1\0\0`, fallback on iOS 17–25):**
///   - `0..<8`: magic `"HPKSE1\0\0"`
///   - `8...`: `SecKey` P-256 `eciesEncryptionCofactorVariableIVX963SHA256AESGCM` ciphertext.
enum SecureEnclaveSeal {
    /// Post-quantum envelope magic (`SecureEnclave.MLKEM1024` + `HKDF-SHA384` + `AES-256-GCM`).
    private static let pqMagic = Data([0x48, 0x50, 0x4B, 0x50, 0x51, 0x31, 0x00, 0x00]) // "HPKPQ1\0\0"
    /// Classical fallback envelope magic (`SecureEnclave.P256` ECIES).
    private static let eciesMagic = Data([0x48, 0x50, 0x4B, 0x53, 0x45, 0x31, 0x00, 0x00]) // "HPKSE1\0\0"

    /// Domain-separation prefix for HKDF-SHA384 key derivation from ML-KEM-1024 shared secrets.
    private static let pqKdfLabel = Data("hopak/v1/ios-se-mlkem1024\0".utf8)
    /// Keychain service holding opaque `SecureEnclave.MLKEM1024.PrivateKey.dataRepresentation` tokens.
    private static let pqTokenService = "org.hopak.se-mlkem1024.v1"
    /// AES-256-GCM combined overhead (`12B nonce + 16B tag`).
    private static let aesGcmOverhead = 12 + 16
    /// Sanity bound on KEM ciphertext length (`ML-KEM-1024` is 1568 bytes).
    private static let maxKemCiphertextBytes = 4096

    /// Classical fallback algorithm for iOS 17–25.
    private static let eciesAlgorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    enum SealResult {
        case sealed(Data)
        case locked
        case failed(OSStatus)
    }

    enum OpenResult<Value> {
        case opened(Value)
        case locked
        case failed(OSStatus)
    }

    /// Returns `true` when `bytes` starts with either a PQC (`HPKPQ1`) or classical (`HPKSE1`) header.
    static func isSealed(_ bytes: UnsafeRawBufferPointer) -> Bool {
        hasPrefix(bytes, pqMagic) || hasPrefix(bytes, eciesMagic)
    }

    /// Returns `true` when `bytes` uses the post-quantum `ML-KEM-1024` envelope (`HPKPQ1`).
    static func isPostQuantumSealed(_ bytes: UnsafeRawBufferPointer) -> Bool {
        hasPrefix(bytes, pqMagic)
    }

    /// Returns `true` if a stored payload should be re-sealed on load (plaintext legacy item, or a
    /// P-256 ECIES item on an iOS 26+ device capable of post-quantum `ML-KEM-1024` sealing).
    static func shouldUpgrade(_ bytes: UnsafeRawBufferPointer) -> Bool {
        if !isSealed(bytes) {
            return true
        }
        if #available(iOS 26.0, *), !isPostQuantumSealed(bytes) {
            return true
        }
        return false
    }

    /// Seals `plaintext` using `SecureEnclave.MLKEM1024` + `HKDF-SHA384` + `AES-256-GCM` on iOS 26+,
    /// falling back to `SecureEnclave.P256` ECIES only when the OS or Secure Enclave silicon predates
    /// `ML-KEM-1024`.
    static func seal(_ plaintext: Data, keyTag: Data) -> SealResult {
        if #available(iOS 26.0, *) {
            switch sealPostQuantum(plaintext, keyTag: keyTag) {
            case .sealed(let envelope):
                return .sealed(envelope)
            case .locked:
                return .locked
            case .unsupportedHardware:
                break
            case .failed(let status):
                return .failed(status)
            }
        }
        return sealClassicalEcies(plaintext, keyTag: keyTag)
    }

    /// Unwraps either a post-quantum `HPKPQ1` (`ML-KEM-1024`) or classical `HPKSE1` (`P-256` ECIES)
    /// envelope, wiping any temporary plaintext buffer before returning.
    static func open<Value>(
        _ envelope: UnsafeRawBufferPointer,
        keyTag: Data,
        consume: (UnsafeRawBufferPointer) -> Value?
    ) -> OpenResult<Value> {
        if hasPrefix(envelope, pqMagic) {
            guard #available(iOS 26.0, *) else {
                return .failed(errSecUnimplemented)
            }
            return openPostQuantum(envelope, keyTag: keyTag, consume: consume)
        }
        if hasPrefix(envelope, eciesMagic) {
            return openClassicalEcies(envelope, keyTag: keyTag, consume: consume)
        }
        return .failed(errSecDecode)
    }

    /// Deletes both post-quantum (`ML-KEM-1024`) and classical (`P-256`) wrapping keys for `keyTag`
    /// (cryptographic erasure). Missing keys count as deleted.
    @discardableResult
    static func deleteKey(tag keyTag: Data) -> OSStatus {
        let pqQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pqTokenService,
            kSecAttrAccount as String: accountName(for: keyTag),
        ]
        let rawPq = SecItemDelete(pqQuery as CFDictionary)
        let pqStatus = rawPq == errSecItemNotFound ? errSecSuccess : rawPq

        var ecQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        #if !targetEnvironment(simulator)
        ecQuery[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        #endif
        let rawEc = SecItemDelete(ecQuery as CFDictionary)
        let ecStatus = rawEc == errSecItemNotFound ? errSecSuccess : rawEc

        return pqStatus != errSecSuccess ? pqStatus : ecStatus
    }

    // MARK: Post-Quantum ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM (iOS 26+)

    private enum PqSealOutcome {
        case sealed(Data)
        case locked
        case unsupportedHardware
        case failed(OSStatus)
    }

    @available(iOS 26.0, *)
    private static func sealPostQuantum(_ plaintext: Data, keyTag: Data) -> PqSealOutcome {
        let publicKey: MLKEM1024.PublicKey
        #if targetEnvironment(simulator)
        switch loadOrCreateSimulatorKemKey(tag: keyTag) {
        case .opened(let priv):
            publicKey = priv.publicKey
        case .locked:
            return .locked
        case .failed(let status):
            return .failed(status)
        }
        #else
        switch loadOrCreateSecureEnclaveKemKey(tag: keyTag) {
        case .ready(let priv):
            publicKey = priv.publicKey
        case .locked:
            return .locked
        case .unsupportedHardware:
            return .unsupportedHardware
        case .failed(let status):
            return .failed(status)
        }
        #endif

        do {
            let kemResult = try publicKey.encapsulate()
            let encapsulated = kemResult.encapsulated
            guard !encapsulated.isEmpty, encapsulated.count <= maxKemCiphertextBytes else {
                return .failed(errSecParam)
            }

            let encapLen = UInt16(encapsulated.count)
            let aad = makePqAad(encapLen: encapLen, keyTag: keyTag, encapsulated: encapsulated)
            let aeadKey = derivePqAeadKey(
                sharedSecret: kemResult.sharedSecret,
                encapsulated: encapsulated,
                keyTag: keyTag
            )
            let sealedBox = try AES.GCM.seal(plaintext, using: aeadKey, authenticating: aad)
            guard let combined = sealedBox.combined else {
                return .failed(errSecInternalError)
            }

            var envelope = Data(capacity: pqMagic.count + 2 + encapsulated.count + combined.count)
            envelope.append(pqMagic)
            envelope.append(UInt8((encapLen >> 8) & 0xFF))
            envelope.append(UInt8(encapLen & 0xFF))
            envelope.append(encapsulated)
            envelope.append(combined)
            return .sealed(envelope)
        } catch {
            let status = osStatus(from: error, fallback: errSecInternalError)
            return status == errSecInteractionNotAllowed ? .locked : .failed(status)
        }
    }

    @available(iOS 26.0, *)
    private static func openPostQuantum<Value>(
        _ envelope: UnsafeRawBufferPointer,
        keyTag: Data,
        consume: (UnsafeRawBufferPointer) -> Value?
    ) -> OpenResult<Value> {
        let headerLen = pqMagic.count + 2
        guard envelope.count > headerLen + aesGcmOverhead, let base = envelope.baseAddress else {
            return .failed(errSecDecode)
        }
        let bytes = base.assumingMemoryBound(to: UInt8.self)
        let encapLen = (Int(bytes[pqMagic.count]) << 8) | Int(bytes[pqMagic.count + 1])
        guard encapLen > 0, encapLen <= maxKemCiphertextBytes,
              envelope.count >= headerLen + encapLen + aesGcmOverhead else {
            return .failed(errSecDecode)
        }

        let encapsulated = Data(bytes: base.advanced(by: headerLen), count: encapLen)
        let combinedOffset = headerLen + encapLen
        let combined = Data(bytes: base.advanced(by: combinedOffset), count: envelope.count - combinedOffset)

        let sharedSecret: SymmetricKey
        #if targetEnvironment(simulator)
        switch loadSimulatorKemKey(tag: keyTag) {
        case .opened(let priv):
            do {
                sharedSecret = try priv.decapsulate(encapsulated)
            } catch {
                let status = osStatus(from: error, fallback: errSecDecode)
                return status == errSecInteractionNotAllowed ? .locked : .failed(status)
            }
        case .locked:
            return .locked
        case .failed(let status):
            return .failed(status)
        }
        #else
        switch loadSecureEnclaveKemKey(tag: keyTag) {
        case .opened(let priv):
            do {
                sharedSecret = try priv.decapsulate(encapsulated)
            } catch {
                let status = osStatus(from: error, fallback: errSecDecode)
                return status == errSecInteractionNotAllowed ? .locked : .failed(status)
            }
        case .locked:
            return .locked
        case .failed(let status):
            return .failed(status)
        }
        #endif

        do {
            let aad = makePqAad(encapLen: UInt16(encapLen), keyTag: keyTag, encapsulated: encapsulated)
            let aeadKey = derivePqAeadKey(
                sharedSecret: sharedSecret,
                encapsulated: encapsulated,
                keyTag: keyTag
            )
            let box = try AES.GCM.SealedBox(combined: combined)
            var plaintext = try AES.GCM.open(box, using: aeadKey, authenticating: aad)
            defer { plaintext.resetBytes(in: 0..<plaintext.count) }

            let value = plaintext.withUnsafeBytes { consume($0) }
            guard let value else { return .failed(errSecDecode) }
            return .opened(value)
        } catch {
            let status = osStatus(from: error, fallback: errSecAuthFailed)
            return status == errSecInteractionNotAllowed ? .locked : .failed(status)
        }
    }

    @available(iOS 26.0, *)
    private static func derivePqAeadKey(
        sharedSecret: SymmetricKey,
        encapsulated: Data,
        keyTag: Data
    ) -> SymmetricKey {
        var info = Data(capacity: pqKdfLabel.count + keyTag.count)
        info.append(pqKdfLabel)
        info.append(keyTag)
        return HKDF<SHA384>.deriveKey(
            inputKeyMaterial: sharedSecret,
            salt: encapsulated,
            info: info,
            outputByteCount: 32
        )
    }

    private static func makePqAad(encapLen: UInt16, keyTag: Data, encapsulated: Data) -> Data {
        var aad = Data(capacity: pqMagic.count + 2 + keyTag.count + encapsulated.count)
        aad.append(pqMagic)
        aad.append(UInt8((encapLen >> 8) & 0xFF))
        aad.append(UInt8(encapLen & 0xFF))
        aad.append(keyTag)
        aad.append(encapsulated)
        return aad
    }

    #if !targetEnvironment(simulator)
    @available(iOS 26.0, *)
    private enum SeKemKeyResult {
        case ready(SecureEnclave.MLKEM1024.PrivateKey)
        case locked
        case unsupportedHardware
        case failed(OSStatus)
    }

    @available(iOS 26.0, *)
    private static func loadOrCreateSecureEnclaveKemKey(tag keyTag: Data) -> SeKemKeyResult {
        switch loadSecureEnclaveKemKey(tag: keyTag) {
        case .opened(let existing):
            return .ready(existing)
        case .locked:
            return .locked
        case .failed(errSecItemNotFound):
            break
        case .failed(let status):
            return .failed(status)
        }

        guard SecureEnclave.isAvailable else {
            return .unsupportedHardware
        }

        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            .privateKeyUsage,
            &cfError
        ) else {
            let status = cfErrorStatus(cfError?.takeRetainedValue(), fallback: errSecParam)
            return .failed(status)
        }

        let created: SecureEnclave.MLKEM1024.PrivateKey
        do {
            created = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
        } catch {
            let status = osStatus(from: error, fallback: errSecUnimplemented)
            if status == errSecInteractionNotAllowed {
                return .locked
            }
            // Older Secure Enclave silicon without hardware ML-KEM-1024 support.
            return .unsupportedHardware
        }

        let saveStatus = saveTokenBlob(created.dataRepresentation, tag: keyTag)
        if saveStatus == errSecInteractionNotAllowed {
            return .locked
        }
        guard saveStatus == errSecSuccess else {
            return .failed(saveStatus)
        }
        return .ready(created)
    }

    @available(iOS 26.0, *)
    private static func loadSecureEnclaveKemKey(
        tag keyTag: Data
    ) -> OpenResult<SecureEnclave.MLKEM1024.PrivateKey> {
        switch loadTokenBlob(tag: keyTag) {
        case .opened(let repr):
            do {
                let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: repr)
                return .opened(key)
            } catch {
                let status = osStatus(from: error, fallback: errSecDecode)
                return status == errSecInteractionNotAllowed ? .locked : .failed(status)
            }
        case .locked:
            return .locked
        case .failed(let status):
            return .failed(status)
        }
    }
    #else
    @available(iOS 26.0, *)
    private static func loadOrCreateSimulatorKemKey(tag keyTag: Data) -> OpenResult<MLKEM1024.PrivateKey> {
        switch loadSimulatorKemKey(tag: keyTag) {
        case .opened(let existing):
            return .opened(existing)
        case .locked:
            return .locked
        case .failed(errSecItemNotFound):
            break
        case .failed(let status):
            return .failed(status)
        }

        do {
            let created = try MLKEM1024.PrivateKey.generate()
            var seed = created.seedRepresentation
            defer { seed.resetBytes(in: 0..<seed.count) }
            let saveStatus = saveTokenBlob(seed, tag: keyTag)
            if saveStatus == errSecInteractionNotAllowed {
                return .locked
            }
            guard saveStatus == errSecSuccess else {
                return .failed(saveStatus)
            }
            return .opened(created)
        } catch {
            let status = osStatus(from: error, fallback: errSecInternalError)
            return .failed(status)
        }
    }

    @available(iOS 26.0, *)
    private static func loadSimulatorKemKey(tag keyTag: Data) -> OpenResult<MLKEM1024.PrivateKey> {
        switch loadTokenBlob(tag: keyTag) {
        case .opened(var seed):
            defer { seed.resetBytes(in: 0..<seed.count) }
            do {
                return .opened(try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil))
            } catch {
                return .failed(osStatus(from: error, fallback: errSecDecode))
            }
        case .locked:
            return .locked
        case .failed(let status):
            return .failed(status)
        }
    }
    #endif

    private static func saveTokenBlob(_ blob: Data, tag keyTag: Data) -> OSStatus {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pqTokenService,
            kSecAttrAccount as String: accountName(for: keyTag),
        ]
        let changes: [String: Any] = [
            kSecValueData as String: blob,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updated = SecItemUpdate(base as CFDictionary, changes as CFDictionary)
        guard updated == errSecItemNotFound else { return updated }
        var add = base
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecValueData as String] = blob
        return SecItemAdd(add as CFDictionary, nil)
    }

    private static func loadTokenBlob(tag keyTag: Data) -> OpenResult<Data> {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pqTokenService,
            kSecAttrAccount as String: accountName(for: keyTag),
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let data = out as? Data else { return .failed(errSecDecode) }
            return .opened(data)
        case errSecInteractionNotAllowed:
            return .locked
        default:
            return .failed(status)
        }
    }

    // MARK: Classical Secure Enclave P-256 ECIES fallback (iOS 17–25)

    private static func sealClassicalEcies(_ plaintext: Data, keyTag: Data) -> SealResult {
        let privateKey: SecKey
        switch loadOrCreateClassicalKey(tag: keyTag) {
        case .opened(let key):
            privateKey = key
        case .locked:
            return .locked
        case .failed(let status):
            return .failed(status)
        }

        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            return .failed(errSecInternalError)
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, eciesAlgorithm) else {
            return .failed(errSecUnimplemented)
        }

        var cfError: Unmanaged<CFError>?
        guard let ciphertext = SecKeyCreateEncryptedData(
            publicKey, eciesAlgorithm, plaintext as CFData, &cfError
        ) as Data? else {
            let status = cfErrorStatus(cfError?.takeRetainedValue(), fallback: errSecInternalError)
            return status == errSecInteractionNotAllowed ? .locked : .failed(status)
        }

        var envelope = Data(capacity: eciesMagic.count + ciphertext.count)
        envelope.append(eciesMagic)
        envelope.append(ciphertext)
        return .sealed(envelope)
    }

    private static func openClassicalEcies<Value>(
        _ envelope: UnsafeRawBufferPointer,
        keyTag: Data,
        consume: (UnsafeRawBufferPointer) -> Value?
    ) -> OpenResult<Value> {
        guard hasPrefix(envelope, eciesMagic), let base = envelope.baseAddress else {
            return .failed(errSecDecode)
        }

        let privateKey: SecKey
        switch loadClassicalKey(tag: keyTag) {
        case .opened(let key):
            privateKey = key
        case .locked:
            return .locked
        case .failed(let status):
            return .failed(status)
        }

        guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, eciesAlgorithm) else {
            return .failed(errSecUnimplemented)
        }

        let cipherLen = envelope.count - eciesMagic.count
        let ciphertext = Data(
            bytesNoCopy: UnsafeMutableRawPointer(mutating: base.advanced(by: eciesMagic.count)),
            count: cipherLen,
            deallocator: .none
        )

        var cfError: Unmanaged<CFError>?
        guard let cfPlain = SecKeyCreateDecryptedData(
            privateKey, eciesAlgorithm, ciphertext as CFData, &cfError
        ) else {
            let status = cfErrorStatus(cfError?.takeRetainedValue(), fallback: errSecDecode)
            return status == errSecInteractionNotAllowed ? .locked : .failed(status)
        }

        let plain = cfPlain as NSData
        guard let value = consume(UnsafeRawBufferPointer(start: plain.bytes, count: plain.length)) else {
            return .failed(errSecDecode)
        }
        return .opened(value)
    }

    private static func loadOrCreateClassicalKey(tag keyTag: Data) -> OpenResult<SecKey> {
        switch loadClassicalKey(tag: keyTag) {
        case .opened(let existing):
            return .opened(existing)
        case .locked:
            return .locked
        case .failed(errSecItemNotFound):
            return createClassicalKey(tag: keyTag)
        case .failed(let status):
            return .failed(status)
        }
    }

    private static func loadClassicalKey(tag keyTag: Data) -> OpenResult<SecKey> {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true,
        ]
        #if !targetEnvironment(simulator)
        query[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        #endif

        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let ref = out, CFGetTypeID(ref) == SecKeyGetTypeID() else {
                return .failed(errSecDecode)
            }
            return .opened(ref as! SecKey)
        case errSecInteractionNotAllowed:
            return .locked
        default:
            return .failed(status)
        }
    }

    private static func createClassicalKey(tag keyTag: Data) -> OpenResult<SecKey> {
        var cfError: Unmanaged<CFError>?
        #if targetEnvironment(simulator)
        let privateKeyAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: privateKeyAttrs,
        ]
        #else
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            .privateKeyUsage,
            &cfError
        ) else {
            let status = cfErrorStatus(cfError?.takeRetainedValue(), fallback: errSecParam)
            return .failed(status)
        }
        let privateKeyAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrAccessControl as String: access,
        ]
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateKeyAttrs,
        ]
        #endif

        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &cfError) else {
            let status = cfErrorStatus(cfError?.takeRetainedValue(), fallback: errSecInternalError)
            return status == errSecInteractionNotAllowed ? .locked : .failed(status)
        }
        return .opened(key)
    }

    // MARK: Utilities

    private static func hasPrefix(_ bytes: UnsafeRawBufferPointer, _ magic: Data) -> Bool {
        guard bytes.count > magic.count, let base = bytes.baseAddress else { return false }
        return magic.withUnsafeBytes { header in
            memcmp(base, header.baseAddress!, magic.count) == 0
        }
    }

    private static func accountName(for keyTag: Data) -> String {
        if let text = String(data: keyTag, encoding: .utf8), !text.isEmpty {
            return text
        }
        return keyTag.base64EncodedString()
    }

    private static func cfErrorStatus(_ error: CFError?, fallback: OSStatus) -> OSStatus {
        guard let error else { return fallback }
        return OSStatus(clamping: CFErrorGetCode(error))
    }

    private static func osStatus(from error: Error, fallback: OSStatus) -> OSStatus {
        let nsError = error as NSError
        if nsError.domain == NSOSStatusErrorDomain {
            return OSStatus(clamping: nsError.code)
        }
        return fallback
    }
}
