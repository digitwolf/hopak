import Foundation
import Security

/// Self-wiping 32-byte post-quantum QUIC identity seed (`CRYPTO-01`: derives the device's `ML-DSA-87`
/// or `ML-DSA-65` identity key in `hopak-quinn`, completely independent from the WireGuard `X25519` key).
final class QuicIdentitySeedBuffer: @unchecked Sendable {
    static let byteCount = 32
    private static let base64Table: [UInt8] = Array(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8
    )

    private var bytes: Data

    init?(bytes source: UnsafeRawBufferPointer) {
        guard source.count == Self.byteCount, let base = source.baseAddress else { return nil }
        var buffer = Data(count: Self.byteCount)
        buffer.withUnsafeMutableBytes { dst in
            dst.baseAddress!.copyMemory(from: base, byteCount: Self.byteCount)
        }
        self.bytes = buffer
    }

    enum GenerateResult {
        case generated(QuicIdentitySeedBuffer)
        case failed(OSStatus)
    }

    static func generate() -> GenerateResult {
        var buffer = Data(count: byteCount)
        let status = buffer.withUnsafeMutableBytes { dst -> OSStatus in
            guard let base = dst.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, byteCount, base)
        }
        guard status == errSecSuccess else {
            buffer.resetBytes(in: 0..<buffer.count)
            return .failed(status)
        }
        defer { buffer.resetBytes(in: 0..<buffer.count) }
        guard let seed = buffer.withUnsafeBytes({ QuicIdentitySeedBuffer(bytes: $0) }) else {
            return .failed(errSecInternalError)
        }
        return .generated(seed)
    }

    deinit { wipe() }

    func withData<R>(_ body: (Data) -> R) -> R {
        bytes.withUnsafeMutableBytes { raw in
            body(Data(bytesNoCopy: raw.baseAddress!, count: Self.byteCount, deallocator: .none))
        }
    }

    /// Appends the 44-byte standard Base64 encoding of the 32-byte seed directly into `target` without
    /// allocating an immutable `String` on the Swift heap.
    func appendBase64(to target: inout Data) {
        bytes.withUnsafeBytes { raw in
            let src = raw.bindMemory(to: UInt8.self)
            var i = 0
            while i + 3 <= Self.byteCount {
                let b0 = src[i]
                let b1 = src[i + 1]
                let b2 = src[i + 2]
                target.append(Self.base64Table[Int(b0 >> 2)])
                target.append(Self.base64Table[Int(((b0 & 0x03) << 4) | (b1 >> 4))])
                target.append(Self.base64Table[Int(((b1 & 0x0F) << 2) | (b2 >> 6))])
                target.append(Self.base64Table[Int(b2 & 0x3F)])
                i += 3
            }
            // Remaining 2 bytes (32 = 10 * 3 + 2) -> 3 Base64 chars + '='.
            let b0 = src[30]
            let b1 = src[31]
            target.append(Self.base64Table[Int(b0 >> 2)])
            target.append(Self.base64Table[Int(((b0 & 0x03) << 4) | (b1 >> 4))])
            target.append(Self.base64Table[Int((b1 & 0x0F) << 2)])
            target.append(0x3D) // '='
        }
    }

    func wipe() {
        bytes.resetBytes(in: 0..<bytes.count)
    }
}

/// Persistent storage for the extension's 32-byte post-quantum `QuicIdentitySeed`, sealed with
/// `SecureEnclaveSeal` (`SecureEnclave.MLKEM1024` + `HKDF-SHA384` + `AES-256-GCM`) inside the
/// extension's Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
enum QuicSeedStore {
    private static let service = "org.hopak.quic-identity-seed"
    private static let account = "seed"
    private static let wrapKeyTag = Data("org.hopak.quic-seed.se-wrap.v1".utf8)

    private static var base: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    enum LoadOrCreateResult {
        case ready(QuicIdentitySeedBuffer)
        case locked
        case failed(OSStatus)
    }

    /// Loads the existing 32-byte `QuicIdentitySeed` from the extension's Keychain, or generates and
    /// seals a fresh one on first PQC QUIC start.
    static func loadOrCreate() -> LoadOrCreateResult {
        var query = base
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let data = out as? NSData else { return .failed(errSecDecode) }
            let raw = UnsafeRawBufferPointer(start: data.bytes, count: data.length)
            let upgradeNeeded = SecureEnclaveSeal.shouldUpgrade(raw)
            switch SecureEnclaveSeal.open(raw, keyTag: wrapKeyTag, consume: { QuicIdentitySeedBuffer(bytes: $0) }) {
            case .opened(let seed):
                if upgradeNeeded {
                    _ = save(seed)
                }
                return .ready(seed)
            case .locked:
                return .locked
            case .failed(let unwrapStatus):
                return .failed(unwrapStatus)
            }
        case errSecInteractionNotAllowed:
            return .locked
        case errSecItemNotFound:
            switch QuicIdentitySeedBuffer.generate() {
            case .failed(let rngStatus):
                return .failed(rngStatus)
            case .generated(let seed):
                let saveStatus = save(seed)
                if saveStatus == errSecInteractionNotAllowed {
                    seed.wipe()
                    return .locked
                }
                guard saveStatus == errSecSuccess else {
                    seed.wipe()
                    return .failed(saveStatus)
                }
                return .ready(seed)
            }
        default:
            return .failed(status)
        }
    }

    /// Seals and persists `seed` in the extension's Keychain.
    @discardableResult
    static func save(_ seed: QuicIdentitySeedBuffer) -> OSStatus {
        let envelope: Data
        switch seed.withData({ SecureEnclaveSeal.seal($0, keyTag: wrapKeyTag) }) {
        case .sealed(let sealed):
            envelope = sealed
        case .locked:
            return errSecInteractionNotAllowed
        case .failed(let status):
            return status
        }

        let changes: [String: Any] = [
            kSecValueData as String: envelope,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updated = SecItemUpdate(base as CFDictionary, changes as CFDictionary)
        guard updated == errSecItemNotFound else { return updated }
        var add = base
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecValueData as String] = envelope
        return SecItemAdd(add as CFDictionary, nil)
    }

    /// Deletes both the stored `QuicIdentitySeed` envelope and its Secure Enclave wrapping key
    /// (cryptographic erasure).
    @discardableResult
    static func delete() -> OSStatus {
        let rawItem = SecItemDelete(base as CFDictionary)
        let itemStatus = rawItem == errSecItemNotFound ? errSecSuccess : rawItem
        let keyStatus = SecureEnclaveSeal.deleteKey(tag: wrapKeyTag)
        return itemStatus != errSecSuccess ? itemStatus : keyStatus
    }
}
