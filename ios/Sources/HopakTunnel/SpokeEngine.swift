import CHopakSpoke
import Foundation
import os
import HopakShared

/// The wg-quick text of a profile, which holds the private and the preshared key.
///
/// The bytes live in one buffer of our own, NUL-terminated for the C interface, and are overwritten when
/// `wipe()` runs or the object goes away. `NSString` and Keychain copies made by the system cannot be wiped;
/// this keeps at least our copies short-lived. `@unchecked Sendable`: it is handed once from
/// NetworkExtension's thread to the provider's queue and never used from two threads at a time.
final class ProfileText: @unchecked Sendable {
    /// The engine's limit for the configuration text.
    static let maxLength = 4096

    private var bytes: Data

    /// The text's length in bytes, without the terminating NUL.
    var count: Int { bytes.count - 1 }

    /// Copies the UTF-8 bytes of `string` straight into our buffer, without an intermediate copy.
    /// Nil when the text is not representable or longer than the engine accepts.
    init?(_ string: NSString) {
        let length = string.lengthOfBytes(using: String.Encoding.utf8.rawValue)
        guard length > 0, length <= Self.maxLength else { return nil }
        var buffer = Data(count: length + 1)
        var used = 0
        let copied = buffer.withUnsafeMutableBytes { raw -> Bool in
            string.getBytes(raw.baseAddress, maxLength: length, usedLength: &used,
                            encoding: String.Encoding.utf8.rawValue, options: [],
                            range: NSRange(location: 0, length: string.length), remaining: nil)
        }
        guard copied, used == length else {
            buffer.resetBytes(in: 0..<buffer.count)
            return nil
        }
        bytes = buffer
    }

    /// Copies `source` (the Keychain's buffer) into our buffer.
    init?(bytes source: UnsafeRawBufferPointer) {
        guard !source.isEmpty, source.count <= Self.maxLength else { return nil }
        var buffer = Data(count: source.count + 1)
        buffer.withUnsafeMutableBytes { raw in
            raw.baseAddress!.copyMemory(from: source.baseAddress!, byteCount: source.count)
        }
        bytes = buffer
    }

    deinit { wipe() }

    /// Lends the text without the NUL as `Data` over our own buffer, for the Keychain, so no further Swift
    /// copy exists; valid during `body` only.
    func withData<R>(_ body: (Data) -> R) -> R {
        let length = count
        return bytes.withUnsafeMutableBytes { raw in
            body(Data(bytesNoCopy: raw.baseAddress!, count: length, deallocator: .none))
        }
    }

    /// Borrows the text as a C string; valid during `body` only.
    func withCString<R>(_ body: (UnsafePointer<CChar>) -> R) -> R {
        bytes.withUnsafeBytes { raw in body(raw.baseAddress!.assumingMemoryBound(to: CChar.self)) }
    }

    func wipe() {
        bytes.resetBytes(in: 0..<bytes.count)
    }
}

/// Thin Swift wrappers around the spoke engine's C interface (ios/spoke-engine/include/hpk_spoke.h).
enum SpokeEngine {
    /// The engine's summary of `profile`, or the reason it rejected it. Holds no secret.
    static func summary(of profile: ProfileText) -> Result<SpokeSummary, SummaryRejection> {
        guard let json = profile.withCString({ take(hpk_spoke_summary($0)) }) else {
            return .failure(SummaryRejection(reason: "the engine returned no summary"))
        }
        let data = Data(json.utf8)
        if let rejected = try? JSONDecoder().decode(SummaryRejection.self, from: data) {
            return .failure(rejected)
        }
        do {
            return .success(try JSONDecoder().decode(SpokeSummary.self, from: data))
        } catch {
            return .failure(SummaryRejection(reason: "the engine's summary could not be read"))
        }
    }

    /// `hpk_spoke_status`, decoded; nil if the JSON could not be read.
    static func status() -> EngineStatus? {
        guard let json = take(hpk_spoke_status()) else { return nil }
        return try? JSONDecoder().decode(EngineStatus.self, from: Data(json.utf8))
    }

    /// Copies a string the library allocated and frees it.
    private static func take(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer else { return nil }
        defer { hpk_free(pointer) }
        return String(cString: pointer)
    }

    /// A readable name for a `HPK_ERR_*` code, for error messages and the log.
    static func describe(_ code: Int32) -> String {
        switch code {
        case HPK_OK: "ok"
        case HPK_ERR_NULL_ARGUMENT: "a required argument was missing"
        case HPK_ERR_INVALID_STRING: "the text is not UTF-8 or too long"
        case HPK_ERR_INVALID_CONFIG: "the profile was rejected"
        case HPK_ERR_INVALID_ENDPOINT: "the endpoint address is not valid"
        case HPK_ERR_ALREADY_RUNNING: "an engine is already running"
        case HPK_ERR_NOT_RUNNING: "the engine is not running"
        case HPK_ERR_INVALID_FD: "the tunnel descriptor cannot be used"
        case HPK_ERR_NO_PRIVATE_KEY: "the profile has no private key"
        case HPK_ERR_RUNTIME: "its runtime could not be built"
        case HPK_ERR_DEVICE_START: "the tunnel backend could not start, for example its UDP socket could not be bound"
        case HPK_ERR_TIMEOUT: "it timed out"
        case HPK_ERR_BUSY: "it is busy"
        case HPK_ERR_INVALID_OPTIONS: "the tunnel protocol options are invalid (check Owner CA certificates in Settings)"
        case HPK_ERR_BACKEND_UNAVAILABLE: "the selected tunnel backend was not compiled into this build"
        case HPK_ERR_INTERNAL_PANIC: "an internal engine error occurred"
        default: "error \(code)"
        }
    }
}

/// `{"error": "line N: ...", "code": ...}` from `hpk_spoke_summary`; the message holds no value from the text.
struct SummaryRejection: Error, Decodable, Sendable {
    let reason: String

    init(reason: String) { self.reason = reason }

    enum CodingKeys: String, CodingKey { case reason = "error" }
}

/// The context of the engine's log callback: where its lines go and who hears of a fatal event.
///
/// Passed to the engine retained and never released: hpk_spoke_stop may abandon a callback that has not
/// returned, and `ctx` must outlive it. One small object per start is the price.
final class EngineLogSink: Sendable {
    static let log = Logger(subsystem: Identifiers.logSubsystem, category: "engine")

    /// Called on the engine's logger thread; must return at once and never call into the engine.
    let onFatal: @Sendable (String) -> Void

    init(onFatal: @escaping @Sendable (String) -> Void) { self.onFatal = onFatal }

    /// The `ctx` pointer for `hpk_spoke_start`, retained for good (see above).
    func retainedContext() -> UnsafeMutableRawPointer { Unmanaged.passRetained(self).toOpaque() }
}

/// The engine's log callback (`hpk_log_fn`), on the engine's own logger thread. Lines carry no secret, so
/// they are public in `os_log`, which keeps them readable over `idevicesyslog`.
func engineLogCallback(ctx: UnsafeMutableRawPointer?, level: Int32, line: UnsafePointer<CChar>?) {
    guard let ctx, let line else { return }
    let sink = Unmanaged<EngineLogSink>.fromOpaque(ctx).takeUnretainedValue()
    let text = String(cString: line)
    let log = EngineLogSink.log
    switch level {
    case HPK_LOG_FATAL:
        log.fault("fatal: \(text, privacy: .public)")
        sink.onFatal(text)
    case HPK_LOG_ERROR: log.error("\(text, privacy: .public)")
    case HPK_LOG_WARN: log.warning("\(text, privacy: .public)")
    case HPK_LOG_INFO: log.notice("\(text, privacy: .public)")
    default: log.debug("\(text, privacy: .public)")
    }
}
