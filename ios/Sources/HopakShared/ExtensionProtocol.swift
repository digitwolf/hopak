import Darwin
import Foundation

/// What the app and the packet-tunnel extension say to each other (spoke mode, DESIGN.md section 11.2).
///
/// The two bundles share no Keychain group, so the profile travels once, in the start options, and the
/// extension keeps it in its own Keychain. Afterwards the app only sends one-word commands and reads back a
/// `TunnelReport`. Nothing that crosses this boundary in a reply holds a private or a preshared key.
public enum ExtensionProtocol {
    /// The version of `TunnelReport`. Fields may be added without a bump (they are optional, and an unknown
    /// check outcome or engine state decodes as `unknown`); a change that an older app would misread bumps
    /// it. The app reads `ReportVersion` first and ignores a report of another version.
    public static let version = 1

    /// The `startVPNTunnel(options:)` key for the wg-quick text of a new profile, as an `NSString`. Only
    /// the app's first start after an import sets it; later starts, manual or on demand, carry no options
    /// and the extension reads the profile from its Keychain.
    public static let profileOptionKey = "profile"

    /// The `startVPNTunnel(options:)` key that asks the extension to delete its stored profile (an
    /// `NSNumber` true) instead of starting. The extension ends that start with `TunnelFailure.forgotten`;
    /// it is how the app removes the keys when no tunnel runs to receive `AppCommand.forget`.
    public static let forgetOptionKey = "forget"

    /// The `providerConfiguration` key under which the app saves the profile's public part as JSON
    /// (`SavedProfileIdentity` reads the fields the extension checks). A start without a profile in its
    /// options uses the stored profile only when it matches this summary.
    public static let profileSummaryKey = "spokeProfile"

    /// The `providerConfiguration` key for the endpoint the owner set in the app, as "host:port" text (a
    /// `String`: "home.example.net:51820", "203.0.113.7:51820" or "[2001:db8::7]:51820"), for a hub whose
    /// address changes while its profile names a fixed one. Not secret, and the profile text is never edited:
    /// the extension reads this at every start, manual or on demand, and resolves it in place of the
    /// profile's `Endpoint`. Absent when the profile's own endpoint applies.
    public static let endpointOverrideKey = "endpointOverride"

    /// The `providerConfiguration` key for JSON-encoded `TunnelProtocolSettings` (`backend`, `protocols`,
    /// `quic_port`, `cert_mode`, `pq_kem`, `pq_sig`, `congestion`, optional `OwnerCa` DER certs).
    /// Read by the extension at every start (manual or on demand).
    public static let tunnelSettingsKey = "tunnelSettings"

    /// The tunnel protocol & PQC settings saved in `providerConfiguration`, or `.default` when absent.
    public static func tunnelSettings(in providerConfiguration: [String: Any]?) -> TunnelProtocolSettings {
        guard let data = providerConfiguration?[tunnelSettingsKey] as? Data,
              let decoded = try? JSONDecoder().decode(TunnelProtocolSettings.self, from: data) else {
            return .default
        }
        return decoded
    }

    /// The endpoint override saved in `providerConfiguration`, if it is one `IPText.endpoint` accepts.
    /// `.invalid` carries the stored text, for the log.
    public static func endpointOverride(in providerConfiguration: [String: Any]?) -> EndpointOverride {
        guard let value = providerConfiguration?[endpointOverrideKey] else { return .none }
        guard let text = value as? String,
              let parsed = IPText.endpoint(text.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return .invalid(String(describing: value))
        }
        return .valid(host: parsed.host, port: parsed.port)
    }

    public enum EndpointOverride: Sendable, Equatable {
        case none
        /// The host comes without brackets.
        case valid(host: String, port: UInt16)
        case invalid(String)
    }

    /// The domain of the errors the extension ends a tunnel with; `fetchLastDisconnectError` hands them to
    /// the app as they were, so their code is a `TunnelFailure` and their description is ready to show.
    public static let errorDomain = "org.hopak.tunnel"

    /// Dates in a report are ISO 8601, so a report reads the same in a log or a pasted diagnostics text.
    public static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

/// Tunnel protocol and post-quantum settings shared between the iOS app (`providerConfiguration`) and
/// the packet-tunnel extension (`hpk_spoke_start_with_options`). JSON keys match
/// `ios/spoke-engine/src/options.rs` verbatim.
public struct TunnelProtocolSettings: Codable, Sendable, Equatable {
    /// Default dedicated UDP port for PQC QUIC spoke-gateway traffic (separate from WireGuard `51820`).
    public static let defaultQuicPort: UInt16 = 51823

    public var backend: String
    public var protocols: String
    public var quicPort: UInt16
    public var certMode: String
    public var pqKem: String
    public var pqSig: String
    public var congestion: String
    /// Public DER-encoded Owner Root CA X.509 certificate in standard base64 (`owner-ca` mode).
    public var ownerCaCertBase64: String?
    /// Public DER-encoded participant X.509 certificate in standard base64 (`owner-ca` mode).
    public var participantCertBase64: String?
    /// Optional 32-byte `ML-DSA` SPKI SHA-256 commitment pinning the gateway's certificate (`CRYPTO-02`).
    public var peerSpkiCommitBase64: String?
    /// Reject gateways whose verified certificate lacks a hardware Root of Trust (SPV).
    public var spvRequireHardwareRot: Bool

    public static let `default` = TunnelProtocolSettings(
        backend: "quinn",
        protocols: "both",
        quicPort: defaultQuicPort,
        certMode: "self-issued",
        pqKem: "mlkem1024",
        pqSig: "mldsa87",
        congestion: "unconstrained",
        ownerCaCertBase64: nil,
        participantCertBase64: nil,
        peerSpkiCommitBase64: nil,
        spvRequireHardwareRot: false
    )

    public init(backend: String = "quinn", protocols: String = "both", quicPort: UInt16 = defaultQuicPort,
                certMode: String = "self-issued", pqKem: String = "mlkem1024", pqSig: String = "mldsa87",
                congestion: String = "unconstrained", ownerCaCertBase64: String? = nil,
                participantCertBase64: String? = nil, peerSpkiCommitBase64: String? = nil,
                spvRequireHardwareRot: Bool = false) {
        self.backend = backend
        self.protocols = protocols
        self.quicPort = quicPort == 0 ? Self.defaultQuicPort : quicPort
        self.certMode = certMode
        self.pqKem = pqKem
        self.pqSig = pqSig
        self.congestion = congestion
        self.ownerCaCertBase64 = ownerCaCertBase64
        self.participantCertBase64 = participantCertBase64
        self.peerSpkiCommitBase64 = peerSpkiCommitBase64
        self.spvRequireHardwareRot = spvRequireHardwareRot
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let backend = try c.decodeIfPresent(String.self, forKey: .backend) ?? "quinn"
        let protocols = try c.decodeIfPresent(String.self, forKey: .protocols) ?? "both"
        let quicPort = try c.decodeIfPresent(UInt16.self, forKey: .quicPort) ?? Self.defaultQuicPort
        let certMode = try c.decodeIfPresent(String.self, forKey: .certMode) ?? "self-issued"
        let pqKem = try c.decodeIfPresent(String.self, forKey: .pqKem) ?? "mlkem1024"
        let pqSig = try c.decodeIfPresent(String.self, forKey: .pqSig) ?? "mldsa87"
        let congestion = try c.decodeIfPresent(String.self, forKey: .congestion) ?? "unconstrained"
        let ownerCa = try c.decodeIfPresent(String.self, forKey: .ownerCaCertBase64)
        let participant = try c.decodeIfPresent(String.self, forKey: .participantCertBase64)
        let peerCommit = try c.decodeIfPresent(String.self, forKey: .peerSpkiCommitBase64)
        let requireHwRot = try c.decodeIfPresent(Bool.self, forKey: .spvRequireHardwareRot) ?? false
        self.init(
            backend: backend,
            protocols: protocols,
            quicPort: quicPort,
            certMode: certMode,
            pqKem: pqKem,
            pqSig: pqSig,
            congestion: congestion,
            ownerCaCertBase64: ownerCa,
            participantCertBase64: participant,
            peerSpkiCommitBase64: peerCommit,
            spvRequireHardwareRot: requireHwRot
        )
    }

    public var isQuinn: Bool { backend == "quinn" }

    public var hasOwnerCaMaterial: Bool {
        !(ownerCaCertBase64 ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !(participantCertBase64 ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Encodes the non-secret fields as UTF-8 JSON for `hpk_spoke_start_with_options`.
    public func optionsJSON() -> String? {
        guard let data = try? JSONEncoder().encode(self) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Encodes as UTF-8 JSON `Data` ready for splicing secret fields without creating a Swift `String`.
    public func optionsJSONData() -> Data? {
        try? JSONEncoder().encode(self)
    }

    enum CodingKeys: String, CodingKey {
        case backend
        case protocols
        case quicPort = "quic_port"
        case certMode = "cert_mode"
        case pqKem = "pq_kem"
        case pqSig = "pq_sig"
        case congestion
        case ownerCaCertBase64 = "owner_ca_cert_base64"
        case participantCertBase64 = "participant_cert_base64"
        case peerSpkiCommitBase64 = "peer_spki_commit_base64"
        case spvRequireHardwareRot = "spv_require_hardware_rot"
    }
}

/// A message the app sends with `sendProviderMessage`: the command's name in UTF-8.
public enum AppCommand: String, Sendable, CaseIterable {
    /// Replies with a `TunnelReport`.
    case status
    /// Deletes the profile stored in the extension's Keychain, then replies with a `TunnelReport`. A
    /// running tunnel keeps running until it is stopped; it cannot start again without a new import.
    case forget

    public var messageData: Data { Data(rawValue.utf8) }

    /// Nil for anything else; the extension answers an unknown command with no data.
    public init?(messageData: Data) {
        guard let name = String(data: messageData, encoding: .utf8) else { return nil }
        self.init(rawValue: name)
    }
}

/// Why the extension refused to start or ended the tunnel: the `code` of an error in
/// `ExtensionProtocol.errorDomain`.
public enum TunnelFailure: Int, Sendable {
    /// No profile in the start options and none in the Keychain (never imported, or forgotten), or a stored
    /// one that does not match the configuration's summary (the extension then deletes it). Not transient:
    /// on-demand must not stay armed with it, or iOS restarts the extension in a loop; the app turns
    /// on-demand off and offers the import.
    case noProfile = 1
    /// The Keychain holds a profile but cannot be read yet: an on-demand start before the first unlock.
    case profileLocked = 2
    /// The profile was rejected; the description says which line and why, never a value from it.
    case invalidProfile = 3
    /// The endpoint's host name did not resolve; the description names it.
    case resolution = 4
    /// iOS refused the addresses, routes or MTU.
    case networkSettings = 5
    /// The engine could not start, or no utun descriptor was found.
    case engineStart = 6
    /// The engine stopped carrying traffic on its own (a TUN or UDP failure).
    case engineFailed = 7
    /// The start carried `forgetOptionKey`: the stored profile was deleted and the tunnel did not start.
    case forgotten = 8
    /// The Keychain holds a profile but reading it failed for another reason; may be transient.
    case keychainRead = 9

    /// Failures that come after the extension stored a newly offered profile: after one of these, the
    /// Keychain holds the new profile (or, when storing failed, the extension says so in its report).
    public static let afterStore: Set<TunnelFailure> = [.resolution, .networkSettings, .engineStart, .engineFailed]

    /// The error to hand to the system; `message` is a full sentence in plain language.
    public func error(_ message: String) -> NSError {
        NSError(domain: ExtensionProtocol.errorDomain, code: rawValue,
                userInfo: [NSLocalizedDescriptionKey: message])
    }
}

/// Only the version of a reply, read before the whole `TunnelReport`, so that a report of another version
/// is recognised as one even when its other fields would not decode.
public struct ReportVersion: Decodable, Sendable {
    public var version: Int

    public init(decoding data: Data) throws {
        self = try ExtensionProtocol.makeDecoder().decode(Self.self, from: data)
    }
}

/// The extension's reply to `status` and `forget`. Small on purpose: no history, no log lines.
public struct TunnelReport: Codable, Sendable {
    public var version: Int
    /// When the extension produced this report.
    public var generatedAt: Date
    /// When `startTunnel` ran in this process.
    public var startedAt: Date?
    /// The engine's own status (`hpk_spoke_status`); nil when its JSON could not be read.
    public var engine: EngineStatus?
    /// The profile the running tunnel uses; nil before a profile was accepted.
    public var profile: ProfileInfo?
    /// Whether the Keychain still holds a profile for the next start (false after `forget`).
    public var profileStored: Bool
    /// The extension's own checks, in the order the app shows them.
    public var checks: [ExtensionCheck]
    public var memory: MemoryReading?

    public init(generatedAt: Date, startedAt: Date?, engine: EngineStatus?, profile: ProfileInfo?,
                profileStored: Bool, checks: [ExtensionCheck], memory: MemoryReading?) {
        version = ExtensionProtocol.version
        self.generatedAt = generatedAt
        self.startedAt = startedAt
        self.engine = engine
        self.profile = profile
        self.profileStored = profileStored
        self.checks = checks
        self.memory = memory
    }

    public func encoded() throws -> Data { try ExtensionProtocol.makeEncoder().encode(self) }

    public init(decoding data: Data) throws {
        self = try ExtensionProtocol.makeDecoder().decode(Self.self, from: data)
    }
}

/// `hpk_spoke_status` as the engine writes it (ios/spoke-engine/include/hpk_spoke.h); the report carries
/// it with the same keys. With state `stopped` or `starting` only the first six keys are present.
public struct EngineStatus: Codable, Sendable, Equatable {
    public var state: EngineState
    /// Seconds since the session was established, nil without one. An idle healthy session shows ages up
    /// to 180 s, so an old age alone does not mean the tunnel is down.
    public var handshakeAgeSeconds: UInt64?
    /// Decrypted bytes and handshakes received.
    public var rxBytes: UInt64
    /// WireGuard bytes sent, keepalives included.
    public var txBytes: UInt64
    /// Where the engine sends now: "a.b.c.d:port" or "[v6]:port".
    public var endpoint: String?
    /// The engine's last error, cleared when it runs again.
    public var lastError: String?
    public var localPort: UInt16?
    public var peerPublicKey: String?
    /// Active tunnel backend reported by the engine (`"wireguard"` or `"quinn"`).
    public var backend: String?
    /// Backends compiled into `libhpk_spoke.a` (`"wireguard"`, `"quinn"`, or `"both"`).
    public var compiledBackends: String?
    /// Active X.509 certificate mode when `backend == "quinn"` (`"self-issued"` or `"owner-ca"`).
    public var certMode: String?
    /// Active post-quantum TLS 1.3 KEM group when `backend == "quinn"`.
    public var pqKem: String?
    /// Active post-quantum signature algorithm when `backend == "quinn"`.
    public var pqSig: String?
    /// Whether local SPV policy rejects gateways without a hardware Root of Trust.
    public var spvRequireHardwareRot: Bool?
    /// Verified Hardware Root of Trust reported by the connected gateway's certificate.
    public var peerRot: String?
    /// Verified OS family and version reported by the connected gateway.
    public var peerOs: String?
    /// Verified SPV attestation strength reported by the connected gateway.
    public var peerAttestation: String?
    /// Verified monotonic rotation/posture epoch reported by the connected gateway.
    public var peerEpoch: UInt64?
    /// Verified operational roles carried in the connected gateway's certificate.
    public var peerRoles: [String]?
    /// Active physical transport carrier for the gateway (`"udp"` or `"tcp"`).
    public var peerCarrier: String?
    /// Most recent SPV rejection of the gateway's certificate, while unverified.
    public var lastPostureRejection: PostureRejection?
    public var drops: Drops?
    public var errors: Errors?

    public init(state: EngineState, handshakeAgeSeconds: UInt64? = nil, rxBytes: UInt64 = 0, txBytes: UInt64 = 0,
                endpoint: String? = nil, lastError: String? = nil, localPort: UInt16? = nil,
                peerPublicKey: String? = nil, backend: String? = nil, compiledBackends: String? = nil,
                certMode: String? = nil, pqKem: String? = nil, pqSig: String? = nil,
                spvRequireHardwareRot: Bool? = nil, peerRot: String? = nil, peerOs: String? = nil,
                peerAttestation: String? = nil, peerEpoch: UInt64? = nil, peerRoles: [String]? = nil,
                peerCarrier: String? = nil, lastPostureRejection: PostureRejection? = nil,
                drops: Drops? = nil, errors: Errors? = nil) {
        self.state = state
        self.handshakeAgeSeconds = handshakeAgeSeconds
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.endpoint = endpoint
        self.lastError = lastError
        self.localPort = localPort
        self.peerPublicKey = peerPublicKey
        self.backend = backend
        self.compiledBackends = compiledBackends
        self.certMode = certMode
        self.pqKem = pqKem
        self.pqSig = pqSig
        self.spvRequireHardwareRot = spvRequireHardwareRot
        self.peerRot = peerRot
        self.peerOs = peerOs
        self.peerAttestation = peerAttestation
        self.peerEpoch = peerEpoch
        self.peerRoles = peerRoles
        self.peerCarrier = peerCarrier
        self.lastPostureRejection = lastPostureRejection
        self.drops = drops
        self.errors = errors
    }

    enum CodingKeys: String, CodingKey {
        case state
        case handshakeAgeSeconds = "handshake_age_s"
        case rxBytes = "rx_bytes"
        case txBytes = "tx_bytes"
        case endpoint
        case lastError = "last_error"
        case localPort = "local_port"
        case peerPublicKey = "peer_public_key"
        case backend
        case compiledBackends = "compiled_backends"
        case certMode = "cert_mode"
        case pqKem = "pq_kem"
        case pqSig = "pq_sig"
        case spvRequireHardwareRot = "spv_require_hardware_rot"
        case peerRot = "peer_rot"
        case peerOs = "peer_os"
        case peerAttestation = "peer_attestation"
        case peerEpoch = "peer_epoch"
        case peerRoles = "peer_roles"
        case peerCarrier = "peer_carrier"
        case lastPostureRejection = "last_posture_rejection"
        case drops, errors
    }

    /// Why local SPV policy refused the gateway's certificate during a QUIC mTLS handshake.
    public struct PostureRejection: Codable, Sendable, Equatable {
        public var violation: String
        public var peerRot: String?
        public var peerOs: String?
        public var atUnix: UInt64

        public init(violation: String, peerRot: String? = nil, peerOs: String? = nil, atUnix: UInt64 = 0) {
            self.violation = violation
            self.peerRot = peerRot
            self.peerOs = peerOs
            self.atUnix = atUnix
        }

        enum CodingKeys: String, CodingKey {
            case violation
            case peerRot = "peer_rot"
            case peerOs = "peer_os"
            case atUnix = "at_unix"
        }
    }

    /// Packets and datagrams the engine dropped rather than block.
    public struct Drops: Codable, Sendable, Equatable {
        public var tunWrite: UInt64
        public var udpSend: UInt64
        public var udpRecvInvalid: UInt64

        public init(tunWrite: UInt64, udpSend: UInt64, udpRecvInvalid: UInt64) {
            self.tunWrite = tunWrite
            self.udpSend = udpSend
            self.udpRecvInvalid = udpRecvInvalid
        }

        enum CodingKeys: String, CodingKey {
            case tunWrite = "tun_write"
            case udpSend = "udp_send"
            case udpRecvInvalid = "udp_recv_invalid"
        }
    }

    /// TUN and UDP errors the engine counted.
    public struct Errors: Codable, Sendable, Equatable {
        public var tun: UInt64
        public var tunMalformed: UInt64
        public var udp: UInt64

        public init(tun: UInt64, tunMalformed: UInt64, udp: UInt64) {
            self.tun = tun
            self.tunMalformed = tunMalformed
            self.udp = udp
        }

        enum CodingKeys: String, CodingKey {
            case tun
            case tunMalformed = "tun_malformed"
            case udp
        }
    }
}

/// The engine's state. A state this build does not know decodes as `unknown` rather than failing.
public enum EngineState: String, Codable, Sendable {
    case starting, running, suspended, failed, stopped, unknown

    public init(from decoder: Decoder) throws {
        self = Self(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
    }
}

/// The public part of the profile in use, as the extension parsed and resolved it. No secret: only
/// whether a preshared key is present.
public struct ProfileInfo: Codable, Sendable, Equatable {
    /// The tunnel's own addresses in CIDR form, as the profile gives them ("100.80.7.20/32").
    public var addresses: [String]
    /// The endpoint the tunnel uses: the one the owner set in the app (`ExtensionProtocol.endpointOverrideKey`)
    /// or else the profile's, as written: "home.example.net:51820" or "[2001:db8::7]:51820".
    public var endpoint: String
    /// The profile's own `Endpoint` when the owner's override replaces it; nil when `endpoint` is the
    /// profile's, and in replies from builds before overrides existed.
    public var profileEndpoint: String?
    /// The address the engine was given for it: "a.b.c.d:port", or "[v6]:port" (NAT64-synthesised on
    /// IPv6-only cellular); nil until resolved.
    public var resolvedEndpoint: String?
    public var mtu: Int
    /// The routes sent into the tunnel, in CIDR form: the mesh prefixes, and `0.0.0.0/0` and `::/0` for a
    /// profile with the internet exit.
    public var allowedIPs: [String]
    /// The hub's gateway key.
    public var peerPublicKey: String
    /// This device's public key, derived from the profile's private key.
    public var publicKey: String?
    public var persistentKeepalive: Int?
    public var hasPresharedKey: Bool
    /// When the profile was stored in the extension's Keychain; nil when storing it failed.
    public var importedAt: Date?
    /// The resolvers of a profile with the internet exit, IPv4 addresses as text; nil for a mesh-only
    /// profile, and in replies from builds before the exit (DESIGN.md section 9.1, row 138).
    public var dns: [String]?
    /// Whether the profile is a full tunnel: `allowedIPs` holds `0.0.0.0/0` and `::/0`, and the tunnel's
    /// resolvers answer every name. Nil in replies from builds before the exit, which took no such profile.
    public var fullTunnel: Bool?

    public init(addresses: [String], endpoint: String, profileEndpoint: String? = nil, resolvedEndpoint: String?,
                mtu: Int, allowedIPs: [String], peerPublicKey: String, publicKey: String?, persistentKeepalive: Int?,
                hasPresharedKey: Bool, importedAt: Date?, dns: [String]? = nil, fullTunnel: Bool? = nil) {
        self.addresses = addresses
        self.endpoint = endpoint
        self.profileEndpoint = profileEndpoint
        self.resolvedEndpoint = resolvedEndpoint
        self.mtu = mtu
        self.allowedIPs = allowedIPs
        self.peerPublicKey = peerPublicKey
        self.publicKey = publicKey
        self.persistentKeepalive = persistentKeepalive
        self.hasPresharedKey = hasPresharedKey
        self.importedAt = importedAt
        self.dns = dns
        self.fullTunnel = fullTunnel
    }

    /// Whether `endpoint` is the owner's override rather than the profile's.
    public var isEndpointOverridden: Bool { profileEndpoint != nil }

    /// Whether the profile is a full tunnel; for a reply without the field, whether `allowedIPs` holds a
    /// default route.
    public var isFullTunnel: Bool {
        fullTunnel ?? allowedIPs.contains { IPText.cidr($0, network: true).map(IPText.isDefaultRoute) ?? false }
    }
}

/// One of the extension's checks: a stable `id`, an outcome, and a sentence for the Diagnostics tab.
public struct ExtensionCheck: Codable, Sendable, Equatable, Identifiable {
    /// The ids the extension sends, in the order it sends them.
    public static let keychain = "keychain"
    public static let group = "group"
    public static let settings = "settings"
    public static let entitlement = "entitlement"
    public static let memory = "memory"

    /// An outcome this build does not know decodes as `unknown` rather than failing the whole report.
    public enum Outcome: String, Codable, Sendable {
        case passed, warning, failed, unknown

        public init(from decoder: Decoder) throws {
            self = Self(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
        }
    }

    public var id: String
    public var outcome: Outcome
    public var detail: String

    public init(id: String, outcome: Outcome, detail: String) {
        self.id = id
        self.outcome = outcome
        self.detail = detail
    }
}

/// The extension's memory in bytes: `phys_footprint` (what jetsam counts) and the headroom iOS reports.
public struct MemoryReading: Codable, Sendable, Equatable {
    public var physFootprint: UInt64?
    public var available: UInt64

    public init(physFootprint: UInt64?, available: UInt64) {
        self.physFootprint = physFootprint
        self.available = available
    }

    /// Below this headroom DESIGN.md section 11.2 calls the shed hook; spoke mode has nothing to shed, so
    /// the extension only warns.
    public static let lowHeadroom: UInt64 = 8 * 1_048_576

    /// This process, now.
    public static func current() -> MemoryReading {
        MemoryReading(physFootprint: Memory.physFootprint(), available: UInt64(os_proc_available_memory()))
    }
}

/// The fields of the app's saved profile summary (`ExtensionProtocol.profileSummaryKey`) that tie it to one
/// stored profile: the hub's key and this device's addresses. The app encodes more; this reads only these.
public struct SavedProfileIdentity: Decodable, Sendable {
    /// Base64, as the profile gives it.
    public var peerPublicKey: String
    /// CIDR text as the profile writes it ("100.80.7.20/32", "fd00:db8::14/128").
    public var addresses: [String]
    /// Optional home Wi-Fi LAN endpoint parsed from `# Hopak-LanEndpoint: <host:port>`.
    public var lanEndpointHost: String?
    public var lanEndpointPort: UInt16?

    public init(peerPublicKey: String, addresses: [String], lanEndpointHost: String? = nil,
                lanEndpointPort: UInt16? = nil) {
        self.peerPublicKey = peerPublicKey
        self.addresses = addresses
        self.lanEndpointHost = lanEndpointHost
        self.lanEndpointPort = lanEndpointPort
    }

    /// Whether `peerPublicKey` and `addresses` (address and prefix pairs) describe the same profile. The
    /// addresses are compared as bytes, as a set: the app keeps them as written, the engine normalises them.
    public func matches(peerPublicKey other: String, addresses pairs: [(address: String, prefix: Int)]) -> Bool {
        guard peerPublicKey == other else { return false }
        let mine = addresses.compactMap(Self.normalised)
        guard mine.count == addresses.count else { return false }
        let theirs = pairs.compactMap { Self.normalised(address: $0.address, prefix: $0.prefix) }
        guard theirs.count == pairs.count else { return false }
        return Set(mine) == Set(theirs)
    }

    /// "a.b.c.d/p" or "v6/p" as address bytes and prefix; a bare address counts as a host prefix.
    private static func normalised(_ cidr: String) -> [UInt8]? {
        let parts = cidr.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let address = String(parts[0]).trimmingCharacters(in: .whitespaces)
        if parts.count == 2 {
            guard let prefix = Int(parts[1].trimmingCharacters(in: .whitespaces)) else { return nil }
            return normalised(address: address, prefix: prefix)
        }
        return normalised(address: address, prefix: address.contains(":") ? 128 : 32)
    }

    private static func normalised(address: String, prefix: Int) -> [UInt8]? {
        var v4 = in_addr()
        if inet_pton(AF_INET, address, &v4) == 1 {
            return withUnsafeBytes(of: &v4) { Array($0) } + [UInt8(clamping: prefix)]
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, address, &v6) == 1 {
            return withUnsafeBytes(of: &v6) { Array($0) } + [UInt8(clamping: prefix)]
        }
        return nil
    }
}
