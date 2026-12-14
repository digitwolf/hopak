import Foundation
import HopakShared
import Security

/// Typed errors returned by `AdminClient` mirroring `hopak-web` HTTP error responses.
enum AdminAPIError: LocalizedError, Sendable {
    case notConfigured
    case authorityLocked
    case unauthorized(String)
    case forbidden(permission: String?, message: String)
    case serverError(status: Int, message: String)
    case network(String)

    var errorDescription: String? {
        switch self {
        case .notConfigured:
            "No admin certificate is configured on this device."
        case .authorityLocked:
            "The hub's authority key is locked. Unlock it to sign roster changes."
        case .unauthorized(let msg):
            "Certificate rotated or revoked — scan the replacement QR code in Web Admin (\(msg))"
        case .forbidden(let perm, let msg):
            if let perm {
                "Permission denied: this certificate lacks `\(perm)`."
            } else {
                "Permission denied: \(msg)"
            }
        case .serverError(let code, let msg):
            "Hub returned HTTP \(code): \(msg)"
        case .network(let msg):
            "Could not reach hub admin API: \(msg)"
        }
    }

    var isCertificateRotationRequired: Bool {
        switch self {
        case .unauthorized:
            return true
        case .forbidden(_, let msg), .serverError(_, let msg), .network(let msg):
            let lower = msg.lowercased()
            return lower.contains("revoked") || lower.contains("superseded") || lower.contains("rotated")
        case .notConfigured, .authorityLocked:
            return false
        }
    }
}

// MARK: - API Response Models (matching `crates/hopak-admin`)

struct AdminAuthorityStatus: Codable, Sendable, Equatable {
    let unlocked: Bool
    let remaining_secs: UInt64
    let idle_timeout_secs: UInt64
    let key_fingerprint: String?
    let custody_mode: String?
    let algorithm: String?
    let via_signerd: Bool?
    let requires_secret: Bool?

    var custodyView: AdminAuthorityCustodyView {
        AdminAuthorityCustodyView.derive(
            custodyMode: custody_mode,
            algorithm: algorithm,
            viaSignerd: via_signerd,
            requiresSecret: requires_secret
        )
    }
}

struct AdminMeResponse: Codable, Sendable, Equatable {
    let auth_kind: String
    let actor: String
    let name: String
    let cert_id: String?
    let spoke_name: String?
    let permissions: [AdminPermission]
    let authority: AdminAuthorityStatus
    let ca_fingerprint: String
    let default_hub_url: String
}

struct AdminActionOutcome: Codable, Sendable {
    let message: String
    let roster_serial: UInt64?
    let details: [String]
}

struct AdminDeviceAddResponse: Codable, Sendable {
    let name: String
    let roster_serial: UInt64
    let config: String
    let lan_config: String?
    let details: [String]
}

struct AdminInviteCreateResponse: Codable, Sendable {
    let name: String
    let node_id: UInt16
    let roster_serial: UInt64
    let token: String
    let not_after: UInt64
    let details: [String]
}

struct AdminPendingRedemption: Codable, Sendable, Identifiable {
    var id: String { "\(node_id)-\(name)" }
    let name: String
    let node_id: UInt16
    let fingerprint: String
    let not_after: UInt64
    let lapsed: Bool
}

struct AdminPolicyDocument: Codable, Sendable, Equatable {
    let roster_serial: UInt64
    let toml: String
}

struct AdminPolicyCheckResponse: Codable, Sendable {
    let ok: Bool
    let tests_run: Int
    let tests_passed: Int
    let lines: [String]
}

struct AdminPolicyPlanResponse: Codable, Sendable {
    let ok: Bool
    let plan_hash: String
    let added: [String]
    let removed: [String]
    let warnings: [String]
}

struct AdminDoctorCheck: Codable, Sendable, Identifiable {
    var id: String { "\(status)-\(message)" }
    let status: String
    let message: String
    let advice: String?
}

struct AdminDoctorReport: Codable, Sendable {
    let pass: Int
    let warn: Int
    let fail: Int
    let checks: [AdminDoctorCheck]
}

struct AdminRosterLogEntry: Codable, Sendable, Identifiable {
    var id: UInt64 { serial }
    let serial: UInt64
    let hash: String
    let issued_at: UInt64
    let signer_key_id: String
    let writer: String
    let members: Int
    let spokes: Int
    let invites: Int
}

struct AdminAuditEntry: Codable, Sendable, Identifiable {
    let id: Int64
    let ts: UInt64
    let actor: String
    let auth_kind: String
    let action: String
    let target: String
    let outcome: String
    let detail: String
}

struct AdminUpdateStatus: Codable, Sendable, Equatable {
    let current_version: String
    let repository: String
    let pqc_suite: String
    let trusted_key_count: Int
    let install_method: String
    let timer_enabled: Bool?
    let latest_version: String?
    let latest_tag: String?
    let update_available: Bool
    let signature_status: String?
    let signing_key_fingerprint: String?
    let pqc_tls_posture: String?
    let release_url: String?
    let published_at: String?
    let last_checked_at: UInt64?
    let last_applied_at: UInt64?
    let last_outcome: String?
    let rollback_version: String?
}

struct AdminWebUserRecord: Codable, Sendable, Identifiable, Equatable {
    var id: String { username }
    let username: String
    let permissions: [AdminPermission]
    let disabled: Bool
    let created_at: UInt64
    let updated_at: UInt64
}

struct AdminClientCertRecord: Codable, Sendable, Identifiable, Equatable {
    var id: String { cert_id }
    let cert_id: String
    let name: String
    let spoke_name: String?
    let fingerprint: String
    let cert_serial_hex: String?
    let permissions: [AdminPermission]
    let issued_at: UInt64
    let not_after: UInt64
    let revoked_at: UInt64?
    let last_seen_at: UInt64?
}

struct AdminIssueCertResponse: Codable, Sendable {
    let record: AdminClientCertRecord
    let ios_bundle: String
}

struct AdminCertInviteResponse: Codable, Sendable {
    let invite_id: String
    let name: String
    let spoke_name: String?
    let permissions: [AdminPermission]
    let valid_days: UInt32
    let expires_at: UInt64
    let enroll_token: String
}

struct AdminCrlSummary: Codable, Sendable, Equatable {
    let crl_number: UInt64
    let this_update: UInt64
    let next_update: UInt64
    let entries_count: Int
}

struct AdminHubMemberConfig: Codable, Sendable, Identifiable, Equatable {
    var id: String { "\(node_id)-\(name)" }
    let node_id: UInt16
    let name: String
    let is_self: Bool
    let app4: String?
    let app6: String?
    let roles: [String]
    let tags: [String]
    let static_endpoints: [String]
    let spoke_endpoint: String?
    let allowed_exits: [String]
    let path: String?
    let path_detail: String?
    let live_endpoint: String?
    let handshake_age_s: UInt64?
    let rx_bytes: UInt64?
    let tx_bytes: UInt64?
    let gossip_live: Bool
    let gossip_serial: UInt64?
}

struct AdminHubTunnelConfig: Codable, Sendable, Equatable {
    let compiled_backends: String
    let backend: String
    let gw_backend: String
    let protocols: String
    let wg_port: UInt16
    let gw_port: UInt16
    let quic_port: UInt16
    let gw_quic_port: UInt16
    let cert_mode: String
    let owner_ca_configured: Bool
    let pq_kem: String
    let pq_sig: String
    let congestion: String
    let tcp_fallback: String
    let tcp_fallback_port: UInt16
    let tcp_fallback_listen_mode: String
    let tcp_fallback_sni: String
    let defense_mode: String
    let defense_notrack: String
    let defense_allow_lan: Bool
    let defense_allow: [String]
    let defense_ban_ttl_s: UInt32
    let defense_ban_threshold: UInt32
    let defense_flood_sources: UInt32
    let mesh_key: String?
    let next_mesh_key: String?
    let mesh_key_lifecycle: String?
    let mesh_key_issued_at: UInt64?
    let mesh_key_rotation_due_at: UInt64?
    let mesh_key_expires_at: UInt64?
}

struct AdminHubInitResult: Codable, Sendable {
    let name: String
    let mesh_id: String
    let mesh4: String
    let endpoint: String
    let roster_serial: UInt64
    let authority: AdminAuthorityStatus
    let details: [String]
}

struct AdminHubJoinResult: Codable, Sendable {
    let node_id: UInt16
    let coordinator_id: UInt16
    let mesh_id: String
    let fingerprint: String
    let not_after: UInt64
    let details: [String]
}

/// Parsed view of `/api/v1/hub/config` tolerant of dynamic JSON `edge` fields.
struct AdminHubConfigSnapshot: Sendable, Equatable {
    struct EdgeSettingsView: Sendable, Equatable {
        let mode: String
        let wanIf: String
        let lanIf: String
        let lanCidr: String
        let lanGwIp: String
        let lanTopology: String
        let failMode: String
        let ipv6Mode: String
        let enforceDns: Bool
        let allowLanToMesh: Bool
        let upstreamDns: [String]
        let bypassTargets: [String]
        let extExits: [String]
    }

    struct FeedPresetView: Sendable, Equatable, Identifiable {
        let id: String
        let name: String
        let tier: String
        let enabled: Bool
        let entries: Int
    }

    let initialised: Bool
    let hasAuthorityKey: Bool
    let tpmAvailable: Bool
    let authorityCustody: String?
    let authorityAlgorithm: String?
    let nodeID: UInt16?
    let hubName: String?
    let mesh4: String?
    let dnsSuffix: String
    let rosterSerial: UInt64?
    let members: [AdminHubMemberConfig]
    let tunnel: AdminHubTunnelConfig
    let edgeSettings: EdgeSettingsView
    let feedPresets: [FeedPresetView]
    let activeExit: String?

    static func parse(from data: Data) throws -> AdminHubConfigSnapshot {
        struct Core: Decodable {
            let initialised: Bool
            let has_authority_key: Bool
            let tpm_available: Bool?
            let authority_custody: String?
            let authority_algorithm: String?
            let node_id: UInt16?
            let hub_name: String?
            let mesh4: String?
            let dns_suffix: String
            let roster_serial: UInt64?
            let members: [AdminHubMemberConfig]
            let tunnel: AdminHubTunnelConfig
        }
        let core = try JSONDecoder().decode(Core.self, from: data)
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let edge = root["edge"] as? [String: Any] ?? [:]
        let s = edge["settings"] as? [String: Any] ?? [:]
        let live = edge["live"] as? [String: Any]
        let extRaw = s["ext_exits"] as? [[String: Any]] ?? []
        let extNames = extRaw.compactMap { $0["name"] as? String }
        let bypassRaw = (s["bypass"] as? [String]) ?? (s["bypass_cidrs"] as? [String]) ?? []

        let settingsView = EdgeSettingsView(
            mode: (s["mode"] as? String) ?? "off",
            wanIf: (s["wan_if"] as? String) ?? "",
            lanIf: (s["lan_if"] as? String) ?? "",
            lanCidr: (s["lan_cidr"] as? String) ?? "",
            lanGwIp: (s["lan_gw_ip"] as? String) ?? "",
            lanTopology: (s["lan_topology"] as? String) ?? "bridge",
            failMode: (s["fail_mode"] as? String) ?? "open",
            ipv6Mode: (s["ipv6_mode"] as? String) ?? "block_lan_leak",
            enforceDns: (s["enforce_dns"] as? Bool) ?? true,
            allowLanToMesh: (s["allow_lan_to_mesh"] as? Bool) ?? false,
            upstreamDns: (s["upstream_dns"] as? [String]) ?? [],
            bypassTargets: bypassRaw,
            extExits: extNames
        )

        let presetsRaw = edge["feed_presets"] as? [[String: Any]] ?? []
        let presets = presetsRaw.compactMap { row -> FeedPresetView? in
            guard let id = row["id"] as? String else { return nil }
            return FeedPresetView(
                id: id,
                name: (row["name"] as? String) ?? id,
                tier: (row["tier"] as? String) ?? "tier1",
                enabled: (row["enabled"] as? Bool) ?? false,
                entries: (row["entries"] as? Int) ?? (row["cidr_count"] as? Int) ?? 0
            )
        }
        let activeExit = live?["active_exit"] as? String

        return AdminHubConfigSnapshot(
            initialised: core.initialised,
            hasAuthorityKey: core.has_authority_key,
            tpmAvailable: core.tpm_available ?? false,
            authorityCustody: core.authority_custody,
            authorityAlgorithm: core.authority_algorithm,
            nodeID: core.node_id,
            hubName: core.hub_name,
            mesh4: core.mesh4,
            dnsSuffix: core.dns_suffix,
            rosterSerial: core.roster_serial,
            members: core.members,
            tunnel: core.tunnel,
            edgeSettings: settingsView,
            feedPresets: presets,
            activeExit: activeExit
        )
    }
}

/// Normalized snapshot from `/api/v1/admin/overview` or `/api/v1/status`.
struct AdminMeshSnapshot: Sendable, Equatable {
    struct EnrolmentInfo: Sendable, Equatable {
        let state: String
        let nodeID: Int?
        let coordinator: Int?
        let fingerprint: String?
        let lastError: String?
    }

    struct PeerItem: Sendable, Equatable, Identifiable {
        let id: String
        let name: String
        let app4: String
        let endpoint: String
        let roles: [String]
        let tags: [String]
        let handshakeAgeS: UInt64?
        let rxBytes: UInt64?
        let txBytes: UInt64?
    }

    struct SpokeItem: Sendable, Equatable, Identifiable {
        let id: String
        let name: String
        let nodeID: Int
        let app4: String
        let gateway: String
        let exitEnabled: Bool
        let notAfter: UInt64?
        let daysLeft: UInt64?
    }

    struct InviteItem: Sendable, Equatable, Identifiable {
        let id: String
        let name: String
        let notAfter: UInt64?
    }

    let initialised: Bool
    let hubName: String
    let hubApp4: String
    let hubApp6: String
    let hubRoles: [String]
    let rosterSerial: Int
    let coordinatorConnected: Bool
    let enrolment: EnrolmentInfo?
    let peers: [PeerItem]
    let spokes: [SpokeItem]
    let invites: [InviteItem]

    static func parse(from data: Data) -> AdminMeshSnapshot {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return AdminMeshSnapshot(
                initialised: true, hubName: "-", hubApp4: "-", hubApp6: "-", hubRoles: [],
                rosterSerial: 0, coordinatorConnected: false, enrolment: nil, peers: [], spokes: [], invites: []
            )
        }
        let node = root["node"] as? [String: Any] ?? [:]
        let roster = root["roster"] as? [String: Any] ?? [:]
        let coord = root["coordinator"] as? [String: Any] ?? [:]
        let initialised = (node["initialised"] as? Bool) ?? true

        var enrolment: EnrolmentInfo?
        if let e = root["enrolment"] as? [String: Any],
           let st = e["state"] as? String, st != "member" {
            enrolment = EnrolmentInfo(
                state: st,
                nodeID: e["node_id"] as? Int,
                coordinator: e["coordinator"] as? Int,
                fingerprint: e["fingerprint"] as? String,
                lastError: e["last_error"] as? String
            )
        }

        let peersRaw = root["peers"] as? [[String: Any]] ?? []
        let peers = peersRaw.enumerated().map { idx, p in
            let name = (p["name"] as? String) ?? "node-\(idx)"
            return PeerItem(
                id: name,
                name: name,
                app4: (p["app4"] as? String) ?? "-",
                endpoint: (p["endpoint"] as? String) ?? (p["path"] as? String) ?? "-",
                roles: p["roles"] as? [String] ?? [],
                tags: p["tags"] as? [String] ?? [],
                handshakeAgeS: (p["handshake_age_s"] as? NSNumber)?.uint64Value,
                rxBytes: (p["rx_bytes"] as? NSNumber)?.uint64Value,
                txBytes: (p["tx_bytes"] as? NSNumber)?.uint64Value
            )
        }

        let spokesRaw = root["spokes"] as? [[String: Any]] ?? []
        let spokes = spokesRaw.enumerated().map { idx, s in
            let name = (s["name"] as? String) ?? "spoke-\(idx)"
            let nodeID = (s["node_id"] as? Int) ?? idx
            let gw = (s["gateway_name"] as? String) ?? String(describing: s["gateway"] ?? "-")
            return SpokeItem(
                id: "\(nodeID)-\(name)",
                name: name,
                nodeID: nodeID,
                app4: (s["app4"] as? String) ?? "-",
                gateway: gw,
                exitEnabled: (s["exit"] as? Bool) ?? false,
                notAfter: (s["not_after"] as? NSNumber)?.uint64Value,
                daysLeft: (s["days_left"] as? NSNumber)?.uint64Value
            )
        }

        let invitesRaw = root["invites"] as? [[String: Any]] ?? []
        let invites = invitesRaw.enumerated().map { idx, i in
            let name = (i["name"] as? String) ?? "invite-\(idx)"
            return InviteItem(
                id: name,
                name: name,
                notAfter: (i["not_after"] as? NSNumber)?.uint64Value
            )
        }

        return AdminMeshSnapshot(
            initialised: initialised,
            hubName: (node["name"] as? String) ?? "hub",
            hubApp4: (node["app4"] as? String) ?? "-",
            hubApp6: (node["app6"] as? String) ?? "-",
            hubRoles: node["roles"] as? [String] ?? [],
            rosterSerial: (roster["serial"] as? Int) ?? 0,
            coordinatorConnected: (coord["connected"] as? Bool) ?? false,
            enrolment: enrolment,
            peers: peers,
            spokes: spokes,
            invites: invites
        )
    }
}

struct AdminDefenseSnapshot: Sendable, Equatable {
    struct BanItem: Sendable, Equatable, Identifiable {
        let id: String
        let target: String
        let scope: String
        let origin: String
        let remainingSecs: Int?
    }

    let mode: String
    let activeBans: Int
    let totalDrops: Int
    let floodPorts: [Int]
    let bans: [BanItem]

    static func parse(statusData: Data, bansData: Data) -> AdminDefenseSnapshot {
        let statusObj = (try? JSONSerialization.jsonObject(with: statusData)) as? [String: Any] ?? [:]
        let bansObj = (try? JSONSerialization.jsonObject(with: bansData)) as? [String: Any] ?? [:]
        let list = bansObj["bans"] as? [[String: Any]] ?? []
        let items = list.compactMap { row -> BanItem? in
            guard let target = (row["target"] as? String) ?? (row["key"] as? String) else { return nil }
            return BanItem(
                id: target,
                target: target,
                scope: (row["scope"] as? String) ?? "-",
                origin: (row["origin"] as? String) ?? "-",
                remainingSecs: row["remaining_s"] as? Int
            )
        }
        return AdminDefenseSnapshot(
            mode: (statusObj["mode"] as? String) ?? "off",
            activeBans: (statusObj["active_bans"] as? Int) ?? items.count,
            totalDrops: (statusObj["total_drops"] as? Int) ?? (statusObj["dropped_total"] as? Int) ?? 0,
            floodPorts: statusObj["flood_ports"] as? [Int] ?? [],
            bans: items
        )
    }
}

// MARK: - mTLS URLSession Delegate

private final class AdminMTLSDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let anchors: [SecCertificate]
    private let identity: SecIdentity

    init(anchors: [SecCertificate], identity: SecIdentity) {
        self.anchors = anchors
        self.identity = identity
        super.init()
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        switch challenge.protectionSpace.authenticationMethod {
        case NSURLAuthenticationMethodServerTrust:
            guard let trust = challenge.protectionSpace.serverTrust else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            if AdminIdentityStore.evaluateServerTrust(
                trust,
                host: challenge.protectionSpace.host,
                anchors: anchors
            ) {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.cancelAuthenticationChallenge, nil)
            }

        case NSURLAuthenticationMethodClientCertificate:
            // `certificates` holds *additional* intermediate CAs, not the leaf cert (which is
            // already inside `identity`); passing `[leafCert]` causes iOS to send `[leaf, leaf]`.
            let cred = URLCredential(identity: identity, certificates: nil, persistence: .forSession)
            completionHandler(.useCredential, cred)

        default:
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

// MARK: - Complete Admin HTTP Client (all 9 sections)

/// Async HTTPS/mTLS client talking to `hopak-web` over the Hopak mesh tunnel.
final class AdminClient: @unchecked Sendable {
    private let baseURL: String
    private let session: URLSession
    private let delegate: AdminMTLSDelegate

    init(baseURL: String, caCert: SecCertificate, identity: SecIdentity) {
        self.baseURL = baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var anchors: [SecCertificate] = [caCert]
        if let rootE1 = AdminIdentityStore.loadOfficialRootE1Certificate() {
            anchors.append(rootE1)
        }
        self.delegate = AdminMTLSDelegate(anchors: anchors, identity: identity)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 60
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv13
        self.session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    // MARK: Auth, Overview & Graph

    func fetchMe() async throws -> AdminMeResponse {
        try await requestJSON("GET", "/api/v1/auth/me")
    }

    func fetchStatus() async throws -> AdminMeshSnapshot {
        let data = try await requestRaw("GET", "/api/v1/status")
        return AdminMeshSnapshot.parse(from: data)
    }

    func fetchGraph() async throws -> AdminMeshGraph {
        try await requestJSON("GET", "/api/v1/admin/graph")
    }

    func fetchAuthorityStatus() async throws -> AdminAuthorityStatus {
        try await requestJSON("GET", "/api/v1/authority/status")
    }

    func unlockAuthority(passphrase: String) async throws -> AdminAuthorityStatus {
        try await requestJSON("POST", "/api/v1/authority/unlock", body: ["passphrase": passphrase])
    }

    func lockAuthority() async throws -> AdminAuthorityStatus {
        try await requestJSON("POST", "/api/v1/authority/lock", body: [String: String]())
    }

    // MARK: Hub & Connections, Tunnel/PQC, Rekey, Netcheck & Edge Shield

    func fetchHubConfig() async throws -> AdminHubConfigSnapshot {
        let data = try await requestRaw("GET", "/api/v1/hub/config")
        do {
            return try AdminHubConfigSnapshot.parse(from: data)
        } catch {
            throw AdminAPIError.serverError(status: 200, message: "Unexpected hub config schema.")
        }
    }

    func hubInit(name: String, endpoint: String, custody: String, passphrase: String) async throws -> AdminHubInitResult {
        struct Body: Encodable {
            let name: String
            let endpoint: String
            let custody: String
            let passphrase: String
        }
        return try await requestJSON("POST", "/api/v1/hub/init", body: Body(name: name, endpoint: endpoint, custody: custody, passphrase: passphrase))
    }

    func hubJoin(token: String) async throws -> AdminHubJoinResult {
        try await requestJSON("POST", "/api/v1/hub/join", body: ["token": token])
    }

    func hubRekey(phase: String, force: Bool = false) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let phase: String
            let force: Bool
        }
        return try await requestJSON("POST", "/api/v1/hub/rekey", body: Body(phase: phase, force: force))
    }

    func hubTunnelSet(
        backend: String,
        gwBackend: String,
        protocols: String,
        certMode: String,
        quicPort: UInt16,
        gwQuicPort: UInt16,
        pqKem: String,
        pqSig: String,
        congestion: String,
        tcpFallback: String,
        tcpFallbackPort: UInt16,
        tcpListenMode: String,
        tcpSni: String,
        defenseMode: String,
        defenseNotrack: String,
        defenseAllowLan: Bool,
        defenseAllow: [String],
        defenseBanTtlS: UInt32,
        defenseBanThreshold: UInt32,
        defenseFloodSources: UInt32
    ) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let backend: String
            let gw_backend: String
            let protocols: String
            let cert_mode: String
            let quic_port: UInt16
            let gw_quic_port: UInt16
            let pq_kem: String
            let pq_sig: String
            let congestion: String
            let tcp_fallback: String
            let tcp_fallback_port: UInt16
            let tcp_fallback_listen_mode: String
            let tcp_fallback_sni: String
            let defense_mode: String
            let defense_notrack: String
            let defense_allow_lan: Bool
            let defense_allow: [String]
            let defense_ban_ttl_s: UInt32
            let defense_ban_threshold: UInt32
            let defense_flood_sources: UInt32
        }
        return try await requestJSON(
            "PUT",
            "/api/v1/hub/tunnel",
            body: Body(
                backend: backend, gw_backend: gwBackend, protocols: protocols, cert_mode: certMode,
                quic_port: quicPort, gw_quic_port: gwQuicPort, pq_kem: pqKem, pq_sig: pqSig,
                congestion: congestion, tcp_fallback: tcpFallback, tcp_fallback_port: tcpFallbackPort,
                tcp_fallback_listen_mode: tcpListenMode, tcp_fallback_sni: tcpSni,
                defense_mode: defenseMode, defense_notrack: defenseNotrack,
                defense_allow_lan: defenseAllowLan, defense_allow: defenseAllow,
                defense_ban_ttl_s: defenseBanTtlS, defense_ban_threshold: defenseBanThreshold,
                defense_flood_sources: defenseFloodSources
            )
        )
    }

    func hubNetcheck(probes: [String], timeoutS: UInt64 = 2) async throws -> String {
        struct Body: Encodable {
            let timeout_s: UInt64
            let probes: [String]
        }
        let encoded = try JSONEncoder().encode(Body(timeout_s: timeoutS, probes: probes))
        let data = try await requestRaw("POST", "/api/v1/hub/netcheck", bodyData: encoded)
        if let obj = try? JSONSerialization.jsonObject(with: data),
           let pretty = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
           let text = String(data: pretty, encoding: .utf8) {
            return text
        }
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    func nodeSet(
        name: String,
        addRoles: [String],
        rmRoles: [String],
        addTags: [String],
        rmTags: [String],
        staticEndpoints: [String]?,
        spokeEndpoint: String?,
        allowExits: [String]?,
        force: Bool
    ) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let add_roles: [String]
            let rm_roles: [String]
            let add_tags: [String]
            let rm_tags: [String]
            let static_endpoints: [String]?
            let spoke_endpoint: String?
            let allow_exits: [String]?
            let force: Bool
        }
        let escaped = try encodePathSegment(name)
        return try await requestJSON(
            "PATCH",
            "/api/v1/nodes/\(escaped)",
            body: Body(
                add_roles: addRoles, rm_roles: rmRoles, add_tags: addTags, rm_tags: rmTags,
                static_endpoints: staticEndpoints, spoke_endpoint: spokeEndpoint,
                allow_exits: allowExits, force: force
            )
        )
    }

    func hubEdgeSetup(
        mode: String,
        wanIf: String,
        lanIf: String,
        lanCidr: String,
        lanGwIp: String,
        lanTopology: String,
        ipv6Mode: String,
        enforceDns: Bool,
        allowLanToMesh: Bool,
        upstreamDns: [String]
    ) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let mode: String
            let wan_if: String?
            let lan_if: String?
            let lan_cidr: String?
            let lan_gw_ip: String?
            let lan_topology: String
            let ipv6_mode: String
            let enforce_dns: Bool
            let allow_lan_to_mesh: Bool
            let upstream_dns: [String]?
        }
        return try await requestJSON(
            "PUT",
            "/api/v1/hub/edge",
            body: Body(
                mode: mode,
                wan_if: wanIf.isEmpty ? nil : wanIf,
                lan_if: lanIf.isEmpty ? nil : lanIf,
                lan_cidr: lanCidr.isEmpty ? nil : lanCidr,
                lan_gw_ip: lanGwIp.isEmpty ? nil : lanGwIp,
                lan_topology: lanTopology,
                ipv6_mode: ipv6Mode,
                enforce_dns: enforceDns,
                allow_lan_to_mesh: allowLanToMesh,
                upstream_dns: upstreamDns.isEmpty ? nil : upstreamDns
            )
        )
    }

    func hubEdgeExtAdd(name: String, config: String) async throws -> AdminActionOutcome {
        try await requestJSON("POST", "/api/v1/hub/edge/ext", body: ["name": name, "config": config])
    }

    func hubEdgeExtRm(name: String) async throws -> AdminActionOutcome {
        let escaped = try encodePathSegment(name)
        return try await requestJSON("DELETE", "/api/v1/hub/edge/ext/\(escaped)")
    }

    func hubEdgeExitSelect(target: String) async throws -> AdminActionOutcome {
        try await requestJSON("POST", "/api/v1/hub/edge/exit", body: ["target": target])
    }

    func hubEdgeFailMode(mode: String, ttl: String?) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let mode: String
            let ttl: String?
        }
        return try await requestJSON("POST", "/api/v1/hub/edge/fail-mode", body: Body(mode: mode, ttl: ttl))
    }

    func hubEdgeDns(action: String, domain: String?, ttl: String?) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let action: String
            let domain: String?
            let ttl: String?
        }
        return try await requestJSON("POST", "/api/v1/hub/edge/dns", body: Body(action: action, domain: domain, ttl: ttl))
    }

    func hubEdgeBypass(action: String, target: String) async throws -> AdminActionOutcome {
        try await requestJSON("POST", "/api/v1/hub/edge/bypass", body: ["action": action, "target": target])
    }

    func hubEdgeFeeds(action: String, preset: String?) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let action: String
            let preset: String?
        }
        return try await requestJSON("POST", "/api/v1/hub/edge/feeds", body: Body(action: action, preset: preset))
    }

    // MARK: Devices (Spokes)

    func addDevice(
        name: String,
        tags: [String],
        days: Int,
        exit: Bool,
        dns: [String],
        lanEndpoint: String? = nil,
        gateway: String? = nil,
        force: Bool = false
    ) async throws -> AdminDeviceAddResponse {
        struct Body: Encodable {
            let name: String
            let tags: [String]
            let days: Int
            let exit: Bool
            let dns: [String]
            let lan_endpoint: String?
            let gateway: String?
            let force: Bool
        }
        return try await requestJSON(
            "POST",
            "/api/v1/devices",
            body: Body(
                name: name, tags: tags, days: days, exit: exit, dns: dns,
                lan_endpoint: lanEndpoint, gateway: gateway, force: force
            )
        )
    }

    func renewDevice(name: String, days: Int = 180) async throws -> AdminActionOutcome {
        struct Body: Encodable { let days: Int }
        let escaped = try encodePathSegment(name)
        return try await requestJSON("POST", "/api/v1/devices/\(escaped)/renew", body: Body(days: days))
    }

    func setDeviceExit(name: String, enabled: Bool) async throws -> AdminActionOutcome {
        struct Body: Encodable { let enabled: Bool }
        let escaped = try encodePathSegment(name)
        return try await requestJSON("POST", "/api/v1/devices/\(escaped)/exit", body: Body(enabled: enabled))
    }

    func removeDevice(name: String) async throws -> AdminActionOutcome {
        let escaped = try encodePathSegment(name)
        return try await requestJSON("DELETE", "/api/v1/devices/\(escaped)")
    }

    // MARK: Members & Invites

    func createInvite(
        name: String,
        tags: [String],
        roles: [String],
        expires: String
    ) async throws -> AdminInviteCreateResponse {
        struct Body: Encodable {
            let name: String
            let tags: [String]
            let roles: [String]
            let expires: String
        }
        return try await requestJSON(
            "POST",
            "/api/v1/invites",
            body: Body(name: name, tags: tags, roles: roles, expires: expires)
        )
    }

    func fetchPendingInvites() async throws -> [AdminPendingRedemption] {
        try await requestJSON("GET", "/api/v1/invites/pending")
    }

    func confirmInvite(name: String, fingerprint: String) async throws -> AdminActionOutcome {
        struct Body: Encodable { let fingerprint: String }
        let escaped = try encodePathSegment(name)
        return try await requestJSON(
            "POST",
            "/api/v1/invites/\(escaped)/confirm",
            body: Body(fingerprint: fingerprint)
        )
    }

    func revoke(names: [String]) async throws -> AdminActionOutcome {
        struct Body: Encodable { let names: [String] }
        return try await requestJSON("POST", "/api/v1/revoke", body: Body(names: names))
    }

    // MARK: Policy

    func fetchPolicy() async throws -> AdminPolicyDocument {
        try await requestJSON("GET", "/api/v1/policy")
    }

    func checkPolicy(toml: String) async throws -> AdminPolicyCheckResponse {
        try await requestJSON("POST", "/api/v1/policy/check", body: ["toml": toml])
    }

    func planPolicy(toml: String) async throws -> AdminPolicyPlanResponse {
        try await requestJSON("POST", "/api/v1/policy/plan", body: ["toml": toml])
    }

    func applyPolicy(toml: String, planHash: String) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let toml: String
            let plan_hash: String
        }
        return try await requestJSON(
            "POST",
            "/api/v1/policy/apply",
            body: Body(toml: toml, plan_hash: planHash)
        )
    }

    // MARK: Defense

    func fetchDefense() async throws -> AdminDefenseSnapshot {
        async let stData = requestRaw("GET", "/api/v1/defense/status")
        async let bansData = requestRaw("GET", "/api/v1/defense/bans?limit=256")
        return try await AdminDefenseSnapshot.parse(statusData: stData, bansData: bansData)
    }

    func banTarget(target: String, ttl: String?, reason: String?) async throws -> AdminActionOutcome {
        struct Body: Encodable {
            let target: String
            let ttl: String?
            let reason: String?
        }
        return try await requestJSON(
            "POST",
            "/api/v1/defense/ban",
            body: Body(target: target, ttl: ttl, reason: reason)
        )
    }

    func unbanTarget(target: String) async throws -> AdminActionOutcome {
        try await requestJSON("POST", "/api/v1/defense/unban", body: ["target": target])
    }

    // MARK: Diagnostics, Logs & Software Updates

    func fetchDoctor() async throws -> AdminDoctorReport {
        try await requestJSON("GET", "/api/v1/doctor")
    }

    func fetchRosterLog(limit: Int = 50) async throws -> [AdminRosterLogEntry] {
        try await requestJSON("GET", "/api/v1/roster/log?limit=\(limit)")
    }

    func fetchAuditLog(limit: Int = 100) async throws -> [AdminAuditEntry] {
        try await requestJSON("GET", "/api/v1/audit?limit=\(limit)")
    }

    func fetchUpdateStatus() async throws -> AdminUpdateStatus {
        try await requestJSON("GET", "/api/v1/update/status")
    }

    func checkUpdates(includePrerelease: Bool = false) async throws -> AdminUpdateStatus {
        struct Body: Encodable { let include_prerelease: Bool }
        return try await requestJSON("POST", "/api/v1/update/check", body: Body(include_prerelease: includePrerelease))
    }

    func applyUpdate(dryRun: Bool) async throws -> AdminActionOutcome {
        struct Body: Encodable { let dry_run: Bool }
        return try await requestJSON("POST", "/api/v1/update/apply", body: Body(dry_run: dryRun))
    }

    func rollbackUpdate() async throws -> AdminActionOutcome {
        try await requestJSON("POST", "/api/v1/update/rollback", body: [String: String]())
    }

    // MARK: Admin Access (Certificates, CSR Invites, CRL & Web Users)

    func fetchCerts() async throws -> [AdminClientCertRecord] {
        try await requestJSON("GET", "/api/v1/admin/certs")
    }

    func issueCert(
        name: String,
        spokeName: String?,
        permissions: [AdminPermission],
        days: Int,
        hubUrl: String? = nil
    ) async throws -> AdminIssueCertResponse {
        struct Body: Encodable {
            let name: String
            let spoke_name: String?
            let permissions: [AdminPermission]
            let valid_days: Int
            let hub_url: String?
        }
        return try await requestJSON(
            "POST",
            "/api/v1/admin/certs",
            body: Body(name: name, spoke_name: spokeName, permissions: permissions, valid_days: days, hub_url: hubUrl)
        )
    }

    func createCertInvite(
        name: String,
        spokeName: String?,
        permissions: [AdminPermission],
        days: Int,
        hubUrl: String? = nil
    ) async throws -> AdminCertInviteResponse {
        struct Body: Encodable {
            let name: String
            let spoke_name: String?
            let permissions: [AdminPermission]
            let valid_days: Int
            let hub_url: String?
        }
        return try await requestJSON(
            "POST",
            "/api/v1/admin/certs/invite",
            body: Body(name: name, spoke_name: spokeName, permissions: permissions, valid_days: days, hub_url: hubUrl)
        )
    }

    func updateCertPerms(certID: String, permissions: [AdminPermission]) async throws -> AdminClientCertRecord {
        struct Body: Encodable { let permissions: [AdminPermission] }
        let escaped = try encodePathSegment(certID)
        return try await requestJSON("PATCH", "/api/v1/admin/certs/\(escaped)", body: Body(permissions: permissions))
    }

    func revokeCert(certID: String) async throws -> AdminClientCertRecord {
        let escaped = try encodePathSegment(certID)
        return try await requestJSON("POST", "/api/v1/admin/certs/\(escaped)/revoke", body: [String: String]())
    }

    func rotateCert(certID: String, days: Int = 90) async throws -> AdminIssueCertResponse {
        struct Body: Encodable { let valid_days: Int }
        let escaped = try encodePathSegment(certID)
        return try await requestJSON("POST", "/api/v1/admin/certs/\(escaped)/rotate", body: Body(valid_days: days))
    }

    func fetchCrl() async throws -> AdminCrlSummary {
        try await requestJSON("GET", "/api/v1/admin/crl")
    }

    func refreshCrl() async throws -> AdminCrlSummary {
        try await requestJSON("POST", "/api/v1/admin/crl/refresh", body: [String: String]())
    }

    func fetchUsers() async throws -> [AdminWebUserRecord] {
        try await requestJSON("GET", "/api/v1/admin/users")
    }

    func createUser(username: String, password: String, permissions: [AdminPermission]) async throws -> AdminWebUserRecord {
        struct Body: Encodable {
            let username: String
            let password: String
            let permissions: [AdminPermission]
        }
        return try await requestJSON("POST", "/api/v1/admin/users", body: Body(username: username, password: password, permissions: permissions))
    }

    func updateUser(username: String, permissions: [AdminPermission]?, disabled: Bool?) async throws -> AdminWebUserRecord {
        struct Body: Encodable {
            let permissions: [AdminPermission]?
            let disabled: Bool?
        }
        let escaped = try encodePathSegment(username)
        return try await requestJSON("PATCH", "/api/v1/admin/users/\(escaped)", body: Body(permissions: permissions, disabled: disabled))
    }

    func setUserPassword(username: String, password: String) async throws {
        let escaped = try encodePathSegment(username)
        _ = try await requestRaw("POST", "/api/v1/admin/users/\(escaped)/password", bodyData: try JSONEncoder().encode(["password": password]))
    }

    func deleteUser(username: String) async throws {
        let escaped = try encodePathSegment(username)
        _ = try await requestRaw("DELETE", "/api/v1/admin/users/\(escaped)")
    }

    // MARK: - Transport Helpers

    private static let urlPathSegmentAllowed: CharacterSet = {
        var set = CharacterSet.urlPathAllowed
        set.remove(charactersIn: "/?#%")
        return set
    }()

    private func encodePathSegment(_ raw: String) throws -> String {
        guard AdminContractHelpers.isValidPathSegment(raw),
              let escaped = raw.addingPercentEncoding(withAllowedCharacters: Self.urlPathSegmentAllowed),
              !escaped.isEmpty else {
            throw AdminAPIError.network("Invalid identifier in request path.")
        }
        return escaped
    }

    private func requestJSON<Resp: Decodable>(_ method: String, _ path: String) async throws -> Resp {
        let data = try await requestRaw(method, path, bodyData: nil)
        do {
            return try JSONDecoder().decode(Resp.self, from: data)
        } catch {
            throw AdminAPIError.serverError(status: 200, message: "Unexpected response schema.")
        }
    }

    private func requestJSON<Req: Encodable, Resp: Decodable>(
        _ method: String,
        _ path: String,
        body: Req
    ) async throws -> Resp {
        let encoded = try JSONEncoder().encode(body)
        let data = try await requestRaw(method, path, bodyData: encoded)
        do {
            return try JSONDecoder().decode(Resp.self, from: data)
        } catch {
            throw AdminAPIError.serverError(status: 200, message: "Unexpected response schema.")
        }
    }

    private func requestRaw(_ method: String, _ path: String, bodyData: Data? = nil) async throws -> Data {
        guard let url = URL(string: baseURL + path) else {
            throw AdminAPIError.network("Malformed URL \(baseURL + path)")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        if method != "GET" && method != "HEAD" && method != "OPTIONS" {
            req.setValue("1", forHTTPHeaderField: "X-Hopak-Request")
        }
        if let bodyData {
            req.httpBody = bodyData
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: req)
        } catch let urlError as URLError {
            switch urlError.code {
            case .secureConnectionFailed, .clientCertificateRejected, .clientCertificateRequired:
                throw AdminAPIError.unauthorized(urlError.localizedDescription)
            default:
                throw AdminAPIError.network(urlError.localizedDescription)
            }
        } catch {
            let nsErr = error as NSError
            if nsErr.domain == NSURLErrorDomain
                && (nsErr.code == NSURLErrorSecureConnectionFailed
                    || nsErr.code == NSURLErrorClientCertificateRejected
                    || nsErr.code == NSURLErrorClientCertificateRequired) {
                throw AdminAPIError.unauthorized(error.localizedDescription)
            }
            throw AdminAPIError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw AdminAPIError.network("Invalid HTTP response.")
        }
        if (200..<300).contains(http.statusCode) {
            return data
        }

        struct ErrBody: Decodable {
            let error: String?
            let message: String?
            let required_permission: String?
        }
        let parsed = try? JSONDecoder().decode(ErrBody.self, from: data)
        let msg = parsed?.message ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)

        switch http.statusCode {
        case 423:
            throw AdminAPIError.authorityLocked
        case 401:
            throw AdminAPIError.unauthorized(msg)
        case 403:
            throw AdminAPIError.forbidden(permission: parsed?.required_permission, message: msg)
        default:
            throw AdminAPIError.serverError(status: http.statusCode, message: msg)
        }
    }
}
