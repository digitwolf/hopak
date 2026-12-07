import Foundation
import Security

/// Typed errors returned by [`AdminClient`].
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
            "No admin certificate is configured on this iOS device."
        case .authorityLocked:
            "The hub's authority key is locked. Enter the authority passphrase to sign roster changes."
        case .unauthorized(let msg):
            "Authentication failed: \(msg)"
        case .forbidden(let perm, let msg):
            if let perm {
                "Permission denied: this iOS certificate lacks `\(perm)`."
            } else {
                "Permission denied: \(msg)"
            }
        case .serverError(let code, let msg):
            "Hub returned HTTP \(code): \(msg)"
        case .network(let msg):
            "Could not reach hub admin API: \(msg)"
        }
    }
}

// MARK: - API Response Models

struct AdminAuthorityStatus: Codable, Sendable, Equatable {
    let unlocked: Bool
    let remaining_secs: UInt64
    let idle_timeout_secs: UInt64
    let key_fingerprint: String?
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

struct AdminClientCertRecord: Codable, Sendable, Identifiable {
    var id: String { cert_id }
    let cert_id: String
    let name: String
    let spoke_name: String?
    let fingerprint: String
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

/// Parsed view of `/api/v1/status` tolerant of daemon schema additions.
struct AdminMeshSnapshot: Sendable, Equatable {
    struct PeerItem: Sendable, Equatable, Identifiable {
        let id: String
        let name: String
        let app4: String
        let endpoint: String
        let roles: [String]
        let tags: [String]
    }

    struct SpokeItem: Sendable, Equatable, Identifiable {
        let id: String
        let name: String
        let nodeID: Int
        let app4: String
        let gateway: String
        let exitEnabled: Bool
        let notAfter: UInt64?
    }

    struct InviteItem: Sendable, Equatable, Identifiable {
        let id: String
        let name: String
        let notAfter: UInt64?
    }

    let hubName: String
    let hubApp4: String
    let hubApp6: String
    let hubRoles: [String]
    let rosterSerial: Int
    let coordinatorConnected: Bool
    let peers: [PeerItem]
    let spokes: [SpokeItem]
    let invites: [InviteItem]

    static func parse(from data: Data) -> AdminMeshSnapshot {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return AdminMeshSnapshot(
                hubName: "-", hubApp4: "-", hubApp6: "-", hubRoles: [],
                rosterSerial: 0, coordinatorConnected: false, peers: [], spokes: [], invites: []
            )
        }
        let node = root["node"] as? [String: Any] ?? [:]
        let roster = root["roster"] as? [String: Any] ?? [:]
        let coord = root["coordinator"] as? [String: Any] ?? [:]

        let peersRaw = root["peers"] as? [[String: Any]] ?? []
        let peers = peersRaw.enumerated().map { idx, p in
            let name = (p["name"] as? String) ?? "node-\(idx)"
            return PeerItem(
                id: name,
                name: name,
                app4: (p["app4"] as? String) ?? "-",
                endpoint: (p["endpoint"] as? String) ?? (p["path"] as? String) ?? "-",
                roles: p["roles"] as? [String] ?? [],
                tags: p["tags"] as? [String] ?? []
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
                notAfter: (s["not_after"] as? NSNumber)?.uint64Value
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
            hubName: (node["name"] as? String) ?? "hub",
            hubApp4: (node["app4"] as? String) ?? "-",
            hubApp6: (node["app6"] as? String) ?? "-",
            hubRoles: node["roles"] as? [String] ?? [],
            rosterSerial: (roster["serial"] as? Int) ?? 0,
            coordinatorConnected: (coord["connected"] as? Bool) ?? false,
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
            var leafCert: SecCertificate?
            SecIdentityCopyCertificate(identity, &leafCert)
            let certs: [Any]? = leafCert.map { [$0] }
            let cred = URLCredential(identity: identity, certificates: certs, persistence: .forSession)
            completionHandler(.useCredential, cred)

        default:
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

// MARK: - Admin HTTP Client

/// Async HTTPS/mTLS client talking to `hopak-web` over the WireGuard mesh tunnel.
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
        cfg.timeoutIntervalForResource = 30
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv13
        self.session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        session.invalidateAndCancel()
    }

    func fetchMe() async throws -> AdminMeResponse {
        try await requestJSON("GET", "/api/v1/auth/me")
    }

    func fetchStatus() async throws -> AdminMeshSnapshot {
        let data = try await requestRaw("GET", "/api/v1/status")
        return AdminMeshSnapshot.parse(from: data)
    }

    func fetchDoctor() async throws -> AdminDoctorReport {
        try await requestJSON("GET", "/api/v1/doctor")
    }

    func fetchAuthorityStatus() async throws -> AdminAuthorityStatus {
        try await requestJSON("GET", "/api/v1/authority/status")
    }

    func unlockAuthority(passphrase: String) async throws -> AdminAuthorityStatus {
        try await requestJSON("POST", "/api/v1/authority/unlock", body: ["passphrase": passphrase])
    }

    func lockAuthority() async throws -> AdminAuthorityStatus {
        try await requestJSON("POST", "/api/v1/authority/lock")
    }

    func addDevice(
        name: String,
        tags: [String],
        days: Int,
        exit: Bool,
        dns: [String]
    ) async throws -> AdminDeviceAddResponse {
        struct Body: Encodable {
            let name: String
            let tags: [String]
            let days: Int
            let exit: Bool
            let dns: [String]
        }
        return try await requestJSON(
            "POST",
            "/api/v1/devices",
            body: Body(name: name, tags: tags, days: days, exit: exit, dns: dns)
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

    func fetchCerts() async throws -> [AdminClientCertRecord] {
        try await requestJSON("GET", "/api/v1/admin/certs")
    }

    func issueCert(
        name: String,
        spokeName: String?,
        permissions: [AdminPermission],
        days: Int
    ) async throws -> AdminIssueCertResponse {
        struct Body: Encodable {
            let name: String
            let spoke_name: String?
            let permissions: [AdminPermission]
            let valid_days: Int
        }
        return try await requestJSON(
            "POST",
            "/api/v1/admin/certs",
            body: Body(name: name, spoke_name: spokeName, permissions: permissions, valid_days: days)
        )
    }

    func revokeCert(certID: String) async throws -> AdminClientCertRecord {
        let escaped = try encodePathSegment(certID)
        return try await requestJSON("POST", "/api/v1/admin/certs/\(escaped)/revoke")
    }

    // MARK: - Transport Helpers

    /// Strict single URL path segment character set: excludes `/`, `?`, `#`, `%` so an untrusted
    /// identifier can never traverse across REST routes on `hopak-web`.
    private static let urlPathSegmentAllowed: CharacterSet = {
        var set = CharacterSet.urlPathAllowed
        set.remove(charactersIn: "/?#%")
        return set
    }()

    /// Strict identifier allow-list (`^[A-Za-z0-9._-]+$`) rejecting empty segments and `.` / `..`.
    private static let validIdentifierCharacters = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
    )

    private func encodePathSegment(_ raw: String) throws -> String {
        guard !raw.isEmpty,
              raw != ".",
              raw != "..",
              raw.unicodeScalars.allSatisfy({ Self.validIdentifierCharacters.contains($0) }),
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
        } catch {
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
