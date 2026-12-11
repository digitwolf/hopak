import Foundation
import HopakShared
import SwiftUI

/// One-time secret material shown in a modal sheet (device config + optional LAN config, join token,
/// `hpkadm1.` bundle, or `hpkadm2.` CSR enrollment invite).
struct AdminSecretPresentation: Identifiable, Sendable {
    let id = UUID()
    let title: String
    let subtitle: String
    let payload: String
    let secondaryTitle: String?
    let secondaryPayload: String?

    init(
        title: String,
        subtitle: String,
        payload: String,
        secondaryTitle: String? = nil,
        secondaryPayload: String? = nil
    ) {
        self.title = title
        self.subtitle = subtitle
        self.payload = payload
        self.secondaryTitle = secondaryTitle
        self.secondaryPayload = secondaryPayload
    }
}

/// View model owning the iOS device's mTLS admin certificate, granted permissions, and complete
/// 9-section hub administration state mirroring `crates/hopak-admin`.
@MainActor
final class AdminModel: ObservableObject {
    @Published var credential: AdminCredentialMeta?
    @Published var liveAuth: AdminMeResponse?
    @Published var authority: AdminAuthorityStatus?
    @Published var snapshot: AdminMeshSnapshot?
    @Published var graph = AdminMeshGraph()
    @Published var hubConfig: AdminHubConfigSnapshot?
    @Published var netcheckOutput: String?
    @Published var defense: AdminDefenseSnapshot?
    @Published var pendingInvites: [AdminPendingRedemption] = []
    @Published var policyDoc: AdminPolicyDocument?
    @Published var policyCheck: AdminPolicyCheckResponse?
    @Published var policyPlan: AdminPolicyPlanResponse?
    @Published var doctor: AdminDoctorReport?
    @Published var rosterLog: [AdminRosterLogEntry] = []
    @Published var auditLog: [AdminAuditEntry] = []
    @Published var updateStatus: AdminUpdateStatus?
    @Published var certs: [AdminClientCertRecord] = []
    @Published var crlSummary: AdminCrlSummary?
    @Published var users: [AdminWebUserRecord] = []

    @Published var isLoading = false
    @Published var errorMessage: String?
    @Published var noticeMessage: String?
    @Published var showUnlockSheet = false
    @Published var secretSheet: AdminSecretPresentation?

    private var client: AdminClient?

    init() {
        reloadStoredCredential()
    }

    var effectivePermissions: Set<AdminPermission> {
        if let live = liveAuth {
            return Set(live.permissions)
        }
        return Set(credential?.permissions ?? [])
    }

    func has(_ perm: AdminPermission) -> Bool {
        effectivePermissions.contains(perm)
    }

    func canAccess(_ section: AdminSection) -> Bool {
        section.isAccessible(with: effectivePermissions)
    }

    func reloadStoredCredential() {
        let meta = AdminIdentityStore.loadMeta()
        credential = meta
        rebuildClient()
    }

    private func rebuildClient() {
        guard let meta = credential,
              let ca = AdminIdentityStore.loadCACertificate(),
              let identity = AdminIdentityStore.loadIdentity() else {
            client = nil
            return
        }
        client = AdminClient(baseURL: meta.hubURL, caCert: ca, identity: identity)
    }

    func importBundle(_ text: String) async throws {
        let meta = try await AdminIdentityStore.importOrEnroll(text)
        credential = meta
        liveAuth = nil
        errorMessage = nil
        noticeMessage = "Configured admin certificate \"\(meta.name)\"."
        rebuildClient()
        await refreshAll()
    }

    func updateHubURL(_ newURL: String) async {
        guard let updated = AdminIdentityStore.updateHubURL(newURL) else {
            errorMessage = "Hub URL must start with https://"
            return
        }
        credential = updated
        rebuildClient()
        noticeMessage = "Updated Hub URL to \(updated.hubURL)."
        await refreshAll()
    }

    func removeCredential() {
        AdminIdentityStore.removeAll()
        credential = nil
        liveAuth = nil
        authority = nil
        snapshot = nil
        graph = AdminMeshGraph()
        hubConfig = nil
        netcheckOutput = nil
        defense = nil
        pendingInvites = []
        policyDoc = nil
        policyCheck = nil
        policyPlan = nil
        doctor = nil
        rosterLog = []
        auditLog = []
        updateStatus = nil
        certs = []
        crlSummary = nil
        users = []
        client = nil
        errorMessage = nil
        noticeMessage = "Admin certificate removed from Keychain."
    }

    func refreshAll() async {
        guard let client else { return }
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }

        do {
            let me = try await client.fetchMe()
            liveAuth = me
            authority = me.authority

            if me.permissions.contains(.read) {
                snapshot = try await client.fetchStatus()
                graph = (try? await client.fetchGraph()) ?? AdminMeshGraph()
                hubConfig = try? await client.fetchHubConfig()
                defense = try? await client.fetchDefense()
                pendingInvites = (try? await client.fetchPendingInvites()) ?? []
                policyDoc = try? await client.fetchPolicy()
                doctor = try? await client.fetchDoctor()
                rosterLog = (try? await client.fetchRosterLog()) ?? []
                auditLog = (try? await client.fetchAuditLog()) ?? []
                updateStatus = try? await client.fetchUpdateStatus()
                crlSummary = try? await client.fetchCrl()
            }
            if me.permissions.contains(.certs) {
                certs = (try? await client.fetchCerts()) ?? []
                users = (try? await client.fetchUsers()) ?? []
            } else {
                certs = []
                users = []
            }
        } catch {
            handleError(error)
        }
    }

    func refreshGraph() async {
        guard let client, has(.read) else { return }
        if let next = try? await client.fetchGraph() {
            graph = next
        }
    }

    // MARK: Authority Key Vault

    func unlockAuthority(passphrase: String) async -> Bool {
        guard let client else { return false }
        do {
            authority = try await client.unlockAuthority(passphrase: passphrase)
            showUnlockSheet = false
            noticeMessage = "Authority key unlocked on hub."
            return true
        } catch {
            handleError(error)
            return false
        }
    }

    func lockAuthority() async {
        guard let client else { return }
        do {
            authority = try await client.lockAuthority()
            noticeMessage = "Authority key locked & zeroized on hub."
        } catch {
            handleError(error)
        }
    }

    // MARK: Hub & Connections, Tunnel, Rekey, Netcheck & Edge Shield

    func hubInit(name: String, endpoint: String, custody: String, passphrase: String) async {
        guard let client else { return }
        do {
            let res = try await client.hubInit(name: name, endpoint: endpoint, custody: custody, passphrase: passphrase)
            authority = res.authority
            noticeMessage = "Initialized hub \(res.name) (\(res.mesh4), roster #\(res.roster_serial))."
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func hubJoin(token: String) async {
        guard let client else { return }
        do {
            let res = try await client.hubJoin(token: token)
            secretSheet = AdminSecretPresentation(
                title: "Hub Enrolment Started (Node #\(res.node_id))",
                subtitle: "Confirm this 26-character out-of-band fingerprint on the primary hub.",
                payload: res.fingerprint
            )
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func hubRekey(phase: String, force: Bool = false) async {
        guard let client else { return }
        do {
            let res = try await client.hubRekey(phase: phase, force: force)
            noticeMessage = res.message
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func saveTunnelConfig(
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
    ) async {
        guard let client else { return }
        do {
            let res = try await client.hubTunnelSet(
                backend: backend, gwBackend: gwBackend, protocols: protocols, certMode: certMode,
                quicPort: quicPort, gwQuicPort: gwQuicPort, pqKem: pqKem, pqSig: pqSig,
                congestion: congestion, tcpFallback: tcpFallback, tcpFallbackPort: tcpFallbackPort,
                tcpListenMode: tcpListenMode, tcpSni: tcpSni, defenseMode: defenseMode,
                defenseNotrack: defenseNotrack, defenseAllowLan: defenseAllowLan,
                defenseAllow: defenseAllow, defenseBanTtlS: defenseBanTtlS,
                defenseBanThreshold: defenseBanThreshold, defenseFloodSources: defenseFloodSources
            )
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func runNetcheck(probes: [String]) async {
        guard let client else { return }
        do {
            netcheckOutput = try await client.hubNetcheck(probes: probes)
            noticeMessage = "Completed UDP netcheck."
        } catch {
            handleError(error)
        }
    }

    func updateMember(
        name: String,
        addRoles: [String],
        rmRoles: [String],
        addTags: [String],
        rmTags: [String],
        staticEndpoints: [String]?,
        spokeEndpoint: String?,
        allowExits: [String]?,
        force: Bool
    ) async {
        guard let client else { return }
        do {
            let res = try await client.nodeSet(
                name: name, addRoles: addRoles, rmRoles: rmRoles, addTags: addTags, rmTags: rmTags,
                staticEndpoints: staticEndpoints, spokeEndpoint: spokeEndpoint,
                allowExits: allowExits, force: force
            )
            noticeMessage = res.message
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func saveEdgeSetup(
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
    ) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeSetup(
                mode: mode, wanIf: wanIf, lanIf: lanIf, lanCidr: lanCidr, lanGwIp: lanGwIp,
                lanTopology: lanTopology, ipv6Mode: ipv6Mode, enforceDns: enforceDns,
                allowLanToMesh: allowLanToMesh, upstreamDns: upstreamDns
            )
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func addEdgeExtTrunk(name: String, config: String) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeExtAdd(name: name, config: config)
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func removeEdgeExtTrunk(name: String) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeExtRm(name: name)
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func selectEdgeExit(target: String) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeExitSelect(target: target)
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func setEdgeFailMode(mode: String, ttl: String?) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeFailMode(mode: mode, ttl: ttl)
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func runEdgeDns(action: String, domain: String? = nil, ttl: String? = nil) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeDns(action: action, domain: domain, ttl: ttl)
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func runEdgeBypass(action: String, target: String) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeBypass(action: action, target: target)
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    func runEdgeFeeds(action: String, preset: String? = nil) async {
        guard let client else { return }
        do {
            let res = try await client.hubEdgeFeeds(action: action, preset: preset)
            noticeMessage = res.message
            hubConfig = try? await client.fetchHubConfig()
        } catch {
            handleError(error)
        }
    }

    // MARK: Devices (Spokes)

    func addDevice(
        name: String,
        tags: [String],
        days: Int,
        exit: Bool,
        dns: [String],
        lanEndpoint: String? = nil,
        gateway: String? = nil
    ) async {
        guard let client else { return }
        do {
            let res = try await client.addDevice(
                name: name, tags: tags, days: days, exit: exit, dns: dns,
                lanEndpoint: lanEndpoint, gateway: gateway
            )
            secretSheet = AdminSecretPresentation(
                title: "Device Added: \(res.name)",
                subtitle: "Shown once only. Scan the QR or import into Hopak / WireGuard on the target device.",
                payload: res.config,
                secondaryTitle: res.lan_config != nil ? "Home Wi-Fi Profile (LAN Endpoint)" : nil,
                secondaryPayload: res.lan_config
            )
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func renewDevice(name: String, days: Int = 180) async {
        guard let client else { return }
        do {
            let res = try await client.renewDevice(name: name, days: days)
            noticeMessage = res.message
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func toggleDeviceExit(name: String, enabled: Bool) async {
        guard let client else { return }
        do {
            let res = try await client.setDeviceExit(name: name, enabled: enabled)
            noticeMessage = res.message
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func removeDevice(name: String) async {
        guard let client else { return }
        do {
            let res = try await client.removeDevice(name: name)
            noticeMessage = res.message
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    // MARK: Members & Invites

    func createInvite(name: String, tags: [String], roles: [String], expires: String) async {
        guard let client else { return }
        do {
            let res = try await client.createInvite(name: name, tags: tags, roles: roles, expires: expires)
            secretSheet = AdminSecretPresentation(
                title: "Join Invite: \(res.name)",
                subtitle: "Run `sudo hopak join` on the target host and confirm its 26-character fingerprint.",
                payload: res.token
            )
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func confirmInvite(name: String, fingerprint: String) async {
        guard let client else { return }
        do {
            let res = try await client.confirmInvite(name: name, fingerprint: fingerprint)
            noticeMessage = res.message
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func revokeEntity(name: String) async {
        guard let client else { return }
        do {
            let res = try await client.revoke(names: [name])
            noticeMessage = res.message
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    // MARK: Access Policy

    func checkPolicy(toml: String) async {
        guard let client else { return }
        do {
            policyCheck = try await client.checkPolicy(toml: toml)
        } catch {
            handleError(error)
        }
    }

    func planPolicy(toml: String) async {
        guard let client else { return }
        do {
            policyPlan = try await client.planPolicy(toml: toml)
        } catch {
            handleError(error)
        }
    }

    func applyPolicy(toml: String, planHash: String) async {
        guard let client else { return }
        do {
            let res = try await client.applyPolicy(toml: toml, planHash: planHash)
            noticeMessage = res.message
            policyPlan = nil
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    // MARK: UDP Defense

    func banTarget(target: String, ttl: String?, reason: String?) async {
        guard let client else { return }
        do {
            let res = try await client.banTarget(target: target, ttl: ttl, reason: reason)
            noticeMessage = res.message
            defense = try? await client.fetchDefense()
        } catch {
            handleError(error)
        }
    }

    func unbanTarget(target: String) async {
        guard let client else { return }
        do {
            let res = try await client.unbanTarget(target: target)
            noticeMessage = res.message
            defense = try? await client.fetchDefense()
        } catch {
            handleError(error)
        }
    }

    // MARK: Software Updates

    func checkUpdates() async {
        guard let client else { return }
        do {
            updateStatus = try await client.checkUpdates()
            noticeMessage = "Checked official PQC GitHub releases."
        } catch {
            handleError(error)
        }
    }

    func applyUpdate(dryRun: Bool) async {
        guard let client else { return }
        do {
            let res = try await client.applyUpdate(dryRun: dryRun)
            noticeMessage = res.message
            updateStatus = try? await client.fetchUpdateStatus()
        } catch {
            handleError(error)
        }
    }

    func rollbackUpdate() async {
        guard let client else { return }
        do {
            let res = try await client.rollbackUpdate()
            noticeMessage = res.message
            updateStatus = try? await client.fetchUpdateStatus()
        } catch {
            handleError(error)
        }
    }

    // MARK: Admin Certificates, CSR Invites, CRL & Web Users

    func issueCert(name: String, spokeName: String?, permissions: [AdminPermission], days: Int, hubUrl: String? = nil) async {
        guard let client else { return }
        do {
            let res = try await client.issueCert(
                name: name, spokeName: spokeName, permissions: permissions, days: days, hubUrl: hubUrl
            )
            secretSheet = AdminSecretPresentation(
                title: "Mobile Admin Cert: \(res.record.name)",
                subtitle: "Shown once only. Import this hpkadm1 bundle on the target iOS or Android device.",
                payload: res.ios_bundle
            )
            certs = (try? await client.fetchCerts()) ?? certs
        } catch {
            handleError(error)
        }
    }

    func createCertInvite(name: String, spokeName: String?, permissions: [AdminPermission], days: Int, hubUrl: String? = nil) async {
        guard let client else { return }
        do {
            let res = try await client.createCertInvite(
                name: name, spokeName: spokeName, permissions: permissions, days: days, hubUrl: hubUrl
            )
            secretSheet = AdminSecretPresentation(
                title: "CSR Cert Invite: \(res.name)",
                subtitle: "Private-key-free hpkadm2 token. Scan on iOS/Android to generate an on-device P-521 key and enroll.",
                payload: res.enroll_token
            )
        } catch {
            handleError(error)
        }
    }

    func updateCertPerms(certID: String, permissions: [AdminPermission]) async {
        guard let client else { return }
        do {
            _ = try await client.updateCertPerms(certID: certID, permissions: permissions)
            noticeMessage = "Updated permissions for \(certID)."
            certs = (try? await client.fetchCerts()) ?? certs
        } catch {
            handleError(error)
        }
    }

    func rotateCert(certID: String) async {
        guard let client else { return }
        do {
            let res = try await client.rotateCert(certID: certID)
            secretSheet = AdminSecretPresentation(
                title: "Rotated Cert: \(res.record.name)",
                subtitle: "Previous certificate revoked. Import this new hpkadm1 bundle now.",
                payload: res.ios_bundle
            )
            certs = (try? await client.fetchCerts()) ?? certs
            crlSummary = try? await client.fetchCrl()
        } catch {
            handleError(error)
        }
    }

    func revokeCert(certID: String) async {
        guard let client else { return }
        do {
            _ = try await client.revokeCert(certID: certID)
            noticeMessage = "Revoked certificate \(certID)."
            certs = (try? await client.fetchCerts()) ?? certs
            crlSummary = try? await client.fetchCrl()
        } catch {
            handleError(error)
        }
    }

    func refreshCrl() async {
        guard let client else { return }
        do {
            crlSummary = try await client.refreshCrl()
            noticeMessage = "Refreshed Hub Admin CA CRL."
        } catch {
            handleError(error)
        }
    }

    func createUser(username: String, password: String, permissions: [AdminPermission]) async {
        guard let client else { return }
        do {
            _ = try await client.createUser(username: username, password: password, permissions: permissions)
            noticeMessage = "Created web user \(username)."
            users = (try? await client.fetchUsers()) ?? users
        } catch {
            handleError(error)
        }
    }

    func toggleUserDisabled(username: String, disabled: Bool) async {
        guard let client else { return }
        do {
            _ = try await client.updateUser(username: username, permissions: nil, disabled: disabled)
            noticeMessage = disabled ? "Disabled web user \(username)." : "Enabled web user \(username)."
            users = (try? await client.fetchUsers()) ?? users
        } catch {
            handleError(error)
        }
    }

    func setUserPassword(username: String, password: String) async {
        guard let client else { return }
        do {
            try await client.setUserPassword(username: username, password: password)
            noticeMessage = "Updated password for \(username)."
        } catch {
            handleError(error)
        }
    }

    func deleteUser(username: String) async {
        guard let client else { return }
        do {
            try await client.deleteUser(username: username)
            noticeMessage = "Deleted web user \(username)."
            users = (try? await client.fetchUsers()) ?? users
        } catch {
            handleError(error)
        }
    }

    private func handleError(_ error: Error) {
        if let apiErr = error as? AdminAPIError {
            if case .authorityLocked = apiErr {
                showUnlockSheet = true
            }
            errorMessage = apiErr.localizedDescription
        } else {
            errorMessage = error.localizedDescription
        }
    }
}
