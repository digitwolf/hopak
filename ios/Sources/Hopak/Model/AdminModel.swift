import Foundation
import SwiftUI

/// One-time secret material shown in a modal sheet (device config, join token, or admin bundle).
struct AdminSecretPresentation: Identifiable, Sendable {
    let id = UUID()
    let title: String
    let subtitle: String
    let payload: String
}

/// View model owning the iOS spoke's mTLS admin certificate, granted permissions, and live hub
/// administration state.
@MainActor
final class AdminModel: ObservableObject {
    @Published var credential: AdminCredentialMeta?
    @Published var liveAuth: AdminMeResponse?
    @Published var authority: AdminAuthorityStatus?
    @Published var snapshot: AdminMeshSnapshot?
    @Published var defense: AdminDefenseSnapshot?
    @Published var pendingInvites: [AdminPendingRedemption] = []
    @Published var policyDoc: AdminPolicyDocument?
    @Published var policyCheck: AdminPolicyCheckResponse?
    @Published var policyPlan: AdminPolicyPlanResponse?
    @Published var doctor: AdminDoctorReport?
    @Published var certs: [AdminClientCertRecord] = []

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
        defense = nil
        pendingInvites = []
        policyDoc = nil
        doctor = nil
        certs = []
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
                defense = try? await client.fetchDefense()
                pendingInvites = (try? await client.fetchPendingInvites()) ?? []
                policyDoc = try? await client.fetchPolicy()
                doctor = try? await client.fetchDoctor()
            }
            if me.permissions.contains(.certs) {
                certs = (try? await client.fetchCerts()) ?? []
            } else {
                certs = []
            }
        } catch {
            handleError(error)
        }
    }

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

    func addDevice(name: String, tags: [String], days: Int, exit: Bool, dns: [String]) async {
        guard let client else { return }
        do {
            let res = try await client.addDevice(name: name, tags: tags, days: days, exit: exit, dns: dns)
            secretSheet = AdminSecretPresentation(
                title: "Device Added: \(res.name)",
                subtitle: "Shown once only. Import into Hopak or WireGuard on the target device.",
                payload: res.config
            )
            await refreshAll()
        } catch {
            handleError(error)
        }
    }

    func renewDevice(name: String) async {
        guard let client else { return }
        do {
            let res = try await client.renewDevice(name: name)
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

    func createInvite(name: String, tags: [String], roles: [String], expires: String) async {
        guard let client else { return }
        do {
            let res = try await client.createInvite(name: name, tags: tags, roles: roles, expires: expires)
            secretSheet = AdminSecretPresentation(
                title: "Join Invite: \(res.name)",
                subtitle: "Run `sudo hopak join` on the target host and verify its 16-byte fingerprint.",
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

    func issueCert(name: String, spokeName: String?, permissions: [AdminPermission], days: Int) async {
        guard let client else { return }
        do {
            let res = try await client.issueCert(
                name: name,
                spokeName: spokeName,
                permissions: permissions,
                days: days
            )
            secretSheet = AdminSecretPresentation(
                title: "iOS Admin Cert: \(res.record.name)",
                subtitle: "Shown once only. Import this hpkadm1 bundle into the target iPhone's Hopak app.",
                payload: res.ios_bundle
            )
            certs = (try? await client.fetchCerts()) ?? certs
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
