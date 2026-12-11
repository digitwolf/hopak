import Foundation

// Common administration contract for Apple targets mirroring `crates/hopak-admin` wire-for-wire
// so Web, TUI, iOS, and Android share identical permissions, 9 sections, DTOs, custody rules,
// topology graph schemas, and validation helpers.

/// Scoped administrative permissions matching `hopak_admin::perms::Permission`.
public enum AdminPermission: String, Codable, CaseIterable, Sendable, Hashable, Identifiable {
    case read
    case devices
    case invites
    case nodes
    case policy
    case defense
    case certs
    case updates

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .read: "Read & Monitor"
        case .devices: "Devices & Spokes"
        case .invites: "Invites & Enrolment"
        case .nodes: "Hub, Members & Revocation"
        case .policy: "Access Policy"
        case .defense: "UDP Defense & Runtime Edge"
        case .certs: "Admin Certs & Users"
        case .updates: "Software Updates"
        }
    }

    public var symbol: String {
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

    public static let viewerPreset: Set<AdminPermission> = [.read]
    public static let operatorPreset: Set<AdminPermission> = [.read, .devices, .invites, .defense]
    public static let fullPreset: Set<AdminPermission> = Set(AdminPermission.allCases)
}

/// Canonical 9 administration sections matching `hopak_admin::perms::AdminSection`.
public enum AdminSection: String, Codable, CaseIterable, Sendable, Hashable, Identifiable {
    case overview
    case graph
    case hub
    case devices
    case members
    case policy
    case defense
    case diagnostics
    case access

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .overview: "Overview"
        case .graph: "Network Graph"
        case .hub: "Hub & Connections"
        case .devices: "Phones & Laptops (QR)"
        case .members: "Linux Servers (Mesh)"
        case .policy: "Access Rules (Policy)"
        case .defense: "UDP Flood Shield"
        case .diagnostics: "Diagnostics & Updates"
        case .access: "Admin & Mobile Certs"
        }
    }

    public var subtitle: String {
        switch self {
        case .overview: "Hub health, roster serial, coordinator state, and onboarding"
        case .graph: "Live topology of hubs, peers, and devices with contextual actions"
        case .hub: "Hub endpoints, roles, PQC transport, key rotation, and Edge Shield"
        case .devices: "Add, renew, toggle internet exit, and revoke mobile/laptop spokes"
        case .members: "Invite Linux servers, confirm fingerprints, edit roles, and revoke"
        case .policy: "Edit, test, preview diff, and sign default-deny mesh firewall rules"
        case .defense: "Adaptive UDP flood shield KPIs, manual IP/CIDR bans, and active bans"
        case .diagnostics: "PQC software updates, host doctor checks, roster history, and audit log"
        case .access: "Mobile mTLS certificates, CSR invites, CRLs, and web admin users"
        }
    }

    public var symbol: String {
        switch self {
        case .overview: "gauge.with.dots.needle.bottom.50percent"
        case .graph: "point.3.connected.trianglepath.dotted"
        case .hub: "network"
        case .devices: "iphone.and.arrow.forward"
        case .members: "server.rack"
        case .policy: "checklist.checked"
        case .defense: "shield.lefthalf.filled"
        case .diagnostics: "stethoscope"
        case .access: "key.horizontal"
        }
    }

    public func isAccessible(with perms: Set<AdminPermission>) -> Bool {
        switch self {
        case .overview, .graph:
            perms.contains(.read)
        case .hub:
            perms.contains(.read) || perms.contains(.nodes) || perms.contains(.defense)
        case .devices:
            perms.contains(.read) || perms.contains(.devices)
        case .members:
            perms.contains(.read) || perms.contains(.invites) || perms.contains(.nodes)
        case .policy:
            perms.contains(.read) || perms.contains(.policy)
        case .defense:
            perms.contains(.read) || perms.contains(.defense)
        case .diagnostics:
            perms.contains(.read) || perms.contains(.updates)
        case .access:
            perms.contains(.certs)
        }
    }

    public func canMutate(with perms: Set<AdminPermission>) -> Bool {
        switch self {
        case .overview: perms.contains(.nodes)
        case .graph: perms.contains(.devices) || perms.contains(.invites) || perms.contains(.nodes)
        case .hub: perms.contains(.nodes) || perms.contains(.defense)
        case .devices: perms.contains(.devices)
        case .members: perms.contains(.invites) || perms.contains(.nodes)
        case .policy: perms.contains(.policy)
        case .defense: perms.contains(.defense)
        case .diagnostics: perms.contains(.updates)
        case .access: perms.contains(.certs)
        }
    }
}

public extension Set where Element == AdminPermission {
    var canSignAuthority: Bool {
        contains(.devices) || contains(.invites) || contains(.nodes) || contains(.policy)
    }

    var canManageRuntimeEdge: Bool {
        contains(.nodes) || contains(.defense)
    }
}

/// Shared pure validators and formatters matching `hopak_admin::ops` and `hopak_admin::graph`.
public enum AdminContractHelpers {
    private static let validSegmentChars = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
    )

    public static func isValidPathSegment(_ raw: String) -> Bool {
        !raw.isEmpty
            && raw != "."
            && raw != ".."
            && raw.unicodeScalars.allSatisfy { validSegmentChars.contains($0) }
    }

    /// Matches either the full base32 enrolment fingerprint or its final 2 groups (space or hyphen
    /// separated, case-insensitive), matching `hopak_admin::ops::matches_enrolment_fingerprint`.
    public static func matchesFingerprint(input: String, expected: String) -> Bool {
        let separators = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "-"))
        let inGroups = input.lowercased().components(separatedBy: separators).filter { !$0.isEmpty }
        let expGroups = expected.lowercased().components(separatedBy: separators).filter { !$0.isEmpty }
        guard !inGroups.isEmpty, !expGroups.isEmpty else { return false }
        if inGroups == expGroups { return true }
        if expGroups.count >= 2 && inGroups.count == 2 {
            return Array(expGroups.suffix(2)) == inGroups
        }
        return false
    }

    public static func parseCSV(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    public static func computeDiff(previous: [String], next: [String]) -> (added: [String], removed: [String]) {
        let prevSet = Set(previous)
        let nextSet = Set(next)
        return (
            added: next.filter { !prevSet.contains($0) },
            removed: previous.filter { !nextSet.contains($0) }
        )
    }

    public static func formatBytes(_ count: UInt64) -> String {
        let units = ["B", "KiB", "MiB", "GiB", "TiB"]
        if count < 1024 { return "\(count) B" }
        var value = Double(count)
        var idx = 0
        while value >= 1024.0 && idx + 1 < units.count {
            value /= 1024.0
            idx += 1
        }
        return String(format: "%.1f %@", value, units[idx])
    }

    public static func formatDuration(_ secs: UInt64) -> String {
        if secs < 60 { return "\(secs) s" }
        if secs < 3600 { return "\(secs / 60) min" }
        if secs < 86400 { return "\(secs / 3600) h" }
        return "\(secs / 86400) d"
    }

    public static func formatUnixTime(_ secs: UInt64?) -> String {
        guard let secs, secs > 0 else { return "-" }
        return Date(timeIntervalSince1970: TimeInterval(secs))
            .formatted(date: .abbreviated, time: .shortened)
    }
}

/// Standardized authority custody presentation matching `hopak_admin::types::AuthorityCustodyView`.
public struct AdminAuthorityCustodyView: Codable, Sendable, Equatable {
    public let custody_badge: String
    public let custody_summary: String
    public let unlock_title: String
    public let unlock_description: String
    public let secret_label: String?
    public let min_secret_len: Int
    public let submit_label: String
    public let requires_secret: Bool
    public let is_tpm: Bool

    public static func derive(
        custodyMode: String?,
        algorithm: String?,
        viaSignerd: Bool?,
        requiresSecret: Bool?
    ) -> AdminAuthorityCustodyView {
        let mode = custodyMode ?? "software_v2"
        let isTpm = mode == "tpm_pcr_only" || mode == "tpm_pin"
        let badge: String
        let longMode: String
        switch mode {
        case "tpm_pcr_only":
            badge = "TPM 2.0 · PCR-only"
            longMode = "TPM 2.0 (PCR-only, PIN-less)"
        case "tpm_pin":
            badge = "TPM 2.0 · PIN + PCR"
            longMode = "TPM 2.0 + Owner PIN"
        case "software_v2":
            badge = "Software · hpkseal v2"
            longMode = "Software (hpkseal v2)"
        case "software_v1":
            badge = "Software · hpkseal v1"
            longMode = "Software (legacy hpkseal v1)"
        default:
            badge = "Uninitialized"
            longMode = "Not initialized"
        }
        var parts = [longMode]
        if let alg = algorithm, !alg.isEmpty { parts.append(alg) }
        if viaSignerd == true { parts.append("via hopak-signerd") }
        let summary = parts.joined(separator: " · ")

        switch mode {
        case "tpm_pcr_only":
            return AdminAuthorityCustodyView(
                custody_badge: badge,
                custody_summary: summary,
                unlock_title: "TPM 2.0 Authority Key (PCR-only)",
                unlock_description: "Hardware TPM 2.0 (PCR 0, 2, 7) with post-quantum HybridP256MlDsa87. No passphrase or PIN is required.",
                secret_label: nil,
                min_secret_len: 0,
                submit_label: "Unlock via TPM 2.0",
                requires_secret: false,
                is_tpm: true
            )
        case "tpm_pin":
            return AdminAuthorityCustodyView(
                custody_badge: badge,
                custody_summary: summary,
                unlock_title: "Unlock TPM 2.0 Authority Key",
                unlock_description: "Enter the TPM 2.0 owner PIN bound to PCR [0, 2, 7] (hardware dictionary-attack protected).",
                secret_label: "TPM 2.0 Owner PIN (min 8 chars)",
                min_secret_len: 8,
                submit_label: "Unlock with TPM PIN",
                requires_secret: true,
                is_tpm: true
            )
        default:
            return AdminAuthorityCustodyView(
                custody_badge: badge,
                custody_summary: summary,
                unlock_title: "Unlock Authority Signing Key",
                unlock_description: "Enter the authority key passphrase to unseal the key into zeroized RAM until the idle timer expires or you lock it.",
                secret_label: "Authority Key Passphrase",
                min_secret_len: 1,
                submit_label: "Unlock Authority Key",
                requires_secret: requiresSecret ?? true,
                is_tpm: isTpm
            )
        }
    }
}

/// Canonical topology graph models matching `hopak_admin::graph`.
public struct AdminGraphCaption: Codable, Sendable, Equatable {
    public let text: String
    public let tone: String
}

public struct AdminGraphField: Codable, Sendable, Equatable, Identifiable {
    public var id: String { "\(label)-\(value)" }
    public let label: String
    public let value: String
    public let tone: String
    public let mono: Bool
}

public struct AdminSummarySegment: Codable, Sendable, Equatable, Identifiable {
    public var id: String { "\(text)-\(tone)" }
    public let text: String
    public let tone: String
}

public struct AdminNodeAction: Codable, Sendable, Equatable, Identifiable {
    public var id: String { "\(kind)-\(target ?? "")" }
    public let kind: String
    public let label: String
    public let target: String?
    public let required_permission: AdminPermission
    public let destructive: Bool
}

public struct AdminGraphNode: Codable, Sendable, Equatable, Identifiable {
    public var id: String { key }
    public let index: Int
    public let kind: String
    public let key: String
    public let label: String
    public let name: String?
    public let nodeID: UInt64?
    public let layer: Int
    public let parent: Int?
    public let children: [Int]
    public let state: String
    public let live: Bool
    public let unseen_here: Bool
    public let coordinator: Bool
    public let devices: Int
    public let hub: Bool
    public let roles: [String]
    public let v4: String?
    public let v6: String?
    public let caption: AdminGraphCaption
    public let fields: [AdminGraphField]
    public let summary: [AdminSummarySegment]
    public let actions: [AdminNodeAction]

    enum CodingKeys: String, CodingKey {
        case index, kind, key, label, name
        case nodeID = "id"
        case layer, parent, children, state, live, unseen_here, coordinator, devices, hub, roles, v4, v6
        case caption, fields, summary, actions
    }
}

public struct AdminMeshGraph: Codable, Sendable, Equatable {
    public let nodes: [AdminGraphNode]

    public init(nodes: [AdminGraphNode] = []) {
        self.nodes = nodes
    }
}
