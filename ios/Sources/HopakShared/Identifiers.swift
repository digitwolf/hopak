import Foundation

/// Identifiers as they exist at run time.
///
/// xtool rewrites every identifier when it signs (DESIGN.md section 11.2): the bundle ID becomes
/// `XTL-<id>.<bundle id>` and an App Group `group.XTL-<id>.<name>`, with `<id>` the team ID under
/// Apple-ID login. Nothing here is a literal of the signed form; everything comes from the bundle.
public enum Identifiers {
    /// Name of the extension product in xtool.yml; xtool gives it the bundle ID `<app id>.HopakTunnel`.
    public static let tunnelProductName = "HopakTunnel"

    /// The App Group name in the entitlements files before xtool rewrites it.
    public static let unsignedGroupSuffix = "org.hopak.app"

    /// Subsystem for `os_log`; filter on it with `idevicesyslog -m hopak`.
    public static let logSubsystem = "org.hopak"

    /// This bundle's identifier (the app's or the extension's).
    public static var bundleID: String { Bundle.main.bundleIdentifier ?? "" }

    /// True when running inside the `.appex`.
    public static var isExtension: Bool { Bundle.main.bundleURL.pathExtension == "appex" }

    /// The containing app's bundle ID, whether called from the app or the extension.
    public static var appBundleID: String {
        let id = bundleID
        guard isExtension, let dot = id.lastIndex(of: ".") else { return id }
        return String(id[..<dot])
    }

    /// The extension's bundle ID, which `NETunnelProviderProtocol.providerBundleIdentifier` names.
    public static var tunnelBundleID: String { "\(appBundleID).\(tunnelProductName)" }

    /// The App Group: from the bundle's provisioning profile when it lists one, otherwise derived
    /// the way xtool forms it (`group.` + the app's rewritten bundle ID).
    public static var appGroup: String {
        if let fromProfile = ProvisioningProfile.embedded?.appGroups.first { return fromProfile }
        return derivedAppGroup
    }

    /// `group.` + the app's bundle ID, which equals xtool's `group.XTL-<id>.org.hopak.app`.
    public static var derivedAppGroup: String { "group.\(appBundleID)" }

    /// The App Group container, or nil when the bundle is not entitled to the group.
    public static var groupContainer: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
    }
}

/// The parts of `embedded.mobileprovision` the spike reports: expiry and the granted entitlements.
public struct ProvisioningProfile: Sendable {
    public let name: String
    public let expirationDate: Date?
    public let appGroups: [String]
    public let networkExtension: [String]

    /// The profile embedded in this bundle; nil when unsigned or when the plist cannot be found.
    /// Read once: the file cannot change while the process runs, and `Identifiers.appGroup` asks often.
    public static let embedded: ProvisioningProfile? = {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url) else { return nil }
        return ProvisioningProfile(cms: data)
    }()

    /// Reads the XML plist that the CMS envelope carries in clear text; the signature is not checked.
    public init?(cms data: Data) {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex) else { return nil }
        let xml = data.subdata(in: start.lowerBound..<end.upperBound)
        guard let plist = try? PropertyListSerialization.propertyList(from: xml, format: nil) as? [String: Any]
        else { return nil }
        let entitlements = plist["Entitlements"] as? [String: Any] ?? [:]
        name = plist["Name"] as? String ?? ""
        expirationDate = plist["ExpirationDate"] as? Date
        appGroups = entitlements["com.apple.security.application-groups"] as? [String] ?? []
        networkExtension = entitlements["com.apple.developer.networking.networkextension"] as? [String] ?? []
    }
}

/// A small file each bundle writes into the App Group container and the other reads back (spike S3).
public enum GroupProbe {
    public static func fileName(forExtension: Bool) -> String {
        forExtension ? "s3-tunnel.txt" : "s3-app.txt"
    }

    /// Writes this bundle's non-secret marker file with `completeFileProtectionUntilFirstUserAuthentication`;
    /// returns a one-line result for the status text and the log.
    ///
    /// Secret tunnel profiles are NEVER stored in the shared App Group container — they remain strictly
    /// inside the Keychain (`ProfileStore`).
    public static func writeOwnMarker() -> String {
        guard let dir = Identifiers.groupContainer else { return "group container: unavailable (not entitled?)" }
        let url = dir.appendingPathComponent(fileName(forExtension: Identifiers.isExtension))
        let line = "\(Identifiers.bundleID) wrote at \(ISO8601DateFormatter().string(from: Date()))\n"
        do {
            try Data(line.utf8).write(
                to: url,
                options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
            )
            return "group write: ok (\(url.lastPathComponent))"
        } catch {
            return "group write: failed: \(error.localizedDescription)"
        }
    }

    /// Reads the other bundle's marker file.
    public static func readPeerMarker() -> String {
        guard let dir = Identifiers.groupContainer else { return "group container: unavailable" }
        let url = dir.appendingPathComponent(fileName(forExtension: !Identifiers.isExtension))
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            return "group read \(url.lastPathComponent): absent"
        }
        return "group read \(url.lastPathComponent): \(text.trimmingCharacters(in: .whitespacesAndNewlines))"
    }
}

/// `phys_footprint` and the headroom iOS reports (DESIGN.md section 11.2, "Observing it from Linux").
public enum Memory {
    public static func physFootprint() -> UInt64? {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return kr == KERN_SUCCESS ? info.phys_footprint : nil
    }

    public static func summary() -> String {
        let mib = { (bytes: UInt64) in String(format: "%.1f MiB", Double(bytes) / 1_048_576) }
        let footprint = physFootprint().map(mib) ?? "?"
        return "phys_footprint \(footprint), available \(mib(UInt64(os_proc_available_memory())))"
    }
}
