import Foundation

/// The "This app" checks on the Diagnostics tab: what the app itself can see without the tunnel.
extension TunnelModel {
    var appChecks: [Check] {
        [groupCheck, profileCheck, entitlementCheck, configurationCheck]
    }

    /// The app's launch-time marker write, and whether the extension's marker is there now.
    private var groupCheck: Check {
        let write = launch.groupWrite
        let read = appGroupRead
        let raw = "\(write) | \(read)"
        let writeOK = write.hasPrefix("group write: ok")
        let level: Check.Level
        let detail: String
        if writeOK && read.hasSuffix(": absent") {
            level = .info
            detail = "Wrote its file at launch. The extension’s file appears after the tunnel first starts."
        } else if writeOK && !read.hasPrefix("group container: unavailable") {
            level = .passed
            detail = "Wrote its file at launch and read the extension’s."
        } else {
            level = .failed
            detail = writeOK ? read : write
        }
        return Check(id: "app.group", title: "Shared container", level: level, detail: detail, raw: raw)
    }

    private var profileCheck: Check {
        let title = "Provisioning profile"
        guard let profile = launch.profile else {
            return Check(id: "app.profile", title: title, level: .warning, detail: "No provisioning profile embedded.", raw: nil)
        }
        guard let expiry = profile.expirationDate else {
            return Check(id: "app.profile", title: title, level: .warning,
                         detail: "No expiry date found in the provisioning profile.", raw: nil)
        }
        let raw = ISO8601DateFormatter().string(from: expiry)
        let relative = expiry.formatted(.relative(presentation: .named))
        let left = expiry.timeIntervalSinceNow
        if left <= 0 {
            return Check(id: "app.profile", title: title, level: .failed,
                         detail: "Expired. Rebuild and reinstall the app.", raw: raw)
        }
        if left < 48 * 3600 {
            return Check(id: "app.profile", title: title, level: .warning,
                         detail: "Expires \(relative). Rebuild and reinstall before then.", raw: raw)
        }
        return Check(id: "app.profile", title: title, level: .passed,
                     detail: "Expires \(expiry.formatted(date: .abbreviated, time: .omitted)) (\(relative)).", raw: raw)
    }

    private var entitlementCheck: Check {
        let granted = launch.profile?.networkExtension ?? []
        let ok = granted.contains("packet-tunnel-provider")
        return Check(
            id: "app.entitlement", title: "VPN entitlement", level: ok ? .passed : .failed,
            detail: ok ? "The app’s provisioning profile allows a packet tunnel."
                : "The app’s provisioning profile lacks the packet-tunnel entitlement.",
            raw: granted.isEmpty ? nil : granted.joined(separator: ", ")
        )
    }

    private var configurationCheck: Check {
        let level: Check.Level
        let detail: String
        switch setup {
        case .loading:
            (level, detail) = (.notRun, "Checking…")
        case .missing:
            (level, detail) = (.info, "Not installed. Add a profile on the Status tab.")
        case .failed(let message):
            (level, detail) = (.failed, "Couldn’t read the VPN configuration: \(message)")
        // Same precedence as the Status hero: build mismatch first.
        case .installed where !providerMatches:
            (level, detail) = (.warning, "Installed for a different build. Reinstall it on the Settings tab.")
        case .installed where !isEnabled:
            (level, detail) = (.warning, "Installed, but another VPN is selected.")
        case .installed:
            (level, detail) = (.passed, "Installed and selected.")
        }
        return Check(id: "app.config", title: "VPN configuration", level: level, detail: detail, raw: nil)
    }
}
