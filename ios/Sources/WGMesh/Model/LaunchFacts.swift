import Foundation
import os
import WGMeshShared

/// What the app learns about itself once, at launch: its App Group marker write, its signing
/// profile and its version. Captured when the model is created and never re-read.
struct LaunchFacts: Sendable {
    /// The result line of `GroupProbe.writeOwnMarker()`, for the `app.group` check.
    let groupWrite: String
    let profile: ProvisioningProfile?
    let version: String?
    let build: String?

    /// Writes the app's marker into the App Group container (spike S3: the extension reads it
    /// when the tunnel starts, so this must happen on every launch) and reads the bundle facts.
    static func capture() -> LaunchFacts {
        let write = GroupProbe.writeOwnMarker()
        Logger(subsystem: Identifiers.logSubsystem, category: "app")
            .notice("wgmesh app groupWrite: \(write, privacy: .public)")
        let info = Bundle.main.infoDictionary ?? [:]
        return LaunchFacts(
            groupWrite: write,
            profile: ProvisioningProfile.embedded,
            version: info["CFBundleShortVersionString"] as? String,
            build: info["CFBundleVersion"] as? String
        )
    }

    /// `0.1.0 (1)`, with `–` for a missing part.
    var versionText: String { "\(version ?? "–") (\(build ?? "–"))" }
}
