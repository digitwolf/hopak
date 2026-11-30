import NetworkExtension
import SwiftUI

/// How a state is coloured: a pill dot (`color`) and a glyph circle (`fill`, darker so the white
/// symbol on it stays legible). Never a text colour (system green and orange are about 2.2:1 on
/// white); the title and the symbol shape carry the state.
enum StateTone: Equatable {
    case neutral, positive, caution

    var color: Color {
        switch self {
        case .neutral: .secondary
        case .positive: .green
        case .caution: .orange
        }
    }

    /// Behind a white symbol: white on these is 4.4:1 (green) and 5.3:1 (orange).
    var fill: Color {
        switch self {
        case .neutral: Color(.tertiarySystemFill)
        case .positive: .wgPositiveFill
        case .caution: .wgCautionFill
        }
    }
}

/// What the Status hero and the toolbar pill show. Derived by `TunnelModel.heroState` from the
/// configuration state first and the VPN status second.
enum HeroState: Equatable {
    case loading
    case loadFailed(String)
    case notSetUp
    /// A VPN configuration exists, but no profile was imported into it (or the import was rejected).
    case noProfile
    case notSelected
    /// The saved configuration names another build's extension (the app was re-signed).
    case otherBuild
    case vpn(NEVPNStatus)

    var title: String {
        switch self {
        case .loading: "Checking the VPN configuration…"
        case .loadFailed: "Couldn’t read the VPN configuration"
        case .notSetUp: "Not set up"
        case .noProfile: "No profile"
        case .notSelected: "Not selected"
        case .otherBuild: "Set up for another build"
        case .vpn(let status): status.heroTitle
        }
    }

    var pillText: String {
        switch self {
        case .loading: "Checking…"
        case .loadFailed: "Unavailable"
        case .notSetUp: "Not set up"
        case .noProfile: "No profile"
        case .notSelected: "Not selected"
        case .otherBuild: "Other build"
        case .vpn(let status): status.pillText
        }
    }

    var tone: StateTone {
        switch self {
        // Another VPN being selected is the owner's choice, not a fault: neutral, like off.
        case .loading, .notSetUp, .noProfile, .notSelected: .neutral
        case .loadFailed, .otherBuild: .caution
        case .vpn(let status): status.tone
        }
    }

    /// Nil while loading, where a `ProgressView` takes the symbol's place.
    var symbol: String? {
        switch self {
        case .loading: nil
        case .loadFailed, .otherBuild: "exclamationmark.triangle.fill"
        case .notSetUp, .noProfile, .notSelected: "point.3.connected.trianglepath.dotted"
        case .vpn(let status): status.symbol
        }
    }

    var isTransitional: Bool {
        if case .vpn(let status) = self { return status.isTransitional }
        return false
    }

    /// The subtitle when it is plain text; `.connected` with a date shows a live timer instead.
    var subtitle: String? {
        switch self {
        case .loading: nil
        case .loadFailed(let message): message
        case .notSetUp: "Add the profile your hub printed for this device to connect to it."
        case .noProfile: "The VPN configuration has no profile yet. Add the one your hub printed for this device."
        case .notSelected: "Another VPN may be selected in iOS Settings. Turning this on switches to wgmesh."
        case .otherBuild: "Turning this on updates the VPN configuration for this build."
        case .vpn(let status): status.heroSubtitle
        }
    }

    /// Whether the hero's control is the Add profile button.
    var needsProfile: Bool {
        self == .notSetUp || self == .noProfile
    }
}

extension NEVPNStatus {
    var heroTitle: String {
        switch self {
        case .invalid: "Not selected"
        case .disconnected: "Disconnected"
        case .connecting: "Connecting…"
        case .connected: "Connected"
        case .reasserting: "Reconnecting…"
        case .disconnecting: "Disconnecting…"
        @unknown default: "Unknown state"
        }
    }

    var heroSubtitle: String {
        switch self {
        case .invalid: "Another VPN may be selected in iOS Settings. Turning this on switches to wgmesh."
        case .disconnected: "The tunnel is off."
        case .connecting: "Starting the tunnel extension."
        case .connected: "The tunnel is on."
        case .reasserting: "The tunnel is recovering from a network change."
        case .disconnecting: "Stopping the tunnel."
        @unknown default: "iOS reported VPN status \(rawValue)."
        }
    }

    var pillText: String {
        switch self {
        case .invalid: "Not selected"
        case .disconnected: "Disconnected"
        case .connecting: "Connecting…"
        case .connected: "Connected"
        case .reasserting: "Reconnecting…"
        case .disconnecting: "Disconnecting…"
        @unknown default: "Unknown"
        }
    }

    var tone: StateTone {
        switch self {
        case .connected: .positive
        case .connecting, .reasserting, .disconnecting: .caution
        case .invalid, .disconnected: .neutral
        @unknown default: .neutral
        }
    }

    var symbol: String {
        switch self {
        case .connected: "point.3.filled.connected.trianglepath.dotted"
        case .reasserting: "arrow.triangle.2.circlepath"
        case .invalid, .disconnected, .connecting, .disconnecting: "point.3.connected.trianglepath.dotted"
        @unknown default: "questionmark.circle"
        }
    }

    /// The toggle's value: on while starting, up or recovering; off while stopping.
    var isOn: Bool {
        switch self {
        case .connecting, .connected, .reasserting: true
        default: false
        }
    }

    /// States that pulse. The toggle stays enabled while connecting and reasserting, so a start
    /// or a recovery that hangs can still be stopped.
    var isTransitional: Bool {
        switch self {
        case .connecting, .reasserting, .disconnecting: true
        default: false
        }
    }
}
