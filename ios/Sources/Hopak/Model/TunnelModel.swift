import Foundation
import NetworkExtension
import os
import SwiftUI
import HopakShared

/// An alert for an action the user started that failed. Everything else shows inline.
struct AppAlert: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}

/// What became of the extension's copy of a removed profile, for the Settings tab.
enum RemovalOutcome: Equatable {
    /// The extension confirmed it no longer stores a profile.
    case deleted
    /// The extension could not be asked (another VPN selected, the configuration naming another build, the
    /// tunnel between states, or iOS refusing the start); its copy stays until the next import replaces it.
    case keptInExtension
    /// The extension was asked but did not confirm.
    case notConfirmed
}

/// The last start that failed or tunnel that stopped with an error, for the Diagnostics tab and the report.
struct FailureNote: Equatable {
    let message: String
    let domain: String
    let code: Int
    let date: Date
    /// The owner started it in hopak; otherwise iOS did (on demand, iOS Settings, Control Center).
    let userStarted: Bool
    /// A start that never came up, rather than a tunnel that dropped.
    let duringStart: Bool

    /// "org.hopak.tunnel 4", for the report.
    var codeText: String { "\(domain) \(code)" }
}

/// Why a reply from the extension could not be used, as a sentence.
struct ReportProblem: Error {
    let message: String
}

/// Owns the app's one `NETunnelProviderManager` (DESIGN.md section 11.2): saves the configuration with the
/// public part of the spoke profile, hands the profile text to the extension in the start options, starts
/// and stops the tunnel, and asks the extension for its `TunnelReport` with `sendProviderMessage`.
///
/// The profile text itself never stays here: it goes from the import flow's buffer into one start's options,
/// and the extension keeps it in its own Keychain (the two bundles share none).
///
/// An `ObservableObject`, not `@Observable`: it needs no macro, and the macro plugins this
/// toolchain lacks are the reason SwiftUI was avoided at first. Status and dates are stored
/// `@Published` properties set by the notification observers, because a computed
/// `manager?.connection.status` would never invalidate a view.
@MainActor
final class TunnelModel: ObservableObject {
    enum Setup: Equatable { case loading, missing, installed, failed(String) }

    @Published private(set) var setup: Setup = .loading
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var connectedDate: Date?
    @Published private(set) var isEnabled = false
    /// False when the saved configuration names another build's extension (after re-signing).
    @Published private(set) var providerMatches = true
    @Published private(set) var configurationName: String?
    /// A save, removal or start is in flight.
    @Published private(set) var isBusy = false
    /// The side the VPN toggle was just switched to, until the status reaches it or the request
    /// fails. Keeps the switch from flicking back while iOS has not reported the change yet.
    @Published private(set) var requestedOn: Bool?
    @Published private(set) var report: ExtensionReport?
    @Published private(set) var isFetchingReport = false
    @Published private(set) var reportError: String?
    /// `GroupProbe.readPeerMarker()`: the extension's marker file, re-read on refresh.
    @Published private(set) var appGroupRead: String
    /// Counts connections the user started that came up; drives the hero's bounce and the
    /// success haptic. A tunnel found already up at launch does not count.
    @Published private(set) var userConnectCount = 0
    /// Counts successful reinstalls, for the Settings tab's feedback.
    @Published private(set) var reinstallCount = 0
    /// Why a running tunnel stopped without the user asking, when iOS knows. Shown under the
    /// Disconnected hero instead of an alert; cleared by the next connection.
    @Published private(set) var lastStopReason: String?
    /// The step of an import in flight, for the confirmation button.
    @Published private(set) var importPhase: ImportPhase?
    @Published private(set) var installDeclined = false
    /// iOS's own text for a refusal, shown small under the declined note so the cause stays visible.
    @Published private(set) var installDeclineDetail: String?
    @Published private(set) var installError: String?
    /// The public part of the profile, from the saved configuration; nil without one.
    @Published private(set) var profile: SpokeProfile?
    /// The endpoint the owner set in place of the profile's ("home.example.net:51820"), saved next to the
    /// profile in the configuration (`ExtensionProtocol.endpointOverrideKey`); nil when the profile's applies.
    @Published private(set) var endpointOverride: String?
    /// Active tunnel protocol & post-quantum settings (`ExtensionProtocol.tunnelSettingsKey`), saved in
    /// `providerConfiguration` so both manual and on-demand starts use them.
    @Published private(set) var tunnelSettings: TunnelProtocolSettings = TunnelModel.loadDefaultsTunnelSettings()
    /// A reconnect the owner asked for, to apply a changed endpoint or protocol setting, is in flight.
    @Published private(set) var reconnecting = false
    /// The configuration's `isOnDemandEnabled`.
    @Published private(set) var onDemandEnabled = false
    /// The side the Connect on demand toggle was just switched to, until the save ends.
    @Published private(set) var requestedOnDemand: Bool?
    /// The last failure the extension reported, whoever started the tunnel.
    @Published private(set) var lastFailure: FailureNote?
    /// What happened to the extension's copy at the last removal; cleared by the next import.
    @Published private(set) var removal: RemovalOutcome?
    @Published var alert: AppAlert?

    let launch: LaunchFacts

    enum ImportPhase { case saving, stopping, starting }

    /// Tells a start the user asked for that failed (`starting`) from one iOS began by itself
    /// (`systemStarting`: on demand, iOS Settings, Control Center) and from a tunnel that dropped after
    /// coming up (`up`).
    private enum Attempt { case none, starting, systemStarting, up }

    private var manager: NETunnelProviderManager?
    /// Registered once and never removed: the model lives as long as the app.
    private var observers: [NSObjectProtocol] = []
    private var stopRequested = false
    private var attempt: Attempt = .none
    /// Bumped when a save, removal or start begins; a `load()` that started before runs again.
    private var generation = 0
    /// Operations in flight, nested ones included; `isBusy` while above zero.
    private var operationDepth = 0
    /// A removal is in flight: its own start and stop of the tunnel are not failures to report or react to.
    private var removing = false
    /// `connectedDate` of the connection on which the extension last reported a session.
    private var sessionSeenFor: Date?
    /// A `load()` was asked for while busy; it runs when the operation ends.
    private var reloadPending = false
    /// Identifies the latest toggle request, so its safety timeout clears only that request.
    private var requestToken = 0
    /// An import whose start is in flight: what to restore if the extension rejects the profile, and
    /// whether on-demand comes back on once the tunnel is up.
    private struct PendingImport {
        let previous: SpokeProfile?
        let previousOverride: String?
        let restoreOnDemand: Bool
    }
    private var pendingImport: PendingImport?
    /// A reconnect turned on-demand off for its stop; it comes back on once the tunnel is up again.
    private var reconnectRestoresOnDemand = false
    /// The endpoint override saved before the first change during the connection that started at `date`:
    /// the one that connection uses, for `endpointChangePending` while no current report says so.
    private var connectionEndpoint: (date: Date, override: String?)?
    /// The tunnel protocol settings saved before the first change during the connection started at `date`.
    private var connectionTunnelSettings: (date: Date, settings: TunnelProtocolSettings)?
    private static let defaultsTunnelSettingsKey = "hopak.tunnelSettings.v1"
    private let log = Logger(subsystem: Identifiers.logSubsystem, category: "app")

    init(launch: LaunchFacts) {
        self.launch = launch
        appGroupRead = GroupProbe.readPeerMarker()
    }

    // MARK: Derived state

    var heroState: HeroState {
        switch setup {
        case .loading: return .loading
        case .failed(let message): return .loadFailed(message)
        case .missing: return .notSetUp
        case .installed:
            // Same precedence as the Settings label and the Diagnostics check: build mismatch first.
            if !providerMatches && !status.isOn && status != .disconnecting { return .otherBuild }
            // A configuration saved by the test build, or one whose import was rejected.
            if profile == nil && !status.isOn && status != .disconnecting { return .noProfile }
            if !isEnabled || status == .invalid { return .notSelected }
            return .vpn(status)
        }
    }

    /// The report belongs to the connection that is up now.
    var reportIsCurrent: Bool {
        guard let report, status == .connected else { return false }
        return report.connectionStartedAt == connectedDate
    }

    /// This connection has had a session with the hub, so a missing handshake now means it lapsed.
    var hadSessionThisConnection: Bool {
        status == .connected && sessionSeenFor != nil && sessionSeenFor == connectedDate
    }

    /// The profile to show: the extension's, which it parsed and resolved, while its report is current;
    /// otherwise the one saved with the configuration.
    var profileFacts: ProfileFacts? {
        if reportIsCurrent, let info = report?.profile {
            return ProfileFacts(info, savedImport: profile?.importedAt)
        }
        return profile.map { ProfileFacts($0, endpointOverride: endpointOverride) }
    }

    /// The endpoint the next start uses: the owner's, else the profile's.
    var savedEndpoint: String? {
        profile == nil ? nil : endpointOverride ?? profile?.endpoint
    }

    /// The endpoint the connected tunnel uses, while a current report says so.
    var runningEndpoint: String? {
        reportIsCurrent ? report?.profile?.endpoint : nil
    }

    /// The tunnel is up on another endpoint than the saved one: it changed since the tunnel started. Compares
    /// the owner's endpoint on both sides (the running one only when the report says it is one), so the
    /// engine's and the app's spelling of the profile's own endpoint never count as a change.
    var endpointChangePending: Bool {
        guard status == .connected, profile != nil else { return false }
        if reportIsCurrent, let info = report?.profile {
            let running = info.isEndpointOverridden ? info.endpoint : nil
            switch (running, endpointOverride) {
            case (nil, nil): return false
            case (let running?, let saved?): return running.caseInsensitiveCompare(saved) != .orderedSame
            default: return true
            }
        }
        guard let baseline = connectionEndpoint, baseline.date == connectedDate else { return false }
        return baseline.override != endpointOverride
    }

    /// True when the tunnel is connected and protocol/PQC settings were changed since it started.
    var tunnelSettingsChangePending: Bool {
        guard status == .connected, profile != nil else { return false }
        if reportIsCurrent, let engine = report?.engine, let runningBackend = engine.backend {
            if runningBackend != tunnelSettings.backend { return true }
            if tunnelSettings.isQuinn {
                if let cm = engine.certMode, cm != tunnelSettings.certMode { return true }
                if let kem = engine.pqKem, kem != tunnelSettings.pqKem { return true }
                if let sig = engine.pqSig, sig != tunnelSettings.pqSig { return true }
            }
        }
        guard let baseline = connectionTunnelSettings, baseline.date == connectedDate else { return false }
        return baseline.settings != tunnelSettings
    }

    /// The plain-text diagnostics report, built when it is shared.
    func reportText() -> String {
        ReportText.make(self)
    }

    // MARK: Configuration

    /// Reads the saved configuration. Only the first call starts from `.loading`; later ones
    /// (scene activation, `NEVPNConfigurationChange`) go straight to the result, so the hero does
    /// not flash. While a save, removal or start is in flight the load waits for it to end, and a
    /// load overtaken by one runs again, so a stale snapshot never replaces a fresh save.
    func load() async {
        registerObservers()
        guard !isBusy else {
            reloadPending = true
            return
        }
        let started = generation
        let result: Result<[NETunnelProviderManager], Error>
        do {
            result = .success(try await NETunnelProviderManager.loadAllFromPreferences())
        } catch {
            result = .failure(error)
        }
        guard started == generation, !isBusy else {
            await load()
            return
        }
        switch result {
        case .success(let all):
            manager = all.first { Self.providerID(of: $0) == Identifiers.tunnelBundleID } ?? all.first
            setup = manager == nil ? .missing : .installed
            profile = manager.flatMap(Self.savedProfile)
            endpointOverride = profile == nil ? nil : manager.flatMap(Self.savedOverride)
            if let manager, let saved = Self.savedTunnelSettings(of: manager) {
                tunnelSettings = saved
            } else {
                tunnelSettings = Self.loadDefaultsTunnelSettings()
            }
        case .failure(let error):
            setup = .failed(error.localizedDescription)
        }
        refreshStatus()
    }

    /// At launch and when the app comes to the front (after `load()`), not after the app's own saves: on-demand
    /// is on, yet the tunnel is down, so iOS's starts may be failing in a loop that no status notification
    /// reached the app for. A failure that no retry can fix (no profile, or one the extension rejects) turns
    /// on-demand off and says why. An error already handled live (`lastFailure`) is not acted on again.
    func checkOnDemandFailure() async {
        guard let manager, manager.isOnDemandEnabled, status == .disconnected, !isBusy else { return }
        guard let failure = await Self.lastDisconnectError(of: manager.connection),
              let code = failure.tunnelFailure, code == .noProfile || code == .invalidProfile,
              lastFailure?.domain != failure.domain || lastFailure?.code != failure.code
                  || lastFailure?.message != failure.message,
              self.manager === manager, manager.isOnDemandEnabled, status == .disconnected, !isBusy else { return }
        lastFailure = failure.note(userStarted: false, duringStart: true)
        lastStopReason = "Couldn’t connect: \(failure.message) Connect on demand is now off."
        await disarmOnDemand()
    }

    /// Sets up or replaces the profile once the owner has confirmed it: saves the configuration with the
    /// profile's public part (the first save is where iOS asks to allow the VPN; the confirmation page has
    /// explained that), stops a running tunnel, and starts it with the text in its options, so that this
    /// start is the one the extension sees. On-demand stays off until the new tunnel is up, so the system
    /// cannot start the tunnel first, without options, on the old profile.
    ///
    /// Outcomes show inline on the confirmation page (`installDeclined`, `installError`); a rejection by the
    /// extension arrives later, as the disconnect error of the start. The text is wiped once handed over.
    ///
    /// `endpointOverride` is the endpoint the owner set on the confirmation page (nil: the profile's); it is
    /// saved with the configuration, never written into the profile text.
    func importProfile(_ draft: ProfileDraft, endpointOverride override: String?) async -> Bool {
        beginOperation()
        defer {
            importPhase = nil
            endOperation()
        }
        clearImportOutcome()
        if case .failed = setup {
            // A configuration may exist that could not be read; a new one would add a second entry.
            installError = "iOS couldn’t read the VPN configuration. Try again."
            reloadPending = true
            return false
        }
        guard let option = draft.secret.optionValue() else {
            installError = "the profile is no longer in memory. Add it again."
            return false
        }
        let previous = profile
        let previousOverride = endpointOverride
        let restoreOnDemand = manager?.isOnDemandEnabled ?? false
        var imported = draft.profile
        imported.importedAt = .now

        let target = manager ?? NETunnelProviderManager()
        // Saving may stop a running tunnel; that stop is expected, and the old tunnel is stopped below anyway.
        if status.isOn || status == .disconnecting {
            stopRequested = true
            attempt = .none
        }
        configure(target, profile: imported, endpointOverride: override)
        target.isOnDemandEnabled = false
        importPhase = .saving
        do {
            try await target.saveToPreferences()
            // A saved manager must be loaded again before its connection can start.
            try await target.loadFromPreferences()
        } catch {
            stopRequested = false
            if Self.isDeclined(error) {
                // Code 5 is also what a missing Network Extension entitlement looks like.
                if launch.profile?.networkExtension.contains("packet-tunnel-provider") == true {
                    log.notice("hopak configuration declined: \(error.localizedDescription, privacy: .public)")
                    installDeclineDetail = error.localizedDescription
                    installDeclined = true
                } else {
                    installError = "this build can’t add a VPN: its provisioning profile lacks the packet-tunnel "
                        + "entitlement (\(error.localizedDescription))."
                }
            } else {
                installError = Self.message(for: error)
            }
            // An existing configuration may hold half of the change; read back what iOS kept.
            if manager != nil { Task { await load() } }
            return false
        }
        manager = target
        setup = .installed
        profile = imported
        endpointOverride = override
        connectionEndpoint = nil
        onDemandEnabled = false
        removal = nil
        refreshStatus()

        // The extension reads the options only when it starts, so a running tunnel goes down first.
        let current = target.connection.status
        if current != .disconnected && current != .invalid {
            importPhase = .stopping
            stopRequested = true
            attempt = .none
            target.connection.stopVPNTunnel()
            await waitUntilStopped(target)
            // Settles the status now, so the stop's notification cannot pass for a failed start below.
            refreshStatus()
            let after = target.connection.status
            guard after == .disconnected || after == .invalid else {
                // A start now would not reach the extension; keep the draft for another try.
                stopRequested = false
                installError = "the running tunnel didn’t stop within 10 seconds. Try again."
                await restoreProfile(previous, override: previousOverride, onDemand: restoreOnDemand)
                return false
            }
        }

        lastStopReason = nil
        stopRequested = false
        attempt = .starting
        importPhase = .starting
        pendingImport = PendingImport(previous: previous, previousOverride: previousOverride,
                                      restoreOnDemand: restoreOnDemand)
        do {
            try await start(target, options: [ExtensionProtocol.profileOptionKey: option])
        } catch {
            // The text never reached the extension: the saved summary goes back to the one that matches
            // its Keychain, so a retry starts from the same state. The draft stays for that retry.
            pendingImport = nil
            attempt = .none
            installError = Self.message(for: error)
            await restoreProfile(previous, override: previousOverride, onDemand: restoreOnDemand)
            return false
        }
        draft.secret.wipe()
        log.notice("hopak profile handed to the extension for \(override ?? imported.endpoint, privacy: .public)")
        return true
    }

    /// Clears what the confirmation page shows about the last import, before a new draft is shown.
    func clearImportOutcome() {
        installDeclined = false
        installDeclineDetail = nil
        installError = nil
    }

    /// The Settings toggle: on-demand with one rule that connects on any interface (DESIGN.md section 11.2).
    /// Only the toggle `announce`s: a restore after an import is not something the owner asked for, so it
    /// neither speaks nor alerts.
    func setOnDemand(_ on: Bool, announce: Bool = true) async {
        guard let manager else { return }
        if announce { requestedOnDemand = on }
        beginOperation()
        defer {
            endOperation()
            if announce { requestedOnDemand = nil }
        }
        do {
            try await saveOnDemand(manager, on)
            if announce {
                AccessibilityNotification.Announcement(on ? "Connect on demand on" : "Connect on demand off").post()
            }
        } catch {
            if announce {
                alert = AppAlert(title: on ? "Couldn’t turn on Connect on demand" : "Couldn’t turn off Connect on demand",
                                 message: Self.message(for: error))
            } else {
                log.error("hopak on-demand not restored: \(error.localizedDescription, privacy: .public)")
            }
        }
        refreshStatus()
    }

    /// Saves the configuration again, for a new signing identity or a configuration iOS calls invalid.
    func reinstall() async {
        guard let manager else { return }
        beginOperation()
        defer { endOperation() }
        // Saving may stop a running tunnel; that stop is expected, not a failure to report.
        let wasOn = status.isOn
        if wasOn {
            stopRequested = true
            attempt = .none
        }
        do {
            try await save(manager)
            reinstallCount += 1
            AccessibilityNotification.Announcement("VPN configuration reinstalled").post()
        } catch {
            alert = AppAlert(title: "Couldn’t reinstall the VPN configuration", message: Self.message(for: error))
        }
        refreshStatus()
        if wasOn && status == .connected {
            // The tunnel stayed up.
            stopRequested = false
            attempt = .up
        }
    }

    /// Removes the profile and the configuration from iOS Settings, and has the extension delete its
    /// Keychain copy first: a running tunnel is told to `forget`; otherwise the extension is started once
    /// with the forget option, which deletes the copy and ends that start. Keychain items can outlive the
    /// app, so this is the only moment the keys can go. When another VPN is selected (or the configuration
    /// names another build) the extension is not started, since that would take over from the other VPN.
    /// The last report stays, labelled stale.
    func remove() async {
        guard let manager else { return }
        beginOperation()
        removing = true
        defer {
            removing = false
            endOperation()
        }
        pendingImport = nil
        reconnectRestoresOnDemand = false
        var outcome = RemovalOutcome.keptInExtension
        if status == .connected {
            outcome = .notConfirmed
            if case .data(let data?) = await send(.forget, to: manager),
               case .success(let reply) = Self.decodeReport(data), !reply.profileStored {
                outcome = .deleted
            }
        } else if manager.connection.status == .disconnected, manager.isEnabled, providerMatches {
            outcome = await forgetWithoutTunnel(manager)
        }
        // Removing stops a running tunnel and its on-demand rules; the user asked for that.
        stopRequested = true
        attempt = .none
        let now = manager.connection.status
        if now != .disconnected && now != .invalid { manager.connection.stopVPNTunnel() }
        do {
            try await manager.removeFromPreferences()
            self.manager = nil
            setup = .missing
            profile = nil
            endpointOverride = nil
            connectionEndpoint = nil
            onDemandEnabled = false
            removal = outcome
            status = .invalid
            connectedDate = nil
            isEnabled = false
            attempt = .none
            stopRequested = false
            requestedOn = nil
            lastStopReason = nil
            AccessibilityNotification.Announcement("Profile removed").post()
        } catch {
            alert = AppAlert(title: "Couldn’t remove the VPN configuration", message: Self.message(for: error))
            // Nothing is stopping now; a later stop or failed start must be seen as one.
            let now = manager.connection.status
            if now == .disconnected || now == .invalid { stopRequested = false }
        }
        refreshStatus()
        if setup == .installed && status == .connected {
            // The removal failed and the tunnel stayed up.
            stopRequested = false
            attempt = .up
        }
    }

    /// Starts the extension with the forget option, without `start()`'s repairs (they would select hopak
    /// over another VPN), and reads how that start ended. On-demand goes off first, so iOS does not start
    /// the tunnel again in between.
    private func forgetWithoutTunnel(_ m: NETunnelProviderManager) async -> RemovalOutcome {
        if m.isOnDemandEnabled {
            do {
                try await saveOnDemand(m, false)
            } catch {
                log.error("hopak on-demand not cleared before forget: \(error.localizedDescription, privacy: .public)")
            }
        }
        stopRequested = true
        attempt = .none
        do {
            try m.connection.startVPNTunnel(options: [ExtensionProtocol.forgetOptionKey: NSNumber(value: true)])
        } catch {
            log.error("hopak forget start refused: \(error.localizedDescription, privacy: .public)")
            return .keptInExtension
        }
        // The start shows as connecting and ends at once; a status that never leaves disconnected within
        // 2 s may have done both between two looks.
        let begun = ContinuousClock.now
        let deadline = begun + .seconds(10)
        var started = false
        while ContinuousClock.now < deadline {
            let now = m.connection.status
            if now != .disconnected && now != .invalid {
                started = true
            } else if started || ContinuousClock.now - begun > .seconds(2) {
                break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }
        let failure = await Self.lastDisconnectError(of: m.connection)
        return failure?.tunnelFailure == .forgotten ? .deleted : .notConfirmed
    }

    // MARK: Endpoint

    /// Saves the endpoint the owner set in Settings (nil: the profile's own again) in the configuration's
    /// `providerConfiguration`, which the extension reads at its next start. Only the existing protocol's
    /// endpoint fields change: a full `save` would also select hopak over another VPN. A running tunnel
    /// keeps its endpoint until it reconnects (`reconnect()`). True when saved.
    func setEndpointOverride(_ value: String?) async -> Bool {
        // Already saved: nothing to change, and the tunnel's endpoint is not affected.
        if value == endpointOverride { return true }
        guard let manager, let profile,
              let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        // The endpoint the connection that is up started with, before its first change.
        if status == .connected, let since = connectedDate, connectionEndpoint?.date != since {
            connectionEndpoint = (since, endpointOverride)
        }
        beginOperation()
        defer { endOperation() }
        // Saving may stop a running tunnel; that stop is expected, not a failure to report.
        let wasOn = status.isOn
        let previousAttempt = attempt
        if wasOn {
            stopRequested = true
            attempt = .none
        }
        let oldConfiguration = proto.providerConfiguration
        let oldServer = proto.serverAddress
        var configuration = oldConfiguration ?? [:]
        if let value {
            configuration[ExtensionProtocol.endpointOverrideKey] = value
        } else {
            configuration.removeValue(forKey: ExtensionProtocol.endpointOverrideKey)
        }
        proto.providerConfiguration = configuration
        proto.serverAddress = Self.serverAddress(profile: profile, endpointOverride: value)
        manager.protocolConfiguration = proto
        var saved = false
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            endpointOverride = value
            saved = true
        } catch {
            proto.providerConfiguration = oldConfiguration
            proto.serverAddress = oldServer
            manager.protocolConfiguration = proto
            try? await manager.loadFromPreferences()
            alert = AppAlert(title: "Couldn’t change the endpoint", message: Self.message(for: error))
        }
        refreshStatus()
        if wasOn && status.isOn {
            // The tunnel stayed up (on the endpoint it started with), or its start goes on.
            stopRequested = false
            attempt = status == .connected ? .up : previousAttempt
        }
        if saved {
            let text = endpointChangePending
                ? "Endpoint saved. It applies at the next connection."
                : "Endpoint saved."
            AccessibilityNotification.Announcement(text).post()
        }
        return saved
    }

    /// Persists updated tunnel protocol & post-quantum settings into `providerConfiguration` (when a VPN
    /// configuration exists) and `UserDefaults` (so preferences chosen before importing a profile apply
    /// automatically at import). A running tunnel keeps its active backend until reconnected.
    @discardableResult
    func setTunnelSettings(_ next: TunnelProtocolSettings) async -> Bool {
        var normalized = next
        if normalized.protocols == "wireguard" && normalized.backend == "quinn" {
            normalized.backend = "wireguard"
        } else if normalized.protocols == "quinn" && normalized.backend == "wireguard" {
            normalized.backend = "quinn"
        }
        if normalized == tunnelSettings { return true }

        Self.saveDefaultsTunnelSettings(normalized)
        guard let manager, let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
            tunnelSettings = normalized
            return true
        }
        if status == .connected, let since = connectedDate, connectionTunnelSettings?.date != since {
            connectionTunnelSettings = (since, tunnelSettings)
        }
        beginOperation()
        defer { endOperation() }
        let wasOn = status.isOn
        let previousAttempt = attempt
        if wasOn {
            stopRequested = true
            attempt = .none
        }
        let oldConfiguration = proto.providerConfiguration
        var configuration = oldConfiguration ?? [:]
        if let data = try? JSONEncoder().encode(normalized) {
            configuration[ExtensionProtocol.tunnelSettingsKey] = data
        }
        proto.providerConfiguration = configuration
        manager.protocolConfiguration = proto
        var saved = false
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            tunnelSettings = normalized
            saved = true
        } catch {
            proto.providerConfiguration = oldConfiguration
            manager.protocolConfiguration = proto
            try? await manager.loadFromPreferences()
            alert = AppAlert(title: "Couldn’t save tunnel settings", message: Self.message(for: error))
        }
        refreshStatus()
        if wasOn && status.isOn {
            stopRequested = false
            attempt = status == .connected ? .up : previousAttempt
        }
        return saved
    }

    /// Stops the tunnel and starts it again without options, so the extension reads the stored profile and
    /// the saved endpoint. On-demand goes off for the stop, so iOS doesn't start the tunnel first, and comes
    /// back on once the tunnel is up.
    func reconnect() async {
        guard let manager, status == .connected else { return }
        beginOperation()
        reconnecting = true
        defer {
            reconnecting = false
            endOperation()
        }
        let restore = manager.isOnDemandEnabled
        if restore {
            do {
                try await saveOnDemand(manager, false)
            } catch {
                alert = AppAlert(title: "Couldn’t reconnect", message: Self.message(for: error))
                return
            }
        }
        stopRequested = true
        attempt = .none
        manager.connection.stopVPNTunnel()
        await waitUntilStopped(manager)
        // Settles the status now, so the stop's notification cannot pass for a failed start below.
        refreshStatus()
        let after = manager.connection.status
        guard after == .disconnected || after == .invalid else {
            stopRequested = false
            alert = AppAlert(title: "Couldn’t reconnect", message: "The tunnel didn’t stop within 10 seconds. Try again.")
            if restore { await setOnDemand(true, announce: false) }
            return
        }
        lastStopReason = nil
        stopRequested = false
        attempt = .starting
        reconnectRestoresOnDemand = restore
        do {
            // No options: the extension reads the profile from its Keychain and the endpoint from the
            // configuration.
            try await start(manager, options: nil)
        } catch {
            attempt = .none
            reconnectRestoresOnDemand = false
            alert = AppAlert(title: "Couldn’t reconnect", message: Self.message(for: error))
            if restore { await setOnDemand(true, announce: false) }
        }
    }

    // MARK: Tunnel

    /// The VPN toggle: shows the requested side at once, then starts or stops the tunnel.
    func requestVPN(_ on: Bool) {
        requestedOn = on
        requestToken += 1
        let token = requestToken
        // A safety net: a request iOS never answers must not hold the switch forever.
        Task {
            try? await Task.sleep(for: .seconds(15))
            if requestToken == token { requestedOn = nil }
        }
        if on {
            Task { await connect() }
        } else {
            disconnect()
        }
    }

    func connect() async {
        // Without a configuration the views offer Add profile instead.
        guard let manager else {
            requestedOn = nil
            return
        }
        beginOperation()
        defer { endOperation() }
        lastStopReason = nil
        do {
            // Another VPN took over, or the app was re-signed: repair before starting. The
            // snapshot's `isEnabled` can be stale, so a status of `.invalid` also repairs.
            if !manager.isEnabled || !providerMatches || status == .invalid {
                try await save(manager)
                refreshStatus()
            }
            // Only now: the repair above can move the status from `.invalid` to `.disconnected`,
            // which is not a failed start.
            stopRequested = false
            attempt = .starting
            // No options: the extension reads the profile from its Keychain.
            try await start(manager, options: nil)
        } catch {
            alert = AppAlert(title: "Couldn’t connect", message: Self.message(for: error))
            attempt = .none
            requestedOn = nil
        }
    }

    /// Off is off: with on-demand enabled, iOS would start the tunnel again at once, so on-demand is
    /// cleared and saved first (DESIGN.md section 11.2), and the Settings toggle shows it.
    func disconnect() {
        stopRequested = true
        attempt = .none
        pendingImport = nil
        reconnectRestoresOnDemand = false
        guard let manager else {
            requestedOn = nil
            return
        }
        guard manager.isOnDemandEnabled else {
            manager.connection.stopVPNTunnel()
            return
        }
        Task {
            beginOperation()
            defer { endOperation() }
            do {
                try await saveOnDemand(manager, false)
            } catch {
                log.error("hopak on-demand not cleared: \(error.localizedDescription, privacy: .public)")
            }
            manager.connection.stopVPNTunnel()
        }
    }

    /// Reads the state from the manager without waiting for a notification: at load and after
    /// every save, so a repaired warning does not linger.
    func refreshStatus() {
        let old = status
        readConnection()
        isEnabled = manager?.isEnabled ?? false
        onDemandEnabled = manager?.isOnDemandEnabled ?? false
        providerMatches = manager.map { Self.providerID(of: $0) == Identifiers.tunnelBundleID } ?? true
        configurationName = manager?.localizedDescription
        statusMoved(from: old)
        // Opened or resumed with the tunnel already up: fill the Tunnel addresses card.
        if status == .connected && !reportIsCurrent { Task { await refreshReport() } }
    }

    // MARK: Reports

    /// Asks the running extension for its `TunnelReport`. Failures show inline (`reportError`), never as
    /// an alert; a report from an earlier connection stays, labelled stale. A report of another version is
    /// not read: its fields may mean something else.
    func refreshReport() async {
        refreshAppChecks()
        guard !isFetchingReport else { return }
        guard let manager, manager.connection.status == .connected else {
            reportError = nil
            return
        }
        isFetchingReport = true
        defer { isFetchingReport = false }
        let startedAt = connectedDate

        switch await send(.status, to: manager) {
        case .failed(let message):
            reportError = message
        case .data(nil):
            reportError = "The extension didn’t reply."
        case .data(let data?):
            switch Self.decodeReport(data) {
            case .failure(let problem):
                reportError = problem.message
            case .success(let decoded):
                report = ExtensionReport(report: decoded, receivedAt: .now, connectionStartedAt: startedAt)
                reportError = nil
                if decoded.engine?.handshakeAgeSeconds != nil { sessionSeenFor = startedAt }
            }
        }
    }

    /// The version first, so that a report of another version says so even when its fields would not decode.
    nonisolated static func decodeReport(_ data: Data) -> Result<TunnelReport, ReportProblem> {
        guard let probe = try? ReportVersion(decoding: data) else {
            return .failure(ReportProblem(message: "The extension’s reply couldn’t be read. Install the app and "
                + "its extension from the same build."))
        }
        guard probe.version == ExtensionProtocol.version else {
            return .failure(ReportProblem(message: "The extension sent report version \(probe.version), and this "
                + "app reads version \(ExtensionProtocol.version). Install the app and its extension from the same build."))
        }
        guard let report = try? TunnelReport(decoding: data) else {
            return .failure(ReportProblem(message: "The extension’s reply couldn’t be read."))
        }
        return .success(report)
    }

    func refreshAppChecks() {
        appGroupRead = GroupProbe.readPeerMarker()
    }

    // MARK: Errors

    /// Text for an alert or an inline error. NetworkExtension's own descriptions are mostly
    /// "The operation couldn’t be completed", so its codes get a sentence and a next step.
    nonisolated static func message(for error: Error) -> String {
        let ns = error as NSError
        guard ns.domain == NEVPNErrorDomain, let code = NEVPNError.Code(rawValue: ns.code) else {
            return error.localizedDescription
        }
        let text: String
        switch code {
        case .configurationInvalid, .configurationUnknown:
            text = "iOS reports a problem with the VPN configuration. Try reinstalling it on the Settings tab."
        case .configurationDisabled:
            text = "hopak isn’t the selected VPN. Select it in iOS Settings > VPN."
        case .connectionFailed:
            text = "The tunnel extension didn’t start. Diagnostics may show why."
        case .configurationStale:
            text = "The VPN configuration changed in iOS Settings. Try again."
        case .configurationReadWriteFailed:
            text = "iOS couldn’t save the VPN configuration."
        @unknown default:
            return error.localizedDescription
        }
        return "\(text) (error \(ns.code))"
    }

    // MARK: Private

    /// Only a `Sendable` value crosses out of the reply handler.
    private enum ProviderReply: Sendable {
        case data(Data?)
        case failed(String)
    }

    /// Nests: a restore inside an import keeps `isBusy` until the import ends.
    private func beginOperation() {
        operationDepth += 1
        isBusy = true
        generation += 1
    }

    private func endOperation() {
        operationDepth = max(0, operationDepth - 1)
        guard operationDepth == 0 else { return }
        isBusy = false
        if reloadPending {
            reloadPending = false
            Task { await load() }
        }
    }

    /// For work a status change sets off, which must not interleave with an operation the owner started:
    /// waits up to 15 s for that to end. False when it did not, or a removal is in flight.
    private func waitUntilIdle() async -> Bool {
        let deadline = ContinuousClock.now + .seconds(15)
        while isBusy && ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(100))
        }
        return !isBusy && !removing
    }

    /// Everything but `isOnDemandEnabled`, which only the toggle, an import and the off switch change, so
    /// that a repair or a reinstall keeps it. The server address is the endpoint's host, which iOS Settings
    /// shows; the profile's public part and the owner's endpoint ride in `providerConfiguration`.
    private func configure(_ m: NETunnelProviderManager, profile: SpokeProfile?, endpointOverride: String?) {
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Identifiers.tunnelBundleID
        proto.serverAddress = profile.map { Self.serverAddress(profile: $0, endpointOverride: endpointOverride) }
            ?? "hopak"
        if let profile, let data = try? JSONEncoder.profile.encode(profile) {
            var configuration: [String: Any] = [ExtensionProtocol.profileSummaryKey: data]
            if let endpointOverride {
                configuration[ExtensionProtocol.endpointOverrideKey] = endpointOverride
            }
            if let settingsData = try? JSONEncoder().encode(tunnelSettings) {
                configuration[ExtensionProtocol.tunnelSettingsKey] = settingsData
            }
            proto.providerConfiguration = configuration
        } else if let settingsData = try? JSONEncoder().encode(tunnelSettings) {
            proto.providerConfiguration = [ExtensionProtocol.tunnelSettingsKey: settingsData]
        }
        m.protocolConfiguration = proto
        m.localizedDescription = "hopak"
        m.isEnabled = true
        m.onDemandRules = [Self.onDemandRule()]
    }

    /// The host iOS Settings shows for the configuration: the owner's endpoint's, else the profile's.
    private static func serverAddress(profile: SpokeProfile, endpointOverride: String?) -> String {
        endpointOverride.flatMap(IPText.endpoint)?.host ?? profile.endpointHost
    }

    private func save(_ m: NETunnelProviderManager) async throws {
        configure(m, profile: profile, endpointOverride: endpointOverride)
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
    }

    private func saveOnDemand(_ m: NETunnelProviderManager, _ on: Bool) async throws {
        m.onDemandRules = [Self.onDemandRule()]
        m.isOnDemandEnabled = on
        do {
            try await m.saveToPreferences()
        } catch {
            m.isOnDemandEnabled = !on
            throw error
        }
        try await m.loadFromPreferences()
        onDemandEnabled = m.isOnDemandEnabled
    }

    /// Connect whenever any network is up.
    private static func onDemandRule() -> NEOnDemandRule {
        let rule = NEOnDemandRuleConnect()
        rule.interfaceTypeMatch = .any
        return rule
    }

    private static func savedProfile(of m: NETunnelProviderManager) -> SpokeProfile? {
        guard let proto = m.protocolConfiguration as? NETunnelProviderProtocol,
              let data = proto.providerConfiguration?[ExtensionProtocol.profileSummaryKey] as? Data else { return nil }
        return try? JSONDecoder.profile.decode(SpokeProfile.self, from: data)
    }

    /// The owner's endpoint saved with the configuration, when it is one the extension accepts.
    private static func savedOverride(of m: NETunnelProviderManager) -> String? {
        let configuration = (m.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        guard case .valid(let host, let port) = ExtensionProtocol.endpointOverride(in: configuration) else { return nil }
        return IPText.endpointText(host: host, port: port)
    }

    private static func savedTunnelSettings(of m: NETunnelProviderManager) -> TunnelProtocolSettings? {
        guard let proto = m.protocolConfiguration as? NETunnelProviderProtocol,
              let data = proto.providerConfiguration?[ExtensionProtocol.tunnelSettingsKey] as? Data else {
            return nil
        }
        return try? JSONDecoder().decode(TunnelProtocolSettings.self, from: data)
    }

    private static func loadDefaultsTunnelSettings() -> TunnelProtocolSettings {
        guard let data = UserDefaults.standard.data(forKey: defaultsTunnelSettingsKey),
              let decoded = try? JSONDecoder().decode(TunnelProtocolSettings.self, from: data) else {
            return .default
        }
        return decoded
    }

    private static func saveDefaultsTunnelSettings(_ settings: TunnelProtocolSettings) {
        if let data = try? JSONEncoder().encode(settings) {
            UserDefaults.standard.set(data, forKey: defaultsTunnelSettingsKey)
        }
    }

    /// Starts the tunnel, repairing a stale or disabled configuration once. `options` carries a new
    /// profile's text, or nothing for a start from the extension's Keychain.
    private func start(_ m: NETunnelProviderManager, options: [String: NSObject]?) async throws {
        do {
            try m.connection.startVPNTunnel(options: options)
        } catch let error as NEVPNError where error.code == .configurationStale {
            try await m.loadFromPreferences()
            try m.connection.startVPNTunnel(options: options)
        } catch let error as NEVPNError where error.code == .configurationDisabled {
            try await save(m)
            try m.connection.startVPNTunnel(options: options)
        }
    }

    /// Waits up to 10 s for a stop to finish; the extension's stop takes 2 s at most.
    private func waitUntilStopped(_ m: NETunnelProviderManager) async {
        let deadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < deadline {
            let status = m.connection.status
            if status == .disconnected || status == .invalid { return }
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    /// Sends one command; resumed once, by the reply, by the throw, or after 5 s without an answer.
    private func send(_ command: AppCommand, to m: NETunnelProviderManager) async -> ProviderReply {
        guard let session = m.connection as? NETunnelProviderSession else {
            return .failed("The tunnel has no session to ask.")
        }
        return await withCheckedContinuation { (continuation: CheckedContinuation<ProviderReply, Never>) in
            let once = ResumeOnce(continuation)
            do {
                // @Sendable: NetworkExtension calls this on its own queue, not the main actor.
                try session.sendProviderMessage(command.messageData) { @Sendable data in
                    once.resume(.data(data))
                }
            } catch {
                once.resume(.failed(error.localizedDescription))
                return
            }
            Task {
                try? await Task.sleep(for: .seconds(5))
                once.resume(.failed("The extension didn’t reply within 5 seconds."))
            }
        }
    }

    private func readConnection() {
        status = manager?.connection.status ?? .invalid
        connectedDate = manager?.connection.connectedDate
    }

    private func registerObservers() {
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.statusChanged() }
        })
        // The configuration was removed or deselected in iOS Settings, or our own save landed.
        // `load()` waits for an operation in flight, so the manager is never swapped mid-operation.
        observers.append(center.addObserver(forName: .NEVPNConfigurationChange, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                Task { await self.load() }
            }
        })
    }

    private func statusChanged() {
        let old = status
        readConnection()
        isEnabled = manager?.isEnabled ?? false
        statusMoved(from: old)
    }

    /// One place for what a status change means, whether a notification or `refreshStatus()`
    /// noticed it: the toggle request, the bounce, the report fetch, the announcement and the
    /// stop reason or failure alert.
    private func statusMoved(from old: NEVPNStatus) {
        if let requested = requestedOn, status.isOn == requested { requestedOn = nil }
        guard status != old else { return }
        // A removal starts and stops the extension itself (the forget option); nothing to report.
        guard !removing else {
            attempt = .none
            return
        }
        // `.invalid` to `.disconnected` is the configuration being selected again, not a stop.
        let wasLive = [NEVPNStatus.connecting, .connected, .reasserting, .disconnecting].contains(old)

        switch status {
        case .connecting:
            // Nobody in the app asked: on demand, iOS Settings or Control Center started it.
            if attempt == .none && !stopRequested { attempt = .systemStarting }
        case .connected:
            let userStarted = attempt == .starting
            attempt = .up
            lastStopReason = nil
            if let pending = pendingImport {
                pendingImport = nil
                if pending.restoreOnDemand { Task { await restoreOnDemand() } }
            }
            if reconnectRestoresOnDemand {
                reconnectRestoresOnDemand = false
                Task { await restoreOnDemand() }
            }
            Task { await refreshReport() }
            if userStarted {
                userConnectCount += 1
                AccessibilityNotification.Announcement("Connected").post()
            }
        case .disconnected:
            guard wasLive else { break }
            requestedOn = nil
            let reconnectOnDemand = reconnectRestoresOnDemand
            reconnectRestoresOnDemand = false
            let pending = pendingImport
            pendingImport = nil
            let failedAttempt = stopRequested ? Attempt.none : attempt
            let announce = stopRequested || attempt != .none
            attempt = .none
            stopRequested = false
            if announce { AccessibilityNotification.Announcement("Disconnected").post() }
            if failedAttempt != .none, let connection = manager?.connection {
                Task {
                    await reportDisconnect(of: connection, during: failedAttempt, pending: pending,
                                           reconnectOnDemand: reconnectOnDemand)
                }
            }
        case .invalid:
            // Another VPN took over or the configuration went away: nothing is in flight now.
            if wasLive { requestedOn = nil }
            attempt = .none
            stopRequested = false
            reconnectRestoresOnDemand = false
        default:
            break
        }
    }

    /// Why a start failed (an alert: the user asked for it), or a start iOS began failed or a running tunnel
    /// stopped (the hero's subtitle: the user did not ask), when iOS knows. The extension's own errors come
    /// through unchanged, with a ready sentence, and are kept as `lastFailure`.
    ///
    /// After an import, the new summary stays only when the failure came after the extension stored the new
    /// profile (`TunnelFailure.afterStore`); otherwise the previous one goes back. Without an import, an
    /// extension that has no profile for this configuration clears the saved summary, so the Status tab
    /// offers the import; a stored profile it rejects on an on-demand start turns on-demand off.
    ///
    /// `reconnectOnDemand`: the start was a reconnect that turned on-demand off for its stop; on-demand comes
    /// back unless the failure is one no retry can fix.
    private func reportDisconnect(of connection: NEVPNConnection, during phase: Attempt, pending: PendingImport?,
                                  reconnectOnDemand: Bool = false) async {
        let failure = await Self.lastDisconnectError(of: connection)
        if let failure {
            lastFailure = failure.note(userStarted: phase == .starting, duringStart: phase != .up)
            switch phase {
            case .starting:
                alert = AppAlert(title: "Couldn’t start the tunnel", message: failure.message)
            case .systemStarting:
                if status == .disconnected { lastStopReason = "Couldn’t connect: \(failure.message)" }
            case .up:
                if status == .disconnected { lastStopReason = "Stopped: \(failure.message)" }
            case .none:
                break
            }
        }
        if reconnectOnDemand, failure?.tunnelFailure != .noProfile, failure?.tunnelFailure != .invalidProfile {
            await restoreOnDemand()
        }
        if let pending {
            let stored = failure?.tunnelFailure.map(TunnelFailure.afterStore.contains) ?? false
            if !stored {
                await restoreProfile(pending.previous, override: pending.previousOverride,
                                     onDemand: pending.restoreOnDemand)
            } else if pending.restoreOnDemand {
                await restoreOnDemand()
            }
            return
        }
        switch failure?.tunnelFailure {
        case .noProfile?:
            await dropSavedProfile(profile)
        case .invalidProfile? where phase == .systemStarting:
            if onDemandEnabled, status == .disconnected {
                lastStopReason = "Couldn’t connect: \(failure?.message ?? "") Connect on demand is now off."
            }
            await disarmOnDemand()
        default:
            break
        }
    }

    /// The fetched disconnect error of `connection`, if any.
    private static func lastDisconnectError(of connection: NEVPNConnection) async -> DisconnectError? {
        await withCheckedContinuation { (continuation: CheckedContinuation<DisconnectError?, Never>) in
            connection.fetchLastDisconnectError { @Sendable error in
                continuation.resume(returning: error.map(DisconnectError.init))
            }
        }
    }

    /// Turns on-demand back on once an imported profile is in use, unless the owner is busy with something
    /// else or turned it off since.
    private func restoreOnDemand() async {
        guard await waitUntilIdle(), manager != nil else { return }
        await setOnDemand(true, announce: false)
    }

    /// Turns on-demand off after a failure no retry can fix, so iOS stops starting the extension in a loop.
    private func disarmOnDemand() async {
        guard await waitUntilIdle(), let manager, manager.isOnDemandEnabled else { return }
        beginOperation()
        defer { endOperation() }
        do {
            try await saveOnDemand(manager, false)
        } catch {
            log.error("hopak on-demand not turned off: \(error.localizedDescription, privacy: .public)")
        }
        refreshStatus()
    }

    /// The extension has no profile for this configuration: forgets the saved summary (and on-demand), so
    /// the Status tab offers Add profile instead of a switch that cannot work. Only while the summary is
    /// still `failed`, the one the failure was about (an import meanwhile replaces it); whatever the status,
    /// since an on-demand retry may already be connecting.
    private func dropSavedProfile(_ failed: SpokeProfile?) async {
        guard await waitUntilIdle(), let manager, let current = profile, current == failed else { return }
        beginOperation()
        defer { endOperation() }
        profile = nil
        endpointOverride = nil
        manager.isOnDemandEnabled = false
        do {
            try await save(manager)
        } catch {
            log.error("hopak profile summary not cleared: \(error.localizedDescription, privacy: .public)")
        }
        refreshStatus()
    }

    /// Puts the previous profile summary, and on-demand as it was, back after an import that did not reach
    /// the extension or that the extension rejected.
    private func restoreProfile(_ previous: SpokeProfile?, override: String?, onDemand: Bool) async {
        // A removal in flight wins: saving now would bring the configuration back.
        guard let manager, !removing else { return }
        beginOperation()
        defer { endOperation() }
        profile = previous
        endpointOverride = previous == nil ? nil : override
        manager.isOnDemandEnabled = onDemand && previous != nil
        do {
            try await save(manager)
        } catch {
            log.error("hopak profile not restored: \(error.localizedDescription, privacy: .public)")
        }
        refreshStatus()
    }

    private static func providerID(of m: NETunnelProviderManager) -> String? {
        (m.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
    }

    /// Tapping "Don't Allow" makes the first save fail with NEVPNError code 5
    /// (`configurationReadWriteFailed`, "permission denied"). Widely reported; not yet seen here.
    /// A missing entitlement gives the same code, so `importProfile(_:)` checks the profile too.
    private static func isDeclined(_ error: Error) -> Bool {
        let ns = error as NSError
        return ns.domain == NEVPNErrorDomain && ns.code == NEVPNError.Code.configurationReadWriteFailed.rawValue
    }
}

/// The parts of a disconnect error that cross from NetworkExtension's queue.
private struct DisconnectError: Sendable {
    let domain: String
    let code: Int
    let message: String

    init(_ error: Error) {
        let ns = error as NSError
        domain = ns.domain
        code = ns.code
        message = ns.domain == ExtensionProtocol.errorDomain ? ns.localizedDescription : TunnelModel.message(for: error)
    }

    /// The extension's own reason; nil for an error from iOS.
    var tunnelFailure: TunnelFailure? {
        domain == ExtensionProtocol.errorDomain ? TunnelFailure(rawValue: code) : nil
    }

    func note(userStarted: Bool, duringStart: Bool) -> FailureNote {
        FailureNote(message: message, domain: domain, code: code, date: .now, userStarted: userStarted,
                    duringStart: duringStart)
    }
}

private extension JSONEncoder {
    static var profile: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }
}

private extension JSONDecoder {
    static var profile: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

/// Resumes a continuation exactly once, whichever of several callers gets there first.
private final class ResumeOnce<T: Sendable>: Sendable {
    private let slot: OSAllocatedUnfairLock<CheckedContinuation<T, Never>?>

    init(_ continuation: CheckedContinuation<T, Never>) {
        slot = OSAllocatedUnfairLock(initialState: continuation)
    }

    func resume(_ value: T) {
        let continuation = slot.withLock { slot -> CheckedContinuation<T, Never>? in
            let taken = slot
            slot = nil
            return taken
        }
        continuation?.resume(returning: value)
    }
}
