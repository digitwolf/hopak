import Foundation
import NetworkExtension
import os
import SwiftUI
import WGMeshShared

/// An alert for an action the user started that failed. Everything else shows inline.
struct AppAlert: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}

/// Owns the app's one `NETunnelProviderManager` (DESIGN.md section 11.2): saves the configuration,
/// starts and stops the tunnel, and asks the extension for its results with `sendProviderMessage`.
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
    @Published private(set) var installDeclined = false
    /// iOS's own text for a refusal, shown small under the declined note so the cause stays visible.
    @Published private(set) var installDeclineDetail: String?
    @Published private(set) var installError: String?
    @Published var alert: AppAlert?

    let launch: LaunchFacts

    /// Tells a start that failed (`starting`) from a tunnel that dropped after coming up (`up`).
    private enum Attempt { case none, starting, up }

    private var manager: NETunnelProviderManager?
    /// Registered once and never removed: the model lives as long as the app.
    private var observers: [NSObjectProtocol] = []
    private var stopRequested = false
    private var attempt: Attempt = .none
    /// Bumped when a save, removal or start begins; a `load()` that started before runs again.
    private var generation = 0
    /// A `load()` was asked for while busy; it runs when the operation ends.
    private var reloadPending = false
    /// Identifies the latest toggle request, so its safety timeout clears only that request.
    private var requestToken = 0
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
            if !isEnabled || status == .invalid { return .notSelected }
            return .vpn(status)
        }
    }

    /// The report belongs to the connection that is up now.
    var reportIsCurrent: Bool {
        guard let report, status == .connected else { return false }
        return report.connectionStartedAt == connectedDate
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
        case .failure(let error):
            setup = .failed(error.localizedDescription)
        }
        refreshStatus()
    }

    /// The first save, used only by Onboarding after it has explained the prompt. iOS asks the
    /// owner to allow the configuration; a refusal is reported inline, not as an alert.
    func install() async -> Bool {
        beginOperation()
        defer { endOperation() }
        installDeclined = false
        installDeclineDetail = nil
        installError = nil
        let new = NETunnelProviderManager()
        configure(new)
        do {
            try await new.saveToPreferences()
            // A saved manager must be loaded again before its connection can start.
            try await new.loadFromPreferences()
            manager = new
            setup = .installed
            refreshStatus()
            return true
        } catch {
            if Self.isDeclined(error) {
                // Code 5 is also what a missing Network Extension entitlement looks like.
                if launch.profile?.networkExtension.contains("packet-tunnel-provider") == true {
                    log.notice("wgmesh install declined: \(error.localizedDescription, privacy: .public)")
                    installDeclineDetail = error.localizedDescription
                    installDeclined = true
                } else {
                    installError = "this build’s signing profile lacks the packet-tunnel entitlement "
                        + "(\(error.localizedDescription))."
                }
            } else {
                installError = Self.message(for: error)
            }
            return false
        }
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

    /// Removes the configuration from iOS Settings. The last report stays, labelled stale.
    func remove() async {
        guard let manager else { return }
        beginOperation()
        defer { endOperation() }
        // Removing stops a running tunnel; the user asked for that.
        stopRequested = true
        attempt = .none
        do {
            try await manager.removeFromPreferences()
            self.manager = nil
            setup = .missing
            status = .invalid
            connectedDate = nil
            isEnabled = false
            attempt = .none
            stopRequested = false
            requestedOn = nil
            lastStopReason = nil
        } catch {
            alert = AppAlert(title: "Couldn’t remove the VPN configuration", message: Self.message(for: error))
        }
        refreshStatus()
        if setup == .installed && status == .connected {
            // The removal failed and the tunnel stayed up.
            stopRequested = false
            attempt = .up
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
        // Without a configuration the views offer Onboarding instead.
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
            do {
                try manager.connection.startVPNTunnel()
            } catch let error as NEVPNError where error.code == .configurationStale {
                try await manager.loadFromPreferences()
                try manager.connection.startVPNTunnel()
            } catch let error as NEVPNError where error.code == .configurationDisabled {
                try await save(manager)
                try manager.connection.startVPNTunnel()
            }
        } catch {
            alert = AppAlert(title: "Couldn’t connect", message: Self.message(for: error))
            attempt = .none
            requestedOn = nil
        }
    }

    func disconnect() {
        stopRequested = true
        attempt = .none
        guard let manager else {
            requestedOn = nil
            return
        }
        manager.connection.stopVPNTunnel()
    }

    /// Reads the state from the manager without waiting for a notification: at load and after
    /// every save, so a repaired warning does not linger.
    func refreshStatus() {
        let old = status
        readConnection()
        isEnabled = manager?.isEnabled ?? false
        providerMatches = manager.map { Self.providerID(of: $0) == Identifiers.tunnelBundleID } ?? true
        configurationName = manager?.localizedDescription
        statusMoved(from: old)
        // Opened or resumed with the tunnel already up: fill the Tunnel addresses card.
        if status == .connected && !reportIsCurrent { Task { await refreshReport() } }
    }

    // MARK: Reports

    /// Asks the running extension for its results. Failures show inline (`reportError`), never
    /// as an alert; a report from an earlier connection stays, labelled stale.
    func refreshReport() async {
        refreshAppChecks()
        guard !isFetchingReport else { return }
        guard let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else {
            reportError = nil
            return
        }
        isFetchingReport = true
        defer { isFetchingReport = false }
        let startedAt = connectedDate

        // Resumed once: by the reply, by the throw, or after 5 s if the extension never answers.
        let reply = await withCheckedContinuation { (continuation: CheckedContinuation<ProviderReply, Never>) in
            let once = ResumeOnce(continuation)
            do {
                // @Sendable: NetworkExtension calls this on its own queue, not the main actor.
                try session.sendProviderMessage(Data("status".utf8)) { @Sendable data in
                    once.resume(.data(data))
                }
            } catch {
                once.resume(.failed(error.localizedDescription))
                return
            }
            Task {
                try? await Task.sleep(for: .seconds(5))
                once.resume(.failed("no reply within 5 seconds"))
            }
        }

        switch reply {
        case .failed(let message):
            reportError = message
        case .data(nil):
            reportError = "no reply"
        case .data(let data?):
            guard let values = try? JSONDecoder().decode([String: String].self, from: data) else {
                reportError = "unreadable reply"
                return
            }
            report = ExtensionReport(values: values, receivedAt: .now, connectionStartedAt: startedAt)
            reportError = nil
        }
    }

    func refreshAppChecks() {
        appGroupRead = GroupProbe.readPeerMarker()
    }

    // MARK: Errors

    /// Text for an alert or an inline error. NetworkExtension's own descriptions are mostly
    /// "The operation couldn’t be completed", so its codes get a sentence and a next step.
    static func message(for error: Error) -> String {
        let ns = error as NSError
        guard ns.domain == NEVPNErrorDomain, let code = NEVPNError.Code(rawValue: ns.code) else {
            return error.localizedDescription
        }
        let text: String
        switch code {
        case .configurationInvalid, .configurationUnknown:
            text = "iOS reports a problem with the VPN configuration. Try reinstalling it on the Settings tab."
        case .configurationDisabled:
            text = "wgmesh isn’t the selected VPN. Select it in iOS Settings > VPN."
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

    private func beginOperation() {
        isBusy = true
        generation += 1
    }

    private func endOperation() {
        isBusy = false
        if reloadPending {
            reloadPending = false
            Task { await load() }
        }
    }

    private func configure(_ m: NETunnelProviderManager) {
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Identifiers.tunnelBundleID
        proto.serverAddress = "wgmesh"
        m.protocolConfiguration = proto
        m.localizedDescription = "wgmesh (test build)"
        m.isEnabled = true
        // On-demand comes after enrolment (DESIGN.md section 11.2, milestone M4).
        m.isOnDemandEnabled = false
    }

    private func save(_ m: NETunnelProviderManager) async throws {
        configure(m)
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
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
        // `.invalid` to `.disconnected` is the configuration being selected again, not a stop.
        let wasLive = [NEVPNStatus.connecting, .connected, .reasserting, .disconnecting].contains(old)

        switch status {
        case .connected:
            let userStarted = attempt == .starting
            attempt = .up
            lastStopReason = nil
            Task { await refreshReport() }
            if userStarted {
                userConnectCount += 1
                AccessibilityNotification.Announcement("Connected").post()
            }
        case .disconnected:
            guard wasLive else { break }
            requestedOn = nil
            let failedAttempt = stopRequested ? Attempt.none : attempt
            let announce = stopRequested || attempt != .none
            attempt = .none
            stopRequested = false
            if announce { AccessibilityNotification.Announcement("Disconnected").post() }
            if failedAttempt != .none, let connection = manager?.connection {
                Task { await reportDisconnect(of: connection, during: failedAttempt) }
            }
        case .invalid:
            // Another VPN took over or the configuration went away: nothing is in flight now.
            if wasLive { requestedOn = nil }
            attempt = .none
            stopRequested = false
        default:
            break
        }
    }

    /// Why a start failed (an alert: the user asked for it) or a running tunnel stopped (the
    /// hero's subtitle: the user did not), when iOS knows.
    private func reportDisconnect(of connection: NEVPNConnection, during phase: Attempt) async {
        let message = await withCheckedContinuation { (continuation: CheckedContinuation<String?, Never>) in
            connection.fetchLastDisconnectError { @Sendable error in
                continuation.resume(returning: error?.localizedDescription)
            }
        }
        guard let message else { return }
        if phase == .starting {
            alert = AppAlert(title: "Couldn’t start the tunnel", message: message)
        } else if status == .disconnected {
            lastStopReason = message
        }
    }

    private static func providerID(of m: NETunnelProviderManager) -> String? {
        (m.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
    }

    /// Tapping "Don't Allow" makes the first save fail with NEVPNError code 5
    /// (`configurationReadWriteFailed`, "permission denied"). Widely reported; not yet seen here.
    /// A missing entitlement gives the same code, so `install()` checks the profile too.
    private static func isDeclined(_ error: Error) -> Bool {
        let ns = error as NSError
        return ns.domain == NEVPNErrorDomain && ns.code == NEVPNError.Code.configurationReadWriteFailed.rawValue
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
