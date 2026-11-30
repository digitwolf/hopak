import CWgmeshSpoke
import Foundation
import Network
import NetworkExtension
import os
import WGMeshShared

/// Spoke mode (DESIGN.md sections 9.1 and 11.2): the extension runs WireGuard itself with the spoke engine,
/// from the wg-quick text that `wgmesh admin spoke add` prints on the hub, so the app replaces the stock
/// WireGuard app.
///
/// `startTunnel` follows the order of wgm_spoke.h: the profile (from the start options, validated and stored
/// in this extension's Keychain, or else from that Keychain), its summary, the endpoint (the one the owner
/// set in the app, from the configuration's `providerConfiguration`, else the profile's) resolved with
/// `getaddrinfo`, `setTunnelNetworkSettings`, the utun descriptor, `wgm_spoke_start`. Once the engine runs,
/// an `NWPathMonitor` tells the engine at once when the network changes and has the endpoint resolved
/// again, and a timer logs the memory every 10 s and re-resolves the endpoint now and then (`Lookups`).
///
/// Threads: the start, path changes, the fatal event and the stop run on `queue`, one at a time, so a stop
/// can never overtake a start that is waiting for its settings. Lookups while running wait on
/// `resolverQueue`, never on `queue`, so neither a roam nor a stop waits for DNS. `snapshot` is what
/// `handleAppMessage` reads from NetworkExtension's thread, under `lock`. `@unchecked Sendable` for these
/// rules.
///
/// Info.plist names this class as `WGMeshTunnel.PacketTunnelProvider`.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let log = Logger(subsystem: Identifiers.logSubsystem, category: "tunnel")
    private static let memoryInterval: DispatchTimeInterval = .seconds(10)

    private let queue = DispatchQueue(label: "org.wgmesh.tunnel")
    /// Where a running tunnel's lookups wait for `getaddrinfo`, one at a time.
    private let resolverQueue = DispatchQueue(label: "org.wgmesh.tunnel.resolve")

    private enum Phase {
        case idle, starting, running, stopping
    }

    /// What the report shows; under `lock`.
    private struct Snapshot {
        var phase = Phase.idle
        /// Counts starts, so that a settings completion from an earlier start cannot resume a later one.
        var generation = 0
        var startedAt: Date?
        var summary: SpokeSummary?
        /// The endpoint this start resolves and re-resolves: the owner's override from the configuration,
        /// or the profile's own (`endpointOverridden` false).
        var endpoint: SpokeSummary.Endpoint?
        var endpointOverridden = false
        var resolved: ResolvedEndpoint?
        var importedAt: Date?
        var keychain: ExtensionCheck?
        var groupWrite: String?
        var settings: ExtensionCheck?
    }

    private let lock = NSLock()
    private var snapshot = Snapshot()

    // Only on `queue`.
    private var monitor: NWPathMonitor?
    private var lastPath: NWPath?
    private var tickTimer: DispatchSourceTimer?
    private var lookups = Lookups()

    private func update(_ change: (inout Snapshot) -> Void) {
        lock.withLock { change(&snapshot) }
    }

    private func read() -> Snapshot {
        lock.withLock { snapshot }
    }

    // MARK: Start

    // The completion-handler forms: Swift 6 rejects the async overrides, whose `options` is not Sendable.
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let done = StartCompletion(handler: completionHandler)
        if (options?[ExtensionProtocol.forgetOptionKey] as? NSNumber)?.boolValue == true {
            queue.async { self.forget(done) }
            return
        }
        // Copied into a buffer of our own at once; the options dictionary belongs to the system.
        let offered: OfferedProfile
        switch options?[ExtensionProtocol.profileOptionKey] {
        case nil: offered = .none
        case let text as NSString: offered = ProfileText(text).map(OfferedProfile.text) ?? .unusable
        default: offered = .unusable
        }
        queue.async { self.start(offered, done) }
    }

    private func start(_ offered: OfferedProfile, _ done: StartCompletion) {
        let generation = lock.withLock {
            snapshot = Snapshot(phase: .starting, generation: snapshot.generation + 1, startedAt: Date())
            return snapshot.generation
        }
        Self.log.notice("startTunnel: \(offered.source, privacy: .public)")

        // 1. The profile and its summary.
        let accepted: AcceptedProfile
        switch accept(offered) {
        case .success(let profile): accepted = profile
        case .failure(let error): return fail(done, error)
        }
        // Only for a start that can run: a start that fails without a profile (on-demand may repeat it)
        // touches nothing.
        ProfileStore.removeSpikeProbeItem()
        let groupWrite = GroupProbe.writeOwnMarker()
        update { $0.groupWrite = groupWrite }
        let summary = accepted.summary
        update {
            $0.summary = summary
            $0.importedAt = accepted.importedAt
        }
        guard let profileEndpoint = summary.endpoint else {
            accepted.text.wipe()
            return fail(done, TunnelFailure.invalidProfile.error(Self.noEndpoint))
        }
        // Read at every start, so a change saved in the app applies from the next connection on.
        let (endpoint, overridden) = effectiveEndpoint(profile: profileEndpoint)
        update {
            $0.endpoint = endpoint
            $0.endpointOverridden = overridden
        }

        // 2. The endpoint's address. No path is known yet; AI_ADDRCONFIG still filters, since no utun holds
        // an address before the settings below.
        let resolved: ResolvedEndpoint
        switch EndpointResolver.resolve(host: endpoint.host, port: endpoint.port, prefer: nil) {
        case .success(let address): resolved = address
        case .failure(let error):
            accepted.text.wipe()
            Self.log.error("\(error.logLine, privacy: .public)")
            let note = overridden ? " This is the endpoint set in wgmesh, not the profile’s." : ""
            return fail(done, TunnelFailure.resolution.error(error.message + note))
        }
        Self.log.notice("endpoint \(endpoint.text, privacy: .public) resolved to \(resolved.engineText, privacy: .public)")
        update { $0.resolved = resolved }

        // 3. The network settings; the rest continues on `queue` once iOS has applied them.
        let text = accepted.text
        setTunnelNetworkSettings(summary.networkSettings(remote: resolved)) { error in
            self.queue.async {
                self.settingsApplied(error, text, summary, resolved, generation, done)
            }
        }
    }

    private func settingsApplied(_ error: Error?, _ text: ProfileText, _ summary: SpokeSummary,
                                 _ resolved: ResolvedEndpoint, _ generation: Int, _ done: StartCompletion) {
        defer { text.wipe() }
        let current = read()
        guard current.generation == generation, current.phase == .starting else {
            Self.log.notice("start abandoned: the tunnel was stopped while its settings were applied")
            return done(TunnelFailure.engineStart.error("The tunnel was stopped while it was starting."))
        }
        if let error {
            let message = "iOS refused the tunnel’s network settings: \(error.localizedDescription)"
            update { $0.settings = ExtensionCheck(id: ExtensionCheck.settings, outcome: .failed, detail: message) }
            return fail(done, TunnelFailure.networkSettings.error(message))
        }
        Self.log.notice("settings applied: \(summary.settingsDescription, privacy: .public)")
        update {
            $0.settings = ExtensionCheck(id: ExtensionCheck.settings, outcome: .passed,
                                         detail: "Applied \(summary.settingsDescription).")
        }

        // 4. The utun descriptor, which exists only once the settings are applied.
        let fd = wgm_spoke_utun_fd()
        guard fd >= 0 else {
            return fail(done, TunnelFailure.engineStart.error("Couldn’t find the tunnel’s network interface."))
        }

        // 5. The engine. The profile text is wiped as soon as it returns (the `defer` above).
        let sink = EngineLogSink { [weak self] line in self?.engineFailed(line) }
        let rc = text.withCString { config in
            resolved.engineText.withCString { endpoint in
                wgm_spoke_start(config, endpoint, fd, engineLogCallback, sink.retainedContext())
            }
        }
        guard rc == WGM_OK else {
            let message = "The WireGuard engine couldn’t start: \(SpokeEngine.describe(rc))."
            return fail(done, TunnelFailure.engineStart.error(message))
        }
        update { $0.phase = .running }
        Self.log.notice("engine started, utun fd \(fd), endpoint \(resolved.engineText, privacy: .public)")
        startMonitoring()
        done(nil)
    }

    private func fail(_ done: StartCompletion, _ error: NSError) {
        Self.log.error("start failed: \(error.localizedDescription, privacy: .public)")
        update { $0.phase = .idle }
        done(error)
    }

    /// The app removes the profile while no tunnel runs: delete the stored copy and end this start with
    /// `TunnelFailure.forgotten`, which tells the app it is gone.
    private func forget(_ done: StartCompletion) {
        let status = ProfileStore.delete()
        guard status == errSecSuccess else {
            let reason = ProfileStore.describe(status)
            Self.log.error("forget at start: \(reason, privacy: .public)")
            return done(TunnelFailure.keychainRead.error("Couldn’t delete the stored profile (\(reason))."))
        }
        Self.log.notice("forget at start: profile deleted")
        done(TunnelFailure.forgotten.error("The stored profile was deleted."))
    }

    // MARK: The profile

    private static let noEndpoint = "The profile has no endpoint, so the tunnel can’t reach the hub."

    /// A new profile from the start options replaces the stored one only once the engine accepts it; without
    /// one, the stored profile is used.
    private func accept(_ offered: OfferedProfile) -> Result<AcceptedProfile, NSError> {
        switch offered {
        case .unusable:
            return .failure(TunnelFailure.invalidProfile.error(
                "The profile is empty or longer than \(ProfileText.maxLength) bytes."))

        case .text(let text):
            let summary: SpokeSummary
            switch validate(text, prefix: "The profile was rejected") {
            case .success(let valid): summary = valid
            case .failure(let error):
                text.wipe()
                return .failure(error)
            }
            switch ProfileStore.save(text) {
            case .stored(let at, let accessGroup):
                Self.log.notice("profile stored in the Keychain, access group \(accessGroup, privacy: .public)")
                setKeychainCheck(.passed, "Stored the new profile in the extension’s Keychain.")
                return .success(AcceptedProfile(text: text, summary: summary, importedAt: at))
            case .failed(let status, let previousKept):
                // The tunnel can still run on the text it was given; only later starts need the Keychain.
                // A start without options then finds the previous profile, which no longer matches the
                // configuration's summary, and refuses it.
                let reason = ProfileStore.describe(status)
                Self.log.error("storing the profile failed: \(reason, privacy: .public)")
                let after = previousKept
                    ? "The Keychain still holds the previous profile, which wgmesh won’t use"
                    : "The Keychain holds no profile"
                setKeychainCheck(.failed, "Couldn’t store the profile (\(reason)). The tunnel runs, but "
                    + "it can’t start again without a new import. \(after).")
                return .success(AcceptedProfile(text: text, summary: summary, importedAt: nil))
            }

        case .none:
            switch ProfileStore.load() {
            case .found(let text, let importedAt):
                switch validate(text, prefix: "The stored profile was rejected") {
                case .success(let summary):
                    // Keychain items can outlive the app and its configuration: use the stored profile
                    // only for the configuration that names it.
                    guard belongsToConfiguration(summary) else {
                        text.wipe()
                        ProfileStore.delete()
                        Self.log.notice("stored profile deleted: it doesn’t match the configuration")
                        setKeychainCheck(.warning, "The stored profile didn’t match this VPN configuration, "
                            + "so it was deleted.")
                        return .failure(TunnelFailure.noProfile.error("The stored profile doesn’t match this "
                            + "VPN configuration. Import the profile from your hub in wgmesh again."))
                    }
                    setKeychainCheck(.passed, "Read the stored profile from the extension’s Keychain.")
                    return .success(AcceptedProfile(text: text, summary: summary, importedAt: importedAt))
                case .failure(let error):
                    text.wipe()
                    return .failure(error)
                }
            case .notFound:
                setKeychainCheck(.warning, "No profile is stored.")
                return .failure(TunnelFailure.noProfile.error(
                    "No profile is stored. Import the profile from your hub in wgmesh, then connect."))
            case .locked:
                setKeychainCheck(.warning, "The stored profile can’t be read until the first unlock.")
                return .failure(TunnelFailure.profileLocked.error(
                    "The profile can’t be read until this iPhone has been unlocked once since it restarted."))
            case .failed(let status):
                let reason = ProfileStore.describe(status)
                setKeychainCheck(.failed, "Couldn’t read the stored profile (\(reason)).")
                return .failure(TunnelFailure.keychainRead.error("Couldn’t read the stored profile (\(reason))."))
            }
        }
    }

    /// The owner's endpoint from the configuration's `providerConfiguration`, else the profile's. A stored
    /// value that is not "host:port" (the app never saves one) is logged and ignored.
    private func effectiveEndpoint(profile: SpokeSummary.Endpoint) -> (SpokeSummary.Endpoint, overridden: Bool) {
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        switch ExtensionProtocol.endpointOverride(in: configuration) {
        case .none:
            return (profile, false)
        case .valid(let host, let port):
            let chosen = SpokeSummary.Endpoint(host: host, port: port, isIP: IPText.isIP(host))
            Self.log.notice("endpoint \(chosen.text, privacy: .public) set in the app, in place of the profile’s \(profile.text, privacy: .public)")
            return (chosen, true)
        case .invalid(let stored):
            Self.log.error("endpoint override ignored, not host:port: \(stored, privacy: .public)")
            return (profile, false)
        }
    }

    /// Whether the configuration that started this tunnel was saved with `summary`'s profile: the same hub
    /// key and the same addresses. Without a saved summary, nothing belongs to it.
    private func belongsToConfiguration(_ summary: SpokeSummary) -> Bool {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let data = proto.providerConfiguration?[ExtensionProtocol.profileSummaryKey] as? Data,
              let saved = try? JSONDecoder().decode(SavedProfileIdentity.self, from: data) else { return false }
        return saved.matches(peerPublicKey: summary.peerPublicKey,
                             addresses: summary.addresses.map { ($0.address, $0.prefix) })
    }

    /// The engine's parser decides; a profile also needs its private key and an endpoint here.
    private func validate(_ text: ProfileText, prefix: String) -> Result<SpokeSummary, NSError> {
        switch SpokeEngine.summary(of: text) {
        case .failure(let rejection):
            return .failure(TunnelFailure.invalidProfile.error("\(prefix): \(rejection.reason)."))
        case .success(let summary):
            guard summary.hasPrivateKey else {
                return .failure(TunnelFailure.invalidProfile.error(
                    "The profile has no private key. Import the text the hub printed for this device."))
            }
            guard summary.endpoint != nil else {
                return .failure(TunnelFailure.invalidProfile.error(Self.noEndpoint))
            }
            return .success(summary)
        }
    }

    private func setKeychainCheck(_ outcome: ExtensionCheck.Outcome, _ detail: String) {
        update { $0.keychain = ExtensionCheck(id: ExtensionCheck.keychain, outcome: outcome, detail: detail) }
    }

    // MARK: Running

    /// How often a name endpoint is resolved again while the path stays the same (the hub's dynamic-DNS
    /// address may change), and how soon a lookup that failed is retried.
    private static let refreshInterval: TimeInterval = 300
    private static let retryInterval: TimeInterval = 30

    /// The running tunnel's lookups; only on `queue`. One waits on `resolverQueue` at a time; a request
    /// while it waits runs once more afterwards, and the older answer is dropped.
    private struct Lookups {
        var inFlight = false
        var pending = false
        var lastAt: Date?
        var lastFailed = false
    }

    private func startMonitoring() {
        // A lookup of an earlier start may still wait; it is dropped when it ends.
        lookups.pending = false
        lookups.lastAt = Date()
        lookups.lastFailed = false
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in self?.pathChanged(path) }
        monitor.start(queue: queue)
        self.monitor = monitor
        startTicking()
        Self.logMemory()
    }

    /// Every 10 s, with leeway so iOS can batch the wakeup: the memory, and a lookup when one is due.
    /// Stopped while the device sleeps.
    private func startTicking() {
        tickTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + Self.memoryInterval, repeating: Self.memoryInterval, leeway: .seconds(2))
        timer.setEventHandler { [weak self] in self?.tick() }
        timer.resume()
        tickTimer = timer
    }

    private func stopTicking() {
        tickTimer?.cancel()
        tickTimer = nil
    }

    private func tick() {
        Self.logMemory()
        guard read().phase == .running, let endpoint = read().endpoint,
              lastPath?.status == .satisfied, let lastAt = lookups.lastAt else { return }
        let age = Date().timeIntervalSince(lastAt)
        if lookups.lastFailed ? age >= Self.retryInterval : (!endpoint.isIP && age >= Self.refreshInterval) {
            resolveEndpoint()
        }
    }

    /// DESIGN.md section 11.2: `phys_footprint` and the headroom every 10 s. Below 8 MiB the design calls a
    /// shed hook; a spoke has nothing to shed, so it only says so louder.
    private static func logMemory() {
        let reading = MemoryReading.current()
        if reading.available < MemoryReading.lowHeadroom {
            log.error("memory: \(Memory.summary(), privacy: .public), low headroom")
        } else {
            log.notice("memory: \(Memory.summary(), privacy: .public)")
        }
    }

    /// On `queue`. The first update is the baseline: the engine's socket is fresh, so it is not swapped, but
    /// the endpoint is resolved again now that the path's families are known. A later update tells the
    /// engine first, which swaps its socket and roams at once (S5: net-changed, then the endpoint), and then
    /// has the host resolved again.
    private func pathChanged(_ path: NWPath) {
        let state = read()
        guard state.phase == .running, state.endpoint != nil else { return }
        let baseline = lastPath == nil
        guard baseline || path != lastPath else { return }
        lastPath = path
        let interfaces = path.availableInterfaces.map(\.name).joined(separator: ",")
        let line = "path \(path.status), IPv4 \(path.supportsIPv4), IPv6 \(path.supportsIPv6), interfaces \(interfaces)"
        Self.log.notice("\(line, privacy: .public)")
        guard path.status == .satisfied else { return }
        if !baseline { wgm_spoke_net_changed() }
        resolveEndpoint()
    }

    /// On `queue`: resolves the endpoint on `resolverQueue` for the current path, or, when a lookup is
    /// already waiting, has it run once more after that one.
    private func resolveEndpoint() {
        guard !lookups.inFlight else {
            lookups.pending = true
            return
        }
        let state = read()
        guard state.phase == .running, let endpoint = state.endpoint else { return }
        lookups.inFlight = true
        lookups.pending = false
        let family = EndpointResolver.preferredFamily(for: lastPath)
        let generation = state.generation
        resolverQueue.async {
            let result = EndpointResolver.resolve(host: endpoint.host, port: endpoint.port, prefer: family)
            self.queue.async { self.lookupFinished(result, generation: generation) }
        }
    }

    /// On `queue`. Moves the engine when the address changed; drops the answer when a newer path asked
    /// meanwhile (and resolves for that one) or the tunnel is no longer the one that asked.
    private func lookupFinished(_ result: Result<ResolvedEndpoint, ResolutionError>, generation: Int) {
        lookups.inFlight = false
        let state = read()
        guard state.phase == .running else {
            lookups.pending = false
            return
        }
        guard state.generation == generation, !lookups.pending else {
            resolveEndpoint()
            return
        }
        lookups.lastAt = Date()
        switch result {
        case .failure(let error):
            // Keep the old address; the tick tries again in 30 s.
            lookups.lastFailed = true
            Self.log.error("\(error.logLine, privacy: .public)")
        case .success(let address) where address != state.resolved:
            let previous = state.resolved?.engineText ?? "none"
            let rc = address.engineText.withCString { wgm_spoke_set_endpoint($0) }
            guard rc == WGM_OK else {
                // The engine keeps the old address, and so does the report; the tick retries.
                lookups.lastFailed = true
                Self.log.error("wgm_spoke_set_endpoint: \(SpokeEngine.describe(rc), privacy: .public)")
                return
            }
            lookups.lastFailed = false
            update { $0.resolved = address }
            Self.log.notice("endpoint now \(address.engineText, privacy: .public) (was \(previous, privacy: .public))")
            // The settings are not applied again: a spoke's AllowedIPs (the mesh prefixes) never cover the
            // hub's public address, so only the cosmetic tunnelRemoteAddress goes stale.
        case .success:
            lookups.lastFailed = false
        }
    }

    /// The engine's fatal event, on its logger thread: end the tunnel from `queue`, never from the callback.
    private func engineFailed(_ line: String) {
        queue.async {
            var wasRunning = false
            self.update {
                wasRunning = $0.phase == .running
                if wasRunning { $0.phase = .stopping }
            }
            guard wasRunning else { return }
            self.cancelTunnelWithError(TunnelFailure.engineFailed.error("The tunnel stopped carrying traffic: \(line)"))
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        // The timer stops through `queue`; the engine is suspended here, not behind a start that may be
        // waiting on `queue`. Returns once suspended, within 2 s; only then may the system sleep.
        queue.async { self.stopTicking() }
        wgm_spoke_sleep()
        completionHandler()
    }

    override func wake() {
        wgm_spoke_wake()
        queue.async {
            if self.read().phase == .running && self.tickTimer == nil { self.startTicking() }
        }
    }

    // MARK: Stop

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let done = StopCompletion(handler: completionHandler)
        Self.log.notice("stopTunnel, reason \(reason.rawValue)")
        queue.async {
            self.update { $0.phase = .stopping }
            wgm_spoke_stop()
            self.monitor?.cancel()
            self.monitor = nil
            self.lastPath = nil
            self.stopTicking()
            self.update { $0.phase = .idle }
            Self.log.notice("stopped")
            done()
        }
    }

    // MARK: App messages

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard let command = AppCommand(messageData: messageData) else {
            Self.log.error("unknown app message of \(messageData.count) bytes")
            completionHandler?(nil)
            return
        }
        if command == .forget {
            let status = ProfileStore.delete()
            let outcome = status == errSecSuccess ? "profile deleted" : ProfileStore.describe(status)
            Self.log.notice("forget: \(outcome, privacy: .public)")
        }
        let reply: Data?
        do {
            reply = try report().encoded()
        } catch {
            Self.log.error("report not encoded: \(error.localizedDescription, privacy: .public)")
            reply = nil
        }
        completionHandler?(reply)
    }

    private func report() -> TunnelReport {
        let state = read()
        let memory = MemoryReading.current()
        let stored = ProfileStore.isStored()
        let checks = [
            Self.keychainCheck(state.keychain, stored: stored),
            Self.groupCheck(write: state.groupWrite),
            state.settings ?? ExtensionCheck(id: ExtensionCheck.settings, outcome: .warning, detail: "Not applied yet."),
            Self.entitlementCheck(),
            Self.memoryCheck(memory),
        ]
        return TunnelReport(generatedAt: Date(), startedAt: state.startedAt, engine: SpokeEngine.status(),
                            profile: state.summary?.info(effective: state.endpoint, overridden: state.endpointOverridden,
                                                         resolved: state.resolved, importedAt: state.importedAt),
                            profileStored: stored, checks: checks, memory: memory)
    }

    /// The result at start, unless the profile has been forgotten since.
    private static func keychainCheck(_ atStart: ExtensionCheck?, stored: Bool) -> ExtensionCheck {
        if let atStart, atStart.outcome != .passed || stored { return atStart }
        if stored {
            return ExtensionCheck(id: ExtensionCheck.keychain, outcome: .passed, detail: "A profile is stored.")
        }
        return ExtensionCheck(id: ExtensionCheck.keychain, outcome: .warning,
                              detail: "No profile is stored. The tunnel keeps running, but it won’t start again "
                                  + "until you import a profile.")
    }

    /// The App Group container: this extension's marker written at start, the app's read now.
    private static func groupCheck(write: String?) -> ExtensionCheck {
        func check(_ outcome: ExtensionCheck.Outcome, _ detail: String) -> ExtensionCheck {
            ExtensionCheck(id: ExtensionCheck.group, outcome: outcome, detail: detail)
        }
        guard let write else { return check(.warning, "Not checked yet.") }
        guard write.hasPrefix("group write: ok") else { return check(.failed, write) }
        let read = GroupProbe.readPeerMarker()
        if read.hasSuffix(": absent") { return check(.warning, "Wrote its file, but the app’s file isn’t there.") }
        if read.hasPrefix("group read ") { return check(.passed, "Wrote its file and read the app’s.") }
        return check(.failed, read)
    }

    private static func entitlementCheck() -> ExtensionCheck {
        func check(_ outcome: ExtensionCheck.Outcome, _ detail: String) -> ExtensionCheck {
            ExtensionCheck(id: ExtensionCheck.entitlement, outcome: outcome, detail: detail)
        }
        guard let profile = ProvisioningProfile.embedded else {
            return check(.warning, "The extension has no embedded provisioning profile.")
        }
        return profile.networkExtension.contains("packet-tunnel-provider")
            ? check(.passed, "The extension’s provisioning profile allows a packet tunnel.")
            : check(.failed, "The extension’s provisioning profile lacks the packet-tunnel entitlement.")
    }

    private static func memoryCheck(_ reading: MemoryReading) -> ExtensionCheck {
        func mib(_ bytes: UInt64) -> String { String(format: "%.1f MiB", Double(bytes) / 1_048_576) }
        func check(_ outcome: ExtensionCheck.Outcome, _ detail: String) -> ExtensionCheck {
            ExtensionCheck(id: ExtensionCheck.memory, outcome: outcome, detail: detail)
        }
        guard let footprint = reading.physFootprint else {
            return check(.warning, "The footprint couldn’t be read; \(mib(reading.available)) available.")
        }
        if reading.available < MemoryReading.lowHeadroom {
            return check(.warning, "\(mib(footprint)) in use, only \(mib(reading.available)) left before iOS "
                + "ends the extension.")
        }
        return check(.passed, "\(mib(footprint)) in use, \(mib(reading.available)) available.")
    }
}

/// The profile `startTunnel` was offered in its options.
private enum OfferedProfile: Sendable {
    /// No profile in the options: use the stored one.
    case none
    case text(ProfileText)
    /// Present but empty, too long or not text.
    case unusable

    var source: String {
        switch self {
        case .none: "no profile in the options, using the stored one"
        case .text: "new profile in the options"
        case .unusable: "unusable profile in the options"
        }
    }
}

/// A profile the engine accepted, with its summary; `text` is wiped once the engine has started.
private struct AcceptedProfile: Sendable {
    let text: ProfileText
    let summary: SpokeSummary
    let importedAt: Date?
}

/// The system's completion handlers are not annotated `@Sendable`; each is called once, from `queue`.
private struct StartCompletion: @unchecked Sendable {
    let handler: (Error?) -> Void

    func callAsFunction(_ error: Error?) { handler(error) }
}

private struct StopCompletion: @unchecked Sendable {
    let handler: () -> Void

    func callAsFunction() { handler() }
}
