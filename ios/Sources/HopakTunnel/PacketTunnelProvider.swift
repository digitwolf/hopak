import CHopakSpoke
import Foundation
import Network
import NetworkExtension
import os
import HopakShared

/// Spoke mode (DESIGN.md sections 9.1 and 11.2): the extension runs WireGuard itself with the spoke engine,
/// from the wg-quick text that `hopak admin spoke add` prints on the hub, so the app replaces the stock
/// WireGuard app.
///
/// `startTunnel` follows the order of hpk_spoke.h: the profile (from the start options, validated and stored
/// in this extension's Keychain, or else from that Keychain), its summary, the endpoint (the one the owner
/// set in the app, from the configuration's `providerConfiguration`, else the profile's) resolved with
/// `getaddrinfo`, `setTunnelNetworkSettings`, the utun descriptor, `hpk_spoke_start`. Once the engine runs,
/// an `NWPathMonitor` tells the engine at once when the network changes and has the endpoint resolved
/// again, and a timer logs the memory every 10 s and re-resolves the endpoint now and then (`Lookups`).
///
/// A profile with the internet exit is a full tunnel (DESIGN.md sections 9.1 and 11.2, row 138): its
/// default routes cover the hub's address, so the settings are applied again, with the new address excluded,
/// before the engine is handed it. Its resolvers are reached through the tunnel, which a changed home address
/// leaves dead, so after a failed lookup, or when the engine has had no session for more than 240 s (180 s
/// and a margin), the endpoint is looked up with the tunnel's DNS left out of the settings for a moment. None of this has run on
/// the phone yet.
///
/// Threads: the start, path changes, the fatal event and the stop run on `queue`, one at a time, so a stop
/// can never overtake a start that is waiting for its settings. Lookups while running wait on
/// `resolverQueue`, never on `queue`, so neither a roam nor a stop waits for DNS. `snapshot` is what
/// `handleAppMessage` reads from NetworkExtension's thread, under `lock`. `@unchecked Sendable` for these
/// rules.
///
/// Info.plist names this class as `HopakTunnel.PacketTunnelProvider`.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let log = Logger(subsystem: Identifiers.logSubsystem, category: "tunnel")
    private static let memoryInterval: DispatchTimeInterval = .seconds(10)

    private let queue = DispatchQueue(label: "org.hopak.tunnel")
    /// Where a running tunnel's lookups wait for `getaddrinfo`, one at a time.
    private let resolverQueue = DispatchQueue(label: "org.hopak.tunnel.resolve")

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
        var wanEndpoint: SpokeSummary.Endpoint?
        var lanEndpoint: SpokeSummary.Endpoint?
        var usingLan = false
        var endpointOverridden = false
        var tunnelSettings = TunnelProtocolSettings.default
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
    private var lanWatchdog: DispatchWorkItem?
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
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let tunnelSettings = ExtensionProtocol.tunnelSettings(in: configuration)
        let (wanEndpoint, overridden) = effectiveEndpoint(profile: profileEndpoint, tunnelSettings: tunnelSettings)
        let lanEndpoint = overridden ? nil : savedLanEndpoint(
            in: configuration,
            profilePort: profileEndpoint.port,
            tunnelSettings: tunnelSettings
        )
        var endpoint = wanEndpoint
        var usingLan = false
        update {
            $0.wanEndpoint = wanEndpoint
            $0.lanEndpoint = lanEndpoint
            $0.endpoint = endpoint
            $0.usingLan = false
            $0.endpointOverridden = overridden
            $0.tunnelSettings = tunnelSettings
        }

        // 2. The endpoint's address. Only prefer `# Hopak-LanEndpoint` when an active Wi-Fi/en*
        // interface is up and (for IP literals) shares the LAN endpoint's local subnet; otherwise
        // start directly on the WAN endpoint.
        let resolved: ResolvedEndpoint
        if let lan = lanEndpoint,
           Self.canUseLanEndpointNow(lan),
           case .success(let lanAddr) = EndpointResolver.resolve(host: lan.host, port: lan.port, prefer: nil) {
            endpoint = lan
            usingLan = true
            resolved = lanAddr
            update {
                $0.endpoint = lan
                $0.usingLan = true
            }
        } else {
            switch EndpointResolver.resolve(host: wanEndpoint.host, port: wanEndpoint.port, prefer: nil) {
            case .success(let address): resolved = address
            case .failure(let error):
                accepted.text.wipe()
                Self.log.error("\(error.logLine, privacy: .public)")
                let note = overridden ? " This is the endpoint set in hopak, not the profile’s." : ""
                return fail(done, TunnelFailure.resolution.error(error.message + note))
            }
        }
        Self.log.notice("endpoint \(endpoint.text, privacy: .public) (lan=\(usingLan)) resolved to \(resolved.engineText, privacy: .public)")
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
        let description = summary.settingsDescription(remote: resolved)
        Self.log.notice("settings applied: \(description, privacy: .public)")
        update {
            $0.settings = ExtensionCheck(id: ExtensionCheck.settings, outcome: .passed, detail: "Applied \(description).")
        }

        // 4. The utun descriptor, which exists only once the settings are applied.
        let fd = hpk_spoke_utun_fd()
        guard fd >= 0 else {
            return fail(done, TunnelFailure.engineStart.error("Couldn’t find the tunnel’s network interface."))
        }

        // 5. The engine. Both the profile text and any QUIC identity seed buffer are wiped on return.
        let tunnelSettings = current.tunnelSettings
        var optionsBuffer = Data()
        defer {
            if !optionsBuffer.isEmpty {
                optionsBuffer.resetBytes(in: 0..<optionsBuffer.count)
            }
        }
        if tunnelSettings.isQuinn {
            let quicSeed: QuicIdentitySeedBuffer
            switch QuicSeedStore.loadOrCreate() {
            case .ready(let seed):
                quicSeed = seed
            case .locked:
                return fail(done, TunnelFailure.profileLocked.error(
                    "The post-quantum identity key can’t be read until this iPhone has been unlocked once since it restarted."))
            case .failed(let status):
                let reason = ProfileStore.describe(status)
                return fail(done, TunnelFailure.keychainRead.error(
                    "Couldn’t prepare the post-quantum identity key (\(reason))."))
            }
            defer { quicSeed.wipe() }
            if let encoded = Self.makeWipedOptionsCString(settings: tunnelSettings, quicSeed: quicSeed) {
                optionsBuffer = encoded
            }
        } else if let encoded = Self.makeWipedOptionsCString(settings: tunnelSettings, quicSeed: nil) {
            optionsBuffer = encoded
        }

        let sink = EngineLogSink { [weak self] line in self?.engineFailed(line) }
        let rc: Int32 = text.withCString { config in
            resolved.engineText.withCString { endpoint in
                if !optionsBuffer.isEmpty {
                    return optionsBuffer.withUnsafeBytes { raw in
                        let options = raw.baseAddress!.assumingMemoryBound(to: CChar.self)
                        return hpk_spoke_start_with_options(
                            config, endpoint, fd, options, engineLogCallback, sink.retainedContext()
                        )
                    }
                }
                return hpk_spoke_start(config, endpoint, fd, engineLogCallback, sink.retainedContext())
            }
        }
        guard rc == HPK_OK else {
            let message = "The tunnel engine couldn’t start: \(SpokeEngine.describe(rc))."
            return fail(done, TunnelFailure.engineStart.error(message))
        }
        update { $0.phase = .running }
        Self.log.notice("engine started backend=\(tunnelSettings.backend, privacy: .public), utun fd \(fd), endpoint \(resolved.engineText, privacy: .public)")
        startMonitoring()
        if current.usingLan {
            scheduleLanFallbackWatchdog(generation: generation)
        }
        done(nil)
    }

    /// Builds a NUL-terminated UTF-8 JSON buffer for `hpk_spoke_start_with_options`, splicing the
    /// 32-byte `QuicIdentitySeed` directly in bytes so no immutable Swift `String` holds the secret.
    private static func makeWipedOptionsCString(
        settings: TunnelProtocolSettings,
        quicSeed: QuicIdentitySeedBuffer?
    ) -> Data? {
        guard var base = settings.optionsJSONData(), base.last == 0x7D /* '}' */ else { return nil }
        defer { base.resetBytes(in: 0..<base.count) }
        guard let quicSeed else {
            var plain = Data(capacity: base.count + 1)
            plain.append(base)
            plain.append(0)
            return plain
        }

        let fieldPrefix = Data((base.count > 2
            ? ",\"quic_identity_seed_base64\":\""
            : "\"quic_identity_seed_base64\":\"").utf8)
        var out = Data(capacity: base.count + fieldPrefix.count + 44 + 3)
        out.append(base.prefix(base.count - 1))
        out.append(fieldPrefix)
        quicSeed.appendBase64(to: &out)
        out.append(0x22) // '"'
        out.append(0x7D) // '}'
        out.append(0)    // NUL
        return out
    }

    private func fail(_ done: StartCompletion, _ error: NSError) {
        Self.log.error("start failed: \(error.localizedDescription, privacy: .public)")
        update { $0.phase = .idle }
        done(error)
    }

    /// The app removes the profile while no tunnel runs: delete the stored copy and end this start with
    /// `TunnelFailure.forgotten`, which tells the app it is gone.
    private func forget(_ done: StartCompletion) {
        let profileStatus = ProfileStore.delete()
        let seedStatus = QuicSeedStore.delete()
        let status = profileStatus != errSecSuccess ? profileStatus : seedStatus
        guard status == errSecSuccess else {
            let reason = ProfileStore.describe(status)
            Self.log.error("forget at start: \(reason, privacy: .public)")
            return done(TunnelFailure.keychainRead.error("Couldn’t delete the stored profile (\(reason))."))
        }
        Self.log.notice("forget at start: profile and PQC seed deleted")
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
                Self.log.notice("profile sealed with Secure Enclave PQC in Keychain, access group \(accessGroup, privacy: .public)")
                setKeychainCheck(.passed, "Stored the new profile in the extension’s Keychain (Secure Enclave ML-KEM-1024).")
                return .success(AcceptedProfile(text: text, summary: summary, importedAt: at))
            case .failed(let status, let previousKept):
                // The tunnel can still run on the text it was given; only later starts need the Keychain.
                // A start without options then finds the previous profile, which no longer matches the
                // configuration's summary, and refuses it.
                let reason = ProfileStore.describe(status)
                Self.log.error("storing the profile failed: \(reason, privacy: .public)")
                let after = previousKept
                    ? "The Keychain still holds the previous profile, which hopak won’t use"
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
                        QuicSeedStore.delete()
                        Self.log.notice("stored profile deleted: it doesn’t match the configuration")
                        setKeychainCheck(.warning, "The stored profile didn’t match this VPN configuration, "
                            + "so it was deleted.")
                        return .failure(TunnelFailure.noProfile.error("The stored profile doesn’t match this "
                            + "VPN configuration. Import the profile from your hub in hopak again."))
                    }
                    setKeychainCheck(.passed, "Unsealed the stored profile from the extension’s Keychain (Secure Enclave ML-KEM-1024).")
                    return .success(AcceptedProfile(text: text, summary: summary, importedAt: importedAt))
                case .failure(let error):
                    text.wipe()
                    return .failure(error)
                }
            case .notFound:
                setKeychainCheck(.warning, "No profile is stored.")
                return .failure(TunnelFailure.noProfile.error(
                    "No profile is stored. Import the profile from your hub in hopak, then connect."))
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

    /// The owner's endpoint from the configuration's `providerConfiguration`, else the profile's. When the
    /// post-quantum QUIC backend (`quinn`) is active and no explicit override was set, routes to the
    /// configured dedicated `quicPort` (default `51823`) instead of the profile's WireGuard port (`51820`)
    /// so WireGuard and QUIC never share a UDP socket.
    private func effectiveEndpoint(
        profile: SpokeSummary.Endpoint,
        tunnelSettings: TunnelProtocolSettings
    ) -> (SpokeSummary.Endpoint, overridden: Bool) {
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        switch ExtensionProtocol.endpointOverride(in: configuration) {
        case .none:
            if tunnelSettings.isQuinn && profile.port != tunnelSettings.quicPort {
                let quicEndpoint = SpokeSummary.Endpoint(
                    host: profile.host, port: tunnelSettings.quicPort, isIP: profile.isIP
                )
                Self.log.notice("QUIC backend using dedicated port \(quicEndpoint.text, privacy: .public) in place of WireGuard port \(profile.port)")
                return (quicEndpoint, false)
            }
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

    private func savedLanEndpoint(
        in configuration: [String: Any]?,
        profilePort: UInt16,
        tunnelSettings: TunnelProtocolSettings
    ) -> SpokeSummary.Endpoint? {
        guard let data = configuration?[ExtensionProtocol.profileSummaryKey] as? Data,
              let saved = try? JSONDecoder().decode(SavedProfileIdentity.self, from: data),
              let host = saved.lanEndpointHost,
              let rawPort = saved.lanEndpointPort,
              rawPort > 0 else {
            return nil
        }
        // Under QUIC PQC without a manual override, substitute `quicPort` whenever the LAN endpoint
        // carries the WireGuard profile port (preserving a custom distinct LAN port).
        let effectivePort = (tunnelSettings.isQuinn && rawPort == profilePort) ? tunnelSettings.quicPort : rawPort
        return SpokeSummary.Endpoint(host: host, port: effectivePort, isIP: IPText.isIP(host))
    }

    /// Returns true only when an active `en*` (Wi-Fi/Ethernet) interface is up and, for IP literals,
    /// its IPv4/IPv6 addr+netmask covers `endpoint.host`.
    private static func canUseLanEndpointNow(_ endpoint: SpokeSummary.Endpoint) -> Bool {
        if endpoint.isIP {
            return isIpOnLocalWifiSubnet(endpoint.host)
        }
        return hasActiveEnInterface()
    }

    private static func hasActiveEnInterface() -> Bool {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return false }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let flags = Int32(entry.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0, (flags & IFF_POINTOPOINT) == 0 else { continue }
            let name = String(cString: entry.pointee.ifa_name)
            if name.hasPrefix("en"), let addr = entry.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_INET || family == AF_INET6 { return true }
            }
        }
        return false
    }

    /// Checks whether `host` (IPv4 or IPv6 literal) falls inside any active `en*` interface subnet.
    private static func isIpOnLocalWifiSubnet(_ host: String) -> Bool {
        var targetV4 = in_addr()
        var targetV6 = in6_addr()
        let isV4 = inet_pton(AF_INET, host, &targetV4) == 1
        let isV6 = !isV4 && inet_pton(AF_INET6, host, &targetV6) == 1
        guard isV4 || isV6 else { return false }

        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return false }
        defer { freeifaddrs(first) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let flags = Int32(entry.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0, (flags & IFF_POINTOPOINT) == 0 else { continue }
            let name = String(cString: entry.pointee.ifa_name)
            guard name.hasPrefix("en"), let addr = entry.pointee.ifa_addr, let mask = entry.pointee.ifa_netmask else {
                continue
            }
            let family = Int32(addr.pointee.sa_family)
            if isV4 && family == AF_INET {
                let ifAddr = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
                let ifMask = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
                if ifMask != 0 && (targetV4.s_addr & ifMask) == (ifAddr & ifMask) {
                    return true
                }
            } else if isV6 && family == AF_INET6 {
                let ifAddr = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                let ifMask = mask.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                let matches = withUnsafeBytes(of: targetV6) { tBytes in
                    withUnsafeBytes(of: ifAddr) { aBytes in
                        withUnsafeBytes(of: ifMask) { mBytes in
                            var anyMaskBit: UInt8 = 0
                            for i in 0..<16 {
                                anyMaskBit |= mBytes[i]
                                if (tBytes[i] & mBytes[i]) != (aBytes[i] & mBytes[i]) { return false }
                            }
                            return anyMaskBit != 0
                        }
                    }
                }
                if matches { return true }
            }
        }
        return false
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
    /// Full tunnel: a session older than this is gone, so the hub's address may have changed behind a name
    /// the tunnel's own resolvers can no longer look up. WireGuard rejects a session after 180 s, and an idle
    /// healthy one may show that age until its next send (a keepalive, every 25 s in the hub's profile)
    /// handshakes again, so the bound has that margin.
    private static let sessionLapse: TimeInterval = 240
    /// Full tunnel: the least time between two lookups with the tunnel's DNS left out, after a failed lookup
    /// and after a lapsed session; each leaves the device without the tunnel's resolvers for up to the
    /// lookup's timeout.
    private static let bypassAfterFailure: TimeInterval = 60
    private static let bypassAfterLapse: TimeInterval = 300

    /// The running tunnel's lookups; only on `queue`. One runs at a time, with the settings that go with it
    /// (`inFlight` holds from the first step to `endLookup`); a request while it runs runs once more
    /// afterwards, and the older answer is dropped.
    private struct Lookups {
        var inFlight = false
        var pending = false
        var lastAt: Date?
        var lastFailed = false
        /// Full tunnel: the settings in place leave out the tunnel's DNS. `endLookup` and the tick put it back.
        var dnsLeftOut = false
        /// Full tunnel: when a lookup last began with the tunnel's DNS left out.
        var lastBypassAt: Date?
        /// Full tunnel: when the engine last had a session, as far as its status shows; the start or the last
        /// wake until it shows one.
        var sessionSeenAt: Date?
    }

    private func startMonitoring() {
        // A lookup of an earlier start may still wait; it is dropped when it ends.
        lookups.pending = false
        lookups.lastAt = Date()
        lookups.lastFailed = false
        lookups.dnsLeftOut = false
        lookups.lastBypassAt = nil
        lookups.sessionSeenAt = Date()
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
        lanWatchdog?.cancel()
        lanWatchdog = nil
    }

    /// On `queue`: if dialing `# Hopak-LanEndpoint` yields no handshake within 5 s (for example on a
    /// foreign Wi-Fi subnet colliding with the home LAN prefix), fall back automatically to `wanEndpoint`.
    private func scheduleLanFallbackWatchdog(generation: Int) {
        lanWatchdog?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            let state = self.read()
            guard state.generation == generation, state.phase == .running, state.usingLan,
                  !state.endpointOverridden, let wan = state.wanEndpoint else { return }
            if SpokeEngine.status()?.handshakeAgeSeconds != nil { return }
            Self.log.notice("LAN endpoint \(state.endpoint?.text ?? "", privacy: .public) produced no handshake within 5 s; falling back to WAN \(wan.text, privacy: .public)")
            self.update {
                $0.endpoint = wan
                $0.usingLan = false
            }
            self.resolveEndpoint()
        }
        lanWatchdog = work
        queue.asyncAfter(deadline: .now() + 5.0, execute: work)
    }

    private func tick() {
        Self.logMemory()
        let state = read()
        guard state.phase == .running else { return }
        // The tunnel's DNS is still left out after iOS refused to put it back: try again.
        if lookups.dnsLeftOut && !lookups.inFlight {
            lookups.inFlight = true
            return endLookup(again: false)
        }
        guard let endpoint = state.endpoint, lastPath?.status == .satisfied, let lastAt = lookups.lastAt else { return }
        let now = Date()
        if state.summary?.fullTunnel == true, let reason = bypassReason(endpoint, now: now) {
            return resolveEndpoint(bypassing: reason)
        }
        let age = now.timeIntervalSince(lastAt)
        if lookups.lastFailed ? age >= Self.retryInterval : (!endpoint.isIP && age >= Self.refreshInterval) {
            resolveEndpoint()
        }
    }

    /// Full tunnel, on `queue`: why the endpoint is due a lookup with the tunnel's DNS left out, or nil. After
    /// a failed lookup, at the retry; for a name, when the engine has had no session for more than
    /// `sessionLapse` (a literal needs no resolver).
    private func bypassReason(_ endpoint: SpokeSummary.Endpoint, now: Date) -> String? {
        let sinceBypass = lookups.lastBypassAt.map { now.timeIntervalSince($0) } ?? .infinity
        if lookups.lastFailed, sinceBypass >= Self.bypassAfterFailure,
           let lastAt = lookups.lastAt, now.timeIntervalSince(lastAt) >= Self.retryInterval {
            return "the last lookup failed"
        }
        guard !endpoint.isIP, sinceBypass >= Self.bypassAfterLapse else { return nil }
        if let age = SpokeEngine.status()?.handshakeAgeSeconds {
            let at = now.addingTimeInterval(-TimeInterval(age))
            if at > lookups.sessionSeenAt ?? .distantPast { lookups.sessionSeenAt = at }
        }
        guard let seen = lookups.sessionSeenAt else { return nil }
        let silent = now.timeIntervalSince(seen)
        return silent > Self.sessionLapse ? "no session for \(Int(silent)) s" : nil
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
        if !state.endpointOverridden, let lan = state.lanEndpoint, let wan = state.wanEndpoint {
            let allowLan = path.usesInterfaceType(.wifi) && (!lan.isIP || Self.isIpOnLocalWifiSubnet(lan.host))
            let preferred = allowLan ? lan : wan
            if preferred != state.endpoint || state.usingLan != allowLan {
                Self.log.notice("switching endpoint for \(allowLan ? "Wi-Fi LAN" : "WAN", privacy: .public): \(preferred.text, privacy: .public)")
                update {
                    $0.endpoint = preferred
                    $0.usingLan = allowLan
                }
                if allowLan {
                    scheduleLanFallbackWatchdog(generation: state.generation)
                } else {
                    lanWatchdog?.cancel()
                    lanWatchdog = nil
                }
            }
        }
        if !baseline { hpk_spoke_net_changed() }
        resolveEndpoint()
    }

    /// On `queue`: resolves the endpoint on `resolverQueue` for the current path, or, when a lookup is
    /// already under way, has it run once more after that one. With `bypassing` (a full tunnel only), the
    /// settings are first applied without the tunnel's DNS, and `endLookup` puts it back.
    private func resolveEndpoint(bypassing reason: String? = nil) {
        guard !lookups.inFlight else {
            lookups.pending = true
            return
        }
        let state = read()
        guard state.phase == .running, let endpoint = state.endpoint else { return }
        lookups.inFlight = true
        lookups.pending = false
        if let reason, let summary = state.summary, summary.fullTunnel, let resolved = state.resolved {
            bypass(endpoint, summary, resolved, generation: state.generation, reason: reason)
        } else {
            lookup(endpoint, generation: state.generation, bypassed: false)
        }
    }

    /// On `queue`, with the slot taken: a full tunnel's settings without its DNS, then the lookup. A refusal
    /// does not stop the lookup, which may still get through.
    private func bypass(_ endpoint: SpokeSummary.Endpoint, _ summary: SpokeSummary, _ resolved: ResolvedEndpoint,
                        generation: Int, reason: String) {
        lookups.lastBypassAt = Date()
        Self.log.notice("looking up \(endpoint.host, privacy: .public) without the tunnel’s DNS: \(reason, privacy: .public)")
        applySettings(summary, remote: resolved, withDNS: false, generation: generation) { _ in
            self.lookup(endpoint, generation: generation, bypassed: true)
        }
    }

    private func lookup(_ endpoint: SpokeSummary.Endpoint, generation: Int, bypassed: Bool) {
        let family = EndpointResolver.preferredFamily(for: lastPath)
        resolverQueue.async {
            let result = EndpointResolver.resolve(host: endpoint.host, port: endpoint.port, prefer: family)
            self.queue.async { self.lookupFinished(result, generation: generation, bypassed: bypassed) }
        }
    }

    /// On `queue`. Moves the engine when the address changed; drops the answer when a newer path asked
    /// meanwhile (and resolves for that one) or the tunnel is no longer the one that asked. An answer got
    /// with the tunnel's DNS left out is used all the same: it may be the only one that gets through.
    private func lookupFinished(_ result: Result<ResolvedEndpoint, ResolutionError>, generation: Int, bypassed: Bool) {
        let state = read()
        guard state.phase == .running else {
            lookups.inFlight = false
            lookups.pending = false
            return
        }
        guard state.generation == generation, bypassed || !lookups.pending else { return endLookup(again: true) }
        lookups.lastAt = Date()
        switch result {
        case .failure(let error):
            // Keep the old address; the tick tries again in 30 s.
            lookups.lastFailed = true
            Self.log.error("\(error.logLine, privacy: .public)")
            // A full tunnel's own resolvers may be what failed: once more without them, at once.
            if !bypassed, let summary = state.summary, summary.fullTunnel, let endpoint = state.endpoint,
               let resolved = state.resolved,
               lookups.lastBypassAt.map({ Date().timeIntervalSince($0) >= Self.bypassAfterFailure }) ?? true {
                return bypass(endpoint, summary, resolved, generation: generation, reason: "the lookup failed")
            }
            endLookup(again: false)
        case .success(let address) where address != state.resolved:
            moveEndpoint(to: address, state: state)
        case .success:
            lookups.lastFailed = false
            endLookup(again: false)
        }
    }

    /// On `queue`, with the slot taken: hands the engine the hub's new address. A mesh-only profile's routes
    /// (the mesh prefixes) never cover the hub's public address, so the engine moves at once and only the
    /// cosmetic tunnelRemoteAddress goes stale. A full tunnel's default routes do cover it, so its settings
    /// are applied again first, excluding the new address and with the tunnel's DNS, and the engine moves
    /// only once iOS has taken them; when it refuses, the engine keeps the old address, still excluded.
    private func moveEndpoint(to address: ResolvedEndpoint, state: Snapshot) {
        guard let summary = state.summary, summary.fullTunnel else {
            setEngineEndpoint(address, previous: state.resolved)
            return endLookup(again: false)
        }
        applySettings(summary, remote: address, withDNS: true, generation: state.generation) { applied in
            guard applied else {
                // The tick tries again in 30 s.
                self.lookups.lastFailed = true
                return self.endLookup(again: false)
            }
            if self.setEngineEndpoint(address, previous: state.resolved) { return self.endLookup(again: false) }
            // The engine keeps the old address, which the settings no longer exclude: exclude it again.
            guard let previous = state.resolved else { return self.endLookup(again: false) }
            self.applySettings(summary, remote: previous, withDNS: true, generation: state.generation) { _ in
                self.endLookup(again: false)
            }
        }
    }

    /// On `queue`: `hpk_spoke_set_endpoint`, and the report's address when it took it.
    @discardableResult
    private func setEngineEndpoint(_ address: ResolvedEndpoint, previous: ResolvedEndpoint?) -> Bool {
        let rc = address.engineText.withCString { hpk_spoke_set_endpoint($0) }
        guard rc == HPK_OK else {
            // The engine keeps the old address, and so does the report; the tick retries.
            lookups.lastFailed = true
            Self.log.error("hpk_spoke_set_endpoint: \(SpokeEngine.describe(rc), privacy: .public)")
            return false
        }
        lookups.lastFailed = false
        update { $0.resolved = address }
        let was = previous?.engineText ?? "none"
        Self.log.notice("endpoint now \(address.engineText, privacy: .public) (was \(was, privacy: .public))")
        return true
    }

    /// On `queue`: the end of every lookup and of the settings that went with it. Puts the tunnel's DNS back
    /// when it is still left out, frees the slot, and runs the lookup asked for meanwhile (or, with `again`,
    /// one for the path or start that replaced the one that asked).
    private func endLookup(again: Bool) {
        let state = read()
        guard state.phase == .running else {
            lookups.inFlight = false
            lookups.pending = false
            return
        }
        if lookups.dnsLeftOut, let summary = state.summary, let resolved = state.resolved {
            // When iOS refuses, `dnsLeftOut` stays set and the tick tries again.
            applySettings(summary, remote: resolved, withDNS: true, generation: state.generation) { _ in
                self.lookups.inFlight = false
                if again || self.lookups.pending { self.resolveEndpoint() }
            }
            return
        }
        lookups.inFlight = false
        if again || lookups.pending { resolveEndpoint() }
    }

    /// On `queue`, while the tunnel runs as `generation`: applies `summary`'s settings for `remote`, with or
    /// without its DNS, and continues on `queue` with whether iOS took them (false, without applying, for a
    /// tunnel that stopped or started again meanwhile). The log and the `settings` check say what is in
    /// place: on the phone, that line is how a re-applied excluded route shows.
    private func applySettings(_ summary: SpokeSummary, remote: ResolvedEndpoint, withDNS: Bool, generation: Int,
                               then next: @escaping @Sendable (Bool) -> Void) {
        let state = read()
        guard state.phase == .running, state.generation == generation else { return next(false) }
        if !withDNS { lookups.dnsLeftOut = true }
        let description = summary.settingsDescription(remote: remote, withDNS: withDNS)
        setTunnelNetworkSettings(summary.networkSettings(remote: remote, withDNS: withDNS)) { error in
            self.queue.async {
                let current = self.read()
                guard current.phase == .running, current.generation == generation else { return next(false) }
                if let error {
                    let message = "iOS refused the tunnel’s settings for \(remote.engineText): \(error.localizedDescription)"
                    Self.log.error("\(message, privacy: .public)")
                    self.update {
                        $0.settings = ExtensionCheck(id: ExtensionCheck.settings, outcome: .warning, detail: message + ".")
                    }
                    return next(false)
                }
                if withDNS { self.lookups.dnsLeftOut = false }
                Self.log.notice("settings applied again: \(description, privacy: .public)")
                self.update {
                    $0.settings = ExtensionCheck(id: ExtensionCheck.settings, outcome: .passed,
                                                 detail: "Applied \(description).")
                }
                next(true)
            }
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
        hpk_spoke_sleep()
        completionHandler()
    }

    override func wake() {
        hpk_spoke_wake()
        queue.async {
            guard self.read().phase == .running else { return }
            // The session aged while the device slept; the engine handshakes again now.
            self.lookups.sessionSeenAt = Date()
            if self.tickTimer == nil { self.startTicking() }
        }
    }

    // MARK: Stop

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let done = StopCompletion(handler: completionHandler)
        Self.log.notice("stopTunnel, reason \(reason.rawValue)")
        queue.async {
            self.update { $0.phase = .stopping }
            hpk_spoke_stop()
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
            let profileStatus = ProfileStore.delete()
            let seedStatus = QuicSeedStore.delete()
            let status = profileStatus != errSecSuccess ? profileStatus : seedStatus
            let outcome = status == errSecSuccess ? "profile and PQC seed deleted" : ProfileStore.describe(status)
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
