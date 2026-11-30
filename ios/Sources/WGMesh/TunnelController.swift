import Foundation
import NetworkExtension
import WGMeshShared

/// Owns the app's one `NETunnelProviderManager` (spike S3): saves the configuration, starts and
/// stops the tunnel, and asks the extension for its results with `sendProviderMessage`.
@MainActor
final class TunnelController {
    private(set) var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    /// Called on the main actor whenever the VPN status changes.
    var onStatusChange: (() -> Void)?

    var status: NEVPNStatus { manager?.connection.status ?? .invalid }

    /// Loads our saved configuration, if there is one.
    func load() async throws {
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?
            .providerBundleIdentifier == Identifiers.tunnelBundleID } ?? all.first
        observe()
    }

    /// Saves (or re-saves) the configuration. The first save makes iOS ask the owner to allow it.
    func save() async throws {
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Identifiers.tunnelBundleID
        proto.serverAddress = "wgmesh"
        manager.protocolConfiguration = proto
        manager.localizedDescription = "wgmesh (spike)"
        manager.isEnabled = true
        try await manager.saveToPreferences()
        // A saved manager must be loaded again before its connection can start.
        try await manager.loadFromPreferences()
        self.manager = manager
        observe()
    }

    func start() throws {
        guard let manager else { throw ControllerError.notSaved }
        try manager.connection.startVPNTunnel()
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
    }

    /// Sends a message to the running extension; returns its reply as text.
    func askExtension() async -> String {
        guard let session = manager?.connection as? NETunnelProviderSession else { return "no tunnel session" }
        guard session.status == .connected else { return "tunnel not connected" }
        return await withCheckedContinuation { (continuation: CheckedContinuation<String, Never>) in
            do {
                try session.sendProviderMessage(Data("status".utf8)) { reply in
                    let text = reply.flatMap { String(data: $0, encoding: .utf8) } ?? "(no reply)"
                    continuation.resume(returning: text)
                }
            } catch {
                continuation.resume(returning: "sendProviderMessage failed: \(error.localizedDescription)")
            }
        }
    }

    private func observe() {
        guard observer == nil else { return }
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.onStatusChange?() }
        }
    }

    enum ControllerError: LocalizedError {
        case notSaved
        var errorDescription: String? { "save the configuration first" }
    }
}

extension NEVPNStatus {
    var label: String {
        switch self {
        case .invalid: "invalid (no configuration)"
        case .disconnected: "disconnected"
        case .connecting: "connecting"
        case .connected: "connected"
        case .reasserting: "reasserting"
        case .disconnecting: "disconnecting"
        @unknown default: "unknown (\(rawValue))"
        }
    }
}
