import UIKit
import WGMeshShared

/// The spike's only screen: save the VPN configuration, start or stop the tunnel, ask the
/// extension for its results, and show everything as text.
final class TunnelViewController: UIViewController {
    private let controller = TunnelController()
    private let statusView = UITextView()
    private var lines: [String] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "wgmesh"
        view.backgroundColor = .systemBackground

        let save = button("Save VPN configuration", #selector(saveTapped))
        let start = button("Start tunnel", #selector(startTapped))
        let stop = button("Stop tunnel", #selector(stopTapped))
        let ask = button("Ask extension", #selector(askTapped))

        statusView.isEditable = false
        statusView.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        statusView.backgroundColor = .secondarySystemBackground

        let stack = UIStackView(arrangedSubviews: [save, start, stop, ask, statusView])
        stack.axis = .vertical
        stack.spacing = 8
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        let guide = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: guide.leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: guide.trailingAnchor, constant: -16),
            stack.topAnchor.constraint(equalTo: guide.topAnchor, constant: 16),
            stack.bottomAnchor.constraint(equalTo: guide.bottomAnchor, constant: -16),
        ])

        controller.onStatusChange = { [weak self] in self?.render() }
        appendStartupFacts()
        Task {
            do { try await controller.load() } catch { append("load: \(error.localizedDescription)") }
            render()
        }
    }

    private func button(_ title: String, _ action: Selector) -> UIButton {
        var config = UIButton.Configuration.filled()
        config.title = title
        let button = UIButton(configuration: config)
        button.addTarget(self, action: action, for: .touchUpInside)
        return button
    }

    /// Run-time identifiers and the App Group check, as S3 asks.
    private func appendStartupFacts() {
        append("bundle: \(Identifiers.bundleID)")
        append("tunnel bundle: \(Identifiers.tunnelBundleID)")
        append("app group: \(Identifiers.appGroup) (derived \(Identifiers.derivedAppGroup))")
        if let profile = ProvisioningProfile.embedded {
            let expiry = profile.expirationDate.map { ISO8601DateFormatter().string(from: $0) } ?? "?"
            append("profile: \(profile.name), expires \(expiry)")
            append("profile networkextension: \(profile.networkExtension), groups: \(profile.appGroups)")
        } else {
            append("profile: none embedded")
        }
        append(GroupProbe.writeOwnMarker())
        append(GroupProbe.readPeerMarker())
        append(Memory.summary())
    }

    @objc private func saveTapped() {
        Task {
            do {
                try await controller.save()
                append("configuration saved")
            } catch {
                append("save failed: \(error.localizedDescription)")
            }
            render()
        }
    }

    @objc private func startTapped() {
        do {
            try controller.start()
            append("start requested")
        } catch {
            append("start failed: \(error.localizedDescription)")
        }
        render()
    }

    @objc private func stopTapped() {
        controller.stop()
        append("stop requested")
        render()
    }

    @objc private func askTapped() {
        Task {
            append("extension says:\n\(await controller.askExtension())")
            append(GroupProbe.readPeerMarker())
            render()
        }
    }

    private func append(_ line: String) {
        lines.append(line)
        if lines.count > 200 { lines.removeFirst(lines.count - 200) }
    }

    private func render() {
        statusView.text = "VPN status: \(controller.status.label)\n\n" + lines.joined(separator: "\n")
    }
}
