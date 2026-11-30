import AVFoundation
import SwiftUI
import UIKit
import Vision
import VisionKit

/// Whether the camera can scan here: checked when the scanner page opens and whenever the app comes back
/// to the front (the owner may have allowed the camera in iOS Settings meanwhile).
@MainActor
final class CameraAccess: ObservableObject {
    enum Availability: Equatable {
        case checking
        case ready
        /// The owner denied camera access; iOS Settings can allow it.
        case denied
        /// Screen Time or device management blocks the camera; iOS Settings for wgmesh can't help.
        case restricted
        /// Access is allowed, but the camera can't be used now (another app holds it, multitasking).
        case unavailable
        /// The scanner was running and stopped (an interruption); it can be started again.
        case interrupted
        /// This device cannot run the data scanner (it needs an A12 chip or later).
        case unsupported
    }

    @Published private(set) var availability = Availability.checking

    /// Asks for camera access first when iOS has not asked yet: `isAvailable` is false until access is
    /// granted, so reading it first would report a denial that never happened.
    func check() async {
        guard DataScannerViewController.isSupported else {
            set(.unsupported)
            return
        }
        if AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined {
            _ = await AVCaptureDevice.requestAccess(for: .video)
        }
        set(Self.current())
    }

    /// The scanner stopped by itself or could not start.
    func scannerStopped() {
        let now = Self.current()
        set(now == .ready ? .interrupted : now)
    }

    /// From the authorization first, so each state can say what helps.
    private static func current() -> Availability {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .denied: .denied
        case .restricted: .restricted
        case .notDetermined: .checking
        default: DataScannerViewController.isAvailable ? .ready : .unavailable
        }
    }

    /// `@Published` emits on every assignment; only a change may re-render the page.
    private func set(_ value: Availability) {
        if availability != value { availability = value }
    }
}

/// Scans the QR code the hub prints with `wgmesh admin spoke add`. The first code read goes to the parser;
/// a code that is not a profile shows why and the scanner keeps looking.
struct QRScanPage: View {
    @EnvironmentObject private var flow: ProfileFlow
    @StateObject private var camera = CameraAccess()
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Group {
            switch camera.availability {
            case .checking:
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .ready:
                scanner
            case .denied:
                unavailable("Camera access is off", "video.slash",
                            "Allow wgmesh to use the camera in iOS Settings, or paste the text or import the file instead.") {
                    Button("Open Settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(url)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
            case .restricted:
                unavailable("Camera use is restricted", "video.slash",
                            "Camera use is restricted on this device, for example by Screen Time. Paste the text or import the file instead.") {
                    EmptyView()
                }
            case .unavailable, .interrupted:
                unavailable("The camera isn’t available right now", "video.slash",
                            "Another app may be using it. Try again, or paste the text or import the file instead.") {
                    Button("Try again") { Task { await camera.check() } }
                        .buttonStyle(.borderedProminent)
                }
            case .unsupported:
                unavailable("Scanning isn’t available", "qrcode.viewfinder",
                            "This device can’t scan codes in wgmesh. Paste the text or import the .conf file instead.") {
                    EmptyView()
                }
            }
        }
        .navigationTitle("Scan QR code")
        .navigationBarTitleDisplayMode(.inline)
        .task { await camera.check() }
        .onChange(of: scenePhase) { _, phase in
            // Back from iOS Settings, or from the app that held the camera.
            if phase == .active && camera.availability != .ready { Task { await camera.check() } }
        }
        // A problem belongs to this page; it must not follow the owner back to the methods.
        .onDisappear { flow.clearProblem() }
    }

    /// Why scanning can't happen, what may help, and the other two ways in.
    private func unavailable(_ title: String, _ symbol: String, _ text: String,
                             @ViewBuilder primary: () -> some View) -> some View {
        ContentUnavailableView {
            Label(title, systemImage: symbol)
        } description: {
            Text(text)
        } actions: {
            primary()
            Button("Paste text") {
                if flow.path.last == .scan { flow.path.removeLast() }
                flow.path.append(.paste)
            }
            .buttonStyle(.bordered)
            Button("Import file") { flow.showFileImporter = true }
                .buttonStyle(.bordered)
        }
    }

    private var scanner: some View {
        QRScanner(
            onCode: { payload in flow.accept(SecretText(payload), source: .scan) },
            onUnavailable: { camera.scannerStopped() }
        )
        .ignoresSafeArea(edges: .bottom)
        .accessibilityLabel("Camera viewfinder")
        .accessibilityHint("Point the camera at the QR code your hub printed.")
        .overlay(alignment: .bottom) {
            VStack(alignment: .leading, spacing: 8) {
                if let problem = flow.problem {
                    ProblemLabel(text: problem)
                    Text("Point the camera at the code of this device’s profile.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Point the camera at the QR code your hub printed.")
                        .font(.subheadline)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
            .padding(Theme.pagePadding)
        }
    }
}

/// VisionKit's data scanner, limited to QR codes.
private struct QRScanner: UIViewControllerRepresentable {
    let onCode: (String) -> Void
    let onUnavailable: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onCode: onCode, onUnavailable: onUnavailable)
    }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        context.coordinator.onCode = onCode
        context.coordinator.onUnavailable = onUnavailable
        // Started once; a scanner that failed or stopped is replaced through `CameraAccess`, not restarted
        // here on every update.
        guard !scanner.isScanning, !context.coordinator.startAttempted else { return }
        context.coordinator.startAttempted = true
        do {
            try scanner.startScanning()
        } catch {
            // Not during the view update: the state change re-renders the page.
            let report = onUnavailable
            Task { @MainActor in report() }
        }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var onCode: (String) -> Void
        var onUnavailable: () -> Void
        var startAttempted = false

        init(onCode: @escaping (String) -> Void, onUnavailable: @escaping () -> Void) {
            self.onCode = onCode
            self.onUnavailable = onUnavailable
        }

        /// A code is reported once when it comes into view, not on every frame.
        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            for item in addedItems {
                if case .barcode(let code) = item, let payload = code.payloadStringValue {
                    onCode(payload)
                    return
                }
            }
        }

        func dataScanner(_ dataScanner: DataScannerViewController,
                         becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            onUnavailable()
        }
    }
}
