import NetworkExtension
import SwiftUI

enum AppTab: Hashable { case status, admin, diagnostics, settings }

/// The profile sheet: the welcome at first launch, or straight to the ways of adding a profile.
enum ProfileSheet: String, Identifiable {
    case welcome, add, replace

    var id: String { rawValue }
}

/// The selected tab and the profile sheet, shared so the toolbar pill, the Status hero and
/// Settings can switch tabs or open the sheet.
@MainActor
final class RootNavigation: ObservableObject {
    @Published var tab: AppTab = .status
    @Published var profileSheet: ProfileSheet?
}

/// Three tabs, each a `NavigationStack`, plus the profile sheet. Owns everything that must
/// outlive a tab: the first load, scene-phase refreshes, the alert and the haptics.
struct RootView: View {
    @EnvironmentObject private var model: TunnelModel
    @StateObject private var nav = RootNavigation()
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("onboarding.done") private var onboardingDone = false

    var body: some View {
        presented
            // Success only for a connection the user started, not for a tunnel found up at launch.
            .sensoryFeedback(.success, trigger: model.userConnectCount)
            .sensoryFeedback(trigger: model.status) { (old: NEVPNStatus, new: NEVPNStatus) -> SensoryFeedback? in
                if new == .disconnected && old == .disconnecting { return .impact(weight: .light) }
                return nil
            }
            .sensoryFeedback(.error, trigger: model.alert?.id) { (_: UUID?, new: UUID?) -> Bool in new != nil }
            .sensoryFeedback(.success, trigger: model.setup) { (old: TunnelModel.Setup, new: TunnelModel.Setup) -> Bool in
                old == .missing && new == .installed
            }
            .environmentObject(nav)
    }

    private var tabs: some View {
        TabView(selection: $nav.tab) {
            NavigationStack { StatusView() }
                .tabItem { Label("Status", systemImage: "point.3.filled.connected.trianglepath.dotted") }
                .tag(AppTab.status)
            NavigationStack { AdminView() }
                .tabItem { Label("Admin", systemImage: "lock.shield") }
                .tag(AppTab.admin)
            NavigationStack { DiagnosticsView() }
                .tabItem { Label("Diagnostics", systemImage: "stethoscope") }
                .tag(AppTab.diagnostics)
            NavigationStack { SettingsView() }
                .tabItem { Label("Settings", systemImage: "gearshape") }
                .tag(AppTab.settings)
        }
    }

    /// The first load and the refreshes that follow the scene and the configuration.
    private var lifecycle: some View {
        tabs
            .task {
                await model.load()
                await model.checkOnDemandFailure()
            }
            .onChange(of: scenePhase) { _, new in
                // Picks up changes made in iOS Settings while the app was in the background: the
                // manager is a snapshot, so only a reload sees another VPN selected or hopak deleted.
                // `load()` waits for an operation in flight (the install prompt also re-activates the scene).
                // Then whether on-demand starts failed while the app was away.
                if new == .active {
                    Task {
                        await model.load()
                        await model.checkOnDemandFailure()
                    }
                }
            }
            .onChange(of: model.setup) { old, new in
                // The welcome opens by itself once: at the first launch without a configuration.
                if old == .loading && new == .missing && !onboardingDone { nav.profileSheet = .welcome }
            }
    }

    /// The profile sheet and the alert for failed actions.
    private var presented: some View {
        let model = self.model
        let isPresented = Binding<Bool>(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } })
        return lifecycle
            .sheet(item: $nav.profileSheet, onDismiss: { onboardingDone = true }) { (sheet: ProfileSheet) in
                ProfileSetupView(start: sheet, previous: model.profile.flatMap { profile in
                    model.endpointOverride.map { .init(hubKey: profile.peerPublicKey, endpoint: $0) }
                })
                    .environmentObject(model)
                    .environmentObject(nav)
            }
            .alert(model.alert?.title ?? "", isPresented: isPresented, presenting: model.alert) { (_: AppAlert) in
                Button("OK", role: .cancel) {}
            } message: { (alert: AppAlert) in
                Text(alert.message)
            }
    }
}
