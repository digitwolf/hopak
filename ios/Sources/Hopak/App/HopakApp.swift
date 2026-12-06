import SwiftUI

/// Entry point: a SwiftUI `App`. The model is created once, at launch, and `LaunchFacts.capture()`
/// writes the app's App Group marker then (the extension reads it when the tunnel starts).
///
/// SwiftUI's `State` wrapper is never used in this target: its macro needs a macOS-only plugin the Linux
/// toolchain lacks. Local view state lives in small `ObservableObject`s held by `@StateObject`.
@main
struct HopakApp: App {
    @StateObject private var model = TunnelModel(launch: LaunchFacts.capture())
    @StateObject private var admin = AdminModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .environmentObject(admin)
                .tint(Color.wgAccent)
        }
    }
}
