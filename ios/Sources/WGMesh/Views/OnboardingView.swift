import SwiftUI
import UIKit

/// "Welcome to wgmesh": explains the VPN permission before iOS asks for it (HIG: explain first),
/// then makes the first save. The only path to the system prompt.
///
/// Outcomes show inline, never as alerts: `RootView` cannot present an alert while this sheet is up.
/// VoiceOver hears them as announcements. At accessibility text sizes only the primary button
/// stays pinned at the bottom; the outcome, Not now and the footnote scroll with the text.
struct OnboardingView: View {
    @EnvironmentObject private var model: TunnelModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var typeSize

    /// "iPhone" or "iPad".
    private var device: String { UIDevice.current.localizedModel }

    var body: some View {
        let large = typeSize.isAccessibilitySize
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                Image(systemName: "point.3.filled.connected.trianglepath.dotted")
                    .font(.largeTitle)
                    .imageScale(.large)
                    .foregroundStyle(.tint)
                    .dynamicTypeSize(...DynamicTypeSize.accessibility1)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 12) {
                    Text("Welcome to wgmesh")
                        .font(.largeTitle.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text("wgmesh links your own devices into one private network over WireGuard.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 24) {
                    FeatureRow(
                        symbol: "testtube.2",
                        title: "This is a test build",
                        text: "It checks that the VPN tunnel works on this \(device). It doesn’t connect to other "
                            + "devices or carry your traffic yet."
                    )
                    FeatureRow(
                        symbol: "qrcode.viewfinder",
                        title: "Joining a mesh comes later",
                        text: "A later version adds this \(device) to your mesh when you scan a QR code from your hub."
                    )
                    FeatureRow(
                        symbol: "hand.raised",
                        title: "iOS asks first",
                        text: "Next, iOS asks you to allow a VPN configuration and may ask for your passcode. "
                            + "iOS shows the same notice for every VPN app. wgmesh sends only its own test "
                            + "addresses through the tunnel."
                    )
                }

                if large {
                    VStack(spacing: 12) {
                        outcome
                        notNowButton
                        footnote
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: Theme.maxContentWidth, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .safeAreaInset(edge: .bottom) { actions(large: large) }
        .interactiveDismissDisabled(model.isBusy)
        .onChange(of: model.installDeclined) { _, declined in
            if declined { AccessibilityNotification.Announcement("VPN configuration not added.").post() }
        }
        .onChange(of: model.installError) { _, error in
            if error != nil { AccessibilityNotification.Announcement("Couldn’t add the VPN configuration.").post() }
        }
    }

    private func actions(large: Bool) -> some View {
        VStack(spacing: 12) {
            if !large { outcome }

            Button {
                Task { if await model.install() { dismiss() } }
            } label: {
                Group {
                    if model.isBusy {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Adding…")
                        }
                    } else {
                        Text("Add VPN configuration")
                    }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .tint(Color.wgAccentFill)
            .disabled(model.isBusy)

            if !large {
                notNowButton
                footnote
            }
        }
        .padding(.horizontal, 24)
        .padding(.top, 12)
        .padding(.bottom, 16)
        .frame(maxWidth: .infinity)
        .background(.bar)
    }

    private var notNowButton: some View {
        Button {
            dismiss()
        } label: {
            // Borderless adds no padding of its own: the frame gives the 44 pt target.
            Text("Not now")
                .frame(maxWidth: .infinity, minHeight: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .disabled(model.isBusy)
    }

    private var footnote: some View {
        Text("You can remove it later on the Settings tab or in iOS Settings.")
            .font(.footnote)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
    }

    @ViewBuilder
    private var outcome: some View {
        if model.installDeclined {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text("VPN configuration not added. You can try again now or later from the Status tab.")
                    if let detail = model.installDeclineDetail {
                        Text(detail).font(.caption)
                    }
                }
            } icon: {
                Image(systemName: "info.circle")
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
        } else if let error = model.installError {
            Label {
                Text("Couldn’t add the VPN configuration: \(error)")
                    .foregroundStyle(.primary)
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
            .font(.footnote)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
