import SwiftUI
import UIKit

/// "Welcome to wgmesh", the first page of the profile sheet at the first launch: what wgmesh does, where the
/// profile comes from, and the VPN permission explained before iOS asks for it (HIG: explain first). The
/// prompt itself comes on the confirmation page, which says so again when it is reached another way.
///
/// At accessibility text sizes only the primary button stays pinned at the bottom; Not now and the
/// footnote scroll with the text.
struct OnboardingView: View {
    @EnvironmentObject private var flow: ProfileFlow
    @EnvironmentObject private var nav: RootNavigation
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
                    Text("wgmesh connects this \(device) to your hub over WireGuard, so you can reach the hub from anywhere, on Wi-Fi or cellular.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 24) {
                    FeatureRow(
                        symbol: "terminal",
                        title: "Get a profile from your hub",
                        text: "On the hub, run sudo wgmesh admin device add with a name for this \(device). "
                            + "It prints a QR code and the same text."
                    )
                    FeatureRow(
                        symbol: "qrcode.viewfinder",
                        title: "Scan, paste or import it",
                        text: "wgmesh shows what it will set up before anything is saved. The private key stays "
                            + "on this \(device), in the tunnel’s own Keychain."
                    )
                    FeatureRow(
                        symbol: "hand.raised",
                        title: "iOS asks first",
                        text: "When you confirm, iOS asks you to allow a VPN configuration and may ask for your "
                            + "passcode. iOS shows the same notice for every VPN app. Only traffic to your mesh "
                            + "goes through the tunnel, unless the profile from your hub includes the internet exit."
                    )
                }

                if large {
                    VStack(spacing: 12) {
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
        .toolbar(.hidden, for: .navigationBar)
    }

    private func actions(large: Bool) -> some View {
        VStack(spacing: 12) {
            Button {
                flow.path.append(.methods)
            } label: {
                Text("Add profile").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .tint(Color.wgAccentFill)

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
            nav.profileSheet = nil
        } label: {
            // Borderless adds no padding of its own: the frame gives the 44 pt target.
            Text("Not now")
                .frame(maxWidth: .infinity, minHeight: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
    }

    private var footnote: some View {
        Text("You can add the profile later from the Status tab, and remove it on the Settings tab or in iOS Settings.")
            .font(.footnote)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
    }
}
