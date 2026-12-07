import SwiftUI
import UIKit

/// "Welcome to hopak", the first page of the profile sheet at the first launch: what hopak does, where the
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
                HopakLogoBadge(size: 68)

                VStack(alignment: .leading, spacing: 12) {
                    Text("Welcome to Hopak")
                        .font(.largeTitle.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text("Hopak connects this \(device) directly to your own Linux hub over WireGuard or Post-Quantum QUIC—with no cloud account and no third party holding your keys.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 24) {
                    FeatureRow(
                        symbol: "terminal",
                        title: "1. Issue a profile on your hub",
                        text: "On your Linux hub, run sudo hopak admin device add my-phone. "
                            + "It prints a scannable QR code and matching WireGuard configuration."
                    )
                    FeatureRow(
                        symbol: "qrcode.viewfinder",
                        title: "2. Scan, paste or import it",
                        text: "Hopak shows what it will set up before anything is saved. Your private key stays "
                            + "on this \(device), sealed in the Secure Enclave and tunnel Keychain."
                    )
                    FeatureRow(
                        symbol: "hand.raised",
                        title: "3. Allow iOS VPN permission",
                        text: "When you confirm, iOS asks you to allow a VPN configuration and may ask for your "
                            + "passcode. Only traffic to your private mesh goes through the tunnel, unless your "
                            + "profile enables the internet exit."
                    )
                }

                VStack(alignment: .leading, spacing: 8) {
                    Label("Don’t have a hub yet?", systemImage: "server.rack")
                        .font(.subheadline.weight(.semibold))
                    Text("Create one in three commands on any Ubuntu or Debian host:")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Text("sudo hopak admin init --name hub --endpoint vpn.example.net\nsudo hopak setup --ufw\nsudo hopak admin device add my-phone")
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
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
