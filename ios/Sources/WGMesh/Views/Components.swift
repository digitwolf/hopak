import NetworkExtension
import SwiftUI
import UIKit

// MARK: - Card

/// A titled tile on `secondarySystemBackground`, the building block of the Status tab.
struct Card<Content: View>: View {
    var title: String?
    var footer: String?
    var radius: CGFloat = Theme.cardRadius
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.rowSpacing) {
            if let title {
                Text(title)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
            }
            content
            if let footer {
                Text(footer)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(Theme.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: radius, style: .continuous))
    }
}

// MARK: - Status hero

/// The Status tab's top card: the state as a glyph and words, and the one control that fits it
/// (the VPN toggle, or a button to add a profile or retry).
struct StatusHero: View {
    @EnvironmentObject private var model: TunnelModel
    @EnvironmentObject private var nav: RootNavigation
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let state = model.heroState
        Card(radius: Theme.heroRadius) {
            topRow(state)
            if hasControl(state) {
                Divider()
                control(state)
            }
        }
        .animation(reduceMotion ? nil : .smooth, value: state)
    }

    // MARK: Glyph and text

    private func topRow(_ state: HeroState) -> some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 12))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 14))
        return layout {
            glyph(state)
            VStack(alignment: .leading, spacing: 4) {
                Text(state.title)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.primary)
                    .contentTransition(.opacity)
                subtitle(state)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("VPN status")
        .accessibilityValue(spokenValue(state))
    }

    /// A circle that grows with the text: an invisible square `circle` symbol sets its size, and
    /// the state symbol sits on top. Off is grey, on is green, transitions are orange. Reduce
    /// Motion removes the pulse and the bounce; the bounce plays only for a connection the user
    /// started.
    private func glyph(_ state: HeroState) -> some View {
        Image(systemName: "circle")
            .font(.title)
            .imageScale(.large)
            .hidden()
            .overlay {
                if let symbol = state.symbol {
                    Image(systemName: symbol)
                        .font(.title)
                        .imageScale(.large)
                        .foregroundStyle(state.tone == .neutral ? AnyShapeStyle(.secondary) : AnyShapeStyle(.white))
                        .contentTransition(.symbolEffect(.replace))
                        .symbolEffect(.pulse, options: .repeating, isActive: state.isTransitional)
                        .symbolEffect(.bounce, value: model.userConnectCount)
                        .symbolEffectsRemoved(reduceMotion)
                } else {
                    ProgressView()
                }
            }
            .padding(14)
            .background(Circle().fill(circleFill(state)))
            // Decorative: the title says the same. Capped so it does not crowd the text at AX sizes.
            .dynamicTypeSize(...DynamicTypeSize.accessibility2)
            .accessibilityHidden(true)
    }

    private func circleFill(_ state: HeroState) -> Color {
        state.tone.fill
    }

    @ViewBuilder
    private func subtitle(_ state: HeroState) -> some View {
        if case .vpn(.connected) = state, let since = model.connectedDate {
            // A live timer; VoiceOver hears the start time instead of ticking digits.
            Text("For \(since, style: .timer)")
                .font(.subheadline.monospacedDigit())
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
        } else if let text = subtitleText(state) {
            Text(text)
                .font(.subheadline.monospacedDigit())
                .foregroundStyle(.secondary)
                .contentTransition(.opacity)
        }
    }

    /// The plain-text subtitle; after an unexpected stop or a start iOS began that failed, the reason.
    private func subtitleText(_ state: HeroState) -> String? {
        if case .vpn(.disconnected) = state, let reason = model.lastStopReason {
            return reason
        }
        return state.subtitle
    }

    private func spokenValue(_ state: HeroState) -> String {
        var value = state.title
        if case .vpn(.connected) = state, let since = model.connectedDate {
            value += ", since \(since.formatted(date: .omitted, time: .shortened))"
        } else if let subtitle = subtitleText(state) {
            value += ". \(subtitle)"
        }
        return value
    }

    // MARK: Control

    private func hasControl(_ state: HeroState) -> Bool {
        state != .loading
    }

    @ViewBuilder
    private func control(_ state: HeroState) -> some View {
        switch state {
        case .loading:
            EmptyView()
        case .loadFailed:
            Button { Task { await model.load() } } label: {
                Text("Try again").frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
        case .notSetUp, .noProfile:
            Button { nav.profileSheet = .add } label: {
                Text("Add profile").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .tint(Color.wgAccentFill)
            .accessibilityHint("Scan, paste or import the profile your hub printed.")
        case .notSelected, .otherBuild, .vpn:
            vpnToggle
        }
    }

    /// Shows the side just requested until the system status reaches it, then the status itself,
    /// so a start that fails or is refused snaps back to off by itself. Stays enabled while
    /// connecting, so a slow start can be cancelled, as in iOS Settings.
    private var vpnToggle: some View {
        let model = self.model
        let isOn = Binding(
            get: { model.requestedOn ?? model.status.isOn },
            set: { model.requestVPN($0) }
        )
        return Toggle(isOn: isOn) {
            Text("VPN").font(.headline)
        }
        // The colour of the VPN switch in iOS Settings; green means connected throughout the app.
        .tint(.green)
        .disabled(model.status == .disconnecting || model.isBusy)
        .accessibilityHint("Turns the wgmesh tunnel on or off.")
    }
}

// MARK: - Rows

/// One diagnostic result: a level symbol beside a title and a one-line explanation.
struct CheckRow: View {
    let check: Check

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: check.level.symbol)
                .font(.title3)
                .foregroundStyle(check.level.style)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(check.title).font(.body)
                Text(check.detail)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(check.title)
        .accessibilityValue(check.detail == check.level.spokenWord
            ? check.detail : "\(check.level.spokenWord). \(check.detail)")
    }
}

/// A label and its value: side by side when they fit on one line, otherwise stacked (always at
/// accessibility text sizes, for long values such as identifiers, and for values of several lines, which
/// the one-line side-by-side row would cut to their first line). The value is selectable, and VoiceOver
/// offers a Copy action, since the combined element hides the selection.
struct KeyValueRow: View {
    let key: String
    let value: String
    var mono = false
    var stacked = false
    /// A second value line, e.g. "in 6 days" under an expiry date.
    var secondary: String?
    /// What VoiceOver says for the value when the text reads badly aloud ("12 s ago").
    var spokenValue: String?

    @Environment(\.dynamicTypeSize) private var typeSize

    init(_ key: String, _ value: String, mono: Bool = false, stacked: Bool = false, secondary: String? = nil,
         spokenValue: String? = nil) {
        self.key = key
        self.value = value
        self.mono = mono
        self.stacked = stacked || value.contains("\n")
        self.secondary = secondary
        self.spokenValue = spokenValue
    }

    var body: some View {
        Group {
            if stacked || typeSize.isAccessibilitySize {
                verticalRow
            } else {
                // Stacks as soon as the side-by-side row would wrap.
                ViewThatFits(in: .horizontal) {
                    horizontalRow
                    verticalRow
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityAction(named: "Copy") { UIPasteboard.general.string = value }
    }

    private var horizontalRow: some View {
        HStack(alignment: .center) {
            Text(key).lineLimit(1)
            Spacer(minLength: 12)
            VStack(alignment: .trailing, spacing: 2) {
                valueText.lineLimit(1)
                if let secondary {
                    secondaryText(secondary).lineLimit(1)
                }
            }
        }
    }

    private var verticalRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(key)
            VStack(alignment: .leading, spacing: 2) {
                valueText
                if let secondary {
                    secondaryText(secondary)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var valueText: some View {
        Text(value)
            .font(valueFont)
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
            .accessibilityLabel(spokenValue.map { Text($0) } ?? Text(value))
    }

    private func secondaryText(_ text: String) -> some View {
        Text(text)
            .font(.footnote)
            .foregroundStyle(.secondary)
    }

    private var valueFont: Font {
        switch (mono, stacked) {
        case (true, true): .footnote.monospaced()
        case (true, false): .body.monospaced()
        default: .body
        }
    }
}

// MARK: - Memory gauge

/// The extension's footprint against the limit iOS enforces (about 50 MiB), coloured by the
/// project's targets: green below 20 MiB, orange to 30 MiB, red above. The zone is also written
/// out under the bar, with its own symbol, so colour is never the only carrier.
struct MemoryGauge: View {
    let sample: MemorySample
    /// The reading is from an earlier connection.
    let stale: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private enum Zone {
        case underTarget, overTarget, overLimit

        init(_ mib: Double) {
            self = mib < 20 ? .underTarget : (mib < 30 ? .overTarget : .overLimit)
        }

        var text: String {
            switch self {
            case .underTarget: "Under the 20 MiB target"
            case .overTarget: "Over the 20 MiB target"
            case .overLimit: "Over the 30 MiB test limit"
            }
        }

        var symbol: String {
            switch self {
            case .underTarget: "checkmark.circle.fill"
            case .overTarget: "exclamationmark.triangle.fill"
            case .overLimit: "xmark.octagon.fill"
            }
        }

        var color: Color {
            switch self {
            case .underTarget: .green
            case .overTarget: .orange
            case .overLimit: .red
            }
        }
    }

    var body: some View {
        let mib = sample.footprintMiB
        let zone = Zone(mib)
        VStack(alignment: .leading, spacing: 8) {
            Gauge(value: min(max(mib, 0), 50), in: 0...50) {
                Text(stale ? "Last reading" : "In use")
            } currentValueLabel: {
                Text("\(mib, specifier: "%.1f") MiB")
            } minimumValueLabel: {
                Text("0")
            } maximumValueLabel: {
                Text("50 MiB")
            }
            .gaugeStyle(.linearCapacity)
            .tint(zone.color)
            .animation(reduceMotion ? nil : .smooth, value: mib)

            Label {
                Text(zone.text).foregroundStyle(.secondary)
            } icon: {
                Image(systemName: zone.symbol).foregroundStyle(zone.color)
            }
            .font(.footnote)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Extension memory")
        .accessibilityValue(spokenValue(mib, zone))
    }

    private func spokenValue(_ mib: Double, _ zone: Zone) -> String {
        let amount = String(format: "%.1f megabytes", mib)
        if stale {
            return "Last reading, \(amount), from an earlier connection. \(zone.text). Limit about 50."
        }
        return "\(amount) in use. \(zone.text). Limit about 50."
    }
}

// MARK: - Toolbar pill

/// The VPN state in the Diagnostics and Settings toolbars; tapping it shows the Status tab.
/// No background of its own: iOS 26 draws toolbar items in Liquid Glass.
struct StatusPill: View {
    @EnvironmentObject private var model: TunnelModel
    @EnvironmentObject private var nav: RootNavigation

    var body: some View {
        let state = model.heroState
        Button {
            nav.tab = .status
        } label: {
            HStack(spacing: 6) {
                Circle()
                    .fill(state.tone.color)
                    .frame(width: 8, height: 8)
                    .accessibilityHidden(true)
                Text(state.pillText)
                    .font(.footnote.weight(.medium))
            }
            // Bar items stop growing here; the Large Content Viewer shows the rest.
            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .accessibilityShowsLargeContentViewer()
        .accessibilityLabel("VPN status")
        .accessibilityValue(state.pillText)
        .accessibilityHint("Shows the Status tab.")
    }
}

// MARK: - Onboarding row

/// A symbol beside a headline and a short text, for the Onboarding sheet. The symbol's column
/// scales with the text; at accessibility sizes the symbol sits above the text instead.
struct FeatureRow: View {
    let symbol: String
    let title: String
    let text: String

    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .title2) private var symbolWidth: CGFloat = 36

    init(symbol: String, title: String, text: String) {
        self.symbol = symbol
        self.title = title
        self.text = text
    }

    var body: some View {
        let stacked = typeSize.isAccessibilitySize
        let layout = stacked
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .top, spacing: 16))
        layout {
            Image(systemName: symbol)
                .font(.title2)
                .foregroundStyle(.tint)
                .frame(width: stacked ? nil : symbolWidth)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.headline)
                Text(text)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
