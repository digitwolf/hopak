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
        .accessibilityHint("Turns the hopak tunnel on or off.")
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

// MARK: - Brand emblem

/// Vector Hopak emblem (45° Sovereign Mesh-H + Lattice Shield + Amber Authority Key), drawn natively
/// in code because xtool builds without an `.xcassets` asset catalog.
struct HopakLogoBadge: View {
    var size: CGFloat = 68

    var body: some View {
        Canvas { context, canvasSize in
            let s = min(canvasSize.width, canvasSize.height) / 1024.0
            func poly(_ pts: [(CGFloat, CGFloat)]) -> Path {
                var path = Path()
                guard let first = pts.first else { return path }
                path.move(to: CGPoint(x: first.0 * s, y: first.1 * s))
                for pt in pts.dropFirst() {
                    path.addLine(to: CGPoint(x: pt.0 * s, y: pt.1 * s))
                }
                path.closeSubpath()
                return path
            }

            let rect = CGRect(origin: .zero, size: canvasSize)
            let corner = 224.0 * s
            let bgPath = Path(roundedRect: rect, cornerRadius: corner, style: .continuous)
            context.fill(
                bgPath,
                with: .linearGradient(
                    Gradient(colors: [
                        Color(red: 0.086, green: 0.157, blue: 0.322),
                        Color(red: 0.043, green: 0.082, blue: 0.188),
                        Color(red: 0.024, green: 0.043, blue: 0.098),
                    ]),
                    startPoint: CGPoint(x: 160 * s, y: 64 * s),
                    endPoint: CGPoint(x: 864 * s, y: 960 * s)
                )
            )
            context.stroke(
                Path(roundedRect: rect.insetBy(dx: 8 * s, dy: 8 * s), cornerRadius: 216 * s, style: .continuous),
                with: .color(Color(red: 0.478, green: 0.635, blue: 0.969).opacity(0.24)),
                lineWidth: max(1, 16 * s)
            )

            let topChev = poly([(356, 300), (512, 144), (668, 300), (612, 356), (512, 256), (412, 356)])
            let botChev = poly([(356, 724), (512, 880), (668, 724), (612, 668), (512, 768), (412, 668)])
            let shieldShade = GraphicsContext.Shading.linearGradient(
                Gradient(colors: [
                    Color(red: 0.576, green: 0.773, blue: 0.992).opacity(0.76),
                    Color(red: 0.114, green: 0.306, blue: 0.847).opacity(0.76),
                ]),
                startPoint: CGPoint(x: 512 * s, y: 144 * s),
                endPoint: CGPoint(x: 512 * s, y: 880 * s)
            )
            context.fill(topChev, with: shieldShade)
            context.fill(botChev, with: shieldShade)

            let leftPts: [(CGFloat, CGFloat)] = [
                (192, 298), (302, 188), (302, 366), (391, 455),
                (334, 512), (391, 569), (302, 658), (302, 836), (192, 726),
            ]
            let rightPts = leftPts.map { (1024 - $0.0, $0.1) }
            let wingShade = GraphicsContext.Shading.linearGradient(
                Gradient(colors: [
                    Color(red: 0.878, green: 0.949, blue: 0.996),
                    Color(red: 0.298, green: 0.765, blue: 0.980),
                    Color(red: 0.145, green: 0.388, blue: 0.922),
                ]),
                startPoint: CGPoint(x: 512 * s, y: 188 * s),
                endPoint: CGPoint(x: 512 * s, y: 836 * s)
            )
            context.fill(poly(leftPts), with: wingShade)
            context.fill(poly(rightPts), with: wingShade)

            let dia = poly([(512, 380), (644, 512), (512, 644), (380, 512)])
            context.fill(
                dia,
                with: .linearGradient(
                    Gradient(colors: [
                        Color(red: 1.000, green: 0.894, blue: 0.710),
                        Color(red: 0.976, green: 0.518, blue: 0.231),
                        Color(red: 0.851, green: 0.306, blue: 0.078),
                    ]),
                    startPoint: CGPoint(x: 400 * s, y: 400 * s),
                    endPoint: CGPoint(x: 624 * s, y: 624 * s)
                )
            )
            let spark = poly([(512, 466), (558, 512), (512, 558), (466, 512)])
            context.fill(spark, with: .color(Color(red: 1.0, green: 0.969, blue: 0.929)))
        }
        .frame(width: size, height: size)
        .shadow(color: .black.opacity(0.22), radius: 8, y: 4)
        .accessibilityHidden(true)
    }
}
