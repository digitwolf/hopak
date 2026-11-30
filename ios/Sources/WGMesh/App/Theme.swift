import SwiftUI
import UIKit

extension Color {
    /// The app's accent: a teal from the mesh family, applied once with `.tint` at the root.
    ///
    /// Defined in code because xtool has no `actool` here, so there is no asset catalog. Every
    /// variant keeps text contrast at 4.5:1 or more on the system backgrounds; Increase Contrast
    /// picks a darker (light mode) or paler (dark mode) variant.
    static let wgAccent = Color(uiColor: UIColor { traits in
        let high = traits.accessibilityContrast == .high
        if traits.userInterfaceStyle == .dark {
            return high ? UIColor(rgb: 0x7FE6EF) : UIColor(rgb: 0x3DD1E0)
        }
        return high ? UIColor(rgb: 0x005F6B) : UIColor(rgb: 0x007A8A)
    })

    /// Fill for `.borderedProminent` buttons in both modes. Those buttons always draw a white
    /// label, and white on the dark-mode accent would be 1.84:1; on this fill it is 5.06:1.
    static let wgAccentFill = Color(uiColor: UIColor(rgb: 0x007A8A))

    /// The Status hero's glyph circle when connected: the Increase Contrast system green, fixed in
    /// both modes. White on it is 4.4:1 (system green gives about 2.2:1).
    static let wgPositiveFill = Color(uiColor: UIColor(rgb: 0x248A3D))

    /// The glyph circle for transitions and warnings: the Increase Contrast system orange, fixed in
    /// both modes. White on it is 5.3:1.
    static let wgCautionFill = Color(uiColor: UIColor(rgb: 0xC93400))
}

private extension UIColor {
    convenience init(rgb: UInt32) {
        self.init(
            red: CGFloat((rgb >> 16) & 0xFF) / 255,
            green: CGFloat((rgb >> 8) & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: 1
        )
    }
}

/// Shape and spacing shared by the Status cards. Lists keep the system insets.
enum Theme {
    static let heroRadius: CGFloat = 20
    static let cardRadius: CGFloat = 16
    static let pagePadding: CGFloat = 16
    static let cardSpacing: CGFloat = 20
    static let cardPadding: CGFloat = 16
    static let rowSpacing: CGFloat = 12
    /// Caps the Status column on iPad, where full-width cards read badly.
    static let maxContentWidth: CGFloat = 640
}
