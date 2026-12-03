import Foundation

/// One diagnostic result: a row on the Diagnostics tab and a line in the shared report.
struct Check: Identifiable, Sendable {
    enum Level: Sendable, Equatable {
        case passed, warning, failed, notRun, info

        var symbol: String {
            switch self {
            case .passed: "checkmark.circle.fill"
            case .warning: "exclamationmark.triangle.fill"
            case .failed: "xmark.octagon.fill"
            case .notRun: "circle.dashed"
            case .info: "info.circle"
            }
        }

        /// What VoiceOver says for the symbol, which carries the level visually.
        var spokenWord: String {
            switch self {
            case .passed: "Passed"
            case .warning: "Warning"
            case .failed: "Failed"
            case .notRun: "Not run yet"
            case .info: "Note"
            }
        }

        /// The tag in the plain-text report.
        var reportTag: String {
            switch self {
            case .passed: "[passed]"
            case .warning: "[warning]"
            case .failed: "[failed]"
            case .notRun: "[not run]"
            case .info: "[note]"
            }
        }
    }

    let id: String
    let title: String
    let level: Level
    let detail: String
    /// The reply or probe text the level was derived from; shown in the report, not on screen.
    let raw: String?
}

// MARK: - SwiftUI

#if canImport(SwiftUI)
import SwiftUI

extension Check.Level {
    /// Symbol colour. Colour only reinforces the symbol shape and the words; text never uses it.
    var style: AnyShapeStyle {
        switch self {
        case .passed: AnyShapeStyle(Color.green)
        case .warning: AnyShapeStyle(Color.orange)
        case .failed: AnyShapeStyle(Color.red)
        case .notRun: AnyShapeStyle(.secondary)
        case .info: AnyShapeStyle(.tint)
        }
    }
}
#endif
