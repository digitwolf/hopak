import SwiftUI

/// The text field for the endpoint the owner sets in place of the profile's, as an `ObservableObject`
/// because this toolchain lacks the `State` macro. The check runs when the owner applies the text; once it
/// has failed, it runs again as they type, so the problem goes away as soon as it is fixed.
@MainActor
final class EndpointEditor: ObservableObject {
    @Published private(set) var isEditing = false
    @Published var text = "" {
        didSet {
            if problem != nil, case .failure(let failure) = EndpointInput.check(text) {
                problem = failure.message
            } else {
                problem = nil
            }
        }
    }
    /// Why the text isn't an endpoint; shown under the field.
    @Published private(set) var problem: String?
    /// Set when the field opens, so it takes the focus once it is on screen (and not again when its row
    /// scrolls back into view).
    var focusWhenShown = false

    func begin(with current: String) {
        text = current
        problem = nil
        focusWhenShown = true
        isEditing = true
    }

    func close() {
        isEditing = false
        problem = nil
    }

    /// The endpoint as it is stored, or nil after showing (and having VoiceOver say) why not.
    func validated() -> String? {
        switch EndpointInput.check(text) {
        case .success(let endpoint):
            problem = nil
            return endpoint
        case .failure(let failure):
            problem = failure.message
            AccessibilityNotification.Announcement(failure.message).post()
            return nil
        }
    }
}

/// The endpoint row of a list section, with the actions to change it or go back to the profile's own:
/// the import confirmation page and Settings both use it. `apply` gets the endpoint to save, nil for the
/// profile's, and returns whether it was taken; the field closes only then.
struct EndpointRows: View {
    @ObservedObject var editor: EndpointEditor
    let profile: SpokeProfile
    /// The owner's endpoint in use now; nil when the profile's applies.
    let current: String?
    /// An endpoint to offer in one tap, such as the one the replaced profile used.
    var suggestion: String?
    let disabled: Bool
    let apply: @MainActor (String?) async -> Bool

    /// The field has the keyboard (and so VoiceOver's focus) once it opens.
    @FocusState private var fieldFocused: Bool
    /// VoiceOver goes back to the endpoint row when the field closes, which says the endpoint now set.
    @AccessibilityFocusState private var rowFocused: Bool

    var body: some View {
        KeyValueRow("Endpoint", current ?? profile.endpoint, mono: true,
                    secondary: current == nil ? nil : "Set in wgmesh. The profile has \(profile.endpoint).")
            .accessibilityFocused($rowFocused)
        if editor.isEditing {
            field
            if let problem = editor.problem {
                ProblemLabel(text: problem)
            } else if let note = EndpointInput.meshNote(editor.text, profile: profile) {
                ProblemLabel(text: note)
            }
            Button {
                save()
            } label: {
                Label("Use this endpoint", systemImage: "checkmark")
            }
            .disabled(disabled || editor.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                editor.close()
                rowFocused = true
            }
            .disabled(disabled)
        } else {
            if let current, let note = EndpointInput.meshNote(current, profile: profile) {
                ProblemLabel(text: note)
            }
            Button {
                editor.begin(with: current ?? profile.endpoint)
            } label: {
                Label("Change endpoint", systemImage: "pencil")
            }
            .disabled(disabled)
            .accessibilityHint("Sets the name or address wgmesh uses to reach your hub, in place of the profile’s.")
            if current != nil {
                Button {
                    choose(nil)
                } label: {
                    Label("Use the profile’s endpoint", systemImage: "arrow.uturn.backward")
                }
                .disabled(disabled)
                .accessibilityHint("Goes back to \(profile.endpoint).")
            } else if let suggestion {
                Button {
                    choose(suggestion)
                } label: {
                    Label("Use \(suggestion) as before", systemImage: "clock.arrow.circlepath")
                }
                .disabled(disabled)
                .accessibilityHint("The endpoint you set for the profile this one replaces.")
            }
        }
    }

    private var field: some View {
        TextField("Endpoint", text: $editor.text, prompt: Text(EndpointInput.example))
            .font(.body.monospaced())
            // No URL content type: its suggestions come with a scheme, which an endpoint has none of.
            .keyboardType(.URL)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .submitLabel(.done)
            .onSubmit(save)
            .disabled(disabled)
            .focused($fieldFocused)
            .onAppear {
                guard editor.focusWhenShown else { return }
                editor.focusWhenShown = false
                fieldFocused = true
            }
            .accessibilityLabel("Endpoint")
            .accessibilityHint("Your hub’s name or address and its port, such as \(EndpointInput.example).")
    }

    private func save() {
        guard !disabled, let endpoint = editor.validated() else { return }
        let value = EndpointInput.override(endpoint, profile: profile)
        let editor = self.editor
        let apply = self.apply
        let focusRow = $rowFocused
        Task {
            if await apply(value) {
                editor.close()
                focusRow.wrappedValue = true
            }
        }
    }

    /// A one-tap endpoint (nil: the profile's). The button goes away once it applies, so VoiceOver moves to
    /// the row, which says the endpoint now set.
    private func choose(_ value: String?) {
        let apply = self.apply
        let focusRow = $rowFocused
        Task {
            if await apply(value) { focusRow.wrappedValue = true }
        }
    }
}
