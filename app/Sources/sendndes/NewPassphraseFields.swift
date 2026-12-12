import AppKit
import AppCore
import NdesCore
import SwiftUI

struct NewPassphraseDraft {
    /// You type your own by default; a generated one is only there if you ask for it.
    var typing = true
    var passphrase = "" {
        didSet { assessment = PassphrasePolicy.assess(passphrase) }
    }
    var confirmation = ""
    private(set) var assessment = PassphrasePolicy.assess("")

    var repeated: String { typing ? confirmation : passphrase }
    /// Any non-empty passphrase is allowed; a weak one only gets a warning.
    var ready: Bool { !passphrase.isEmpty && passphrase == repeated }

    mutating func generate() {
        repeat { passphrase = PassphrasePolicy.generate() } while assessment.refusal != nil
        confirmation = ""
    }
}

struct NewPassphraseFields: View {
    @Binding var draft: NewPassphraseDraft
    @State private var copiedCount: Int?
    var submit: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if draft.typing {
                SecureField("New passphrase", text: $draft.passphrase)
                    .textFieldStyle(.roundedBorder).labelsHidden()
                SecureField("Type it again", text: $draft.confirmation)
                    .textFieldStyle(.roundedBorder).labelsHidden()
                    .onSubmit { if draft.ready { submit() } }
                if !draft.passphrase.isEmpty {
                    StrengthMeter(passphrase: draft.passphrase)
                    if !draft.confirmation.isEmpty && draft.passphrase != draft.confirmation {
                        Text("The two entries differ.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Button("Or let the app make one up for you") {
                    draft.typing = false
                    draft.generate()
                }
                .buttonStyle(.link).font(.caption)
            } else {
                Text(draft.passphrase)
                    .font(.body.monospaced())
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 10).padding(.vertical, 8)
                    .background(Theme.card, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Theme.ink.opacity(0.35), lineWidth: 1))
                    .privacySensitive()
                StrengthMeter(passphrase: draft.passphrase)
                HStack {
                    Button(copiedCount != nil ? "Copied" : "Copy") { copy() }
                        .disabled(draft.passphrase.isEmpty)
                    Button("Generate another") { draft.generate() }
                    Button("Type my own instead") {
                        draft = NewPassphraseDraft()
                    }
                }
                Text("Generated for you. Write it down or put it in your password manager: nobody can reset it.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .onChange(of: draft.passphrase) { _, _ in copiedCount = nil }
    }

    private func copy() {
        guard let count = ViewerPasteboard.copyProtected(draft.passphrase) else { return }
        copiedCount = count
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
            ViewerPasteboard.clearIfOurs(matching: count)
            if copiedCount == count { copiedCount = nil }
        }
    }
}

/// How strong the new passphrase is, as four chunky segments and a cheeky name. Only a guide: any
/// passphrase can be used. The estimate is plain length and character mix (`PassphraseStrength`).
struct StrengthMeter: View {
    let passphrase: String

    private struct Style {
        let name: String
        let quip: String
        let tint: Color
    }

    private static let styles: [PassphraseStrength.Level: Style] = [
        .weak: Style(name: "WEAK", quip: "barely covered, anyone could peek", tint: Theme.tomato),
        .medium: Style(name: "MEDIUM", quip: "a little cheeky, still see-through", tint: Theme.amber),
        .strong: Style(name: "STRONG", quip: "fully dressed and locked up", tint: Theme.mint),
        .naughty: Style(name: "N*UGHTY STRONG", quip: "nobody's seeing these n*des", tint: Theme.pink),
    ]

    var body: some View {
        let result = PassphraseStrength.assess(passphrase)
        let index = result.level.rawValue
        let style = Self.styles[result.level]!
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 4) {
                ForEach(PassphraseStrength.Level.allCases, id: \.self) { l in
                    let on = l.rawValue <= index
                    Capsule()
                        .fill(on ? style.tint : Theme.ink.opacity(0.08))
                        .overlay(Capsule().strokeBorder(Theme.ink.opacity(on ? 0.9 : 0.25), lineWidth: 1.5))
                        .frame(height: 9)
                }
            }
            HStack(spacing: 6) {
                Text(verbatim: style.name).font(.system(size: 11, weight: .black, design: .rounded)).tracking(0.8)
                    .foregroundStyle(Theme.onAccent)
                    .padding(.horizontal, 7).padding(.vertical, 2)
                    .background(style.tint, in: Capsule())
                    .overlay(Capsule().strokeBorder(Theme.ink, lineWidth: 1.5))
                if result.level == .naughty { Image(systemName: "sparkles").font(.caption.bold()).foregroundStyle(Theme.pink) }
                Text(verbatim: style.quip).font(.caption.weight(.medium)).foregroundStyle(Theme.inkSoft)
            }
            if let tip = result.tip {
                Label { Text(verbatim: tip) } icon: { Image(systemName: "lightbulb.fill").foregroundStyle(Theme.sun) }
                    .font(.caption).foregroundStyle(Theme.inkSoft)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .animation(.snappy(duration: 0.2), value: index)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Passphrase strength")
        .accessibilityValue([style.name.replacingOccurrences(of: "*", with: "a").capitalized, result.tip].compactMap { $0 }.joined(separator: ". "))
    }
}
