import AppKit
import NdesCore
import SwiftUI

struct NewPassphraseDraft {
    var typing = false
    var passphrase = "" {
        didSet { assessment = PassphrasePolicy.assess(passphrase) }
    }
    var confirmation = ""
    private(set) var assessment = PassphrasePolicy.assess("")

    var repeated: String { typing ? confirmation : passphrase }
    var ready: Bool { assessment.refusal == nil && passphrase == repeated }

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
                SecureField("Repeat new passphrase", text: $draft.confirmation)
                    .onSubmit { if draft.ready { submit() } }
                if !draft.passphrase.isEmpty {
                    if let refusal = draft.assessment.refusal {
                        Text(refusal).font(.caption).foregroundStyle(.secondary)
                    } else {
                        Label("Meets the strength requirement", systemImage: "checkmark")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if !draft.confirmation.isEmpty && draft.passphrase != draft.confirmation {
                        Text("The two entries differ.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Button("Use a generated passphrase") {
                    draft.typing = false
                    draft.generate()
                }
            } else {
                Text(draft.passphrase)
                    .font(.body.monospaced())
                    .fixedSize(horizontal: false, vertical: true)
                    .privacySensitive()
                HStack {
                    Button(copiedCount != nil ? "Copied" : "Copy") { copy() }
                        .disabled(draft.passphrase.isEmpty)
                    Button("Generate another") { draft.generate() }
                    Button("Type my own") {
                        draft = NewPassphraseDraft(typing: true)
                    }
                }
                Text("Save this passphrase before continuing.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .onAppear { if !draft.typing && draft.passphrase.isEmpty { draft.generate() } }
        .onChange(of: draft.passphrase) { _, _ in copiedCount = nil }
    }

    private func copy() {
        let item = NSPasteboardItem()
        item.setString(draft.passphrase, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        guard pasteboard.writeObjects([item]) else { return }
        let count = pasteboard.changeCount
        copiedCount = count
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
            if NSPasteboard.general.changeCount == count { NSPasteboard.general.clearContents() }
            if copiedCount == count { copiedCount = nil }
        }
    }
}
