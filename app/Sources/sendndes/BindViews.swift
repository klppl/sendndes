import AppCore
import SwiftUI

/// Settings > Security: "Bind vault to this Mac" (SPEC 4.7). Off by default; each direction asks for proof.
struct BindSection: View {
    @Bindable var model: AppModel
    @State private var sheet: Sheet?

    enum Sheet: Identifiable { case bind, unbind; var id: Self { self } }

    static let loginKeychainWarning = "This build cannot use the data-protection keychain. Binding will store the device key in the login keychain, protected by your Mac password and included in Time Machine backups."
    static let explanation = "After binding, a new copy of the vault folder requires the device key as well as the passphrase. On another Mac, after reinstalling macOS, or if this Mac's Keychain is reset, you need your recovery key."

    var body: some View {
        Section {
            Toggle("Bind vault to this Mac", isOn: Binding(
                get: { model.vaultBound == true },
                set: { on in sheet = on ? .bind : .unbind }))
                .disabled(model.lockState != .unlocked || model.sessionFromRecoveryKey || model.bindBusy
                          || (model.vaultBound == true && !model.deviceKeyHere))
            if model.vaultBound == true, model.deviceKeyHere, let loc = model.deviceKeyLocation {
                LabeledContent("Device key stored in") { Text(verbatim: loc.label).multilineTextAlignment(.trailing) }
            }
            if model.vaultBound == true && !model.deviceKeyHere {
                Text(verbatim: "This vault is bound to another Mac. Open it with the recovery key and set a new passphrase to remove the binding.")
                    .font(.callout)
            } else if model.lockState != .unlocked {
                Text("Unlock the vault to change this.").font(.callout).foregroundStyle(.secondary)
            } else if model.sessionFromRecoveryKey {
                Text("Set a new passphrase first.").font(.callout).foregroundStyle(.secondary)
            }
            if let m = model.bindMessage { Text(verbatim: m).font(.callout) }
        } footer: {
            Text(Self.explanation).font(.caption).foregroundStyle(.secondary)
        }
        .sheet(item: $sheet) { which in
            switch which {
            case .bind: BindSheet(model: model) { sheet = nil }
            case .unbind: UnbindSheet(model: model) { sheet = nil }
            }
        }
    }
}

/// Turning it on: the passphrase and the recovery key, so the vault never depends on this Mac unless the
/// user can still open it without it.
struct BindSheet: View {
    @Bindable var model: AppModel
    let close: () -> Void
    @State private var pass = ""
    @State private var key = ""
    @State private var allowLoginKeychain = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetHeader(mood: model.bindBusy ? .working : .happy, title: "Bind vault to this Mac")
            Text(BindSection.explanation)
                .label(.body).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
            Text("Type your passphrase and your recovery key. The recovery key is the only way into this vault from anywhere else, so check that you have it before the vault depends on this Mac.")
                .label(.callout).foregroundStyle(Theme.inkSoft).fixedSize(horizontal: false, vertical: true)
            if model.bindingNeedsLoginKeychain {
                Text(BindSection.loginKeychainWarning).foregroundStyle(Theme.tomatoText)
                Toggle("Use the login keychain", isOn: $allowLoginKeychain)
            }
            SecureField("Passphrase", text: $pass)
            SecureField("Recovery key (XXXX-XXXX-…)", text: $key)
                .font(.system(.body, design: .monospaced)).autocorrectionDisabled()
            if let m = model.bindMessage { Text(verbatim: m).font(.callout) }
            HStack {
                if model.bindBusy { ProgressView().controlSize(.small); Text("Binding… don't lock the vault.").font(.callout) }
                Spacer()
                Button("Cancel") { finish() }.keyboardShortcut(.cancelAction).disabled(model.bindBusy)
                Button("Bind") { bind() }.keyboardShortcut(.defaultAction)
                    .disabled(pass.isEmpty || key.isEmpty || model.bindBusy || (model.bindingNeedsLoginKeychain && !allowLoginKeychain))
            }
        }
        .padding(24).frame(width: 520)
        .background(Theme.paper)
        .interactiveDismissDisabled()
        .background(RecoveryWindowProtection())
        .onAppear { model.bindMessage = nil }
        .onChange(of: model.lockState) { _, s in if s != .unlocked { finish() } }
    }

    private func bind() {
        let (p, k) = (pass, key)
        Task {
            if await model.bindToThisMac(passphrase: p, recoveryKey: k, allowLoginKeychain: allowLoginKeychain) { finish() }
        }
    }

    private func finish() { pass = ""; key = ""; close() }
}

/// Turning it off: the passphrase (the device key comes from the Keychain).
struct UnbindSheet: View {
    @Bindable var model: AppModel
    let close: () -> Void
    @State private var pass = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetHeader(mood: model.bindBusy ? .working : .happy, title: "Unbind vault from this Mac")
            Text("Afterwards the passphrase alone opens the vault again, on any Mac and from any copy of the vault folder made from now on. Copies made while it was bound still need this Mac or the recovery key.")
                .label(.body).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
            SecureField("Passphrase", text: $pass).onSubmit { if !pass.isEmpty { unbind() } }
            if let m = model.bindMessage { Text(verbatim: m).font(.callout) }
            HStack {
                if model.bindBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel") { finish() }.keyboardShortcut(.cancelAction).disabled(model.bindBusy)
                Button("Unbind") { unbind() }.keyboardShortcut(.defaultAction).disabled(pass.isEmpty || model.bindBusy)
            }
        }
        .padding(24).frame(width: 480)
        .background(Theme.paper)
        .interactiveDismissDisabled()
        .onAppear { model.bindMessage = nil }
        .onChange(of: model.lockState) { _, s in if s != .unlocked { finish() } }
    }

    private func unbind() {
        let p = pass
        Task { if await model.unbindFromThisMac(passphrase: p) { finish() } }
    }

    private func finish() { pass = ""; close() }
}

/// The lock screen's way in without the passphrase (or without the Mac a vault is bound to).
struct RecoveryUnlockSheet: View {
    @Bindable var model: AppModel
    let close: () -> Void
    @State private var key = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetHeader(mood: .happy, title: "Unlock with the recovery key")
            Text("The recovery key opens the vault on any Mac, without the passphrase. Afterwards you can set a new passphrase.")
                .label(.body).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
            SecureField("XXXX-XXXX-…", text: $key)
                .font(.system(.body, design: .monospaced)).autocorrectionDisabled()
                .onSubmit { unlock() }
            HStack {
                Spacer()
                Button("Cancel") { finish() }.keyboardShortcut(.cancelAction)
                Button("Unlock") { unlock() }.keyboardShortcut(.defaultAction).disabled(key.isEmpty)
            }
        }
        .padding(24).frame(width: 520)
        .background(Theme.paper)
        .background(RecoveryWindowProtection())
    }

    private func unlock() {
        guard !key.isEmpty else { return }
        let k = key
        finish()
        Task { await model.unlock(recoveryKey: k) }
    }

    private func finish() { key = ""; close() }
}

/// Set a new passphrase and choose the binding after a recovery-key unlock.
struct NewPassphraseSheet: View {
    @Bindable var model: AppModel
    @State private var draft = NewPassphraseDraft()
    @State private var bindAgain = true
    @State private var confirmUnbound = false
    @State private var allowLoginKeychain = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            SheetHeader(mood: model.changingPassphrase ? .working : .happy, title: "Set a new passphrase")
            Text("You opened the vault with the recovery key. Choose a passphrase for everyday unlocking. Your files and your recovery key stay the same.")
                .label(.body).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
            if model.vaultBound == true {
                Text(model.deviceKeyHere ? "This Mac keeps its existing binding." : bindHere ? "The new passphrase binds the vault to this Mac." : "The new passphrase removes the binding to the other Mac.")
                    .label(.callout).foregroundStyle(Theme.inkSoft).fixedSize(horizontal: false, vertical: true)
            }
            NewPassphraseFields(draft: $draft, submit: save).disabled(model.changingPassphrase)
            if model.bindAvailable && !model.deviceKeyHere {
                Toggle("Bind the vault to this Mac", isOn: $bindAgain).toggleStyle(.checkbox)
                if bindAgain {
                    if model.bindingNeedsLoginKeychain {
                        Text(BindSection.loginKeychainWarning).foregroundStyle(Theme.tomatoText)
                        Toggle("Use the login keychain", isOn: $allowLoginKeychain)
                    }
                    Text(BindSection.explanation).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if model.recoveryBindingMissing {
                Text("This Mac previously bound the vault. The binding is missing from vault.json.")
                    .foregroundStyle(Theme.tomatoText)
                if !bindHere {
                    Toggle("Save an unbound vault anyway", isOn: $confirmUnbound).toggleStyle(.checkbox)
                }
            }
            if let m = model.newPassphraseMessage { Text(verbatim: m).font(.callout) }
            if let m = model.bindMessage { Text(verbatim: m).font(.callout) }
            HStack {
                Spacer()
                Button("Later") { model.dismissNewPassphrase() }.keyboardShortcut(.cancelAction).disabled(model.changingPassphrase)
                Button(model.changingPassphrase ? "Saving…" : "Set passphrase") { save() }.keyboardShortcut(.defaultAction)
                    .disabled(!draft.ready || model.changingPassphrase || (requiresKeychainConsent && !allowLoginKeychain) || requiresUnboundConsent)
            }
        }
        .padding(24).frame(width: 540)
        .background(Theme.paper)
        .interactiveDismissDisabled()
        .onAppear { if draft.passphrase.isEmpty { draft.generate() } }
    }

    private var bindHere: Bool { model.bindAvailable && bindAgain }

    private var requiresUnboundConsent: Bool {
        model.recoveryBindingMissing && !bindHere && !confirmUnbound
    }

    private var requiresKeychainConsent: Bool {
        model.bindAvailable && !model.deviceKeyHere && bindAgain && model.bindingNeedsLoginKeychain
    }

    private func save() {
        guard draft.ready, !requiresUnboundConsent, !requiresKeychainConsent || allowLoginKeychain else { return }
        let (n, r, b) = (draft.passphrase, draft.repeated, bindHere)
        Task {
            if await model.setPassphraseAfterRecovery(new: n, repeated: r, bindAgain: b, allowLoginKeychain: allowLoginKeychain, confirmUnbound: confirmUnbound) { draft = NewPassphraseDraft() }
        }
    }
}
