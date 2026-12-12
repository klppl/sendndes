import AppCore
import AppKit
import SwiftUI

/// The ⌘, window. Each control saves where it stands; only the server address and token have a Save
/// button, because they are checked together.
struct SettingsView: View {
    @Bindable var model: AppModel

    var body: some View {
        TabView {
            GeneralTab(model: model).tabItem { Label("General", systemImage: "gearshape") }
            ServerTab(model: model).tabItem { Label("Server", systemImage: "network") }
            DevicesTab(model: model).tabItem { Label("Devices", systemImage: "iphone") }
            SecurityTab(model: model).tabItem { Label("Security", systemImage: "lock.shield") }
        }
        .frame(width: 540)
        .tint(Theme.pink)
    }
}

private struct GeneralTab: View {
    @Bindable var model: AppModel

    private static let lockChoices = [1, 5, 10, 15, 30, 60, 120]

    var body: some View {
        Form {
            Section {
                LabeledContent("Vault folder") {
                    HStack {
                        Text(verbatim: model.vaultPath.isEmpty ? "None" : model.vaultPath)
                            .lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                        Button("Change…") { FilePanels.openExistingVault(model) }
                    }
                }
            } footer: {
                Text("Changing the folder locks the current vault.").font(.caption).foregroundStyle(.secondary)
            }
            Section {
                Picker("Lock after", selection: $model.autoLockMinutes) {
                    ForEach(Self.lockChoices + (Self.lockChoices.contains(model.autoLockMinutes) ? [] : [model.autoLockMinutes]), id: \.self) {
                        Text("\($0) min without activity").tag($0)
                    }
                }
            } footer: {
                Text("The vault also locks at once when the Mac sleeps, the screen locks or you switch user. Waiting for inactivity never interrupts a running transfer.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section {
                Toggle("Remember recent vaults on this Mac", isOn: $model.rememberVaults)
                Toggle("Bring in new files from the inbox while the vault is unlocked", isOn: $model.autoPull)
            }
        }
        .formStyle(.grouped)
    }
}

private struct ServerTab: View {
    @Bindable var model: AppModel

    var body: some View {
        Form {
            Section {
                ConnectBox(model: model)
            } header: {
                Text("Inbox server")
            } footer: {
                Text("Type the address of your server and press Connect. The server shows a code; approve it on the server's web page. Your Mac then keeps its own access in the Keychain, and files are locked on this Mac before they are sent.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section {
                VaultCopySection(model: model)
            } header: {
                Text("Server copy of the vault")
            } footer: {
                Text("When the server keeps a copy (its storage mode is vault), this Mac sends it every change, encrypted as it is here. The server can’t read it. Devices you allow under Devices can then read the vault from the server. This Mac’s vault stays the master copy: keep it, and back it up somewhere other than the server.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section {
                DisclosureGroup("Advanced: enter an access token") {
                    ServerForm(model: model).padding(.top, 6)
                }
            }
        }
        .formStyle(.grouped)
    }

}

private struct SecurityTab: View {
    @Bindable var model: AppModel

    var body: some View {
        Form {
            if model.touchIDAvailable {
                Section {
                    Toggle("Unlock with Touch ID", isOn: Binding(
                        get: { model.touchIDEnabled },
                        set: { $0 ? model.enableTouchID() : model.disableTouchID() }))
                        .disabled(!model.touchIDEnabled && model.lockState != .unlocked)
                    if let m = model.touchIDMessage { Text(verbatim: m).font(.callout) }
                } footer: {
                    Text("The data-protection keychain releases the passphrase only to the current Touch ID enrollment on this Mac. Unlock the vault first to turn it on.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            } else {
                Section("Touch ID") {
                    Text(model.protectedKeychainAvailable
                         ? "Touch ID needs an enrolled fingerprint on this Mac."
                         : "Touch ID needs a build signed with the data-protection keychain entitlement and a matching provisioning profile.")
                }
            }
            BindSection(model: model)
            Section {
                ChangePassphrase(model: model)
            } header: {
                Text("Passphrase")
            }
            Section {
                RecoveryReveal(model: model)
            } header: {
                Text("Recovery key")
            } footer: {
                Text("Anyone who sees the recovery key can open the vault without the passphrase. Show it only when you are writing it down; it hides itself after 30 seconds.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }
}

/// Shows the recovery key again after the passphrase (or Touch ID) is given. Hides itself after 30 seconds,
/// when the window closes, and when the vault locks.
struct RecoveryReveal: View {
    @Bindable var model: AppModel
    @State private var pass = ""
    @State private var key: String?
    @State private var working = false
    @State private var hideTask: Task<Void, Never>?
    @State private var revealTask: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let key, model.lockState == .unlocked {
                Text(verbatim: key).font(.system(.body, design: .monospaced).bold()).textSelection(.disabled).accessibilityHidden(true)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.sun.opacity(0.3), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                Button("Hide") { hide() }.background(RecoveryWindowProtection())
            } else if model.lockState != .unlocked {
                Text("Unlock the vault to show the recovery key.").foregroundStyle(.secondary)
            } else {
                HStack(spacing: 8) {
                    SecureField("Passphrase", text: $pass, prompt: Text("Type your passphrase to show it"))
                        .labelsHidden().onSubmit { reveal(typed: true) }
                    Button("Show") { reveal(typed: true) }.disabled(pass.isEmpty || working)
                    if model.touchIDEnabled {
                        Button { reveal(typed: false) } label: { Image(systemName: "touchid") }
                            .disabled(working).help("Show with Touch ID")
                    }
                }
            }
            if let m = model.recoveryMessage { Text(verbatim: m).font(.callout) }
        }
        .onChange(of: model.lockState) { _, new in if new != .unlocked { hide() } }
        .onDisappear { hide() }
    }

    private func hide() {
        hideTask?.cancel()
        revealTask?.cancel()
        working = false
        key = nil
        pass = ""
    }

    private func reveal(typed: Bool) {
        let p = typed ? pass : nil
        pass = ""
        working = true
        revealTask = Task {
            let k = await model.revealRecoveryKey(passphrase: p)
            guard !Task.isCancelled else { return }
            working = false
            guard let k, model.lockState == .unlocked else { return }
            key = k
            hideTask = Task {
                try? await Task.sleep(nanoseconds: 30_000_000_000)
                if !Task.isCancelled { hide() }
            }
        }
    }
}


/// The Passphrase row in Settings: what it is, and a button that opens the change sheet.
struct ChangePassphrase: View {
    @Bindable var model: AppModel
    @State private var sheet = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            LabeledContent {
                if model.lockState != .unlocked {
                    Text("Unlock the vault first").foregroundStyle(.secondary)
                } else if model.sessionFromRecoveryKey {
                    Button("Set a new one…") { model.offerNewPassphrase() }
                } else {
                    Button("Change…") { model.passphraseMessage = nil; sheet = true }
                }
            } label: {
                Text("Vault passphrase")
                Text(model.sessionFromRecoveryKey && model.lockState == .unlocked
                     ? "You opened the vault with the recovery key this time."
                     : "What you type to unlock the vault.")
            }
            if !sheet, let m = model.passphraseMessage {
                Label { Text(verbatim: m) } icon: { Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.mint) }
                    .font(.callout)
            }
        }
        .sheet(isPresented: $sheet) { ChangePassphraseSheet(model: model, close: { sheet = false }) }
        .onChange(of: model.lockState) { _, state in if state != .unlocked { sheet = false } }
    }
}

/// Change the vault passphrase (`ndes passwd`): confirm the current one, pick the new one, save.
struct ChangePassphraseSheet: View {
    @Bindable var model: AppModel
    let close: () -> Void
    @State private var current = ""
    @State private var draft = NewPassphraseDraft()
    @State private var saved = false

    /// A generated passphrase has to be written down first; a typed one is confirmed by typing it twice.
    private var ready: Bool { !current.isEmpty && draft.ready && (draft.typing || saved) && !model.changingPassphrase }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            SheetHeader(mood: model.changingPassphrase ? .working : (ready ? .smitten : .happy), title: "Change passphrase",
                        subtitle: "Your files and recovery key stay as they are.")
            FieldLabel(title: "1 · Current passphrase") {
                SecureField("The one you unlock with today", text: $current)
                    .textFieldStyle(.roundedBorder).labelsHidden()
            }
            FieldLabel(title: "2 · New passphrase") {
                NewPassphraseFields(draft: $draft, submit: change)
                if !draft.typing {
                    Toggle("I've saved the new passphrase somewhere safe", isOn: $saved)
                        .toggleStyle(.checkbox).padding(.top, 2)
                }
            }
            .disabled(model.changingPassphrase)
            .onChange(of: draft.passphrase) { _, _ in saved = false }
            VStack(alignment: .leading, spacing: 6) {
                if model.touchIDEnabled { Note(text: "Touch ID keeps working: it switches to the new passphrase.") }
                Note(text: "Backups and synced older copies of the vault folder still open with the old passphrase.")
            }
            if let m = model.passphraseMessage { Banner(kind: .error, text: m) }
            HStack(spacing: 10) {
                Spacer()
                Button("Cancel") { model.passphraseMessage = nil; close() }
                    .buttonStyle(.chunky).keyboardShortcut(.cancelAction).disabled(model.changingPassphrase)
                Button(model.changingPassphrase ? "Changing…" : "Change passphrase") { change() }
                    .buttonStyle(.chunkyPrimary).keyboardShortcut(.defaultAction).disabled(!ready)
            }
        }
        .padding(24).frame(width: 540)
        .background(Theme.paper)
        .interactiveDismissDisabled(model.changingPassphrase)
        .onAppear { model.passphraseMessage = nil }
        .onDisappear { current = ""; draft = NewPassphraseDraft() }
    }

    private func change() {
        guard ready else { return }
        let (c, n, a) = (current, draft.passphrase, draft.repeated)
        Task {
            if await model.changePassphrase(current: c, new: n, repeated: a) {
                current = ""
                draft = NewPassphraseDraft()
                close()
            }
        }
    }
}

struct VaultCopySection: View {
    @Bindable var model: AppModel

    var body: some View {
        switch model.vaultCopy {
        case .notOffered:
            Text("This server keeps no copy: files wait on it only until this Mac pulls them. To keep one, set NDESD_STORAGE=vault, or choose “Keep an encrypted copy of the vault” on the server’s admin page.")
                .font(.callout).foregroundStyle(.secondary)
            Button("Check again") { Task { await model.pushVaultCopy() } }
                .disabled(model.pushRunning || !model.tokenIsSet)
        case .unknown, .offered:
            Toggle("Keep the server’s copy up to date", isOn: $model.syncVaultCopy)
            HStack {
                Button(model.pushRunning ? "Updating…" : "Update now") { Task { await model.pushVaultCopy() } }
                    .disabled(model.pushRunning || !model.tokenIsSet)
                if model.massDeletePending {
                    Button("Update anyway", role: .destructive) { Task { await model.pushVaultCopy(allowMassDelete: true) } }
                        .disabled(model.pushRunning)
                }
            }
            if let s = model.pushSummary, let at = model.lastPush {
                Text("\(s) (\(at.formatted(date: .omitted, time: .shortened)))").font(.callout).foregroundStyle(.secondary)
            } else if model.vaultCopy == .unknown, model.tokenIsSet {
                Text("Not checked yet.").font(.callout).foregroundStyle(.secondary)
            }
        }
        if let m = model.pushMessage { Text(verbatim: m).font(.callout) }
    }
}
