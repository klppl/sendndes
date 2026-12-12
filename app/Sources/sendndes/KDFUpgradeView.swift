import AppCore
import SwiftUI

/// "Upgrade vault protection" (SPEC 4.6): offered after an unlock that finds vault.json at the older Argon2id
/// cost, and from Settings > Security. Nothing is rewritten unless the user presses Upgrade.
struct KDFUpgradeView: View {
    let model: AppModel
    @State private var dontAsk = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch model.kdfUpgrade {
            case .succeeded:
                SheetHeader(mood: .wow, title: "Vault protection upgraded")
                Text("vault.json is now protected with Argon2id at 1 GiB. Your passphrase, recovery key and files are unchanged.")
                    .label(.body).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
                HStack { Spacer(); Button("Done") { model.dismissKDFUpgrade() }.keyboardShortcut(.defaultAction) }
            case .failed(let message):
                SheetHeader(mood: .oops, title: "Upgrade failed")
                Text(verbatim: message).label(.body).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Close") { model.dismissKDFUpgrade() }.keyboardShortcut(.cancelAction)
                    Button("Try again") { Task { await model.upgradeKDF() } }.keyboardShortcut(.defaultAction)
                }
            default:
                offer
            }
        }
        .padding(24).frame(width: 520)
        .background(Theme.paper)
        .interactiveDismissDisabled()
    }

    @ViewBuilder private var offer: some View {
        let running = model.kdfUpgrade == .running
        SheetHeader(mood: running ? .working : .happy, title: "Upgrade vault protection")
        VStack(alignment: .leading, spacing: 10) {
            Text("Your vault uses the older passphrase protection. Upgrading makes guessing your passphrase about 20 times slower for anyone who gets a copy of the vault (Argon2id with 1 GiB of memory instead of 64 MiB).")
            Text("Unlocking will take about 3 seconds. Your passphrase, recovery key and files stay the same.")
            Text("Older versions of send n*des (0.1.5 and earlier) and older ndes builds can't open the vault afterwards. Update the app on all your Macs first.")
                .fontWeight(.semibold)
        }
        .label(.body).foregroundStyle(Theme.ink).fixedSize(horizontal: false, vertical: true)
        if running {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Upgrading… this takes a few seconds. Don't lock the vault.").label(.callout).foregroundStyle(Theme.inkSoft)
            }
        } else if model.rememberVaults {
            Toggle("Don't ask again for this vault", isOn: $dontAsk).toggleStyle(.checkbox)
        }
        HStack {
            Spacer()
            Button("Not now") { model.declineKDFUpgrade(dontAskAgain: dontAsk) }
                .keyboardShortcut(.cancelAction).disabled(running)
            Button("Upgrade") { Task { await model.upgradeKDF() } }
                .keyboardShortcut(.defaultAction).disabled(running)
        }
    }
}
