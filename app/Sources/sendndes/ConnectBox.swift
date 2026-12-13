import AppCore
import SwiftUI

/// Connect this Mac to the server by approval: type the address, press Connect, compare the code with the one on the
/// server's page and approve it there. No token is typed or copied.
struct ConnectBox: View {
    @Bindable var model: AppModel
    @State private var address = ""

    private var connected: Bool { model.tokenIsSet && !model.tokenNeedsReentry && !model.serverURLText.isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if connected, model.connectState == .idle || model.connectState == .connected {
                Banner(kind: .success, text: "Connected to \(model.serverURLText.replacingOccurrences(of: "https://", with: "")).")
            }
            FieldLabel(title: "Server address") {
                TextField("Server address", text: $address, prompt: Text(verbatim: "https://inbox.your-tailnet.ts.net"))
                    .textFieldStyle(StickerFieldStyle(icon: "network")).labelsHidden().autocorrectionDisabled()
                    .onSubmit(start)
            }
            if let hint = addressHint { Text(verbatim: hint).label(.caption, weight: .medium).foregroundStyle(Theme.inkSoft) }
            switch model.connectState {
            case .idle, .connected:
                Button { start() } label: { Label(connected ? "Connect again" : "Connect", systemImage: "link") }
                    .buttonStyle(.chunkyPrimary).disabled(address.trimmingCharacters(in: .whitespaces).isEmpty)
            case .asking:
                HStack { ProgressView().controlSize(.small); Text("Asking the server…").label(.callout) }
            case .waitingForWindow:
                VStack(alignment: .leading, spacing: 8) {
                    HStack { ProgressView().controlSize(.small); Text("Waiting for a Send and pull pairing window…").label(.callout, weight: .semibold) }
                    Text("Open a Send and pull pairing window in the server’s admin page. This Mac keeps asking for 5 minutes.")
                        .label(.callout, weight: .medium).foregroundStyle(Theme.inkSoft)
                    Button("Cancel") { model.cancelConnect() }.buttonStyle(.chunkyQuietSmall)
                }
            case .waiting(let code):
                VStack(alignment: .leading, spacing: 8) {
                    Text("Approve this code on your server").label(.headline, weight: .bold).foregroundStyle(Theme.ink)
                    Text(verbatim: code).font(.system(size: 40, weight: .heavy, design: .rounded)).monospacedDigit().foregroundStyle(Theme.ink)
                        .padding(.horizontal, 16).padding(.vertical, 6).sticker(radius: 14, shadow: 3)
                        .accessibilityLabel("Code " + code.filter(\.isNumber).map(String.init).joined(separator: " "))
                    Text("Open the server’s admin page and approve the request with this code. Waiting up to 5 minutes…")
                        .label(.callout, weight: .medium).foregroundStyle(Theme.inkSoft)
                    Button("Cancel") { model.cancelConnect() }.buttonStyle(.chunkyQuietSmall)
                }
            case .failed(let msg):
                Banner(kind: .error, text: msg)
                Button { start() } label: { Label("Try again", systemImage: "arrow.clockwise") }.buttonStyle(.chunky)
            }
        }
        .onAppear { if address.isEmpty { address = model.serverURLText } }
        .onChange(of: model.connectState) { _, s in if s == .connected { address = model.serverURLText } }
    }

    /// What the typed address will be used as, when that differs from what was typed (a bare Tailscale address
    /// becomes http://…:8485, a bare name becomes https://…). Shown before Connect, so the scheme is no surprise.
    private var addressHint: String? {
        let typed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !typed.isEmpty, let u = try? URLPolicy.parseTyped(typed), u.canonical != typed else { return nil }
        return "Connects to " + u.canonical
    }

    private func start() { model.connect(to: address) }
}
