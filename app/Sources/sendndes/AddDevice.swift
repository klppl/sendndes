import AppCore
import AppKit
import SwiftUI

/// Settings tab for vault senders and the server’s access tokens.
struct DevicesTab: View {
    @Bindable var model: AppModel
    @State private var label = "iphone"
    @State private var server = ""
    @State private var working = false

    var body: some View {
        Form {
            Section {
                TextField("Device name", text: $label, prompt: Text("iphone"))
                TextField("Server address", text: $server, prompt: Text("https://inbox.example.com"))
                    .autocorrectionDisabled()
                HStack {
                    Button { create() } label: { Text(working ? "Making the code…" : "Show QR code") }
                        .disabled(working || model.lockState != .unlocked || label.isEmpty || server.isEmpty)
                    if model.lockState != .unlocked { Text("Unlock the vault first.").font(.callout).foregroundStyle(.secondary) }
                }
                if let m = model.pairingMessage { Text(verbatim: m).font(.callout) }
            } header: {
                Text("Add a phone")
            } footer: {
                Text("The phone scans the code, then asks your server to connect and shows a code; you approve it here when the codes match. It gets its own upload-only access and can't read or delete anything. The QR code holds the server address and the phone’s sender key, so show it only to the phone you are pairing. It disappears after a minute, when you close its window, when you lock the vault, or when this app loses focus. The app asks macOS to keep the window out of screen sharing and screenshots, but macOS does not always honour that.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Vault senders") {
                if model.lockState != .unlocked {
                    Text("Unlock the vault to see its senders.").foregroundStyle(.secondary)
                } else if model.vaultDevices.isEmpty {
                    Text("No senders registered.").foregroundStyle(.secondary)
                }
                ForEach(model.vaultDevices) { device in
                    LabeledContent {
                        if device.revoked {
                            Text("Revoked").foregroundStyle(.secondary)
                        } else {
                            Button("Revoke", role: .destructive) { Task { await model.revokeDevice(device) } }
                                .disabled(model.revokingDevice)
                        }
                    } label: { Text(verbatim: device.label) }
                }
            }
            Section {
                ForEach(model.deviceList) { device in
                    LabeledContent {
                        HStack {
                            if device.read && device.canBeReader {
                                Button("Give vault key…") { Task { await model.showReaderKey(for: device.label) } }
                                    .disabled(model.lockState != .unlocked || model.readerHandover != nil)
                            }
                            Button("Revoke", role: .destructive) { Task { await model.revokeServerToken(device.label) } }
                                .disabled(model.revokingDevice || model.lockState != .unlocked)
                        }
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: device.label)
                            Text(Self.roleText(device)).font(.caption).foregroundStyle(.secondary)
                            if device.canBeReader, model.vaultCopy != .notOffered || device.read {
                                Toggle("Can read the vault", isOn: Binding(
                                    get: { device.read },
                                    set: { allow in Task { await model.setReadAccess(device.label, allow: allow) } }))
                                    .toggleStyle(.checkbox).font(.caption)
                            }
                        }
                    }
                }
                if let message = model.readerMessage { Text(verbatim: message).font(.callout) }
                if let message = model.devicesMessage ?? model.deviceAccessMessage { Text(verbatim: message).font(.callout) }
            } header: {
                Text("Server access")
            } footer: {
                Text("A device that can read gets the server’s encrypted copy of the vault. To open it, it also needs the vault key: press Give vault key… and scan the code with the device. Whoever holds that key can read every file in the vault, as with the recovery key. Turning reading off stops the server from serving the device, but a key it already has stays on it until it forgets it.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .task { while !Task.isCancelled { if model.pairing == nil, model.lockState == .unlocked || model.tokenIsSet { await model.refreshDevices() }; try? await Task.sleep(nanoseconds: 5_000_000_000) } }
        .onAppear { if server.isEmpty, model.serverURLText.hasPrefix("https://") { server = model.serverURLText } }
        .onChange(of: model.pairing) { _, new in
            if new != nil { PairingWindow.shared.show(model: model) } else { PairingWindow.shared.close() }
        }
        .onChange(of: model.readerHandover) { _, new in
            if new != nil { ReaderKeyWindow.shared.show(model: model) } else { ReaderKeyWindow.shared.close() }
        }
    }

    static func roleText(_ d: DeviceEntry) -> String {
        switch d.role {
        case "both": return "This Mac’s access: send, pull and keep the vault copy"
        case "upload": return "Send only"
        case "upload+read": return "Send, and read the vault"
        case "read": return "Read the vault"
        default: return "Pull only"
        }
    }

    private func create() {
        working = true
        Task {
            _ = await model.createPairing(label: label, serverURL: server)
            working = false
        }
    }
}

/// One floating window for the QR code. It asks macOS to leave it out of screen sharing and screenshots (newer
/// macOS versions do not always honour that, so the UI does not promise it), never remembers its state, and
/// goes away with the pairing.
@MainActor
final class PairingWindow: NSObject, NSWindowDelegate {
    static let shared = PairingWindow()
    private var window: NSWindow?
    private var resignObserver: NSObjectProtocol?
    private weak var model: AppModel?

    /// The red close button ends the pairing too: the payload does not wait for the timer.
    func windowWillClose(_ notification: Notification) {
        model?.clearPairing()
    }

    func show(model: AppModel) {
        close()
        self.model = model
        // Losing focus ends the pairing: the code is only for as long as the owner is looking at it.
        resignObserver = NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { model.clearPairing() }
        }
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 440, height: 760), styleMask: [.titled, .closable],
                         backing: .buffered, defer: false)
        w.title = "Add a phone"
        w.sharingType = .none
        w.isReleasedWhenClosed = false
        w.isRestorable = false
        w.delegate = self
        w.level = .floating
        w.contentView = NSHostingView(rootView: PairingView(model: model))
        w.center()
        window = w
        w.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func close() {
        window?.delegate = nil
        if let o = resignObserver { NotificationCenter.default.removeObserver(o); resignObserver = nil }
        window?.orderOut(nil)
        window?.contentView = nil
        window = nil
    }
}

private struct PairingView: View {
    @Bindable var model: AppModel

    var body: some View {
        Group {
            if let p = model.pairing { content(p) } else { Text("This code has been cleared.").label(.body).padding(40) }
        }
        .frame(width: 440)
        .background(Theme.paper)
        .tint(Theme.pink)
        .onChange(of: model.pairing) { _, new in if new == nil { PairingWindow.shared.close() } }
        .task { while !Task.isCancelled { await model.refreshDevices(); try? await Task.sleep(nanoseconds: 2_000_000_000) } }
    }

    private func approve(_ request: PendingPair) {
        Task { await model.decidePair(request.id, approve: true, confirmedRole: request.role) }
    }

    @ViewBuilder private func content(_ p: DevicePairing) -> some View {
        VStack(spacing: 14) {
            Text("Scan with send n*des on your iPhone").display(18).foregroundStyle(Theme.ink)
            if let img = QRCode.image(for: p.payload, scale: 6) {
                Image(decorative: img, scale: 1)
                    .interpolation(.none)
                    .resizable().frame(width: 288, height: 288)
                    .padding(8).background(.white, in: RoundedRectangle(cornerRadius: 10))
                    .sticker(radius: 12, shadow: 3)
                    .accessibilityLabel("QR code for pairing the phone")
            }
            HStack(spacing: 6) {
                Text("Check value").label(.callout, weight: .bold).foregroundStyle(Theme.ink)
                Text(verbatim: p.fingerprint).font(.system(.title3, design: .monospaced).bold()).foregroundStyle(Theme.ink)
            }
            Text("The phone shows the same value before it saves anything.").label(.caption, weight: .medium).foregroundStyle(Theme.inkSoft)
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let left = max(0, Int(p.expires.timeIntervalSince(ctx.date).rounded(.up)))
                Text("Hides in \(left) s").label(.callout, weight: .semibold).foregroundStyle(Theme.inkSoft)
            }
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                Text("Then approve the phone here").label(.callout, weight: .bold).foregroundStyle(Theme.ink)
                Text("After you scan, the phone shows a code. When the same code appears below, press Approve.")
                    .label(.caption, weight: .medium).foregroundStyle(Theme.inkSoft)
                if let reqs = model.phonePairing?.requests.filter({ $0.isPhone && $0.label == p.label }), !reqs.isEmpty {
                    ForEach(reqs) { r in
                        HStack(spacing: 10) {
                            Text(verbatim: r.spacedCode).font(.system(size: 26, weight: .heavy, design: .rounded)).monospacedDigit().foregroundStyle(Theme.ink)
                            Text(verbatim: r.label).label(.callout, weight: .semibold).foregroundStyle(Theme.inkSoft).lineLimit(1)
                            Text("Role: \(r.role)").font(.caption)
                            Spacer()
                            Button("Approve") {
                                approve(r)
                            }.buttonStyle(.chunkySmall)
                            Button("Deny") { Task { await model.decidePair(r.id, approve: false) } }.buttonStyle(.chunkyQuietSmall)
                        }
                        .padding(8).sticker(radius: 12)
                    }
                } else if !model.tokenIsSet || model.tokenNeedsReentry {
                    Text("Connect this Mac to the server’s private or Tailscale address in Settings > Server.").label(.caption, weight: .medium).foregroundStyle(Theme.tomatoText)
                } else {
                    Text("Waiting for the phone…").label(.caption, weight: .medium).foregroundStyle(Theme.inkSoft)
                }
                if let m = model.devicesMessage ?? model.deviceAccessMessage { Text(verbatim: m).label(.caption, weight: .medium).foregroundStyle(Theme.tomatoText) }
            }
            Button("Done") { model.clearPairing() }.buttonStyle(.chunkyPrimary)
        }
        .padding(22)
    }
}

/// The vault key's QR code for a reader device. Like the pairing window: kept out of screen sharing where
/// macOS honours that, gone when the app loses focus, after two minutes, or on lock.
@MainActor
final class ReaderKeyWindow: NSObject, NSWindowDelegate {
    static let shared = ReaderKeyWindow()
    private var window: NSWindow?
    private var resignObserver: NSObjectProtocol?
    private weak var model: AppModel?

    func windowWillClose(_ notification: Notification) {
        model?.clearReaderHandover()
    }

    func show(model: AppModel) {
        close()
        self.model = model
        resignObserver = NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { model.clearReaderHandover() }
        }
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 440, height: 560), styleMask: [.titled, .closable],
                         backing: .buffered, defer: false)
        w.title = "Give the vault key"
        w.sharingType = .none
        w.isReleasedWhenClosed = false
        w.isRestorable = false
        w.delegate = self
        w.level = .floating
        w.contentView = NSHostingView(rootView: ReaderKeyView(model: model))
        w.center()
        window = w
        w.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func close() {
        window?.delegate = nil
        if let o = resignObserver { NotificationCenter.default.removeObserver(o); resignObserver = nil }
        window?.orderOut(nil)
        window?.contentView = nil
        window = nil
    }
}

private struct ReaderKeyView: View {
    @Bindable var model: AppModel

    var body: some View {
        Group {
            if let h = model.readerHandover {
                VStack(spacing: 14) {
                    Text("Scan with send n*des on “\(h.label)”").display(18).foregroundStyle(Theme.ink)
                    if let img = QRCode.image(for: h.payload, scale: 6) {
                        Image(decorative: img, scale: 1)
                            .interpolation(.none)
                            .resizable().frame(width: 288, height: 288)
                            .padding(8).background(.white, in: RoundedRectangle(cornerRadius: 10))
                            .sticker(radius: 12, shadow: 3)
                            .accessibilityLabel("QR code with the vault key for the device")
                    }
                    TimelineView(.periodic(from: .now, by: 1)) { ctx in
                        let left = max(0, Int(h.expires.timeIntervalSince(ctx.date).rounded(.up)))
                        Text("Works once, for \(left) s more").label(.callout, weight: .semibold).foregroundStyle(Theme.inkSoft)
                    }
                    Text("This code and what the server holds together open your whole vault, for this device only. Show it only to that device, in private.")
                        .label(.caption, weight: .medium).foregroundStyle(Theme.inkSoft).multilineTextAlignment(.center)
                    Button("Done") { model.clearReaderHandover() }.buttonStyle(.chunkyPrimary)
                }
                .padding(22)
            } else {
                Text("This code has been cleared.").label(.body).padding(40)
            }
        }
        .frame(width: 440)
        .background(Theme.paper)
        .tint(Theme.pink)
        .onChange(of: model.readerHandover) { _, new in if new == nil { ReaderKeyWindow.shared.close() } }
    }
}
