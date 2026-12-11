import SenderCore
import SwiftUI
#if canImport(UIKit) && canImport(AVFoundation)
import AVFoundation
import UIKit

/// Pairing: scan the QR code from the Mac. If the camera cannot read the screen (or there is no camera, as in the
/// Simulator), the same text can be pasted (`PasteCodeField`); it takes the same `scanned` path as a camera read, so
/// the owner still compares the check value before anything is saved.
struct ScannerScreen: View {
    @Bindable var model: SenderModel
    @State private var denied = false
    @Environment(\.openURL) private var openURL   // not UIApplication.shared: this code is also linked into the extension

    var body: some View {
        VStack(spacing: 12) {
            HStack {
                Text("Scan the code").display(24).foregroundStyle(Theme.ink)
                Spacer()
                Button("Cancel") { model.cancelPairing() }.buttonStyle(.chunkySmall)
            }
            .padding(.horizontal, 20).padding(.top, 16)
            if denied {
                EmptyState(mood: .oops, title: "No camera access", text: "send n*des needs the camera only to read the pairing code. Allow it in Settings > send n*des, or paste the code below.",
                           button: "Open Settings", action: { if let u = URL(string: UIApplication.openSettingsURLString) { openURL(u) } })
            } else {
                QRScannerView(onCode: { model.scanned($0) }, onDenied: { denied = true })
                    .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous).strokeBorder(Theme.ink, lineWidth: 3))
                    .padding(.horizontal, 20).padding(.top, 20)
                Note(text: "Point the camera at the QR code on your Mac.").padding(.horizontal, 20)
            }
            PasteCodeField(model: model, startOpen: denied)
        }
    }
}

/// "Paste pairing code": the text the Mac encodes in its QR code (`ndes-sender2:…`). Collapsed until tapped.
private struct PasteCodeField: View {
    @Bindable var model: SenderModel
    var startOpen = false
    @State private var open = false
    @State private var text = ""

    private var code: String { text.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        Group {
            if open || startOpen {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Paste the pairing code").font(.footnote).foregroundStyle(Theme.ink)
                    HStack(spacing: 8) {
                        TextField("ndes-sender2:…", text: $text)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .submitLabel(.go).onSubmit { if !code.isEmpty { model.scanned(code) } }
                            .font(.footnote.monospaced())
                            .padding(10)
                            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Theme.ink, lineWidth: 2))
                        Button("Use pasted code") { model.scanned(code) }
                            .buttonStyle(.chunkySmall).disabled(code.isEmpty)
                    }
                }
            } else {
                Button("Paste pairing code instead") { open = true }.buttonStyle(.plain)
                    .font(.footnote).foregroundStyle(Theme.ink).underline()
            }
        }
        .padding(.horizontal, 20).padding(.bottom, 20)
    }
}

struct QRScannerView: UIViewControllerRepresentable {
    let onCode: (String) -> Void
    let onDenied: () -> Void

    func makeUIViewController(context: Context) -> ScannerController {
        let c = ScannerController()
        c.onCode = onCode
        c.onDenied = onDenied
        return c
    }
    func updateUIViewController(_ vc: ScannerController, context: Context) {}
}

final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: ((String) -> Void)?
    var onDenied: (() -> Void)?
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var done = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: configure()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { ok in DispatchQueue.main.async { ok ? self.configure() : self.onDenied?() } }
        default: onDenied?()
        }
    }

    private func configure() {
        guard let dev = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: dev),
              session.canAddInput(input) else { onDenied?(); return }
        session.addInput(input)
        let out = AVCaptureMetadataOutput()
        guard session.canAddOutput(out) else { onDenied?(); return }
        session.addOutput(out)
        out.setMetadataObjectsDelegate(self, queue: .main)
        out.metadataObjectTypes = [.qr]
        let p = AVCaptureVideoPreviewLayer(session: session)
        p.videoGravity = .resizeAspectFill
        view.layer.addSublayer(p)
        preview = p
        DispatchQueue.global(qos: .userInitiated).async { self.session.startRunning() }
    }

    override func viewDidLayoutSubviews() { super.viewDidLayoutSubviews(); preview?.frame = view.bounds }
    override func viewWillDisappear(_ animated: Bool) { super.viewWillDisappear(animated); if session.isRunning { session.stopRunning() } }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !done, let o = objects.first as? AVMetadataMachineReadableCodeObject, o.type == .qr, let s = o.stringValue else { return }
        done = true
        session.stopRunning()
        onCode?(s)
    }
}
#else
struct ScannerScreen: View {
    @Bindable var model: SenderModel
    var body: some View { Text("Scanning needs an iPhone camera.") }
}
#endif
