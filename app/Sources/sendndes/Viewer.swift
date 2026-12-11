import AppCore
import AppKit
import AVFoundation
import AVKit
import PDFKit
import UniformTypeIdentifiers

/// Windows that show files decrypted into memory (`AppModel.openInApp`). Nothing is written to disk: images,
/// PDFs and text are built from the in-memory bytes, audio and video are fed to AVPlayer through a resource
/// loader on a private URL scheme. Closing a window zeroes its bytes; locking the app closes every window.
@MainActor
final class ViewerWindows: NSObject, NSWindowDelegate {
    static let shared = ViewerWindows()

    private final class Entry {
        let file: DecryptedFile
        let window: NSWindow
        var teardown: () -> Void = {}
        var loader: MemoryAssetLoader?
        init(file: DecryptedFile, window: NSWindow) { self.file = file; self.window = window }
    }
    private var open: [ObjectIdentifier: Entry] = [:]

    func show(_ f: DecryptedFile) {
        guard !f.closed else { return }
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 820, height: 640),
                         styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        w.title = f.name
        w.isReleasedWhenClosed = false
        w.isRestorable = false
        w.tabbingMode = .disallowed
        w.delegate = self
        let entry = Entry(file: f, window: w)
        w.contentView = content(for: entry)
        open[ObjectIdentifier(w)] = entry
        f.onClose = { [weak w] in w?.close() }
        w.center()
        w.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ n: Notification) {
        guard let w = n.object as? NSWindow, let e = open.removeValue(forKey: ObjectIdentifier(w)) else { return }
        // Views let go of the bytes before they are zeroed.
        e.teardown()
        e.loader?.cancel()
        e.loader = nil
        w.contentView = nil
        e.file.onClose = nil
        e.file.close()
    }

    // MARK: content

    private func content(for e: Entry) -> NSView {
        let data = e.file.data
        switch e.file.kind {
        case .image:
            guard let img = NSImage(data: data) else { return failed() }
            let iv = NSImageView()
            iv.image = img
            iv.imageScaling = .scaleProportionallyUpOrDown
            iv.isEditable = false
            iv.allowsCutCopyPaste = false
            e.teardown = { [weak iv] in iv?.image = nil }
            return iv
        case .pdf:
            guard let doc = PDFDocument(data: data) else { return failed() }
            let pv = PDFView()
            pv.autoScales = true
            pv.delegate = LinkBlocker.shared
            pv.document = doc
            e.teardown = { [weak pv] in pv?.document = nil }
            return pv
        case .text:
            return textView(NSAttributedString(string: String(decoding: data, as: UTF8.self),
                                               attributes: [.font: NSFont.monospacedSystemFont(ofSize: 12, weight: .regular),
                                                            .foregroundColor: NSColor.textColor]), e)
        case .rtf:
            guard let s = NSMutableAttributedString(rtf: data, documentAttributes: nil) else { return failed() }
            // No clickable links: a click would tell a server that the file was read.
            s.removeAttribute(.link, range: NSRange(location: 0, length: s.length))
            return textView(s, e)
        case .media:
            let ext = (e.file.name as NSString).pathExtension.lowercased()
            let loader = MemoryAssetLoader(data: data, contentType: UTType(filenameExtension: ext)?.identifier ?? "public.data")
            e.loader = loader
            let player = AVPlayer(playerItem: AVPlayerItem(asset: loader.asset(fileExtension: ext)))
            let pv = AVPlayerView()
            pv.player = player
            pv.allowsPictureInPicturePlayback = false
            e.teardown = { [weak pv] in
                pv?.player?.pause()
                pv?.player?.replaceCurrentItem(with: nil)
                pv?.player = nil
            }
            return pv
        }
    }

    private func textView(_ s: NSAttributedString, _ e: Entry) -> NSView {
        let sv = NSTextView.scrollableTextView()
        guard let tv = sv.documentView as? NSTextView else { return failed() }
        tv.isEditable = false
        tv.isSelectable = true
        tv.isAutomaticLinkDetectionEnabled = false
        tv.textContainerInset = NSSize(width: 10, height: 10)
        tv.textStorage?.setAttributedString(s)
        e.teardown = { [weak tv] in tv?.textStorage?.setAttributedString(NSAttributedString()) }
        return sv
    }

    private func failed() -> NSView {
        let l = NSTextField(labelWithString: "This file can't be shown. Export it to open it elsewhere.")
        l.alignment = .center
        let v = NSView()
        l.translatesAutoresizingMaskIntoConstraints = false
        v.addSubview(l)
        NSLayoutConstraint.activate([l.centerXAnchor.constraint(equalTo: v.centerXAnchor), l.centerYAnchor.constraint(equalTo: v.centerYAnchor)])
        return v
    }
}

/// PDF links do nothing: opening one would tell a server that the file was read.
private final class LinkBlocker: NSObject, PDFViewDelegate {
    static let shared = LinkBlocker()
    func pdfViewWillClick(onLink sender: PDFView, with url: URL) {}
}

/// Serves an AVURLAsset from memory: the asset's URL uses a private scheme that AVFoundation can't load by
/// itself, so every read comes through this delegate and is answered from `data` (no file, no copy).
final class MemoryAssetLoader: NSObject, AVAssetResourceLoaderDelegate, @unchecked Sendable {
    static let scheme = "sendndes-mem"
    private let data: Data
    private let contentType: String
    private let queue = DispatchQueue(label: "sendndes.viewer.loader")
    private let lock = NSLock()
    private var cancelled = false
    private var assetRef: AVURLAsset?

    init(data: Data, contentType: String) {
        self.data = data
        self.contentType = contentType
    }

    func asset(fileExtension ext: String) -> AVURLAsset {
        let url = URL(string: "\(Self.scheme)://file/\(UUID().uuidString)" + (ext.isEmpty ? "" : "." + ext))!
        let a = AVURLAsset(url: url)
        a.resourceLoader.setDelegate(self, queue: queue)
        lock.lock(); assetRef = a; lock.unlock()
        return a
    }

    /// Stops answering; reads after this fail.
    func cancel() {
        lock.lock(); cancelled = true; let a = assetRef; assetRef = nil; lock.unlock()
        a?.cancelLoading()
    }

    private var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }

    func resourceLoader(_ resourceLoader: AVAssetResourceLoader,
                        shouldWaitForLoadingOfRequestedResource req: AVAssetResourceLoadingRequest) -> Bool {
        guard !isCancelled, req.request.url?.scheme == Self.scheme else { return false }
        if let info = req.contentInformationRequest {
            info.contentType = contentType
            info.contentLength = Int64(data.count)
            info.isByteRangeAccessSupported = true
        }
        if let d = req.dataRequest {
            let start = Int(d.requestedOffset)
            let end = d.requestsAllDataToEndOfResource ? data.count : min(data.count, start + d.requestedLength)
            var off = start
            let chunk = 1 << 20
            while off < end {
                if isCancelled || req.isCancelled { req.finishLoading(with: NSError(domain: NSURLErrorDomain, code: NSURLErrorCancelled)); return true }
                let n = min(chunk, end - off)
                d.respond(with: slice(off, n))
                off += n
            }
        }
        req.finishLoading()
        return true
    }

    /// A view into `data` without copying; the slice keeps `data` alive.
    private func slice(_ off: Int, _ n: Int) -> Data {
        let parent = data
        return parent.withUnsafeBytes { raw -> Data in
            let p = UnsafeMutableRawPointer(mutating: raw.baseAddress! + off)
            return Data(bytesNoCopy: p, count: n, deallocator: .custom { _, _ in withExtendedLifetime(parent) {} })
        }
    }
}
