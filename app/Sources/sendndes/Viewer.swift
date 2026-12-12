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
        if let e = open.values.first(where: { $0.file === f }) { e.window.makeKeyAndOrderFront(nil); return }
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
        // Views let go of the bytes, and the media loader stops reading, before they are zeroed.
        e.teardown()
        e.loader?.cancel()   // detaches and waits for a read in progress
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
            iv.menu = nil
            iv.image = img
            iv.imageScaling = .scaleProportionallyUpOrDown
            iv.isEditable = false
            iv.allowsCutCopyPaste = false
            e.teardown = { [weak iv] in iv?.image = nil }
            return iv
        case .pdf:
            guard let doc = PDFDocument(data: data) else { return failed() }
            PDFSanitizer.stripOutsideActions(doc)
            let pv = SafePDFView()
            pv.autoScales = true
            pv.delegate = LinkBlocker.shared
            if pv.responds(to: NSSelectorFromString("setEnableDataDetectors:")) { pv.setValue(false, forKey: "enableDataDetectors") }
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
            player.allowsExternalPlayback = false        // no AirPlay
            let pv = AVPlayerView()
            pv.updatesNowPlayingInfoCenter = false       // title stays out of Control Center
            pv.allowsVideoFrameAnalysis = false          // no Live Text / Visual Look Up on frames
            pv.allowsPictureInPicturePlayback = false
            pv.showsSharingServiceButton = false
            pv.player = player
            e.teardown = { [weak pv] in
                pv?.player?.pause()
                pv?.player?.replaceCurrentItem(with: nil)
                pv?.player = nil
            }
            return pv
        }
    }

    private func textView(_ s: NSAttributedString, _ e: Entry) -> NSView {
        let sv = NSScrollView()
        sv.hasVerticalScroller = true
        sv.borderType = .noBorder
        let tv = SafeTextView(frame: NSRect(x: 0, y: 0, width: 800, height: 600))
        tv.minSize = NSSize(width: 0, height: 0)
        tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.isVerticallyResizable = true
        tv.autoresizingMask = [.width]
        tv.textContainer?.widthTracksTextView = true
        sv.documentView = tv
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

/// App copies that must be removed from the general pasteboard on lock.
@MainActor
enum ViewerPasteboard {
    private static var written: Int?
    static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    static let transient = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    /// Runs a view's own copy, then, if it put something on the pasteboard, writes it again as plain text
    /// for this Mac only (no Universal Clipboard) and marked concealed and transient (clipboard managers
    /// don't keep it), and notes it so lock can take it off.
    static func copy(_ superCopy: () -> Void) {
        let pb = NSPasteboard.general
        let before = pb.changeCount
        superCopy()
        guard pb.changeCount != before else { return }
        copyProtected(pb.string(forType: .string) ?? "")
    }

    @discardableResult
    static func copyProtected(_ text: String) -> Int? {
        let pb = NSPasteboard.general
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: concealed)
        item.setData(Data(), forType: transient)
        pb.prepareForNewContents(with: .currentHostOnly)
        written = pb.writeObjects([item]) ? pb.changeCount : nil
        return written
    }
    /// An expiry for a specific copy must leave newer copies on the pasteboard.
    static func clearIfOurs(matching count: Int? = nil) {
        guard let w = written, count == nil || count == w else { return }
        written = nil
        if NSPasteboard.general.changeCount == w { NSPasteboard.general.clearContents() }
    }
}

/// Right-click menus with Copy and little else: no Share, Look Up, Translate, Search with Google, Services
/// or Open Link, which would hand decrypted text to other apps or the network.
@MainActor
private func viewerMenu(_ extra: [(String, Selector)] = []) -> NSMenu {
    let m = NSMenu()
    m.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "")
    m.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "")
    for (t, a) in extra { m.addItem(withTitle: t, action: a, keyEquivalent: "") }
    return m
}

final class SafeTextView: NSTextView {
    override func menu(for event: NSEvent) -> NSMenu? { viewerMenu() }
    override func copy(_ sender: Any?) { ViewerPasteboard.copy { super.copy(sender) } }
    /// No dragging the selection out (a drop on Finder would write a .textClipping).
    override func dragSelection(with event: NSEvent, offset mouseOffset: NSSize, slideBack: Bool) -> Bool { false }
    override func validRequestor(forSendType sendType: NSPasteboard.PasteboardType?, returnType: NSPasteboard.PasteboardType?) -> Any? { nil }
    override func quickLook(with event: NSEvent) {}            // force click / Look Up
    override func showDefinition(for attrString: NSAttributedString?, at textBaselineOrigin: NSPoint) {}
}

final class SafePDFView: PDFView {
    override func menu(for event: NSEvent) -> NSMenu? {
        viewerMenu([("Zoom In", #selector(PDFView.zoomIn(_:))), ("Zoom Out", #selector(PDFView.zoomOut(_:)))])
    }
    override func copy(_ sender: Any?) { ViewerPasteboard.copy { super.copy(sender) } }
    override func validRequestor(forSendType sendType: NSPasteboard.PasteboardType?, returnType: NSPasteboard.PasteboardType?) -> Any? { nil }
    override func quickLook(with event: NSEvent) {}
    override func showDefinition(for attrString: NSAttributedString?, at textBaselineOrigin: NSPoint) {}
    /// Only jumps within the document run (the document was cleaned by `PDFSanitizer`; this is a second guard).
    override func perform(_ action: PDFAction) {
        if type(of: action) == PDFActionGoTo.self { super.perform(action) }
    }
    // Known limit: PDFView lets a text selection be dragged out (a drop on Finder writes a .textClipping).
    // PDFKit has no public hook to refuse that drag without also breaking selection, so it is left as is.
}
