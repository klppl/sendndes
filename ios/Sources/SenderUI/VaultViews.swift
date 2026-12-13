import AVFoundation
import AVKit
import NdesCore
import SenderCore
import SwiftUI
import UniformTypeIdentifiers
#if canImport(PDFKit)
import PDFKit
#endif

/// The card on the home screen: open the vault, or how to get the key.
struct VaultCard: View {
    @Bindable var model: SenderModel
    var reader: ReaderModel { model.reader }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Your vault").label(.headline, weight: .bold).foregroundStyle(Theme.ink)
            if reader.hasKey {
                Text("Read the files your Mac keeps on the server, decrypted only on this phone.")
                    .label(.callout, weight: .medium).foregroundStyle(Theme.inkSoft)
                Button {
                    model.showVault = true
                } label: { Label("Open vault", systemImage: "lock.open.fill") }
                .buttonStyle(.chunky)
            } else {
                Text("To read your vault here: on your Mac, open Settings > Devices, tick “Can read the vault” for this phone, press Give vault key…, then scan that code.")
                    .label(.callout, weight: .medium).foregroundStyle(Theme.inkSoft)
                Button { model.beginScanning() } label: { Label("Scan vault key", systemImage: "qrcode.viewfinder") }
                    .buttonStyle(.chunky)
            }
            if let m = reader.message, !model.showVault { Banner(kind: .error, text: m) }
        }
        .padding(16).frame(maxWidth: .infinity, alignment: .leading).sticker(radius: 16, shadow: 3)
    }
}

/// The vault, folder by folder. Shown full screen; it closes and forgets the open key when the app leaves the
/// screen.
struct VaultBrowser: View {
    @Bindable var model: SenderModel
    var reader: ReaderModel { model.reader }

    var body: some View {
        NavigationStack {
            Group {
                if reader.isOpen, let listing = reader.listing {
                    FolderView(model: model, listing: listing, dir: "")
                } else if reader.busy {
                    VStack(spacing: 12) { ProgressView(); Text("Opening…").label(.callout) }.frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    VStack(spacing: 16) {
                        Aster(mood: .smitten, size: 80)
                        if let m = reader.message { Banner(kind: .error, text: m) }
                        if reader.hasKey {
                            Button { Task { await reader.unlock() } } label: { Label("Unlock with Face ID", systemImage: "faceid") }.buttonStyle(.chunky)
                        }
                    }
                    .padding(24).frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .background(Theme.paper)
            .navigationTitle("Vault").navigationBarTitleDisplayModeInline()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Lock") { reader.lock(); model.showVault = false }
                }
            }
        }
        .task { if !reader.isOpen && reader.hasKey && !reader.busy { await reader.unlock() } }
    }
}

private struct FolderView: View {
    @Bindable var model: SenderModel
    let listing: ReaderListing
    let dir: String

    private var subfolders: [String] {
        let prefix = dir.isEmpty ? "" : dir + "/"
        var seen = Set<String>()
        for e in listing.entries where e.dir.hasPrefix(prefix) && e.dir != dir {
            let rest = e.dir.dropFirst(prefix.count)
            if let first = rest.split(separator: "/").first { seen.insert(String(first)) }
        }
        return seen.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }

    private var files: [ReaderEntry] {
        listing.entries.filter { $0.dir == dir }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        List {
            if let m = model.reader.message { Text(verbatim: m).font(.callout).foregroundStyle(Theme.tomatoText) }
            if dir.isEmpty, listing.pending > 0 {
                Text("\(listing.pending) file(s) are still in the server's inbox. You can open them here; they move into the vault the next time your Mac is unlocked.")
                    .font(.caption).foregroundStyle(Theme.inkSoft)
            }
            ForEach(subfolders, id: \.self) { f in
                NavigationLink {
                    FolderView(model: model, listing: listing, dir: dir.isEmpty ? f : dir + "/" + f)
                } label: { Label(f, systemImage: "folder.fill") }
            }
            ForEach(files) { e in
                NavigationLink {
                    FileViewer(reader: model.reader, entry: e)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Label(e.name, systemImage: FileKind(entry: e).icon).lineLimit(1)
                        Text(verbatim: ByteCountFormatter.string(fromByteCount: e.size, countStyle: .file) + " · " + e.mtime.formatted(date: .abbreviated, time: .omitted))
                            .font(.caption).foregroundStyle(Theme.inkSoft)
                        if e.pending {
                            Label("Waiting for your Mac", systemImage: "tray.and.arrow.down").font(.caption2).foregroundStyle(Theme.inkSoft)
                        }
                    }
                }
            }
            if subfolders.isEmpty && files.isEmpty { Text("Empty.").foregroundStyle(Theme.inkSoft) }
        }
        .refreshable { await model.reader.refresh() }
        .navigationTitle(dir.isEmpty ? "Vault" : String(dir.split(separator: "/").last ?? ""))
    }
}

enum FileKind {
    case image, pdf, text, media, other

    init(entry e: ReaderEntry) {
        let t = UTType(mimeType: e.mime) ?? UTType(filenameExtension: (e.name as NSString).pathExtension) ?? .data
        if t.conforms(to: .image) { self = .image }
        else if t.conforms(to: .pdf) { self = .pdf }
        else if t.conforms(to: .audiovisualContent) { self = .media }
        else if t.conforms(to: .text) || t.conforms(to: .json) || t.conforms(to: .sourceCode) { self = .text }
        else { self = .other }
    }

    var icon: String {
        switch self {
        case .image: return "photo"
        case .pdf: return "doc.richtext"
        case .text: return "doc.text"
        case .media: return "play.rectangle"
        case .other: return "doc"
        }
    }
}

/// Shows one file, decrypted in memory. Nothing is written to disk and nothing is handed to another app, so it
/// leaves no copy behind on the phone. Audio and video stream chunk by chunk.
struct FileViewer: View {
    let reader: ReaderModel
    let entry: ReaderEntry
    @State private var data: Data?
    @State private var failure: String?
    @State private var player: AVPlayer?
    @State private var loader: VaultAssetLoader?

    var body: some View {
        Group {
            if let failure {
                VStack(spacing: 12) { Aster(mood: .oops, size: 72); Text(verbatim: failure).multilineTextAlignment(.center) }.padding(24)
            } else {
                switch FileKind(entry: entry) {
                case .media:
                    if let player { VideoPlayer(player: player) } else { ProgressView() }
                case .other:
                    VStack(spacing: 12) {
                        Image(systemName: "doc").font(.largeTitle)
                        Text("send n*des can't show this kind of file on the phone. Open it on your Mac.").multilineTextAlignment(.center)
                    }.padding(24)
                case let kind:
                    if let data { content(kind, data) } else { ProgressView("Decrypting…") }
                }
            }
        }
        .navigationTitle(entry.name).navigationBarTitleDisplayModeInline()
        .task { await load() }
        .onDisappear {
            player?.pause()
            player = nil
            loader?.cancelAll()
            loader = nil
            data = nil
        }
    }

    @ViewBuilder private func content(_ kind: FileKind, _ d: Data) -> some View {
        switch kind {
        case .image:
            #if canImport(UIKit)
            if let img = UIImage(data: d) {
                ScrollView([.horizontal, .vertical]) { Image(uiImage: img).resizable().scaledToFit().frame(minWidth: 0) }
            } else { Text("This image could not be shown.") }
            #else
            Text("Images show on iPhone.")
            #endif
        case .pdf:
            #if os(iOS)
            PDFDataView(data: d)
            #else
            Text("PDFs show on iPhone.")
            #endif
        default:
            ScrollView { Text(verbatim: String(decoding: d, as: UTF8.self)).font(.system(.body, design: .monospaced)).textSelection(.enabled).padding() }
        }
    }

    private func load() async {
        switch FileKind(entry: entry) {
        case .other: return
        case .media:
            guard let (r, v) = reader.streamSource() else { failure = ReaderFailure.locked.message; return }
            let l = VaultAssetLoader(reader: r, vault: v, entry: entry)
            loader = l
            player = AVPlayer(playerItem: AVPlayerItem(asset: l.asset()))
        default:
            do { data = try await reader.data(for: entry) } catch let f as ReaderFailure { failure = f.message } catch {
                failure = ReaderFailure.unexpected.message
            }
        }
    }
}

#if os(iOS)
private struct PDFDataView: UIViewRepresentable {
    let data: Data
    func makeUIView(context: Context) -> PDFView {
        let v = PDFView()
        v.autoScales = true
        v.document = PDFDocument(data: data)
        return v
    }
    func updateUIView(_ v: PDFView, context: Context) {}
}
#endif

/// Feeds AVPlayer from the vault: the player asks for byte ranges of a made-up URL, and each is fetched as the
/// encrypted chunks that cover it and decrypted in memory. Nothing reaches the disk.
final class VaultAssetLoader: NSObject, AVAssetResourceLoaderDelegate, @unchecked Sendable {
    static let scheme = "ndes-vault"
    private let reader: VaultReader
    private let vault: Vault
    private let entry: ReaderEntry
    private let queue = DispatchQueue(label: "se.klippel.sendndes.vault-stream")
    private var tasks: [ObjectIdentifier: Task<Void, Never>] = [:]
    private let lock = NSLock()

    init(reader: VaultReader, vault: Vault, entry: ReaderEntry) {
        self.reader = reader
        self.vault = vault
        self.entry = entry
    }

    func asset() -> AVURLAsset {
        let ext = (entry.name as NSString).pathExtension
        let a = AVURLAsset(url: URL(string: "\(Self.scheme)://file/\(entry.id)" + (ext.isEmpty ? "" : "." + ext))!)
        a.resourceLoader.setDelegate(self, queue: queue)
        return a
    }

    func cancelAll() {
        lock.lock(); let all = tasks.values; tasks = [:]; lock.unlock()
        for t in all { t.cancel() }
    }

    func resourceLoader(_ loader: AVAssetResourceLoader, shouldWaitForLoadingOfRequestedResource req: AVAssetResourceLoadingRequest) -> Bool {
        if let info = req.contentInformationRequest {
            let t = UTType(mimeType: entry.mime) ?? UTType(filenameExtension: (entry.name as NSString).pathExtension)
            info.contentType = t?.identifier
            info.contentLength = entry.size
            info.isByteRangeAccessSupported = true
        }
        guard let dr = req.dataRequest else { req.finishLoading(); return true }
        let start = dr.currentOffset != 0 ? dr.currentOffset : dr.requestedOffset
        let end = dr.requestsAllDataToEndOfResource ? entry.size : min(entry.size, dr.requestedOffset + Int64(dr.requestedLength))
        let key = ObjectIdentifier(req)
        let (reader, vault, entry) = (self.reader, self.vault, self.entry)
        let task = Task { [weak self] in
            var at = start
            let step = Int64(VaultReader.chunksPerRequest) * ObjectSeeker.chunkPlaintextSize
            do {
                while at < end, !Task.isCancelled {
                    let upto = min(end, at + step)
                    let d = try await reader.read(entry, vault: vault, range: at..<upto)
                    dr.respond(with: d)
                    at = upto
                }
                if !Task.isCancelled { req.finishLoading() }
            } catch {
                req.finishLoading(with: error)
            }
            self?.finish(key)
        }
        lock.lock(); tasks[key] = task; lock.unlock()
        return true
    }

    func resourceLoader(_ loader: AVAssetResourceLoader, didCancel req: AVAssetResourceLoadingRequest) {
        let key = ObjectIdentifier(req)
        lock.lock(); let t = tasks.removeValue(forKey: key); lock.unlock()
        t?.cancel()
    }

    private func finish(_ key: ObjectIdentifier) {
        lock.lock(); tasks.removeValue(forKey: key); lock.unlock()
    }
}
