import Foundation
import Observation
import SenderCore
import SwiftUI
import UniformTypeIdentifiers

/// Prepares and seals each item in turn, then queues the encrypted uploads.
@MainActor @Observable
public final class ShareFlowModel {
    public enum RowState: Equatable {
        case waiting, sealing, queued
        case skipped(String)
        case failed(String)
    }

    public struct Row: Identifiable, Equatable {
        public let id = UUID()
        public var title: String
        public var state: RowState = .waiting
        public var metadata: MetadataScrubber.Status?
    }

    public private(set) var rows: [Row] = []
    public private(set) var finished = false
    public private(set) var notPaired = false
    public private(set) var anyTooLarge = false
    private var cancelled = false
    private var sealedIDs: [String] = []
    private var outbox: Outbox?
    public var queuedCount: Int { rows.filter { $0.state == .queued }.count }

    /// Keeps the extension's session alive while it runs.
    private var sessionHold: (BackgroundUploader, AnyObject)?
    private let env: SenderEnvironment
    private let providers: [NSItemProvider]
    private let secrets: SecretStoring

    public init(env: SenderEnvironment, providers: [NSItemProvider], secrets: SecretStoring? = nil) {
        self.env = env
        self.providers = providers
        self.secrets = secrets ?? KeychainSecrets(accessGroup: env.keychainGroup)
        rows = providers.enumerated().map { i, p in
            Row(title: p.suggestedName.flatMap { $0.isEmpty ? nil : $0 } ?? "Item \(i + 1)")
        }
    }

    /// Cancel means cancel: what was sealed in this run is removed again, nothing is sent.
    public func cancel() {
        cancelled = true
        for id in sealedIDs { outbox?.discardQuietly(id) }
        sealedIDs = []
        for i in rows.indices where rows[i].state == .queued || rows[i].state == .waiting || rows[i].state == .sealing {
            rows[i].state = .skipped("Cancelled.")
        }
    }

    /// Plaintext leftovers from a crashed run (only old ones: another run may be active).
    private func sweepOldTemporaries() {
        let tmp = FileManager.default.temporaryDirectory
        for u in (try? FileManager.default.contentsOfDirectory(at: tmp, includingPropertiesForKeys: [.contentModificationDateKey])) ?? [] where u.lastPathComponent.hasPrefix("share-") {
            let m = (try? u.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
            if Date().timeIntervalSince(m) > 3600 { try? FileManager.default.removeItem(at: u) }
        }
    }

    public func run() async {
        defer { finished = true }
        sweepOldTemporaries()
        let store = PairingStore(directory: env.configDirectory, secrets: secrets, files: StandardFileProtection())
        guard let pairing = store.load(), let outbox = try? Outbox(directory: env.outboxDirectory, files: StandardFileProtection()) else {
            notPaired = true
            return
        }
        self.outbox = outbox
        let settings = SenderSettings.load(env)
        let sealer = ShareSealer(pairing: pairing, outbox: outbox, files: StandardFileProtection(), folder: settings.folder)
        for i in rows.indices {
            if cancelled { break }
            if i >= SenderLimits.maxItemsPerShare {
                rows[i].state = .skipped("Only \(SenderLimits.maxItemsPerShare) items can be sent at once.")
                continue
            }
            rows[i].state = .sealing
            do {
                let result = try await ItemExtractor.seal(provider: providers[i], with: sealer,
                                                          keepOriginalMetadata: settings.keepOriginalMetadata)
                let item = result.item
                if cancelled { outbox.discardQuietly(item.id); continue }
                sealedIDs.append(item.id)
                rows[i].metadata = result.metadata
                rows[i].state = .queued
            } catch let e as SealError {
                switch e {
                case .tooLarge:
                    anyTooLarge = true
                    rows[i].state = .skipped(SenderLimits.tooLargeMessage)
                case .fileChanged: rows[i].state = .failed("The file changed while it was being locked. Share it again.")
                case .notARegularFile: rows[i].state = .failed("This item can't be sent as a file.")
                case .badFolder: rows[i].state = .failed("The folder name in Settings is not valid.")
                default: rows[i].state = .failed("This item could not be locked.")
                }
            } catch ItemExtractor.Failure.nothingToSend {
                rows[i].state = .failed("Nothing in this item can be sent.")
            } catch MetadataScrubber.Failure.cannotScrub {
                rows[i].state = .failed("Metadata could not be removed from this file.")
            } catch {
                rows[i].state = .failed("This item could not be read.")
            }
        }
        if queuedCount > 0, !cancelled {
            // Start the uploads from here: the system keeps them going after this extension is gone.
            // If this extension is still alive when an upload ends, record the result here; otherwise the app
            // is woken for this session's events and records it (SenderModel.handleBackgroundEvents).
            final class Hold: @unchecked Sendable { var coordinator: UploadCoordinator? }
            let hold = Hold()
            let up = BackgroundUploader(identifier: env.uploadSessionIdentifier + ".share", groupIdentifier: env.appGroup) { id, result in
                hold.coordinator?.handle(taskID: id, result: result)
            }
            let c = UploadCoordinator(outbox: outbox, pairings: store, transport: up, wifiOnly: { settings.wifiOnly })
            hold.coordinator = c
            sessionHold = (up, hold)
            c.startPending()
        }
    }
}

enum ItemExtractor {
    enum Failure: Error { case nothingToSend }

    static func seal(provider: NSItemProvider, with sealer: ShareSealer,
                     keepOriginalMetadata: Bool) async throws -> ShareSealer.ShareResult {
        let name = provider.suggestedName
        let types = provider.registeredTypeIdentifiers.compactMap { UTType($0) }
        let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("share-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: scratch) }

        func sealFile(_ url: URL, name: String, mime: String? = nil, type: UTType? = nil) async throws -> ShareSealer.ShareResult {
            return try await sealer.sealShare(fileAt: url, suggestedName: name, mime: mime, type: type,
                                              keepOriginalMetadata: keepOriginalMetadata, scratch: scratch)
        }

        func sealFileURL(_ url: URL) async throws -> ShareSealer.ShareResult {
            let staged = try stage(url, in: scratch)
            return try await sealFile(staged, name: name ?? url.lastPathComponent)
        }

        func sealText(_ data: Data, name: String, mime: String) async throws -> ShareSealer.ShareResult {
            guard Int64(data.count) <= SenderLimits.maxFileBytes else { throw SealError.tooLarge(Int64(data.count)) }
            let file = scratch.appendingPathComponent("item")
            guard FileManager.default.createFile(atPath: file.path, contents: data, attributes: [.posixPermissions: 0o600])
            else { throw SealError.cannotRead }
            return try await sealFile(file, name: name, mime: mime)
        }

        if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
            let item = try await provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier)
            if let url = item as? URL, url.isFileURL { return try await sealFileURL(url) }
        }
        if provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
            let item = try await provider.loadItem(forTypeIdentifier: UTType.url.identifier)
            if let url = item as? URL {
                if url.isFileURL { return try await sealFileURL(url) }
                let body = "[InternetShortcut]\r\nURL=\(url.absoluteString)\r\n"
                let base = FileNames.sanitize(name ?? url.host, fallback: "link")
                return try await sealText(Data(body.utf8), name: (base as NSString).deletingPathExtension + ".url", mime: "application/internet-shortcut")
            }
        }
        let isMedia = types.contains { $0.conforms(to: .image) || $0.conforms(to: .movie) || $0.conforms(to: .pdf) || $0.conforms(to: .audio) }
        if !isMedia, provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
            let item = try await provider.loadItem(forTypeIdentifier: UTType.plainText.identifier)
            if let url = item as? URL, url.isFileURL { return try await sealFileURL(url) }
            if let d = item as? Data, Int64(d.count) > SenderLimits.maxFileBytes { throw SealError.tooLarge(Int64(d.count)) }
            let text: String? = (item as? String) ?? (item as? Data).flatMap { String(data: $0, encoding: .utf8) }
            if let text, !text.isEmpty {
                let base = FileNames.sanitize(name, fallback: FileNames.fallbackName(now: Date(), ext: "txt"))
                return try await sealText(Data(text.utf8), name: base.lowercased().hasSuffix(".txt") ? base : base + ".txt", mime: "text/plain")
            }
        }
        // Anything else with data behind it: photos, videos, PDFs, documents.
        guard let type = types.first(where: { $0.conforms(to: .data) && !$0.conforms(to: .url) }) ?? types.first(where: { $0.conforms(to: .item) }) else {
            throw Failure.nothingToSend
        }
        // The provider may delete its file when coordinated access ends. Stage it on disk
        // during that access so asynchronous media export can finish without holding up the provider.
        let (staged, stagedName): (URL, String) = try await withCheckedThrowingContinuation { cont in
            provider.loadInPlaceFileRepresentation(forTypeIdentifier: type.identifier) { url, _, error in
                guard let url else { cont.resume(throwing: error ?? Failure.nothingToSend); return }
                var n = name ?? url.lastPathComponent
                if (n as NSString).pathExtension.isEmpty, let e = type.preferredFilenameExtension { n += "." + e }
                do { cont.resume(returning: (try stage(url, in: scratch), n)) }
                catch { cont.resume(throwing: error) }
            }
        }
        return try await sealFile(staged, name: stagedName, mime: type.preferredMIMEType, type: type)
    }

    private static func stage(_ url: URL, in scratch: URL) throws -> URL {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let staged = scratch.appendingPathComponent("source").appendingPathExtension(url.pathExtension)
        var coordinationError: NSError?
        var result: Result<Void, Error>?
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordinationError) { coordinated in
            result = Result {
                let (fd, _) = try ShareSealer.inspect(coordinated)
                defer { close(fd) }
                try FileManager.default.copyItem(at: coordinated, to: staged)
            }
        }
        if let coordinationError { throw coordinationError }
        guard let result else { throw SealError.cannotRead }
        try result.get()
        return staged
    }
}

/// The share sheet's screen.
public struct ShareFlowView: View {
    @Bindable var model: ShareFlowModel
    let done: () -> Void

    public init(model: ShareFlowModel, done: @escaping () -> Void) {
        self.model = model
        self.done = done
    }

    public var body: some View {
        ZStack {
            Theme.paper.ignoresSafeArea()
            VStack(spacing: 14) {
                HStack(spacing: 12) {
                    Aster(mood: mood, size: 52)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("send n*des").display(24).foregroundStyle(Theme.ink)
                        Text(verbatim: subtitle).label(.callout, weight: .medium).foregroundStyle(Theme.inkSoft)
                    }
                    Spacer()
                }
                if model.notPaired {
                    Banner(kind: .warn, text: "This phone is not paired yet. Open send n*des and scan the QR code from your Mac first.")
                }
                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(model.rows) { row in rowView(row) }
                    }
                }
                if model.anyTooLarge { Note(text: SenderLimits.tooLargeMessage) }
                if model.finished && model.queuedCount > 0 {
                    Note(text: "They are sent in the background. Open send n*des to see how it went.")
                }
                Button(model.finished ? "Done" : "Cancel") {
                    if !model.finished { model.cancel() }
                    done()
                }
                .buttonStyle(model.finished ? .chunkyPrimary : .chunky)
            }
            .padding(20)
        }
        .tint(Theme.pink)
        .task { await model.run() }
    }

    private var mood: Aster.Mood {
        if !model.finished { return .working }
        return model.rows.contains { if case .failed = $0.state { return true }; return false } || model.notPaired ? .oops : .happy
    }

    private var subtitle: String {
        if !model.finished { return "Locking and queuing…" }
        let n = model.queuedCount
        return n == 0 ? "Nothing was queued." : "\(n) \(plural(n, "item", "items")) locked and queued."
    }

    private func rowView(_ row: ShareFlowModel.Row) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(verbatim: row.title).label(.callout, weight: .semibold).foregroundStyle(Theme.ink).lineLimit(1).truncationMode(.middle)
                Spacer()
                switch row.state {
                case .waiting: Pill(text: "Waiting")
                case .sealing: Pill(text: "Locking", tint: Theme.grape, spinner: true)
                case .queued: Pill(text: "Queued", icon: "lock.fill", tint: Theme.mint)
                case .skipped: Pill(text: "Not sent", icon: "xmark", tint: Theme.amber)
                case .failed: Pill(text: "Failed", icon: "exclamationmark.triangle.fill", tint: Theme.tomato)
                }
            }
            switch row.state {
            case .skipped(let r), .failed(let r): Text(verbatim: r).font(.caption).foregroundStyle(Theme.tomatoText)
            case .queued:
                switch row.metadata {
                case .removed: Text("Location and camera metadata removed.").font(.caption).foregroundStyle(Theme.inkSoft)
                case .unsupported: Text("Metadata removal is unavailable for this file type.").font(.caption).foregroundStyle(Theme.inkSoft)
                case .kept, nil: EmptyView()
                }
            default: EmptyView()
            }
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading).sticker(radius: 14, shadow: 2)
    }
}
