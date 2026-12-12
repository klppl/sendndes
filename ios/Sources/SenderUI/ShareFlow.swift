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
    private var work: Task<Void, Never>?
    private var scratch: URL?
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
        work?.cancel()
        if let scratch { ShareScratch.remove(scratch) }
        for id in sealedIDs { outbox?.discardQuietly(id) }
        sealedIDs = []
        for i in rows.indices where rows[i].state == .queued || rows[i].state == .waiting || rows[i].state == .sealing {
            rows[i].state = .skipped("Cancelled.")
        }
    }

    public func start() {
        guard work == nil, !finished, !cancelled else { return }
        work = Task { await run() }
    }

    private func run() async {
        defer { finished = true; work = nil }
        ShareScratch.sweep(env)
        ShareScratch.sweepLegacyTemporaries()
        let store = PairingStore(directory: env.configDirectory, secrets: secrets, files: StandardFileProtection())
        guard let pairing = store.load(), let outbox = try? Outbox(directory: env.outboxDirectory, files: StandardFileProtection()) else {
            notPaired = true
            return
        }
        self.outbox = outbox
        guard let (job, lease) = try? ShareScratch.create(env) else {
            for i in rows.indices { rows[i].state = .failed("Could not prepare protected storage for this share.") }
            return
        }
        scratch = job
        defer {
            ShareScratch.remove(job)
            close(lease)
            scratch = nil
        }
        let settings = SenderSettings.load(env)
        let sealer = ShareSealer(pairing: pairing, outbox: outbox, files: StandardFileProtection(), folder: settings.folder)
        for i in rows.indices {
            if cancelled || Task.isCancelled { break }
            if i >= SenderLimits.maxItemsPerShare {
                rows[i].state = .skipped("Only \(SenderLimits.maxItemsPerShare) items can be sent at once.")
                continue
            }
            rows[i].state = .sealing
            do {
                let result = try await ItemExtractor.seal(provider: providers[i], with: sealer,
                                                          keepOriginalMetadata: settings.keepOriginalMetadata, job: job)
                let item = result.item
                if cancelled || Task.isCancelled || !FileManager.default.fileExists(atPath: job.path) {
                    outbox.discardQuietly(item.id)
                    break
                }
                sealedIDs.append(item.id)
                rows[i].metadata = result.metadata
                rows[i].state = .queued
            } catch is CancellationError {
                break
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
                rows[i].state = .failed("Metadata could not be removed. To send the original, enable Keep original metadata in Settings.")
            } catch MetadataScrubber.Failure.cannotScrubLargePhoto {
                rows[i].state = .failed("This full-resolution photo could not be scrubbed safely. Share a smaller copy or enable Keep original metadata in Settings.")
            } catch {
                rows[i].state = .failed("This item could not be read.")
            }
        }
        if queuedCount > 0, !cancelled, !Task.isCancelled, FileManager.default.fileExists(atPath: job.path) {
            // Start the uploads from here: the system keeps them going after this extension is gone.
            // If this extension is still alive when an upload ends, record the result here; otherwise the app
            // is woken for this session's events and records it (SenderModel.handleBackgroundEvents).
            final class Hold: @unchecked Sendable { var coordinator: UploadCoordinator? }
            let hold = Hold()
            let up = BackgroundUploader(identifier: env.uploadSessionIdentifier + ".share", groupIdentifier: env.appGroup) { id, result in
                hold.coordinator?.handle(taskID: id, result: result)
            }
            let c = UploadCoordinator(outbox: outbox, pairings: store, transport: up, wifiOnly: { settings.wifiOnly }, session: "share")
            hold.coordinator = c
            sessionHold = (up, hold)
            c.startPending()
        }
    }
}

enum ItemExtractor {
    enum Failure: Error { case nothingToSend }

    static func seal(provider: NSItemProvider, with sealer: ShareSealer,
                     keepOriginalMetadata: Bool, job: URL) async throws -> ShareSealer.ShareResult {
        let name = provider.suggestedName
        let types = provider.registeredTypeIdentifiers.compactMap { UTType($0) }
        try Task.checkCancellation()
        let scratch = job.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: false,
                                                attributes: ShareScratch.privateAttributes)
        defer { try? FileManager.default.removeItem(at: scratch) }

        func sealFile(_ url: URL, name: String, mime: String? = nil, type: UTType? = nil) async throws -> ShareSealer.ShareResult {
            return try await sealer.sealShare(fileAt: url, suggestedName: name, mime: mime, type: type,
                                              keepOriginalMetadata: keepOriginalMetadata, scratch: scratch)
        }

        func sealDirectOrStage(_ url: URL, suggestedName: String, mime: String?, type: UTType?,
                               fallbackExtension: String?) throws -> Either<ShareSealer.ShareResult, URL> {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            var coordinationError: NSError?
            var outcome: Result<Either<ShareSealer.ShareResult, URL>, Error>?
            NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordinationError) { coordinated in
                outcome = Result {
                    if keepOriginalMetadata {
                        let item = try sealer.seal(fileAt: coordinated, suggestedName: suggestedName, mime: mime, type: type)
                        return .direct(ShareSealer.ShareResult(item: item, metadata: .kept))
                    }
                    let ext = coordinated.pathExtension.isEmpty ? (suggestedName as NSString).pathExtension : coordinated.pathExtension
                    let resolvedType = type ?? UTType(filenameExtension: ext)
                    if try !MetadataScrubber.needsScrubbing(coordinated, type: resolvedType) {
                        let item = try sealer.seal(fileAt: coordinated, suggestedName: suggestedName, mime: mime, type: resolvedType)
                        return .direct(ShareSealer.ShareResult(item: item, metadata: .unsupported))
                    }
                    return .staged(try stageCoordinated(coordinated, in: scratch, fallbackExtension: fallbackExtension))
                }
            }
            if let coordinationError { throw coordinationError }
            guard let outcome else { throw SealError.cannotRead }
            return try outcome.get()
        }

        func sealFileURL(_ url: URL) async throws -> ShareSealer.ShareResult {
            let type = types.first { $0.conforms(to: .image) || $0.conforms(to: .movie) || $0.conforms(to: .video) || $0.conforms(to: .mpeg4Audio) }
            let itemName = name ?? url.lastPathComponent
            let nameExtension = name.map { ($0 as NSString).pathExtension }
            switch try sealDirectOrStage(url, suggestedName: itemName, mime: type?.preferredMIMEType,
                                         type: type, fallbackExtension: type?.preferredFilenameExtension ?? nameExtension) {
            case .direct(let result): return result
            case .staged(let staged): return try await sealFile(staged, name: itemName, mime: type?.preferredMIMEType, type: type)
            }
        }

        func sealText(_ data: Data, name: String, mime: String, type: UTType) throws -> ShareSealer.ShareResult {
            let item = try sealer.seal(data: data, suggestedName: name, mime: mime, type: type)
            return ShareSealer.ShareResult(item: item, metadata: keepOriginalMetadata ? .kept : .unsupported)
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
                return try sealText(Data(body.utf8), name: (base as NSString).deletingPathExtension + ".url",
                                    mime: "application/internet-shortcut", type: .internetLocation)
            }
        }
        let isMedia = types.contains { $0.conforms(to: .image) || $0.conforms(to: .movie) || $0.conforms(to: .video) || $0.conforms(to: .pdf) || $0.conforms(to: .audio) }
        if !isMedia, provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
            let item = try await provider.loadItem(forTypeIdentifier: UTType.plainText.identifier)
            if let url = item as? URL, url.isFileURL { return try await sealFileURL(url) }
            if let d = item as? Data, Int64(d.count) > SenderLimits.maxFileBytes { throw SealError.tooLarge(Int64(d.count)) }
            let text: String? = (item as? String) ?? (item as? Data).flatMap { String(data: $0, encoding: .utf8) }
            if let text, !text.isEmpty {
                let base = FileNames.sanitize(name, fallback: FileNames.fallbackName(now: Date(), ext: "txt"))
                return try sealText(Data(text.utf8), name: base.lowercased().hasSuffix(".txt") ? base : base + ".txt",
                                    mime: "text/plain", type: .plainText)
            }
        }
        // Anything else with data behind it: photos, videos, PDFs, documents.
        guard let type = types.first(where: { $0.conforms(to: .image) || $0.conforms(to: .movie) || $0.conforms(to: .video) || $0.conforms(to: .mpeg4Audio) })
            ?? types.first(where: { $0.conforms(to: .data) && !$0.conforms(to: .url) })
            ?? types.first(where: { $0.conforms(to: .item) }) else {
            throw Failure.nothingToSend
        }
        // Seal directly during coordinated access when not scrubbing (no plaintext copy on disk).
        // Stage on disk only when asynchronous media scrubbing is needed so we don't hold up the provider.
        let extracted: Either<ShareSealer.ShareResult, (URL, String)> = try await withCheckedThrowingContinuation { cont in
            provider.loadInPlaceFileRepresentation(forTypeIdentifier: type.identifier) { url, _, error in
                guard let url else { cont.resume(throwing: error ?? Failure.nothingToSend); return }
                var n = name ?? url.lastPathComponent
                if (n as NSString).pathExtension.isEmpty, let e = type.preferredFilenameExtension { n += "." + e }
                do {
                    switch try sealDirectOrStage(url, suggestedName: n, mime: type.preferredMIMEType,
                                                 type: type, fallbackExtension: type.preferredFilenameExtension) {
                    case .direct(let result): cont.resume(returning: .direct(result))
                    case .staged(let staged): cont.resume(returning: .staged((staged, n)))
                    }
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
        try Task.checkCancellation()
        switch extracted {
        case .direct(let result): return result
        case .staged(let (staged, stagedName)):
            return try await sealFile(staged, name: stagedName, mime: type.preferredMIMEType, type: type)
        }
    }

    private enum Either<Direct, Staged> {
        case direct(Direct)
        case staged(Staged)
    }

    private static var scratchFileAttributes: [FileAttributeKey: Any] {
        var attributes = ShareScratch.privateAttributes
        attributes[.posixPermissions] = 0o600
        return attributes
    }

    private static func stageCoordinated(_ coordinated: URL, in scratch: URL, fallbackExtension: String?) throws -> URL {
        let ext = coordinated.pathExtension.isEmpty ? (fallbackExtension ?? "") : coordinated.pathExtension
        let base = scratch.appendingPathComponent("source")
        let staged = ext.isEmpty ? base : base.appendingPathExtension(ext)
        let (fd, candidate) = try ShareSealer.inspect(coordinated)
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        guard FileManager.default.createFile(atPath: staged.path, contents: nil, attributes: scratchFileAttributes)
        else { throw SealError.cannotRead }
        let output = try FileHandle(forWritingTo: staged)
        defer { try? output.close() }
        var remaining = candidate.size
        while remaining > 0 {
            guard let chunk = try input.read(upToCount: Int(min(remaining, 64 * 1024))), !chunk.isEmpty
            else { throw SealError.fileChanged }
            try output.write(contentsOf: chunk)
            remaining -= Int64(chunk.count)
        }
        guard try input.read(upToCount: 1)?.isEmpty != false else { throw SealError.fileChanged }
        if let nanos = candidate.mtimeNanos {
            let date = Date(timeIntervalSince1970: Double(nanos) / 1_000_000_000)
            try FileManager.default.setAttributes([.modificationDate: date], ofItemAtPath: staged.path)
        }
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
        .onAppear { model.start() }
        .onDisappear { if !model.finished { model.cancel() } }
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
                case .removed: Text("Location, capture dates, camera, and profile metadata removed.").font(.caption).foregroundStyle(Theme.inkSoft)
                case .removedWithPhotoEffects: Text("Metadata removed. HDR or depth effects may change.").font(.caption).foregroundStyle(Theme.inkSoft)
                case .removedFromMedia: Text("Container, location, date, and H.264/HEVC stream metadata removed.").font(.caption).foregroundStyle(Theme.inkSoft)
                case .unsupported: Text("Metadata removal is unavailable for this file type.").font(.caption).foregroundStyle(Theme.inkSoft)
                case .kept, nil: EmptyView()
                }
            default: EmptyView()
            }
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading).sticker(radius: 14, shadow: 2)
    }
}
