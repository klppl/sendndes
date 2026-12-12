import Foundation
import Observation
import NdesCore

public enum SendState: Equatable {
    case waiting, sending, sent, failed(String)
}

public struct SendItem: Identifiable, Equatable {
    public let id = UUID()
    public let spec: UploadSpec
    public let displayName: String   // sanitized
    public var state: SendState = .waiting
    public static func == (a: SendItem, b: SendItem) -> Bool { a.id == b.id && a.state == b.state }
}

/// Sequential uploads with per-file state. No automatic retry: "Retry" resends from the start (a lost
/// response can leave a duplicate in the vault). 401, 429, 507 and "can't reach the server" pause the
/// whole queue; 400, 413 and local problems fail only that file.
@MainActor @Observable
public final class SendQueue {
    public private(set) var items: [SendItem] = []
    public private(set) var pausedReason: String?
    public private(set) var notes: [String] = []
    public private(set) var running = false

    private let client: ServerClient
    public var credentials: () async -> (ServerURL, String, InboxSealer)?
    public var credentialsProblem: () -> String = { "Set the server address and token in Settings first." }
    private var activity: NSObjectProtocol?
    private var loopTask: Task<Void, Never>?
    public var canQueue: () -> Bool = { true }

    public init(client: ServerClient = ServerClient(), credentials: @escaping () async -> (ServerURL, String, InboxSealer)?) {
        self.client = client
        self.credentials = credentials
    }

    public var isIdle: Bool { !running }

    public func add(urls: [URL]) {
        guard canQueue() else { return }
        let exp = InputExpander.expand(urls)
        notes = []
        if exp.tooMany { notes.append("More than \(InputExpander.maxFiles) files: nothing beyond the first \(InputExpander.maxFiles) was added.") }
        if !exp.skipped.isEmpty {
            notes.append("Skipped (not regular files): " + exp.skipped.prefix(5).joined(separator: ", ") + (exp.skipped.count > 5 ? " …" : ""))
        }
        for s in exp.specs {
            let shown = DisplayName.sanitize(s.dir.isEmpty ? s.name : s.dir + "/" + s.name)
            items.append(SendItem(spec: s, displayName: shown))
        }
        start()
    }

    public func retry(_ id: UUID) {
        guard let i = items.firstIndex(where: { $0.id == id }), case .failed = items[i].state else { return }
        items[i].state = .waiting
        start()
    }

    public func resume() {
        pausedReason = nil
        start()
    }

    public func clearFinished() {
        items.removeAll { $0.state == .sent }
    }

    private func start() {
        guard !running, pausedReason == nil, items.contains(where: { $0.state == .waiting }) else { return }
        running = true
        activity = ProcessInfo.processInfo.beginActivity(options: .idleSystemSleepDisabled, reason: "Sending files")
        loopTask = Task { await self.loop() }
    }

    public func clearOnLock() {
        loopTask?.cancel()
        items.removeAll()
        notes.removeAll()
        pausedReason = nil
    }

    /// Waits until the queue has nothing left to do (for tests).
    public func waitUntilIdle() async {
        while running { try? await Task.sleep(nanoseconds: 20_000_000) }
    }

    private func loop() async {
        defer {
            running = false
            loopTask = nil
            if let a = activity { ProcessInfo.processInfo.endActivity(a); activity = nil }
            start()
        }
        while !Task.isCancelled, pausedReason == nil, let i = items.firstIndex(where: { $0.state == .waiting }) {
            let credentials = await credentials()
            guard !Task.isCancelled else { return }
            guard let (server, token, sealer) = credentials else {
                pausedReason = credentialsProblem()
                return
            }
            guard items.indices.contains(i) else { return }
            items[i].state = .sending
            let id = items[i].id
            let spec = items[i].spec
            let result = await client.upload(file: spec.url, name: spec.name, dir: spec.dir, server: server, token: token, sealer: sealer)
            guard !Task.isCancelled, let j = items.firstIndex(where: { $0.id == id }) else { return }
            switch result {
            case .success:
                items[j].state = .sent
            case .failure(let f) where f.pausesQueue:
                items[j].state = .waiting
                pausedReason = f.message
            case .failure(let f):
                items[j].state = .failed(f.message)
            }
        }
    }
}
