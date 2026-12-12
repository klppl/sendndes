import Foundation

/// The persisted queue of sealed files and the history of what happened to them.
///
/// File protection split (H4):
/// - Class A (`FileProtectionType.complete`, readable only while unlocked):
///   - `<id>.json`: item category, coarse size class, and UI state (no file name, no exact size; deleted once stored).
///   - `history.json`: capped at 20 entries and 7 days (no file name, no exact size, no `file_id`).
/// - Class C (`FileProtectionType.completeUntilFirstUserAuthentication`, readable after first unlock):
///   - `outbox/` directory: background URLSession (`nsurlsessiond`) and background-woken app must traverse it while locked.
///   - `.lock`: cross-process `flock` file must be openable during background upload completion while locked.
///   - `<id>.inb`: Padmé-padded ciphertext streamed by background URLSession while locked.
///   - `queue.json`: minimal upload scheduler state: the random `id` (the server's inbox file name), padded `sealedSize`
///     (its `Content-Length`), a random local history id, the random local pairing generation, retry/session state, the
///     last-change time, `wifiOnly`, and locked-mode completion timestamps. No file names, no exact sizes, no item
///     categories, no creation time and no pairing fingerprint or key-derived value (R4-X-04). The id and padded size
///     still let someone holding the phone after first unlock match a waiting file with a file on the server.
///
/// Identity change (R4-X-04): `replaceIdentity` cancels live uploads, empties the queue and deletes every sealed file and
/// item record under the cross-process lock, and changes the pairing in the same locked step.
public final class Outbox: @unchecked Sendable {
    public struct UploadJob: Equatable, Sendable {
        public let id: String
        public let sealedSize: Int64
        public let pairing: String
    }

    private struct QueueEntry: Codable, Equatable {
        let id: String
        let localID: UUID
        let sealedSize: Int64
        let pairing: String
        var state: SealedItem.State
        var failure: SealedItem.FailureReason?
        var attempts: Int
        var updatedAt: Date
        var session: String?
        var notBefore: Date?
    }

    private struct PendingHistory: Codable, Equatable {
        let id: UUID
        let status: HistoryEntry.Status
        let date: Date
    }

    private struct QueueState: Codable {
        var entries: [QueueEntry] = []
        var pendingHistory: [PendingHistory] = []
        var wifiOnly: Bool = false
    }

    private let directory: URL
    private let files: FileProtecting
    private let now: @Sendable () -> Date
    private let lock: CrossProcessLock
    private let fm = FileManager.default

    public init(directory: URL, files: FileProtecting = NoProtection(), now: @escaping @Sendable () -> Date = { Date() }) throws {
        self.directory = directory
        self.files = files
        self.now = now
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        // Class C (afterFirstUnlock): background URLSession and background-woken app must traverse outbox/ while locked.
        try files.protect(directory, level: .afterFirstUnlock)
        let lockURL = directory.appendingPathComponent(".lock")
        if !fm.fileExists(atPath: lockURL.path) {
            _ = fm.createFile(atPath: lockURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        // Class C (afterFirstUnlock): cross-process flock file must be openable during background uploads while locked.
        try? files.protect(lockURL, level: .afterFirstUnlock)
        // The app and the share extension both change the outbox: one lock file for both processes.
        self.lock = CrossProcessLock(path: lockURL.path)
    }

    public func sealedURL(_ id: String) -> URL { directory.appendingPathComponent(id + ".inb") }
    private func itemURL(_ id: String) -> URL { directory.appendingPathComponent(id + ".json") }
    private var historyURL: URL { directory.appendingPathComponent("history.json") }
    private var queueURL: URL { directory.appendingPathComponent("queue.json") }
    /// Where a seal in progress writes before the id is known.
    public func newTempURL() -> URL { directory.appendingPathComponent(".sealing-" + UUID().uuidString + ".tmp") }

    static func validID(_ s: String) -> Bool {
        s.utf8.count == 32 && s.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    // MARK: Background upload preference (Class C)

    public func setWifiOnly(_ value: Bool) {
        lock.lock(); defer { lock.unlock() }
        var q = readQueue()
        if q.wifiOnly != value {
            q.wifiOnly = value
            try? writeQueue(q)
        }
    }

    public func wifiOnly() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return readQueue().wifiOnly
    }

    // MARK: Items

    /// Adds a freshly sealed file (already moved to `sealedURL(id)`).
    public func add(id: String, kind: ItemKind, sizeClass: SizeClass, sealedSize: Int64, pairing: String) throws -> SealedItem {
        guard Self.validID(id) else { throw OutboxError.badID }
        let t = now()
        let localID = UUID()
        let item = SealedItem(id: id, localID: localID, kind: kind, sizeClass: sizeClass, sealedSize: sealedSize,
                              state: .sealed, failure: nil, attempts: 0, createdAt: t, updatedAt: t, pairing: pairing)
        // Queue order is the order of adding: no creation time is kept in Class C.
        let entry = QueueEntry(id: id, localID: localID, sealedSize: sealedSize, pairing: pairing,
                               state: .sealed, failure: nil, attempts: 0, updatedAt: t, session: nil, notBefore: nil)
        lock.lock(); defer { lock.unlock() }
        do {
            try writeItem(item)
            var q = readQueue()
            q.entries.removeAll { $0.id == id }
            q.entries.append(entry)
            try writeQueue(q)
        } catch {
            try? fm.removeItem(at: itemURL(id))
            throw error
        }
        return item
    }

    public func items() -> [SealedItem] {
        lock.lock(); defer { lock.unlock() }
        reconcileLocked()
        return readAllItems().sorted { ($0.createdAt, $0.id) < ($1.createdAt, $1.id) }
    }

    public func item(_ id: String) -> SealedItem? {
        lock.lock(); defer { lock.unlock() }
        guard Self.validID(id) else { return nil }
        reconcileLocked()
        return readItem(id)
    }

    /// Items that should be uploaded now (foreground view; reads Class A item records).
    public func pending() -> [SealedItem] {
        let t = now()
        return items().filter { $0.state == .sealed && ($0.notBefore.map { $0 <= t } ?? true) }
    }

    /// Minimal upload jobs ready to send now, read strictly from Class C `queue.json` so background uploads
    /// continue while the device is locked and Class A files are inaccessible.
    public func pendingUploads() -> (running: Int, ready: [UploadJob]) {
        lock.lock(); defer { lock.unlock() }
        let t = now()
        let q = readQueue()
        let running = q.entries.filter { $0.state == .uploading }.count
        let ready = q.entries
            .filter { $0.state == .sealed && ($0.notBefore.map { $0 <= t } ?? true) }
            .map { UploadJob(id: $0.id, sealedSize: $0.sealedSize, pairing: $0.pairing) }
        return (running, ready)
    }

    /// sealed -> uploading. False if the item is not in the state `sealed` (another process took it).
    /// Works while locked using Class C `queue.json`, and updates Class A `<id>.json` if unlocked.
    @discardableResult
    public func markUploading(_ id: String, session: String = "app") -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard Self.validID(id) else { return false }
        var q = readQueue()
        guard let idx = q.entries.firstIndex(where: { $0.id == id }), q.entries[idx].state == .sealed else { return false }
        let t = now()
        guard fm.fileExists(atPath: sealedURL(id).path) else {
            q.entries[idx].state = .failed
            q.entries[idx].failure = .fileMissing
            q.entries[idx].updatedAt = t
            recordHistoryLocked(entry: q.entries[idx], status: .failed, date: t, queue: &q)
            try? writeQueue(q)
            syncEntryToItemIfUnlocked(q.entries[idx])
            return false
        }
        q.entries[idx].state = .uploading
        q.entries[idx].attempts += 1
        q.entries[idx].updatedAt = t
        q.entries[idx].session = session
        q.entries[idx].notBefore = nil
        try? writeQueue(q)
        syncEntryToItemIfUnlocked(q.entries[idx])
        return true
    }

    /// Records what the server (or the network) said. Stored deletes `<id>.json` and `<id>.inb` at once,
    /// even when the device is locked (queueing the history entry in Class C until unlock if Class A is locked).
    public func apply(_ outcome: UploadOutcome, to id: String) {
        lock.lock(); defer { lock.unlock() }
        guard Self.validID(id) else { return }
        var q = readQueue()
        guard let idx = q.entries.firstIndex(where: { $0.id == id }) else { return }
        let t = now()
        switch outcome {
        case .stored:
            let entry = q.entries[idx]
            // Record history first (Class A if unlocked, else pending in Class C queue.json),
            // then remove <id>.json, <id>.inb, and the queue entry.
            recordHistoryLocked(entry: entry, status: .stored, date: t, queue: &q)
            q.entries.remove(at: idx)
            try? writeQueue(q)
            try? fm.removeItem(at: itemURL(id))
            try? fm.removeItem(at: sealedURL(id))
            return
        case .retryLater:
            // Wait longer after each failed attempt (30 s, 1 min, 2 min ... at most an hour).
            let wait = min(3600, 30 * pow(2, Double(max(0, min(q.entries[idx].attempts - 1, 7)))))
            q.entries[idx].state = .sealed
            q.entries[idx].notBefore = t.addingTimeInterval(wait)
            q.entries[idx].updatedAt = t
            try? writeQueue(q)
            syncEntryToItemIfUnlocked(q.entries[idx])
        case .failed(let reason):
            q.entries[idx].state = .failed
            q.entries[idx].failure = reason
            q.entries[idx].updatedAt = t
            recordHistoryLocked(entry: q.entries[idx], status: .failed, date: t, queue: &q)
            try? writeQueue(q)
            syncEntryToItemIfUnlocked(q.entries[idx])
        }
    }

    /// failed -> sealed again, same file, same id.
    @discardableResult
    public func retry(_ id: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard Self.validID(id) else { return false }
        var q = readQueue()
        guard let idx = q.entries.firstIndex(where: { $0.id == id }),
              q.entries[idx].state == .failed,
              fm.fileExists(atPath: sealedURL(id).path) else { return false }
        q.entries[idx].state = .sealed
        q.entries[idx].failure = nil
        q.entries[idx].notBefore = nil
        q.entries[idx].updatedAt = now()
        try? writeQueue(q)
        syncEntryToItemIfUnlocked(q.entries[idx])
        return true
    }

    /// Removes an item's record and file without a history entry (a seal that failed half way).
    public func discardQuietly(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        guard Self.validID(id) else { return }
        var q = readQueue()
        q.entries.removeAll { $0.id == id }
        try? writeQueue(q)
        try? fm.removeItem(at: sealedURL(id))
        try? fm.removeItem(at: itemURL(id))
    }

    public func discard(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        guard Self.validID(id) else { return }
        var q = readQueue()
        if let idx = q.entries.firstIndex(where: { $0.id == id }) {
            let entry = q.entries[idx]
            recordHistoryLocked(entry: entry, status: .discarded, date: now(), queue: &q)
            q.entries.remove(at: idx)
            try? writeQueue(q)
        }
        try? fm.removeItem(at: sealedURL(id))
        try? fm.removeItem(at: itemURL(id))
    }

    // MARK: Recovery and housekeeping

    /// Reconciles any Class C queue state transitions or locked-mode history entries into Class A files
    /// once the device is unlocked. Safe to call while locked (no-ops if Class A files cannot be read/written).
    public func reconcile() {
        lock.lock(); defer { lock.unlock() }
        reconcileLocked()
    }

    /// After a crash or a relaunch: items marked `uploading` whose upload task no longer exists go back to
    /// `sealed`; they will be sent again (same bytes, same id). Stray temp files and orphans are removed.
    /// Works while locked using Class C `queue.json`.
    public func recover(activeTaskIDs: Set<String>, ownSession: String = "app") {
        lock.lock(); defer { lock.unlock() }
        let t = now()
        var q = readQueue()
        var changed = false
        for idx in q.entries.indices {
            // Only this process's own session is known here. An upload owned by the other session (the share
            // extension's) is left alone unless it has been "running" for hours, which means it is gone.
            let mine = (q.entries[idx].session ?? ownSession) == ownSession
            let stale = t.timeIntervalSince(q.entries[idx].updatedAt) > 2 * 3600
            if q.entries[idx].state == .uploading, !activeTaskIDs.contains(q.entries[idx].id), mine || stale {
                q.entries[idx].state = .sealed
                q.entries[idx].updatedAt = t
                changed = true
                syncEntryToItemIfUnlocked(q.entries[idx])
            }
            if (q.entries[idx].state == .sealed || q.entries[idx].state == .uploading),
               !fm.fileExists(atPath: sealedURL(q.entries[idx].id).path) {
                q.entries[idx].state = .failed
                q.entries[idx].failure = .fileMissing
                q.entries[idx].updatedAt = t
                changed = true
                recordHistoryLocked(entry: q.entries[idx], status: .failed, date: t, queue: &q)
                syncEntryToItemIfUnlocked(q.entries[idx])
            }
        }
        if changed { try? writeQueue(q) }
        var known = Set(q.entries.map(\.id))
        let urls = (try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for u in urls {
            let n = u.lastPathComponent
            if n.hasSuffix(".json"), n != "history.json", n != "queue.json" {
                let id = String(n.dropLast(5))
                if Self.validID(id) { known.insert(id) }
            }
        }
        // The other process may be sealing right now: only old leftovers are removed.
        func age(_ u: URL) -> TimeInterval {
            let m = (try? u.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
            return m.map { t.timeIntervalSince($0) } ?? .infinity
        }
        for u in urls {
            let n = u.lastPathComponent
            if n.hasPrefix(".sealing-"), age(u) > 3600 { try? fm.removeItem(at: u); continue }
            if n.hasSuffix(".inb"), !known.contains(String(n.dropLast(4))), age(u) > 600 { try? fm.removeItem(at: u) }
        }
        reconcileLocked()
    }

    /// Failed items older than seven days are discarded.
    public func expireOldFailures() {
        lock.lock(); defer { lock.unlock() }
        let t = now()
        var q = readQueue()
        var kept: [QueueEntry] = []
        var changed = false
        for entry in q.entries {
            if entry.state == .failed && t.timeIntervalSince(entry.updatedAt) >= SenderLimits.failedItemLifetime {
                recordHistoryLocked(entry: entry, status: .expired, date: t, queue: &q)
                try? fm.removeItem(at: sealedURL(entry.id))
                try? fm.removeItem(at: itemURL(entry.id))
                changed = true
            } else {
                kept.append(entry)
            }
        }
        if changed {
            q.entries = kept
            try? writeQueue(q)
        }
        reconcileLocked()
    }

    /// The pairing identity changes (pairing again, or removing the pairing): in one step under the cross-process
    /// lock, `cancelTransfers` stops every live background upload, every waiting, running and failed item of the old
    /// identity is deleted (queue entry, `<id>.inb`, `<id>.json`, half-sealed temp files) with a "discarded" history
    /// entry, and then `change` swaps or removes the pairing. No other process sees new secrets next to the old queue,
    /// or the old queue without its sealed files. A share extension that sealed under the old pairing after this
    /// carries the old generation, and `UploadCoordinator` discards that item instead of sending it.
    public func replaceIdentity(cancelTransfers: () -> Void, change: () throws -> Void) rethrows {
        lock.lock(); defer { lock.unlock() }
        cancelTransfers()
        var q = readQueue()
        let t = now()
        for entry in q.entries {
            recordHistoryLocked(entry: entry, status: .discarded, date: t, queue: &q)
        }
        q.entries = []
        try? writeQueue(q)
        for u in (try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? [] {
            let n = u.lastPathComponent
            let itemRecord = n.hasSuffix(".json") && Self.validID(String(n.dropLast(5)))
            if n.hasSuffix(".inb") || n.hasPrefix(".sealing-") || itemRecord { try? fm.removeItem(at: u) }
        }
        try change()
    }

    /// Everything: sealed files, items, queue and history ("Remove configuration").
    public func wipeAll() {
        lock.lock(); defer { lock.unlock() }
        for u in (try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? [] where u.lastPathComponent != ".lock" {
            try? fm.removeItem(at: u)
        }
    }

    // MARK: History

    public func history() -> [HistoryEntry] {
        lock.lock(); defer { lock.unlock() }
        reconcileLocked()
        guard let loaded = tryReadHistory() else { return [] }
        let pruned = pruneHistory(loaded, relativeTo: now())
        if pruned.count != loaded.count {
            try? writeHistory(pruned)
        }
        return pruned.sorted { ($0.date, $0.id.uuidString) > ($1.date, $1.id.uuidString) }
    }

    public func clearHistory() {
        lock.lock(); defer { lock.unlock() }
        var q = readQueue()
        if !q.pendingHistory.isEmpty {
            q.pendingHistory = []
            try? writeQueue(q)
        }
        try? fm.removeItem(at: historyURL)
    }

    // MARK: Files

    private func reconcileLocked() {
        var q = readQueue()
        for entry in q.entries {
            syncEntryToItemIfUnlocked(entry)
        }
        guard !q.pendingHistory.isEmpty else { return }
        guard var history = tryReadHistory() else { return }   // locked: keep pendingHistory intact
        for pending in q.pendingHistory {
            history.removeAll { $0.id == pending.id }
            history.append(HistoryEntry(id: pending.id, kind: .file, sizeClass: nil, status: pending.status, date: pending.date))
        }
        history = pruneHistory(history, relativeTo: now())
        if (try? writeHistory(history)) != nil {
            q.pendingHistory = []
            try? writeQueue(q)
        }
    }

    private func syncEntryToItemIfUnlocked(_ entry: QueueEntry) {
        guard var item = readItem(entry.id) else { return }
        if item.state != entry.state || item.failure != entry.failure || item.attempts != entry.attempts ||
            item.updatedAt != entry.updatedAt || item.session != entry.session || item.notBefore != entry.notBefore {
            item.state = entry.state
            item.failure = entry.failure
            item.attempts = entry.attempts
            item.updatedAt = entry.updatedAt
            item.session = entry.session
            item.notBefore = entry.notBefore
            try? writeItem(item)
        }
    }

    private func recordHistoryLocked(entry: QueueEntry, status: HistoryEntry.Status, date: Date, queue q: inout QueueState) {
        // Prefer writing directly to Class A history.json when unlocked so item kind & sizeClass are preserved.
        if let item = readItem(entry.id), var history = tryReadHistory() {
            for pending in q.pendingHistory {
                history.removeAll { $0.id == pending.id }
                history.append(HistoryEntry(id: pending.id, kind: .file, sizeClass: nil, status: pending.status, date: pending.date))
            }
            history.removeAll { $0.id == item.localID }
            history.append(HistoryEntry(id: item.localID, kind: item.kind, sizeClass: item.sizeClass, status: status, date: date))
            history = pruneHistory(history, relativeTo: date)
            if (try? writeHistory(history)) != nil {
                q.pendingHistory = []
                return
            }
        }
        // Device is locked (Class A <id>.json or history.json unreadable/unwritable): buffer minimal status+date
        // in Class C queue.json until unlock.
        q.pendingHistory.removeAll { $0.id == entry.localID }
        q.pendingHistory.append(PendingHistory(id: entry.localID, status: status, date: date))
        let cutoff = date.addingTimeInterval(-SenderLimits.historyLifetime)
        q.pendingHistory = q.pendingHistory.filter { $0.date > cutoff }
        if q.pendingHistory.count > SenderLimits.maxHistoryEntries {
            q.pendingHistory = Array(q.pendingHistory.suffix(SenderLimits.maxHistoryEntries))
        }
    }

    private func pruneHistory(_ entries: [HistoryEntry], relativeTo reference: Date) -> [HistoryEntry] {
        let cutoff = reference.addingTimeInterval(-SenderLimits.historyLifetime)
        let recent = entries.filter { $0.date > cutoff }.sorted { ($0.date, $0.id.uuidString) < ($1.date, $1.id.uuidString) }
        if recent.count > SenderLimits.maxHistoryEntries {
            return Array(recent.suffix(SenderLimits.maxHistoryEntries))
        }
        return recent
    }

    private func readAllItems() -> [SealedItem] {
        let urls = (try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        return urls.compactMap { u in
            let n = u.lastPathComponent
            guard n.hasSuffix(".json"), n != "history.json", n != "queue.json", Self.validID(String(n.dropLast(5))) else { return nil }
            return readItem(String(n.dropLast(5)))
        }
    }

    private func readItem(_ id: String) -> SealedItem? {
        guard let d = try? files.read(from: itemURL(id), level: .complete),
              let it = try? JSONDecoder.outbox.decode(SealedItem.self, from: d),
              it.id == id else { return nil }
        return it
    }

    private func writeItem(_ it: SealedItem) throws {
        // Class A (complete): item display metadata (kind, sizeClass, status) is only readable while unlocked.
        let data = try JSONEncoder.outbox.encode(it)
        try files.write(data, to: itemURL(it.id), level: .complete)
    }

    /// Returns `nil` when `history.json` exists on disk but cannot be read (device locked),
    /// and `[]` when `history.json` does not exist yet.
    private func tryReadHistory() -> [HistoryEntry]? {
        guard fm.fileExists(atPath: historyURL.path) else { return [] }
        guard let d = try? files.read(from: historyURL, level: .complete) else { return nil }
        return (try? JSONDecoder.outbox.decode([HistoryEntry].self, from: d)) ?? []
    }

    private func writeHistory(_ h: [HistoryEntry]) throws {
        // Class A (complete): history is only readable/writable while unlocked.
        let data = try JSONEncoder.outbox.encode(h)
        try files.write(data, to: historyURL, level: .complete)
    }

    private func readQueue() -> QueueState {
        guard let d = try? files.read(from: queueURL, level: .afterFirstUnlock),
              let q = try? JSONDecoder.outbox.decode(QueueState.self, from: d) else { return QueueState() }
        return q
    }

    private func writeQueue(_ q: QueueState) throws {
        // Class C (afterFirstUnlock): background uploads need the queue of random ids, the pairing generation, retry timers,
        // wifiOnly flag, and locked completion timestamps while the phone is locked.
        let data = try JSONEncoder.outbox.encode(q)
        try files.write(data, to: queueURL, level: .afterFirstUnlock)
    }
}

public enum OutboxError: Error, Equatable, Sendable { case badID }

private extension JSONEncoder {
    static var outbox: JSONEncoder { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; return e }
}
private extension JSONDecoder {
    static var outbox: JSONDecoder { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }
}

/// What an upload attempt came to.
public enum UploadOutcome: Equatable, Sendable {
    case stored
    case retryLater
    case failed(SealedItem.FailureReason)

    /// Server answers (SPEC 8): 200 and 201 are stored; 401 and 403 are a rejected token; 409 a conflicting
    /// file; 507 a full server; 413 too large; 429, 408 and every 5xx a later retry; the rest a refusal.
    public static func classify(status: Int, body: Data = Data(), forID id: String) -> UploadOutcome {
        switch status {
        // Stored only if the answer really is ndesd's `{"id":"<this id>"}`: a login page or a redirect target that
        // answers 200 must never make a file look delivered.
        case 200, 201: return storedBody(body, id: id) ? .stored : .failed(.unexpected)
        case 401: return .failed(.tokenRejected)
        case 403: return .failed(.tokenRejected)
        case 409: return .failed(.conflict)
        case 413: return .failed(.tooLargeForServer)
        case 507: return .failed(.serverFull)
        case 408, 429: return .retryLater
        case 500...599: return .retryLater
        case 400...499: return .failed(.rejectedByServer)
        default: return .failed(.unexpected)
        }
    }
}

extension UploadOutcome {
    static func storedBody(_ body: Data, id: String) -> Bool {
        guard body.count <= 256, let o = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
              o.count == 1, o["id"] as? String == id else { return false }
        return true
    }
}

/// An exclusive lock on a file, held across processes (the app and the share extension) and threads.
final class CrossProcessLock: @unchecked Sendable {
    private let inner = NSLock()
    private let path: String
    private var fd: Int32 = -1

    init(path: String) { self.path = path }

    func lock() {
        inner.lock()
        fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
        if fd >= 0 { while flock(fd, LOCK_EX) != 0 && errno == EINTR {} }
    }

    func unlock() {
        if fd >= 0 { flock(fd, LOCK_UN); close(fd); fd = -1 }
        inner.unlock()
    }
}
