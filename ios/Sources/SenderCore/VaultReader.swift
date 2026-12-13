import Foundation
import NdesCore

/// What can go wrong while this phone reads the server's copy of the vault (and the words the person sees).
public enum ReaderFailure: Error, Equatable, Sendable {
    /// 403: the owner has not allowed this phone to read, or took it back.
    case notAllowed
    /// 404 on the vault routes: the server keeps no copy (storage mode inbox), or the route is refused here.
    case notOffered
    /// The handover was already used, ran out of time, or was meant for another device.
    case keyExpired
    case unreachable
    case unexpected
    /// A file did not decrypt: damaged, or not from this vault.
    case damaged
    /// Bigger than this phone opens in memory.
    case tooLarge
    case locked

    public var message: String {
        switch self {
        case .notAllowed: return "This phone may not read the vault. On your Mac, open Settings > Devices and tick “Can read the vault” for it."
        case .notOffered: return "The server keeps no copy of the vault, or it only answers that on your own network or Tailscale."
        case .keyExpired: return "That key code has been used or has run out (2 minutes). On your Mac, press Give vault key… again and scan the new code."
        case .unreachable: return "Can't reach the server. Reading the vault works on your own network or Tailscale."
        case .unexpected: return "The server's answer was not what send n*des expects."
        case .damaged: return "This file did not decrypt. It is damaged, or it is not from this vault."
        case .tooLarge: return "This file is too large to open on the phone."
        case .locked: return "The vault is locked."
        }
    }
}

/// One GET to the server, with the phone's token. Behind a protocol so the reader is tested without a network.
public protocol ReaderTransport: Sendable {
    /// `range` is a stored-byte range of the file. Returns the status and at most `limit` bytes of body.
    func get(_ path: String, range: Range<Int64>?, limit: Int) async throws -> (status: Int, body: Data)
}

/// https only (ServerURL), TLS 1.3 minimum, no redirects, no cookies or cache, the token in the Authorization
/// header, and the answer capped while it is received.
public final class HTTPReaderTransport: ReaderTransport, @unchecked Sendable {
    private let server: ServerURL
    private let token: String
    private let session: URLSession

    public init(server: ServerURL, token: String) {
        self.server = server
        self.token = token
        session = URLSession(configuration: SessionSecurity.ephemeralConfiguration(timeout: 30), delegate: StrictSessionDelegate(), delegateQueue: nil)
    }

    deinit { session.finishTasksAndInvalidate() }

    public func get(_ path: String, range: Range<Int64>?, limit: Int) async throws -> (status: Int, body: Data) {
        guard let url = URL(string: server.canonical + path) else { throw ReaderFailure.unexpected }
        var r = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        r.httpShouldHandleCookies = false
        r.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        if let range { r.setValue("bytes=\(range.lowerBound)-\(range.upperBound - 1)", forHTTPHeaderField: "Range") }
        let bytes: URLSession.AsyncBytes, resp: URLResponse
        do { (bytes, resp) = try await session.bytes(for: r) } catch { throw ReaderFailure.unreachable }
        guard let h = resp as? HTTPURLResponse else { bytes.task.cancel(); throw ReaderFailure.unexpected }
        if h.expectedContentLength > Int64(limit) { bytes.task.cancel(); throw ReaderFailure.tooLarge }
        var data = Data()
        if h.expectedContentLength > 0 { data.reserveCapacity(Int(h.expectedContentLength)) }
        do {
            for try await b in bytes {
                if data.count >= limit { bytes.task.cancel(); throw ReaderFailure.tooLarge }
                data.append(b)
            }
        } catch let f as ReaderFailure { throw f } catch { throw ReaderFailure.unreachable }
        return (h.statusCode, data)
    }
}

/// A file in the vault, as the reader lists it. Names come from the encrypted metadata, opened here.
public struct ReaderEntry: Identifiable, Hashable, Sendable {
    public var id: String { fileID.hex }
    public let fileID: FileID
    public let path: String
    public let name: String
    public let dir: String
    public let mime: String
    public let size: Int64
    public let mtime: Date
    let storedSize: Int64
    let header: Data
    /// Still in the server's inbox, waiting for the owner's Mac to bring it into the vault (`path` is
    /// "<id>.inb"). `name` and `dir` are as the vault will show them (under the sending device's label).
    public var pending = false
    /// The device that sent a pending file.
    public var sender: String?

    public static func == (a: ReaderEntry, b: ReaderEntry) -> Bool { a.fileID == b.fileID && a.storedSize == b.storedSize && a.pending == b.pending }
    public func hash(into h: inout Hasher) { h.combine(fileID) }
}

public struct ReaderListing: Sendable {
    public var entries: [ReaderEntry] = []
    /// Objects whose header did not open with this key (damaged, or not from this vault).
    public var unreadable = 0
    /// Files waiting in the inbox (also in `entries`, marked `pending`).
    public var pending: Int { entries.filter(\.pending).count }
}

/// The header of a file, reporting the whole file's length: opening a file only reads its header.
final class HeaderOnlyInput: NdesInput {
    private let data: Data
    private var offset = 0
    private let total: Int64
    init(_ data: Data, total: Int64) { self.data = data; self.total = total }
    func read(upTo count: Int) throws -> Data {
        let n = min(count, data.count - offset)
        defer { offset += n }
        return data.subdata(in: data.startIndex + offset..<data.startIndex + offset + n)
    }
    func totalLength() throws -> Int64 { total }
}

/// Reads the server's copy of the vault with the vault key (SPEC 8.1). Nothing it decrypts touches the disk.
public final class VaultReader: @unchecked Sendable {
    public static let indexLimit = 64 << 20
    public static let maxObjects = 200_000
    /// The largest file opened whole in memory (photos, PDFs, text). Audio and video stream instead.
    public static let wholeFileLimit: Int64 = 200 << 20
    /// How many chunks one ranged GET asks for when streaming (16 x 64 KiB = 1 MiB).
    public static let chunksPerRequest: Int64 = 16

    private let transport: ReaderTransport
    private let lock = NSLock()
    /// The vault's state from the last listing: opening an inbox file needs it (the sender's device record).
    private var state = VaultState()
    /// The last pending file decrypted, so a player asking for ranges of it does not download it again.
    private var pendingCache: (id: FileID, data: Data)?

    public init(transport: ReaderTransport) { self.transport = transport }

    static func check(_ status: Int, ok: Set<Int> = [200]) throws {
        if ok.contains(status) { return }
        switch status {
        case 401, 403: throw ReaderFailure.notAllowed
        case 404: throw ReaderFailure.notOffered
        default: throw ReaderFailure.unexpected
        }
    }

    // MARK: Key

    /// Collects the vault key the owner's Mac left on the server for this phone, once. `serverLabel` is this
    /// phone's name on the server: a code for another device is refused before anything is fetched.
    public func fetchKey(_ ticket: ReaderHandover.Ticket, serverLabel: String) async throws -> Vault {
        guard ticket.label == serverLabel else { throw ReaderFailure.keyExpired }
        let (status, body) = try await transport.get("/v1/vault/handover/" + ticket.id, range: nil, limit: 4096)
        if status == 404 || status == 410 { throw ReaderFailure.keyExpired }
        try Self.check(status)
        var raw = [UInt8](body)
        while let last = raw.last, last == 0x0A || last == 0x0D || last == 0x20 { raw.removeLast() }
        guard let obj = try? StrictJSON.parseFlatObject(raw), case .string(let b64)? = obj["blob"],
              let blob = Data(base64Encoded: b64), blob.count == ReaderHandover.blobSize else {
            throw ReaderFailure.unexpected
        }
        do { return try ReaderHandover.open([UInt8](blob), with: ticket) } catch { throw ReaderFailure.damaged }
    }

    // MARK: Listing

    struct Index: Decodable {
        struct Blob: Decodable { let path: String; let data: String }
        struct Object: Decodable { let path: String; let size: Int64; let header: String }
        let config: String?
        let records: [Blob]
        let objects: [Object]
        /// Older servers send none.
        let inbox: [Object]?
    }

    /// Lists the vault: every object whose header opens with `vault` and that no tombstone deletes.
    public func list(_ vault: Vault) async throws -> ReaderListing {
        let (status, body) = try await transport.get("/v1/vault/index", range: nil, limit: Self.indexLimit)
        try Self.check(status)
        guard let idx = try? JSONDecoder().decode(Index.self, from: body), idx.objects.count <= Self.maxObjects,
              idx.records.count <= Self.maxObjects, (idx.inbox?.count ?? 0) <= Self.maxObjects else { throw ReaderFailure.unexpected }
        let (listing, state) = Self.listing(idx, vault: vault)
        setState(state)
        return listing
    }

    static func listing(_ idx: Index, vault: Vault) -> (ReaderListing, VaultState) {
        let candidates = idx.records.compactMap { r -> RecoveryCandidate? in
            guard let d = Data(base64Encoded: r.data) else { return nil }
            return RecoveryCandidate(path: r.path) { DataInput(d) }
        }
        let state = vault.loadState(candidates).state
        var out = ReaderListing()
        for o in idx.objects {
            guard let id = try? FileID(objectPath: o.path) else { out.unreadable += 1; continue }
            if state.isTombstoned(id) { continue }
            guard let header = Data(base64Encoded: o.header),
                  let seeker = try? vault.seekObject(header: header, totalLength: o.size, expected: id) else {
                out.unreadable += 1; continue
            }
            let m = seeker.metadata
            out.entries.append(ReaderEntry(fileID: id, path: o.path, name: m.name, dir: m.dir, mime: m.mime, size: m.size,
                                           mtime: Date(timeIntervalSince1970: TimeInterval(m.mtime / 1_000_000_000)),
                                           storedSize: o.size, header: header))
        }
        // Files still in the inbox: opened with the vault key as ingest would (a known, unrevoked sender, an
        // authentic header), shown where the vault will put them. One that is already in the vault copy (the Mac
        // brought it in but has not deleted it from the server yet) is shown once.
        let inVault = Set(out.entries.map(\.fileID))
        for o in idx.inbox ?? [] {
            guard let id = try? FileID(inboxPath: o.path), let header = Data(base64Encoded: o.header),
                  let r = try? vault.openInbox(HeaderOnlyInput(header, total: o.size), expected: id, state: state) else {
                out.unreadable += 1; continue
            }
            let oid = r.objectID
            if inVault.contains(oid) || state.isTombstoned(oid) { continue }
            let m = r.metadata
            let dir = m.dir.isEmpty ? r.sender.label : r.sender.label + "/" + m.dir
            var e = ReaderEntry(fileID: id, path: o.path, name: m.name, dir: dir, mime: m.mime, size: m.size,
                                mtime: Date(timeIntervalSince1970: TimeInterval(m.mtime / 1_000_000_000)),
                                storedSize: o.size, header: header)
            e.pending = true
            e.sender = r.sender.label
            out.entries.append(e)
        }
        out.entries.sort { ($0.dir, $0.name, $0.id) < ($1.dir, $1.name, $1.id) }
        return (out, state)
    }

    /// A pending file, whole: downloaded from the inbox and decrypted in memory, every chunk checked. The last
    /// one is kept, so a player's range requests do not download it again.
    func pendingData(_ entry: ReaderEntry, vault: Vault) async throws -> Data {
        let (cached, st) = snapshot(entry.fileID)
        if let cached { return cached }
        guard entry.storedSize <= Self.wholeFileLimit + (4 << 20) else { throw ReaderFailure.tooLarge }
        let (status, body) = try await transport.get("/inbox/" + entry.fileID.hex, range: nil, limit: Int(entry.storedSize))
        try Self.check(status)
        guard body.count == Int(entry.storedSize) else { throw ReaderFailure.damaged }
        let out = DataOutput()
        do { try vault.openInbox(DataInput(body), expected: entry.fileID, state: st).decryptAll(to: out) } catch {
            throw ReaderFailure.damaged
        }
        remember(entry.fileID, out.data)
        return out.data
    }

    private func setState(_ s: VaultState) { lock.lock(); state = s; lock.unlock() }
    private func snapshot(_ id: FileID) -> (Data?, VaultState) {
        lock.lock(); defer { lock.unlock() }
        return (pendingCache?.id == id ? pendingCache?.data : nil, state)
    }
    private func remember(_ id: FileID, _ d: Data) { lock.lock(); pendingCache = (id, d); lock.unlock() }

    /// Forgets the decrypted pending file kept in memory.
    public func dropCache() {
        lock.lock(); pendingCache = nil; lock.unlock()
    }

    // MARK: Content

    public func seeker(_ entry: ReaderEntry, vault: Vault) throws -> ObjectSeeker {
        do { return try vault.seekObject(header: entry.header, totalLength: entry.storedSize, expected: entry.fileID) } catch {
            throw ReaderFailure.damaged
        }
    }

    /// Plaintext bytes `range` of the file, fetched as the chunks that cover it and checked chunk by chunk.
    /// Bytes past the end are not returned. Streaming players use this; a file cut short on the server is only
    /// noticed when its last chunk is read (SPEC 5.3).
    public func read(_ entry: ReaderEntry, vault: Vault, range: Range<Int64>) async throws -> Data {
        if entry.pending {
            let all = try await pendingData(entry, vault: vault)
            let lo = Int(min(max(0, range.lowerBound), Int64(all.count))), hi = Int(min(range.upperBound, Int64(all.count)))
            return lo < hi ? all.subdata(in: lo..<hi) : Data()
        }
        let s = try seeker(entry, vault: vault)
        let end = min(range.upperBound, s.plaintextLength)
        // A read that reaches the end also reads the final chunk (which may hold only padding), so a file the
        // server cut short is noticed there.
        let toEnd = range.upperBound >= s.plaintextLength
        guard range.lowerBound < end || (toEnd && range.lowerBound == 0) else { return Data() }
        let first = s.chunk(containing: range.lowerBound)
        let last = toEnd ? s.chunkCount - 1 : s.chunk(containing: end - 1)
        var plain = Data()
        var c = first
        while c <= last {
            let upto = min(last, c + Self.chunksPerRequest - 1)
            let stored = s.storedRange(ofChunk: c).lowerBound..<s.storedRange(ofChunk: upto).upperBound
            let (status, body) = try await transport.get("/v1/vault/file/" + entry.path, range: stored,
                                                         limit: Int(stored.upperBound - stored.lowerBound))
            try Self.check(status, ok: [200, 206])
            // A server that ignores Range answers 200 with the whole file: take the part asked for.
            let part: Data
            if status == 200 {
                guard body.count == Int(entry.storedSize) else { throw ReaderFailure.damaged }
                part = body.subdata(in: Int(stored.lowerBound)..<Int(stored.upperBound))
            } else {
                guard body.count == Int(stored.upperBound - stored.lowerBound) else { throw ReaderFailure.damaged }
                part = body
            }
            var off = 0
            for k in c...upto {
                let r = s.storedRange(ofChunk: k)
                let n = Int(r.upperBound - r.lowerBound)
                do { plain.append(try s.open(chunk: k, stored: part.subdata(in: part.startIndex + off..<part.startIndex + off + n))) } catch {
                    throw ReaderFailure.damaged
                }
                off += n
            }
            c = upto + 1
        }
        let skip = Int(range.lowerBound - first * ObjectSeeker.chunkPlaintextSize)
        let count = max(0, Int(end - range.lowerBound))
        guard skip + count <= plain.count else { throw ReaderFailure.damaged }
        return plain.subdata(in: skip..<skip + count)
    }

    /// The whole file in memory, every chunk checked, the last one included.
    public func readAll(_ entry: ReaderEntry, vault: Vault) async throws -> Data {
        guard entry.size <= Self.wholeFileLimit else { throw ReaderFailure.tooLarge }
        return try await read(entry, vault: vault, range: 0..<entry.size)
    }
}
