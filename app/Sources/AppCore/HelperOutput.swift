import Foundation

func isValidID(_ s: String) -> Bool {
    s.utf8.count == 32 && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
}

/// One line of `ndes ... --json`. Unknown keys are ignored; wrong types make the
/// whole line invalid.
struct RawRecord: Decodable {
    var type: String
    var id: String?
    var size: Int64?
    var mtime: Int64?
    var name: String?
    var dir: String?
    var code: String?
    var files: Int?
    var problems: Int?
    var ingested: Int?
    var already: Int?
    var replays: Int?
    var failed: Int?
    var delete_failed: Int?
    var item: Bool?
    var key: String?
    var config_sha256: String?

    var configPin: String? {
        guard let hash = config_sha256, hash.count == 64, isValidID(String(hash.prefix(32))), isValidID(String(hash.suffix(32))) else { return nil }
        return hash
    }
    var bound: Bool?
    var changed: Bool?
}

func decodeRaw(_ line: Data) -> RawRecord? {
    try? JSONDecoder().decode(RawRecord.self, from: line)
}

public struct FileEntry: Identifiable, Hashable {
    public let id: String
    public let size: Int64
    public let mtime: Date
    public let name: String   // already sanitized for display
    public let dir: String    // already sanitized for display
    public var shortID: String { String(id.prefix(8)) }
}

public struct ListingResult {
    public var entries: [FileEntry] = []
    public var problems = 0
    public var invalidRecords = 0
    public var endSeen = false
    /// Code of the final `error` record, if any.
    public var errorCode: String?
    public var complete: Bool { endSeen && errorCode == nil && invalidRecords == 0 }
}

/// Collects `ndes ls --json` output. `feed` returns false to stop the helper.
public final class ListingAccumulator {
    public static let maxFiles = 200_000
    public private(set) var result = ListingResult()
    private let lock = NSLock()

    public init() {}

    public func feed(_ line: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let r = decodeRaw(line) else { result.invalidRecords += 1; return true }
        switch r.type {
        case "file":
            guard let id = r.id, isValidID(id), let size = r.size, size >= 0, let mt = r.mtime,
                  let name = r.name, let dir = r.dir else { result.invalidRecords += 1; return true }
            if result.entries.count >= ListingAccumulator.maxFiles { return false }
            result.entries.append(FileEntry(
                id: id, size: size, mtime: Date(timeIntervalSince1970: Double(mt) / 1e9),
                name: DisplayName.sanitize(name), dir: dir.isEmpty ? "" : DisplayName.sanitize(dir)))
        case "warning":
            break // the final `end` record carries the problem count
        case "end":
            guard let p = r.problems, r.files != nil else { result.invalidRecords += 1; return true }
            result.endSeen = true
            result.problems = p
        case "error":
            result.errorCode = r.code ?? "other"
        default:
            result.invalidRecords += 1
        }
        return true
    }
}

public enum PullKind: String {
    case ingested, alreadyIngested = "already-ingested", notAuthentic = "not-authentic", unknownDevice = "unknown-device", revokedDevice = "revoked-device", replay, conflict, error
}

public struct PullItem: Identifiable, Hashable {
    public let id: String      // 32-hex file id, or a synthetic value for an id-less error
    public let kind: PullKind
}

public struct PullResult {
    public var started = false
    public var items: [PullItem] = []
    public var invalidRecords = 0
    public var endSeen = false
    public var ingested = 0, already = 0, replays = 0, failed = 0, deleteFailed = 0
    public var errorCode: String?
    public var complete: Bool { started && endSeen && errorCode == nil && invalidRecords == 0 }
}

/// Collects `ndes pull --json` output.
public final class PullAccumulator {
    public static let maxItems = 200_000
    public private(set) var result = PullResult()
    private let lock = NSLock()

    public init() {}

    public func feed(_ line: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let r = decodeRaw(line) else { result.invalidRecords += 1; return true }
        switch r.type {
        case "started":
            result.started = true
        case "ingested", "already-ingested", "not-authentic", "conflict", "replay":
            guard let id = r.id, isValidID(id), let kind = PullKind(rawValue: r.type) else { result.invalidRecords += 1; return true }
            return add(PullItem(id: id, kind: kind))
        case "error":
            if r.id != nil || r.item == true {
                // Per-file error; the id may be missing when the server sent a bad one.
                if let id = r.id, isValidID(id) {
                    let kind: PullKind = r.code == "unknown-device" ? .unknownDevice :
                        r.code == "revoked-device" ? .revokedDevice : .error
                    return add(PullItem(id: id, kind: kind))
                }
                return add(PullItem(id: "invalid-\(result.items.count)", kind: .error))
            }
            result.errorCode = r.code ?? "other"
        case "end":
            guard let a = r.ingested, let b = r.already, let c = r.failed, let d = r.delete_failed else { result.invalidRecords += 1; return true }
            result.endSeen = true
            result.replays = r.replays ?? 0
            (result.ingested, result.already, result.failed, result.deleteFailed) = (a, b, c, d)
        default:
            result.invalidRecords += 1
        }
        return true
    }

    private func add(_ item: PullItem) -> Bool {
        if result.items.count >= PullAccumulator.maxItems { return false }
        result.items.append(item)
        return true
    }
}

/// Collects `ndes init --json` output: the recovery key is only trusted once `end` has been seen.
public final class InitAccumulator {
    public private(set) var recoveryKey: String?
    /// The digest of the exact vault.json bytes the helper opened.
    public private(set) var configSHA256: String?
    public private(set) var endSeen = false
    public private(set) var errorCode: String?
    private let lock = NSLock()
    public init() {}

    static func plausibleKey(_ k: String) -> Bool {
        k.utf8.count >= 20 && k.utf8.count <= 100 && k.utf8.allSatisfy { ($0 >= 0x41 && $0 <= 0x5a) || ($0 >= 0x32 && $0 <= 0x37) || $0 == 0x2d }
    }

    public func feed(_ line: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let r = decodeRaw(line) else { return true }
        switch r.type {
        case "recovery-key":
            if let k = r.key, Self.plausibleKey(k) { recoveryKey = k }
            configSHA256 = r.configPin
        case "end": endSeen = true
        case "error": errorCode = r.code ?? "other"
        default: break
        }
        return true
    }
}

/// Reads the replacement hash and binding status from a successful bind, unbind or passwd.
public final class BindAccumulator {
    public private(set) var bound: Bool?
    public private(set) var configSHA256: String?
    public private(set) var endSeen = false
    public private(set) var errorCode: String?
    private let lock = NSLock()
    public init() {}
    public var succeeded: Bool { bound != nil && configSHA256 != nil && endSeen && errorCode == nil }

    public func feed(_ line: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let r = decodeRaw(line) else { return true }
        switch r.type {
        case "bind", "passwd":
            bound = r.bound
            configSHA256 = r.configPin
        case "end": endSeen = true
        case "error": errorCode = r.code ?? "other"
        default: break
        }
        return true
    }
}

/// Collects `ndes add --json` output: the id counts only once `end` has been seen.
public final class AddAccumulator {
    public private(set) var addedID: String?
    public private(set) var endSeen = false
    public private(set) var errorCode: String?
    private let lock = NSLock()
    public init() {}
    public var succeeded: Bool { addedID != nil && endSeen && errorCode == nil }

    public func feed(_ line: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let r = decodeRaw(line) else { return true }
        switch r.type {
        case "added": if let id = r.id, isValidID(id) { addedID = id }
        case "end": endSeen = true
        case "error": errorCode = r.code ?? "other"
        default: break
        }
        return true
    }
}
