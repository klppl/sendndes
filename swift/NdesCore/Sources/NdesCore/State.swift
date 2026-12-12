import CryptoKit
import Foundation

/// One state record's content (SPEC 4.8).
public enum StateRecord: Equatable, Sendable {
    /// A sender device exists. `created` is Unix nanoseconds.
    case device(id: DeviceID, label: String, created: Int64)
    /// A sender device is revoked (permanently).
    case revoke(DeviceID)
    /// An object was deleted.
    case tombstone(FileID)

    /// A record file is exactly this long: prefix 22 | nonce 12 | ct 64 | tag 16.
    public static let fileSize = Format.prefixSize + AEAD.nonceBytes + plainSize + AEAD.tagBytes
    static let plainSize = 64
    public static let maxLabelLength = 32

    /// A device label (SPEC 4.8): `[A-Za-z0-9][A-Za-z0-9._-]{0,31}`, ASCII.
    /// It is safe as a folder name, which ingest uses it as (SPEC 6.3).
    public static func isValidLabel<S: StringProtocol>(_ s: S) -> Bool {
        isValidLabel(Array(s.utf8))
    }

    static func isValidLabel(_ b: [UInt8]) -> Bool {
        guard (1...maxLabelLength).contains(b.count) else { return false }
        for (i, c) in b.enumerated() {
            let alnum = (c >= 0x61 && c <= 0x7A) || (c >= 0x41 && c <= 0x5A) || (c >= 0x30 && c <= 0x39)
            if !alnum && (i == 0 || (c != 0x2E && c != 0x5F && c != 0x2D)) { return false }
        }
        return true
    }

    /// The 64-byte plaintext; every byte the type does not use is zero.
    func encode() throws -> [UInt8] {
        var b = [UInt8](repeating: 0, count: StateRecord.plainSize)
        switch self {
        case .device(let id, let label, let created):
            let l = Array(label.utf8)
            guard StateRecord.isValidLabel(l) else { throw NdesError.malformed("invalid device label") }
            b[0] = 0x01
            b.replaceSubrange(1..<17, with: id.bytes)
            var c = [UInt8]()
            c.appendU64BE(UInt64(bitPattern: created))
            b.replaceSubrange(17..<25, with: c)
            b[25] = UInt8(l.count)
            b.replaceSubrange(26..<26 + l.count, with: l)
        case .revoke(let id):
            b[0] = 0x02
            b.replaceSubrange(1..<17, with: id.bytes)
        case .tombstone(let id):
            b[0] = 0x03
            b.replaceSubrange(1..<17, with: id.bytes)
        }
        return b
    }

    /// Strict decode: a known type, valid fields, zero everywhere else.
    static func decode(_ b: [UInt8]) throws -> StateRecord {
        guard b.count == plainSize else { throw NdesError.malformed("record length") }
        let r: StateRecord
        var used = 17
        switch b[0] {
        case 0x01:
            let n = Int(b[25])
            guard n >= 1, n <= maxLabelLength else { throw NdesError.malformed("device label length") }
            let label = b.copy(from: 26, count: n)
            guard isValidLabel(label) else { throw NdesError.malformed("invalid device label") }
            var created: UInt64 = 0
            for i in 17..<25 { created = created << 8 | UInt64(b[i]) }
            r = .device(id: DeviceID(bytes: b.copy(from: 1, count: 16)),
                        label: String(decoding: label, as: UTF8.self), created: Int64(bitPattern: created))
            used = 26 + n
        case 0x02:
            r = .revoke(DeviceID(bytes: b.copy(from: 1, count: 16)))
        case 0x03:
            r = .tombstone(FileID(bytes: b.copy(from: 1, count: 16)))
        default:
            throw NdesError.malformed("unknown record type \(b[0])")
        }
        guard b[used...].allSatisfy({ $0 == 0 }) else { throw NdesError.malformed("record padding is not zero") }
        return r
    }
}

/// A sender device as the state records describe it.
public struct SenderDevice: Equatable, Sendable {
    public let id: DeviceID
    public let label: String
    /// Unix nanoseconds.
    public let created: Int64
    public let revoked: Bool
    /// The record that named it (the lowest record_id wins, SPEC 4.8).
    let recordID: FileID
}

/// What a vault's state records say, merged (SPEC 4.8). The result does not
/// depend on the order records are added in.
public struct VaultState: Sendable {
    private var devices: [DeviceID: (record: FileID, label: String, created: Int64)] = [:]
    private var revoked: Set<DeviceID> = []
    private var tombstones: Set<FileID> = []

    public init() {}

    /// Merges one authenticated record. Of several device records for one
    /// device_id the one with the lowest record_id (bytewise) wins;
    /// revocations and tombstones are sets.
    public mutating func add(_ record: StateRecord, recordID: FileID) {
        switch record {
        case .device(let id, let label, let created):
            if let old = devices[id], !recordID.bytes.lexicographicallyPrecedes(old.record.bytes) { return }
            devices[id] = (recordID, label, created)
        case .revoke(let id):
            revoked.insert(id)
        case .tombstone(let id):
            tombstones.insert(id)
        }
    }

    /// Every device with a device record, sorted by label then id.
    public var allDevices: [SenderDevice] {
        devices.map { SenderDevice(id: $0.key, label: $0.value.label, created: $0.value.created,
                                   revoked: revoked.contains($0.key), recordID: $0.value.record) }
            .sorted { ($0.label, $0.id.hex) < ($1.label, $1.id.hex) }
    }

    public func device(_ id: DeviceID) -> SenderDevice? {
        devices[id].map { SenderDevice(id: id, label: $0.label, created: $0.created, revoked: revoked.contains(id), recordID: $0.record) }
    }

    /// The sender of an inbox file (SPEC 6.3 step 2): `.revokedDevice` if
    /// any revoke record names it, `.unknownDevice` if no device record does.
    public func sender(_ id: DeviceID) throws -> SenderDevice {
        if revoked.contains(id) { throw NdesError.revokedDevice }
        guard let d = device(id) else { throw NdesError.unknownDevice }
        return d
    }

    public func isTombstoned(_ object: FileID) -> Bool { tombstones.contains(object) }
}

extension Vault {
    /// Authenticates and parses a state record file (SPEC 4.8). `expected`
    /// comes from its path (`FileID(recordPath:)`).
    public func openRecord<D: DataProtocol>(_ data: D, expected: FileID) throws -> StateRecord {
        let b = [UInt8](data)
        guard b.count == StateRecord.fileSize else {
            throw NdesError.malformed("a state record is \(StateRecord.fileSize) bytes")
        }
        let id = try checkPrefix(b, kind: .record)
        guard constantTimeEqual(id.bytes, expected.bytes) else {
            throw NdesError.path("header record_id does not match the file name")
        }
        let p = Format.prefixSize
        var plain: Data
        do {
            plain = try AEAD.open(b.copy(from: p + 12, count: b.count - p - 12), key: kState,
                                  nonce: b.copy(from: p, count: 12), aad: b.copy(from: 0, count: p), what: "state record")
        } catch {
            throw NdesError.auth("state record")
        }
        defer { wipe(&plain) }
        return try StateRecord.decode([UInt8](plain))
    }

    /// A new state record file with a random record_id and nonce. Write the
    /// bytes to the returned id's `recordPath` (no-replace, SPEC 8).
    public func sealRecord(_ record: StateRecord) throws -> (id: FileID, file: Data) {
        let plain = try record.encode()
        let id = FileID(bytes: Random.bytes(16, for: .recordID))
        let nonce = Random.bytes(12, for: .recordNonce)
        let prefix = headerPrefix(.record, id)
        return (id, Data(prefix + nonce + AEAD.seal(plain, key: kState, nonce: nonce, aad: prefix)))
    }

    /// Merges the records that authenticate into a state. Records that fail
    /// (name, size, prefix, tag or content) are skipped and returned with
    /// their error, so a caller can report them (SPEC 4.8).
    public func loadState<S: Sequence>(_ records: S) -> (state: VaultState, skipped: [(path: String, error: NdesError)])
    where S.Element == RecoveryCandidate {
        var st = VaultState()
        var skipped: [(String, NdesError)] = []
        for c in records {
            do {
                let id = try FileID(recordPath: c.path)
                let input = try c.open()
                let data = try input.readFull(StateRecord.fileSize + 1)
                st.add(try openRecord(data, expected: id), recordID: id)
            } catch let e as NdesError {
                skipped.append((c.path, e))
            } catch {
                skipped.append((c.path, .io("\(error)")))
            }
        }
        return (st, skipped)
    }
}
