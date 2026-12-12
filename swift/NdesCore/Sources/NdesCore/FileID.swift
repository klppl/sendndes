/// A 16-byte file_id or record_id. Public code gets one only from a path
/// (the expected id for a reader, SPEC 4.1) or from a writer that generated it.
public struct FileID: Hashable, Sendable, CustomStringConvertible {
    let bytes: [UInt8]

    init(bytes: [UInt8]) {
        precondition(bytes.count == 16)
        self.bytes = bytes
    }

    /// 32 lowercase hex characters.
    public var hex: String { hexEncode(bytes) }
    public var description: String { hex }

    /// `objects/<first 2 hex>/<32 hex>.obj`, relative to the vault.
    public var objectPath: String { "objects/\(hex.prefix(2))/\(hex).obj" }
    /// `<32 hex>.inb`: an inbox file's name (SPEC 4.1). Inbox files live on
    /// the inbox server and in a private scratch directory, never in the vault.
    public var inboxName: String { "\(hex).inb" }
    /// `state/<32 hex>.rec`, relative to the vault (SPEC 4.8).
    public var recordPath: String { "state/\(hex).rec" }

    /// The expected file_id of an object at `path` (which must be
    /// `objects/<dir>/<name>`). The first component must be `objects`,
    /// `<dir>` must equal the first two hex characters, and `<name>` must be
    /// exactly `<32 lowercase hex>.obj`.
    public init(objectPath path: String) throws {
        let parts = Array(path.utf8).split(separator: 0x2F, omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0].elementsEqual(Array("objects".utf8)) else {
            throw NdesError.path("object path must be objects/<xx>/<file_id>.obj")
        }
        let id = try FileID.parseName(parts[2], ext: ".obj")
        let dir = [UInt8](parts[1])
        guard dir == Array(id.hex.utf8.prefix(2)) else {
            throw NdesError.path("object is not in the directory named by its first two hex characters")
        }
        self = id
    }

    /// The expected file_id of an inbox file named `name`, which must be
    /// exactly `<32 lowercase hex>.inb` (a bare name, no directory).
    public init(inboxPath name: String) throws {
        self = try FileID.parseName(ArraySlice(Array(name.utf8)), ext: ".inb")
    }

    /// The expected record_id of a state record at `path`, which must be
    /// `state/<32 lowercase hex>.rec` (SPEC 4.1).
    public init(recordPath path: String) throws {
        let parts = Array(path.utf8).split(separator: 0x2F, omittingEmptySubsequences: false)
        guard parts.count == 2, parts[0].elementsEqual(Array("state".utf8)) else {
            throw NdesError.path("record path must be state/<record_id>.rec")
        }
        self = try FileID.parseName(parts[1], ext: ".rec")
    }

    private static func parseName(_ name: ArraySlice<UInt8>, ext: String) throws -> FileID {
        let e = Array(ext.utf8)
        guard name.count == 32 + e.count, name.suffix(e.count).elementsEqual(e),
              let raw = hexDecodeLowercase(name.prefix(32)) else {
            throw NdesError.path("name must be exactly 32 lowercase hex characters plus \(ext)")
        }
        return FileID(bytes: raw)
    }
}

/// A sender device's id (SPEC 3, 6): 16 random bytes, written as 32
/// lowercase hex characters.
public struct DeviceID: Hashable, Sendable, CustomStringConvertible {
    let bytes: [UInt8]

    init(bytes: [UInt8]) {
        precondition(bytes.count == 16)
        self.bytes = bytes
    }

    /// Parses exactly 32 lowercase hex characters.
    public init(hex s: String) throws {
        guard s.utf8.count == 32, let raw = hexDecodeLowercase(Array(s.utf8)) else {
            throw NdesError.malformed("device_id must be 32 lowercase hex characters")
        }
        self.init(bytes: raw)
    }

    /// 16 raw bytes.
    public init(rawBytes: [UInt8]) throws {
        guard rawBytes.count == 16 else { throw NdesError.malformed("device_id must be 16 bytes") }
        self.init(bytes: rawBytes)
    }

    /// A new random device_id.
    public static func random() -> DeviceID {
        DeviceID(bytes: Random.bytes(16, for: .deviceID))
    }

    public var hex: String { hexEncode(bytes) }
    public var rawBytes: [UInt8] { bytes }
    public var description: String { hex }
}
