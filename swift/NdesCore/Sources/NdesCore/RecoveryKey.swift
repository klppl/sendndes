import CryptoKit
import Foundation

/// Recovery key (SPEC 3): base32(VK | first 3 bytes of
/// SHA-256("ndes/v4/recovery-checksum" | VK)), 56 characters in 14 groups of 4.
enum RecoveryKey {
    static let alphabet: [UInt8] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
    static let characters = 56

    static func checksum(_ vk: SymmetricKey) -> [UInt8] {
        var h = SHA256()
        h.update(data: Label.recoveryChecksum)
        vk.withUnsafeBytes { h.update(bufferPointer: $0) }
        return Array(h.finalize()).copy(from: 0, count: 3)
    }

    static func encode(_ vk: SymmetricKey) -> String {
        var raw = keyBytes(vk) + checksum(vk)  // 35 bytes = 280 bits = 56 chars
        defer { wipe(&raw) }
        var chars = [UInt8]()
        var buffer: UInt32 = 0
        var bits = 0
        for b in raw {
            buffer = buffer << 8 | UInt32(b)
            bits += 8
            while bits >= 5 {
                chars.append(alphabet[Int(buffer >> UInt32(bits - 5) & 31)])
                bits -= 5
            }
        }
        precondition(bits == 0 && chars.count == characters)
        var out = [UInt8]()
        for (i, c) in chars.enumerated() {
            if i > 0 && i % 4 == 0 { out.append(UInt8(ascii: "-")) }
            out.append(c)
        }
        wipe(&chars)
        return String(decoding: out, as: UTF8.self)
    }

    /// Spaces and hyphens are ignored, ASCII letters uppercased (no other case
    /// mapping); the rest must be exactly 56 base32 characters and the
    /// checksum must match.
    static func decode(_ input: String) throws -> SymmetricKey {
        var chars = [UInt8]()
        defer { wipe(&chars) }
        for scalar in input.unicodeScalars {
            let v = scalar.value
            if v == 0x20 || v == 0x2D { continue }
            guard v < 0x80 else { throw NdesError.malformed("recovery key contains a non-ASCII character") }
            var c = UInt8(v)
            if c >= UInt8(ascii: "a") && c <= UInt8(ascii: "z") { c -= 32 }
            chars.append(c)
        }
        guard chars.count == characters else {
            throw NdesError.malformed("recovery key must have \(characters) characters")
        }
        var raw = [UInt8]()
        defer { wipe(&raw) }
        var buffer: UInt32 = 0
        var bits = 0
        for c in chars {
            let d: UInt32
            switch c {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"): d = UInt32(c - UInt8(ascii: "A"))
            case UInt8(ascii: "2")...UInt8(ascii: "7"): d = UInt32(c - UInt8(ascii: "2")) + 26
            default: throw NdesError.malformed("recovery key contains a character outside A-Z, 2-7")
            }
            buffer = (buffer << 5 | d) & 0xFFFF
            bits += 5
            if bits >= 8 {
                raw.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits - 8)))
                bits -= 8
            }
        }
        precondition(raw.count == 35 && bits == 0)
        var vkRaw = raw.copy(from: 0, count: 32)
        let vk = takeKey(&vkRaw)
        guard constantTimeEqual(checksum(vk), raw.copy(from: 32, count: 3)) else {
            throw NdesError.recoveryTypo
        }
        return vk
    }
}

/// A file offered to the vault-key checks: its path inside the vault (the
/// expected id comes from it) and a way to open it.
public struct RecoveryCandidate {
    public let path: String
    public let open: () throws -> NdesInput

    public init(path: String, open: @escaping () throws -> NdesInput) {
        self.path = path
        self.open = open
    }
}

/// How a vault key was checked against the vault (SPEC 4.5 step 2).
public enum RecoveryVerification: Equatable, Sendable {
    /// Case 1: `records` state records authenticate, and `unwrapping` of
    /// `readable` readable objects unwrap. If those two differ, tell the user
    /// "N of M objects do not unwrap with this key".
    case verified(records: Int, unwrapping: Int, readable: Int)
    /// Case 2: refuse unless the user overrides (`--unverified-key`).
    case cannotBeVerified(readable: Int)
    /// Case 3: no records and no objects; only the checksum vouches for the key.
    case nothingToCheck
}

extension Vault {
    /// The recovery key for this vault's VK, grouped for display.
    public var recoveryKey: String {
        RecoveryKey.encode(vk)
    }

    /// Decodes a recovery key (checksum included) into a vault. No Argon2,
    /// and no check against any vault: see `unlock(vaultJSON:recoveryKey:...)`.
    public convenience init(recoveryKey: String) throws {
        try self.init(vkKey: RecoveryKey.decode(recoveryKey))
    }

    /// Vault-key unlock (SPEC 4.3): the recovery key or a client's session
    /// key. vault.json must parse; the key must then be confirmed by the
    /// vault's own files: a state record that authenticates (tried first), or
    /// a readable object whose `wrapped_fk` unwraps. Otherwise `.wrongRecoveryKey`.
    public static func unlock<D: DataProtocol, R: Sequence, O: Sequence>(
        vaultJSON: D, recoveryKey: String, stateRecords: R, objects: O
    ) throws -> Vault where R.Element == RecoveryCandidate, O.Element == RecoveryCandidate {
        _ = try VaultConfig.parse(vaultJSON)
        let vault = try Vault(recoveryKey: recoveryKey)
        for r in stateRecords where vault.recordAuthenticates(r) { return vault }
        for o in objects where vault.objectUnwraps(o) == true { return vault }
        throw NdesError.wrongRecoveryKey
    }

    /// SPEC 4.5 step 2: checks a recovered key against the vault's files.
    /// No failed check counts against the key on its own.
    public func verifyRecoveredKey<R: Sequence, O: Sequence>(stateRecords: R, objects: O) -> RecoveryVerification
    where R.Element == RecoveryCandidate, O.Element == RecoveryCandidate {
        var records = 0, sawAny = false
        for r in stateRecords {
            sawAny = true
            if recordAuthenticates(r) { records += 1 }
        }
        var readable = 0, unwrapping = 0
        for o in objects {
            sawAny = true
            switch objectUnwraps(o) {
            case .none: continue  // not readable
            case .some(let ok):
                readable += 1
                if ok { unwrapping += 1 }
            }
        }
        if records > 0 || unwrapping > 0 {
            return .verified(records: records, unwrapping: unwrapping, readable: readable)
        }
        return sawAny ? .cannotBeVerified(readable: readable) : .nothingToCheck
    }

    /// Whether a state record file authenticates with K_state and parses.
    func recordAuthenticates(_ c: RecoveryCandidate) -> Bool {
        guard let expected = try? FileID(recordPath: c.path),
              let input = try? c.open(),
              let data = try? input.readFull(StateRecord.fileSize + 1) else { return false }
        return (try? openRecord(data, expected: expected)) != nil
    }

    /// nil if the object is not readable (path, header, meta_len, structural
    /// check); otherwise whether its `wrapped_fk` unwraps with K_wrap.
    func objectUnwraps(_ c: RecoveryCandidate) -> Bool? {
        guard let expected = try? FileID(objectPath: c.path),
              let input = try? c.open(),
              let header = try? FileHeader.read(input, kind: .object, expected: expected) else {
            return nil
        }
        return (try? unwrapFK(header)) != nil
    }
}
