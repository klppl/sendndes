import CryptoKit
import Foundation

/// A parsed and fully checked vault.json (SPEC 4.2), version 4, the only
/// version there is. Public values only.
public struct VaultConfig: Equatable, Sendable {
    public static let maxFileSize = 4096

    /// The only `v` this library reads or writes. Anything else is unsupported.
    public static let version = 4

    public let kdf: KDFParams
    let salt: [UInt8]       // 16
    /// `bind.kid` of a device-bound file (SPEC 4.7); nil otherwise. It names
    /// the device secret without revealing it.
    public let bindKID: [UInt8]?  // 16
    let wrappedVK: [UInt8]  // nonce 12 | ct 32 | tag 16

    init(kdf: KDFParams, salt: [UInt8], bindKID: [UInt8]? = nil, wrappedVK: [UInt8]) {
        precondition(salt.count == 16 && wrappedVK.count == 60)
        precondition(bindKID == nil || bindKID!.count == 16)
        self.kdf = kdf
        self.salt = salt
        self.bindKID = bindKID
        self.wrappedVK = wrappedVK
    }

    /// Whether this file is bound to a device (SPEC 4.7).
    public var isBound: Bool { bindKID != nil }

    /// The config pin of these exact bytes (SPEC 4.6): SHA-256, lowercase
    /// hex. A parsed file equals its `serialized()` bytes, so for a parsed
    /// config this is also `sha256Hex(of: config.serialized())`.
    public var sha256Hex: String { VaultConfig.sha256Hex(of: serialized()) }

    /// SHA-256 of `bytes` as 64 lowercase hex characters: the value of
    /// `--expect-config-sha256` for the vault.json bytes that were unlocked
    /// or written (SPEC 4.6). Hash the exact bytes read from disk.
    public static func sha256Hex<D: DataProtocol>(of bytes: D) -> String {
        hexEncode(SHA256.hash(data: Data(bytes)))
    }

    /// The exact writer format: LF line endings, two-space indent, `kdf` and
    /// `bind` on one line each, one trailing LF.
    public func serialized() -> Data {
        var s = "{\n"
        s += "  \"v\": \(VaultConfig.version),\n"
        s += "  \"kdf\": { \"alg\": \"\(KDFParams.alg)\", \"t\": \(kdf.t), \"m_kib\": \(kdf.mKiB), \"p\": \(KDFParams.p) },\n"
        s += "  \"salt\": \"\(Base64.encode(salt))\",\n"
        if let bindKID { s += "  \"bind\": { \"kid\": \"\(Base64.encode(bindKID))\" },\n" }
        s += "  \"wrapped_vk\": \"\(Base64.encode(wrappedVK))\"\n"
        s += "}\n"
        return Data(s.utf8)
    }

    /// The AAD of `wrapped_vk` (SPEC 4.2): 52 bytes, 68 for a bound file.
    var configAAD: [UInt8] {
        var a = Label.configAAD
        let alg = Array(KDFParams.alg.utf8)
        a.append(UInt8(alg.count))
        a.append(contentsOf: alg)
        a.appendU32BE(kdf.t)
        a.appendU32BE(kdf.mKiB)
        a.appendU32BE(KDFParams.p)
        a.append(contentsOf: salt)
        if let bindKID {
            a.append(1)
            a.append(contentsOf: bindKID)
        } else {
            a.append(0)
        }
        return a
    }

    /// Strict parse (SPEC 4.2): size cap, `v` on its own first, exact keys,
    /// KDF parameters within this build's bounds, canonical Base64 with exact
    /// lengths, then re-serialize and compare bytes.
    public static func parse<D: DataProtocol>(_ data: D) throws -> VaultConfig {
        try parse(data, mKiBFloor: KDFParams.minMKiB)
    }

    /// `parse` with an explicit m_kib floor; tests use it to check the
    /// production floor in a test build.
    static func parse<D: DataProtocol>(_ data: D, mKiBFloor: UInt32) throws -> VaultConfig {
        guard data.count <= maxFileSize else {
            throw NdesError.malformed("vault.json is larger than \(maxFileSize) bytes")
        }
        let raw = [UInt8](data)
        var p = MiniJSON(raw)
        let root = try p.parseDocument()

        // Step 2: `v` first, on its own.
        guard case .object(let top) = root else { throw NdesError.malformed("vault.json: not an object") }
        guard let vValue = MiniJSON.lookup(top, "v") else { throw NdesError.malformed("vault.json: missing field v") }
        guard case .int(let v) = vValue else { throw NdesError.malformed("vault.json: v is not an integer") }
        guard v == Int64(version) else {
            throw NdesError.unsupported("vault.json version \(v) (this library reads version \(version) only)")
        }

        // Step 3: keys.
        try requireKeys(top, required: ["v", "kdf", "salt", "wrapped_vk"], optional: ["bind"], what: "vault.json")
        guard case .object(let kdf)? = MiniJSON.lookup(top, "kdf") else { throw NdesError.malformed("vault.json: kdf is not an object") }
        try requireKeys(kdf, required: ["alg", "t", "m_kib", "p"], optional: [], what: "kdf")
        guard case .string(let alg)? = MiniJSON.lookup(kdf, "alg") else { throw NdesError.malformed("kdf.alg is not a string") }
        guard case .int(let t)? = MiniJSON.lookup(kdf, "t"), case .int(let m)? = MiniJSON.lookup(kdf, "m_kib"),
              case .int(let par)? = MiniJSON.lookup(kdf, "p") else {
            throw NdesError.malformed("kdf parameters are not integers")
        }
        guard case .string(let saltB64)? = MiniJSON.lookup(top, "salt") else { throw NdesError.malformed("salt is not a string") }
        guard case .string(let wvkB64)? = MiniJSON.lookup(top, "wrapped_vk") else { throw NdesError.malformed("wrapped_vk is not a string") }
        // A bind object: its keys and types are checked here, a missing kid
        // after the bounds (as the Go reader orders it).
        var bind: [([UInt8], MiniJSON.Value)]?
        switch MiniJSON.lookup(top, "bind") {
        case nil, .other?: bind = nil  // absent or null: unbound (canonical form decides)
        case .object(let b)?:
            try requireKeys(b, required: [], optional: ["kid"], what: "bind")
            switch MiniJSON.lookup(b, "kid") {
            case nil, .string?, .other?: break
            default: throw NdesError.malformed("bind.kid is not a string")
            }
            bind = b
        default: throw NdesError.malformed("vault.json: bind is not an object")
        }

        // Step 4: alg, p and bounds, on the Int64 values as written, so
        // nothing wraps into range, and before any KDF can run.
        guard alg == Array(KDFParams.alg.utf8), par == Int64(KDFParams.p) else {
            throw NdesError.unsupported("KDF parameters")
        }
        guard t >= Int64(KDFParams.minT), t <= Int64(KDFParams.maxT),
              m >= Int64(mKiBFloor), m <= Int64(KDFParams.maxMKiB) else {
            throw NdesError.unsupported("KDF parameters out of bounds (t \(KDFParams.minT)..\(KDFParams.maxT), m_kib \(mKiBFloor)..\(KDFParams.maxMKiB))")
        }
        let kdfParams = KDFParams(t: UInt32(t), mKiB: UInt32(m))

        // Step 5: Base64.
        func b64(_ s: [UInt8], _ len: Int, _ what: String) throws -> [UInt8] {
            guard let d = Base64.decodeCanonical(s), d.count == len else {
                throw NdesError.malformed("\(what): not canonical base64 of \(len) bytes")
            }
            return d
        }
        let salt = try b64(saltB64, 16, "salt")
        var kid: [UInt8]?
        if let bind {
            guard case .string(let kidB64)? = MiniJSON.lookup(bind, "kid") else { throw NdesError.malformed("bind: missing field kid") }
            kid = try b64(kidB64, 16, "bind.kid")
        }
        let wvk = try b64(wvkB64, 60, "wrapped_vk")

        // Step 6: canonical form.
        let cfg = VaultConfig(kdf: kdfParams, salt: salt, bindKID: kid, wrappedVK: wvk)
        guard constantTimeEqual([UInt8](cfg.serialized()), raw) else {
            throw NdesError.malformed("vault.json is not in the canonical writer format")
        }
        return cfg
    }

    /// Every key must be a known one and every required one present.
    /// Order and duplicates are left to the canonical-form check, so the
    /// error class matches the Go reader's.
    private static func requireKeys(_ obj: [([UInt8], MiniJSON.Value)], required: [String], optional: [String], what: String) throws {
        let known = required + optional
        for (k, _) in obj where !known.contains(where: { MiniJSON.keyMatches(k, $0) }) {
            throw NdesError.malformed("\(what): unknown key")
        }
        for r in required where MiniJSON.lookup(obj, r) == nil {
            throw NdesError.malformed("\(what): missing field \(r)")
        }
    }
}

/// A small JSON reader for vault.json only. It reads all of JSON (so that the
/// version check comes first whatever else the file holds), keeps objects,
/// strings and integers, and marks every other value `.other`. Canonical form
/// is enforced afterwards by re-serializing.
struct MiniJSON {
    indirect enum Value {
        case object([([UInt8], Value)])
        case string([UInt8])
        case int(Int64)
        /// An array, true, false, null, or a number that is not an int64.
        case other
    }

    private let s: [UInt8]
    private var i = 0
    private var depth = 0
    static let maxDepth = 64

    init(_ s: [UInt8]) { self.s = s }

    /// A member key matches a field name as encoding/json matches it: exact,
    /// or equal under ASCII case folding (all field names are lowercase ASCII).
    static func keyMatches(_ key: [UInt8], _ name: String) -> Bool {
        let n = Array(name.utf8)
        guard key.count == n.count else { return false }
        return zip(key, n).allSatisfy { a, b in a == b || (a >= 0x41 && a <= 0x5A && a + 0x20 == b) }
    }

    /// The value of the last member whose key matches `name` (a later
    /// duplicate wins, as in encoding/json).
    static func lookup(_ obj: [([UInt8], Value)], _ name: String) -> Value? {
        obj.last(where: { keyMatches($0.0, name) })?.1
    }

    mutating func parseDocument() throws -> Value {
        let v = try value()
        skipWS()
        guard i == s.count else { throw NdesError.malformed("vault.json: trailing data") }
        return v
    }

    private mutating func skipWS() {
        while i < s.count, s[i] == 0x20 || s[i] == 0x0A || s[i] == 0x0D || s[i] == 0x09 { i += 1 }
    }

    private mutating func expect(_ c: UInt8) throws {
        skipWS()
        guard i < s.count, s[i] == c else { throw NdesError.malformed("vault.json: syntax") }
        i += 1
    }

    private mutating func literal(_ word: String) throws {
        let w = Array(word.utf8)
        guard s.count - i >= w.count, Array(s[i..<i + w.count]) == w else { throw NdesError.malformed("vault.json: syntax") }
        i += w.count
    }

    private mutating func value() throws -> Value {
        skipWS()
        guard i < s.count else { throw NdesError.malformed("vault.json: unexpected end") }
        switch s[i] {
        case UInt8(ascii: "{"): return try object()
        case UInt8(ascii: "["): return try array()
        case UInt8(ascii: "\""): return .string(try string())
        case UInt8(ascii: "t"): try literal("true"); return .other
        case UInt8(ascii: "f"): try literal("false"); return .other
        case UInt8(ascii: "n"): try literal("null"); return .other
        case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"): return try number()
        default: throw NdesError.malformed("vault.json: syntax")
        }
    }

    private mutating func enter() throws {
        depth += 1
        guard depth <= MiniJSON.maxDepth else { throw NdesError.malformed("vault.json: nesting") }
    }

    private mutating func object() throws -> Value {
        try enter()
        defer { depth -= 1 }
        try expect(UInt8(ascii: "{"))
        var members: [([UInt8], Value)] = []
        skipWS()
        if i < s.count, s[i] == UInt8(ascii: "}") {
            i += 1
            return .object(members)
        }
        while true {
            skipWS()
            let k = try string()
            try expect(UInt8(ascii: ":"))
            let v = try value()
            members.append((k, v))
            skipWS()
            guard i < s.count else { throw NdesError.malformed("vault.json: unexpected end") }
            if s[i] == UInt8(ascii: ",") { i += 1; continue }
            if s[i] == UInt8(ascii: "}") { i += 1; break }
            throw NdesError.malformed("vault.json: syntax")
        }
        return .object(members)
    }

    private mutating func array() throws -> Value {
        try enter()
        defer { depth -= 1 }
        try expect(UInt8(ascii: "["))
        skipWS()
        if i < s.count, s[i] == UInt8(ascii: "]") {
            i += 1
            return .other
        }
        while true {
            _ = try value()
            skipWS()
            guard i < s.count else { throw NdesError.malformed("vault.json: unexpected end") }
            if s[i] == UInt8(ascii: ",") { i += 1; continue }
            if s[i] == UInt8(ascii: "]") { i += 1; break }
            throw NdesError.malformed("vault.json: syntax")
        }
        return .other
    }

    /// A JSON string with its escapes decoded (UTF-8 bytes). Control
    /// characters are a syntax error, as in JSON.
    private mutating func string() throws -> [UInt8] {
        guard i < s.count, s[i] == UInt8(ascii: "\"") else { throw NdesError.malformed("vault.json: expected string") }
        i += 1
        var out = [UInt8]()
        while true {
            guard i < s.count else { throw NdesError.malformed("vault.json: unterminated string") }
            let c = s[i]
            i += 1
            if c == UInt8(ascii: "\"") { return out }
            guard c >= 0x20 else { throw NdesError.malformed("vault.json: control character in string") }
            guard c == UInt8(ascii: "\\") else { out.append(c); continue }
            guard i < s.count else { throw NdesError.malformed("vault.json: unterminated string") }
            let e = s[i]
            i += 1
            switch e {
            case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"): out.append(e)
            case UInt8(ascii: "b"): out.append(0x08)
            case UInt8(ascii: "f"): out.append(0x0C)
            case UInt8(ascii: "n"): out.append(0x0A)
            case UInt8(ascii: "r"): out.append(0x0D)
            case UInt8(ascii: "t"): out.append(0x09)
            case UInt8(ascii: "u"):
                var scalar = try hex4()
                if (0xD800..<0xDC00).contains(scalar), s.count - i >= 6, s[i] == UInt8(ascii: "\\"), s[i + 1] == UInt8(ascii: "u") {
                    let save = i
                    i += 2
                    let lo = try hex4()
                    if (0xDC00..<0xE000).contains(lo) {
                        scalar = 0x10000 + ((scalar - 0xD800) << 10) + (lo - 0xDC00)
                    } else {
                        i = save
                    }
                }
                let u = Unicode.Scalar(scalar) ?? "\u{FFFD}"
                out.append(contentsOf: Array(String(Character(u)).utf8))
            default:
                throw NdesError.malformed("vault.json: bad escape")
            }
        }
    }

    private mutating func hex4() throws -> UInt32 {
        guard s.count - i >= 4 else { throw NdesError.malformed("vault.json: bad escape") }
        var v: UInt32 = 0
        for _ in 0..<4 {
            let c = s[i]
            let d: UInt32
            switch c {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): d = UInt32(c - UInt8(ascii: "0"))
            case UInt8(ascii: "a")...UInt8(ascii: "f"): d = UInt32(c - UInt8(ascii: "a")) + 10
            case UInt8(ascii: "A")...UInt8(ascii: "F"): d = UInt32(c - UInt8(ascii: "A")) + 10
            default: throw NdesError.malformed("vault.json: bad escape")
            }
            v = v << 4 | d
            i += 1
        }
        return v
    }

    private func isDigit(_ at: Int) -> Bool { at < s.count && s[at] >= UInt8(ascii: "0") && s[at] <= UInt8(ascii: "9") }

    /// A JSON number. An integer that fits in an Int64 is `.int`; any other
    /// valid number (fraction, exponent, out of range) is `.other`.
    private mutating func number() throws -> Value {
        var neg = false
        if s[i] == UInt8(ascii: "-") { neg = true; i += 1 }
        guard isDigit(i) else { throw NdesError.malformed("vault.json: bad number") }
        var v: Int64 = 0
        var fits = true
        if s[i] == UInt8(ascii: "0") {
            i += 1
        } else {
            while isDigit(i) {
                let d = Int64(s[i] - UInt8(ascii: "0"))
                let (m, o1) = v.multipliedReportingOverflow(by: 10)
                let (r, o2) = neg ? m.subtractingReportingOverflow(d) : m.addingReportingOverflow(d)
                if o1 || o2 { fits = false } else { v = r }
                i += 1
            }
        }
        var integer = true
        if i < s.count, s[i] == UInt8(ascii: ".") {
            integer = false
            i += 1
            guard isDigit(i) else { throw NdesError.malformed("vault.json: bad number") }
            while isDigit(i) { i += 1 }
        }
        if i < s.count, s[i] == UInt8(ascii: "e") || s[i] == UInt8(ascii: "E") {
            integer = false
            i += 1
            if i < s.count, s[i] == UInt8(ascii: "+") || s[i] == UInt8(ascii: "-") { i += 1 }
            guard isDigit(i) else { throw NdesError.malformed("vault.json: bad number") }
            while isDigit(i) { i += 1 }
        }
        return integer && fits ? .int(v) : .other
    }
}
