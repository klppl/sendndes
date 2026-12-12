import CryptoKit
import Foundation

/// A sender's pairing payload (SPEC 6.4):
///
///     ndes-sender3:<unpadded base64url of
///     {"v":3,"url":"…","inbox_pub":"<b64>","device_id":"<hex>","k_auth":"<b64>","label":"…","fp":"<16 hex>"}>
///
/// The parser accepts exactly the bytes the writer produces (key order, no
/// whitespace, no escapes) and verifies `fp`. It carries the device's own
/// K_auth_d, a secret: `description` leaves it out.
public struct PairingPayload: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let prefix = "ndes-sender3:"
    public static let version = 3
    /// Longer text is refused before decoding.
    public static let maxCharacters = 2048

    /// Empty, or `https://host[:port]` (lowercase DNS name, no IP address).
    public let url: String
    /// 32 bytes.
    public let inboxPub: [UInt8]
    public let deviceID: DeviceID
    /// The device's own K_auth_d, 32 bytes. Secret.
    public let kAuth: [UInt8]
    /// The device label (SPEC 4.8 rule).
    public let label: String
    /// 16 lowercase hex characters: the first 8 bytes of SHA-256 over the
    /// other fields. Show it so the user can compare it with the Mac's.
    public let fingerprint: String

    public var description: String { "PairingPayload(\(url.isEmpty ? "no server" : url), \(label), \(deviceID.hex), fp \(fingerprint))" }
    public var debugDescription: String { description }

    public enum Failure: Error, Equatable, Sendable {
        /// Not an `ndes-sender3:` payload (including the removed v1 and v2 ones).
        case notAPairingCode
        case tooLarge
        /// Not unpadded, canonical base64url.
        case badEncoding
        /// Not the writer's exact JSON: other keys, order, whitespace or escapes.
        case badJSON
        case unsupportedVersion
        case badField(String)
        case fingerprintMismatch
    }

    /// Builds a payload from its fields (the fingerprint is computed). For
    /// tests and tools; `ndes device add` makes the real ones.
    public init(url: String, inboxPub: [UInt8], deviceID: DeviceID, kAuth: [UInt8], label: String) throws {
        guard url.isEmpty || PairingPayload.isCanonicalURL(url) else { throw Failure.badField("url") }
        guard inboxPub.count == 32 else { throw Failure.badField("inbox_pub") }
        guard kAuth.count == 32 else { throw Failure.badField("k_auth") }
        guard StateRecord.isValidLabel(label) else { throw Failure.badField("label") }
        self.url = url
        self.inboxPub = inboxPub
        self.deviceID = deviceID
        self.kAuth = kAuth
        self.label = label
        self.fingerprint = PairingPayload.fingerprint(url: url, inboxPub: inboxPub, deviceID: deviceID, kAuth: kAuth, label: label)
    }

    /// `fp` (SPEC 6.4): the first 8 bytes of SHA-256( u16be len(url) | url |
    /// inbox_pub | device_id | k_auth | u16be len(label) | label ), lowercase hex.
    static func fingerprint(url: String, inboxPub: [UInt8], deviceID: DeviceID, kAuth: [UInt8], label: String) -> String {
        var h = SHA256()
        func field(_ s: String) {
            let b = Array(s.utf8)
            h.update(data: [UInt8(truncatingIfNeeded: b.count >> 8), UInt8(truncatingIfNeeded: b.count)])
            h.update(data: b)
        }
        field(url)
        h.update(data: inboxPub)
        h.update(data: deviceID.bytes)
        h.update(data: kAuth)
        field(label)
        return hexEncode(Array(h.finalize()).prefix(8))
    }

    /// The writer's JSON bytes.
    func json() -> [UInt8] {
        var s = "{\"v\":\(PairingPayload.version),\"url\":\"\(url)\""
        s += ",\"inbox_pub\":\"\(Base64.encode(inboxPub))\""
        s += ",\"device_id\":\"\(deviceID.hex)\""
        s += ",\"k_auth\":\"\(Base64.encode(kAuth))\""
        s += ",\"label\":\"\(label)\",\"fp\":\"\(fingerprint)\"}"
        return Array(s.utf8)
    }

    /// The payload text, `ndes-sender3:…`. It holds K_auth_d.
    public func serialized() -> String {
        PairingPayload.prefix + Base64.encodeURLUnpadded(json())
    }

    /// The sealer this payload describes.
    public func makeSealer() -> InboxSealer { InboxSealer(payload: self) }

    /// Parses and verifies a payload. `checkURL` decides whether a non-empty
    /// `url` is acceptable; the default accepts only the canonical form
    /// `https://host[:port]` that `ndes device add` writes. A test can pass
    /// its own check (for a local server); the fingerprint is verified either way.
    public static func parse(_ text: String, checkURL: (String) -> Bool = PairingPayload.isCanonicalURL) throws -> PairingPayload {
        guard text.hasPrefix(prefix) else { throw Failure.notAPairingCode }
        guard text.utf8.count <= maxCharacters else { throw Failure.tooLarge }
        let body = Array(text.utf8.dropFirst(prefix.utf8.count))
        guard let raw = Base64.decodeURLUnpadded(body) else { throw Failure.badEncoding }
        let fields = try parseFlatObject(raw)

        let keys = ["v", "url", "inbox_pub", "device_id", "k_auth", "label", "fp"]
        guard fields.map(\.key) == keys else { throw Failure.badJSON }
        guard case .int(let v) = fields[0].value else { throw Failure.badJSON }
        guard v == version else { throw Failure.unsupportedVersion }
        func str(_ i: Int) throws -> [UInt8] {
            guard case .string(let s) = fields[i].value else { throw Failure.badField(keys[i]) }
            return s
        }
        let urlB = try str(1)
        let url = String(decoding: urlB, as: UTF8.self)
        guard urlB.isEmpty || checkURL(url) else { throw Failure.badField("url") }
        func key32(_ i: Int) throws -> [UInt8] {
            guard let k = Base64.decodeCanonical(try str(i)), k.count == 32, k.contains(where: { $0 != 0 }) else {
                throw Failure.badField(keys[i])
            }
            return k
        }
        let pub = try key32(2)
        let devHex = try str(3)
        guard devHex.count == 32, let dev = hexDecodeLowercase(devHex) else { throw Failure.badField("device_id") }
        let auth = try key32(4)
        let labelB = try str(5)
        guard StateRecord.isValidLabel(labelB) else { throw Failure.badField("label") }
        let fpB = try str(6)
        guard fpB.count == 16, hexDecodeLowercase(fpB) != nil else { throw Failure.badField("fp") }

        let p = try PairingPayload(url: url, inboxPub: pub, deviceID: DeviceID(bytes: dev), kAuth: auth,
                                   label: String(decoding: labelB, as: UTF8.self), checkedURL: true)
        guard constantTimeEqual(Array(p.fingerprint.utf8), fpB) else { throw Failure.fingerprintMismatch }
        // The exact writer form: anything else (whitespace, escapes) is refused.
        guard p.json() == raw else { throw Failure.badJSON }
        return p
    }

    private init(url: String, inboxPub: [UInt8], deviceID: DeviceID, kAuth: [UInt8], label: String, checkedURL: Bool) throws {
        self.url = url
        self.inboxPub = inboxPub
        self.deviceID = deviceID
        self.kAuth = kAuth
        self.label = label
        self.fingerprint = PairingPayload.fingerprint(url: url, inboxPub: inboxPub, deviceID: deviceID, kAuth: kAuth, label: label)
    }

    private enum FlatValue { case string([UInt8]), int(Int64) }

    /// `{"k":v,...}` with no whitespace, string values without escapes or
    /// control characters, and non-negative integers without leading zeros.
    private static func parseFlatObject(_ s: [UInt8]) throws -> [(key: String, value: FlatValue)] {
        var i = 0
        func byte(_ c: UInt8) throws {
            guard i < s.count, s[i] == c else { throw Failure.badJSON }
            i += 1
        }
        func string() throws -> [UInt8] {
            try byte(0x22)
            let start = i
            while i < s.count, s[i] != 0x22 {
                guard s[i] >= 0x20, s[i] != 0x5C else { throw Failure.badJSON }
                i += 1
            }
            let out = Array(s[start..<i])
            try byte(0x22)
            return out
        }
        var out: [(String, FlatValue)] = []
        try byte(0x7B)
        while true {
            let k = String(decoding: try string(), as: UTF8.self)
            try byte(0x3A)
            guard i < s.count else { throw Failure.badJSON }
            if s[i] == 0x22 {
                out.append((k, .string(try string())))
            } else {
                let start = i
                var v: Int64 = 0
                while i < s.count, s[i] >= 0x30, s[i] <= 0x39, i - start < 18 {
                    v = v * 10 + Int64(s[i] - 0x30)
                    i += 1
                }
                guard i > start, !(s[start] == 0x30 && i - start > 1) else { throw Failure.badJSON }
                out.append((k, .int(v)))
            }
            guard i < s.count else { throw Failure.badJSON }
            if s[i] == 0x2C { i += 1; continue }
            try byte(0x7D)
            break
        }
        guard i == s.count else { throw Failure.badJSON }
        return out
    }

    /// Whether `url` is exactly `https://host` or `https://host:port` as
    /// `ndes device add` normalizes it: a lowercase DNS name of at least two
    /// labels (letters, digits, hyphens; not an IP address, the last label
    /// not numeric), and a port 1..65535 without leading zeros.
    public static func isCanonicalURL(_ url: String) -> Bool {
        let b = Array(url.utf8)
        let scheme = Array("https://".utf8)
        guard b.count > scheme.count, Array(b.prefix(scheme.count)) == scheme else { return false }
        var rest = Array(b.dropFirst(scheme.count))
        if let colon = rest.firstIndex(of: 0x3A) {
            let port = Array(rest[(colon + 1)...])
            guard (1...5).contains(port.count), port.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }), port[0] != 0x30,
                  let n = Int(String(decoding: port, as: UTF8.self)), n <= 65535 else { return false }
            rest = Array(rest[..<colon])
        }
        return isDNSName(rest)
    }

    private static func isDNSName(_ h: [UInt8]) -> Bool {
        guard !h.isEmpty, h.count <= 253 else { return false }
        let labels = h.split(separator: 0x2E, omittingEmptySubsequences: false)
        guard labels.count >= 2, let last = labels.last else { return false }
        // A numeric or 0x-hex last label is an IP address in disguise.
        func isNumeric(_ l: ArraySlice<UInt8>) -> Bool {
            if l.starts(with: [0x30, 0x78]) {
                return l.dropFirst(2).allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
            }
            return !l.isEmpty && l.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
        }
        if isNumeric(last) { return false }
        var allDigits = true
        for l in labels {
            guard !l.isEmpty, l.count <= 63, l.first != 0x2D, l.last != 0x2D else { return false }
            for c in l {
                if (c >= 0x61 && c <= 0x7A) || c == 0x2D {
                    allDigits = false
                } else if !(c >= 0x30 && c <= 0x39) {
                    return false
                }
            }
        }
        return !allDigits
    }
}
