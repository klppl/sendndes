import CryptoKit
import Foundation
import NdesCore

/// The paired configuration: what is not secret (address, labels, fingerprint, generation) lives in the shared container,
/// the secrets and this phone's device_id in the Keychain. Both the app and the share extension read it; only the
/// app writes it.
public struct Pairing: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "Pairing(\(server.host), \(label), device \(deviceID.hex), check \(fingerprint))" }
    public var debugDescription: String { description }
    public let server: ServerURL
    public let label: String
    /// The pairing code's fingerprint (16 hex), over the address, inbox_pub, device_id, K_auth_d and label.
    public let fingerprint: String
    /// This phone's device_id: every file it seals carries it, and the vault knows the device by it.
    public let deviceID: DeviceID
    public let inboxPub: [UInt8]
    /// This phone's own sender key K_auth_d.
    public let kAuth: [UInt8]
    public let token: String
    /// The name the server gave this phone's token when it approved it (`label` in the pair status). It is `label`,
    /// or `label-2` and so on when the server already had a device by that name.
    public let serverLabel: String
    /// A random tag made each time this phone pairs (16 hex). The outbox remembers it for each waiting file, so a file
    /// locked under one pairing is never sent with another. It is local only: not derived from a key, never sent.
    public let generation: String

    public init(server: ServerURL, label: String, fingerprint: String, deviceID: DeviceID, inboxPub: [UInt8], kAuth: [UInt8],
                token: String, serverLabel: String? = nil, generation: String = PairingStore.newGeneration()) {
        self.server = server
        self.label = label
        self.fingerprint = fingerprint
        self.deviceID = deviceID
        self.inboxPub = inboxPub
        self.kAuth = kAuth
        self.token = token
        self.serverLabel = serverLabel ?? label
        self.generation = generation
    }

    /// The sealer for this phone: it seals every file as this device.
    public func makeSealer() -> InboxSealer { InboxSealer(inboxPub: inboxPub, deviceID: deviceID, kAuthBytes: kAuth) }
}

public struct PublicPairing: Codable, Equatable, Sendable {
    public let url: String
    /// The device name from the pairing code (the vault files this phone's items under `Inbox/<label>/`).
    public let label: String
    public let fp: String
    /// The name the server uses for this phone's token (it may carry a `-2` suffix).
    public let serverLabel: String
    /// See `Pairing.generation`.
    public let gen: String

    public init(url: String, label: String, fp: String, serverLabel: String, gen: String) {
        self.url = url
        self.label = label
        self.fp = fp
        self.serverLabel = serverLabel
        self.gen = gen
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        url = try c.decode(String.self, forKey: .url)
        label = try c.decode(String.self, forKey: .label)
        fp = try c.decode(String.self, forKey: .fp)
        serverLabel = try c.decode(String.self, forKey: .serverLabel)
        gen = try c.decode(String.self, forKey: .gen)
        guard PairingStore.validServerLabel(serverLabel), PairingStore.validGeneration(gen) else {
            throw DecodingError.dataCorruptedError(forKey: .gen, in: c, debugDescription: "bad pairing.json")
        }
    }
}

public final class PairingStore: @unchecked Sendable {
    public static let fileName = "pairing.json"
    private let directory: URL
    private let secrets: SecretStoring
    private let files: FileProtecting

    public init(directory: URL, secrets: SecretStoring, files: FileProtecting = NoProtection()) {
        self.directory = directory
        self.secrets = secrets
        self.files = files
    }

    private var publicURL: URL { directory.appendingPathComponent(Self.fileName) }

    /// A fresh pairing generation: 8 random bytes, lowercase hex.
    public static func newGeneration() -> String {
        var rng = SystemRandomNumberGenerator()
        return (0..<8).map { _ in UInt8.random(in: .min ... .max, using: &rng) }.map { String(format: "%02x", $0) }.joined()
    }

    static func validGeneration(_ s: String) -> Bool {
        s.utf8.count == 16 && s.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    /// The server's token label rule (ndesd `validTokenLabel`): 1 to 32 characters, letters and digits, and `.`, `_`
    /// and `-` after the first, no `..`.
    public static func validServerLabel(_ s: String) -> Bool {
        let b = Array(s.utf8)
        guard (1...32).contains(b.count), !s.contains("..") else { return false }
        for (i, c) in b.enumerated() {
            let alnum = (c >= 0x61 && c <= 0x7A) || (c >= 0x41 && c <= 0x5A) || (c >= 0x30 && c <= 0x39)
            if !alnum && (i == 0 || (c != 0x2E && c != 0x5F && c != 0x2D)) { return false }
        }
        return true
    }

    /// Saves a pairing with the upload token the server gave this phone, and the name the server gave it
    /// (`serverLabel`, the payload's label when nil). It replaces whatever was paired before completely: the old token,
    /// device_id and sender key are deleted first, so nothing of the old identity is left, and the pairing gets a new
    /// generation. Call it inside `Outbox.replaceIdentity` so the old identity's waiting files go in the same step.
    public func save(_ p: SenderPayload, token: String, serverLabel: String? = nil) throws {
        guard !token.isEmpty else { throw SecretStoreError(status: -50) }
        let serverLabel = serverLabel ?? p.label
        guard Self.validServerLabel(serverLabel) else { throw SecretStoreError(status: -50) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        // Class C (afterFirstUnlock): background URLSession uploads must traverse config/ to read pairing.json while locked.
        try files.protect(directory, level: .afterFirstUnlock)
        // The saved address and check value go first out and last in: a failure half way leaves a pairing `state()`
        // rejects (the check value must match every saved field), never new keys with an old address.
        try? FileManager.default.removeItem(at: publicURL)
        try secrets.deleteAll()
        try secrets.write(.token, Data(token.utf8))
        try secrets.write(.deviceID, Data(p.deviceID.rawBytes))
        try secrets.write(.kAuth, Data(p.kAuth))
        try secrets.write(.inboxPub, Data(p.inboxPub))
        let pub = PublicPairing(url: p.server.canonical, label: p.label, fp: p.fingerprint, serverLabel: serverLabel, gen: Self.newGeneration())
        // Class C (afterFirstUnlock): background uploads need the server address and the pairing generation while locked.
        try files.write(try JSONEncoder().encode(pub), to: publicURL, level: .afterFirstUnlock)
    }

    public enum State: Equatable, Sendable {
        case notPaired
        /// Saved, but the Keychain will not give the keys out now (the phone is locked).
        case keychainLocked
        case paired(Pairing)
    }

    /// The pairing state. A partial, damaged or old-format pairing counts as not paired; a locked Keychain is told apart.
    public func state() -> State {
        guard let data = try? files.read(from: publicURL, level: .afterFirstUnlock), let pub = try? JSONDecoder().decode(PublicPairing.self, from: data),
              let server = try? ServerURL.parse(pub.url), server.canonical == pub.url else { return .notPaired }
        func read(_ i: SecretItem) -> (Data?, locked: Bool) {
            do { return (try secrets.read(i), false) }
            catch let e as SecretStoreError { return (nil, e.status == -25308 || e.status == -25293 || e.status == -25295) }
            catch { return (nil, false) }
        }
        let (t, l1) = read(.token), (d, l2) = read(.deviceID), (a, l3) = read(.kAuth), (k, l4) = read(.inboxPub)
        if l1 || l2 || l3 || l4 { return .keychainLocked }
        guard let t, let token = String(data: t, encoding: .utf8), !token.isEmpty, let d, let device = try? DeviceID(rawBytes: [UInt8](d)),
              let a, a.count == 32, let k, k.count == 32 else { return .notPaired }
        // The saved check value must belong to every saved field (SPEC 6.4): an old pairing, or keys from another
        // pairing, never pass.
        let fp = PairingStore.fingerprint(url: pub.url, inboxPub: [UInt8](k), deviceID: device, kAuth: [UInt8](a), label: pub.label)
        guard fp == pub.fp else { return .notPaired }
        return .paired(Pairing(server: server, label: pub.label, fingerprint: pub.fp, deviceID: device, inboxPub: [UInt8](k), kAuth: [UInt8](a),
                               token: token, serverLabel: pub.serverLabel, generation: pub.gen))
    }

    public func load() -> Pairing? {
        if case .paired(let p) = state() { return p }
        return nil
    }

    /// Something is saved that `state()` does not accept (a pairing from an older version of the app, or one left
    /// half written): it is deleted, and the person pairs again. A locked Keychain is not a reason. Returns whether
    /// anything was discarded.
    @discardableResult
    public func discardUnusable() -> Bool {
        guard state() == .notPaired else { return false }
        let leftover = FileManager.default.fileExists(atPath: publicURL.path) || SecretItem.allCases.contains { (try? secrets.read($0)) != nil }
        guard leftover else { return false }
        try? remove()
        return true
    }

    /// What an upload needs: the address, the token (readable after the first unlock) and the pairing generation. Not
    /// the sealing keys, which are only readable while the phone is unlocked.
    public struct UploadInfo: Equatable, Sendable { public let server: ServerURL; public let token: String; public let generation: String }

    public func loadUploadInfo() -> UploadInfo? {
        guard let data = try? files.read(from: publicURL, level: .afterFirstUnlock), let pub = try? JSONDecoder().decode(PublicPairing.self, from: data),
              pub.fp.utf8.count == 16, let server = try? ServerURL.parse(pub.url), server.canonical == pub.url,
              let t = try? secrets.read(.token), let token = String(data: t, encoding: .utf8), !token.isEmpty else { return nil }
        return UploadInfo(server: server, token: token, generation: pub.gen)
    }

    /// SPEC 6.4: the first 8 bytes of SHA-256( u16be len(url) | url | inbox_pub | device_id | k_auth | u16be len(label) | label ),
    /// lowercase hex. The same value as `PairingPayload.fingerprint`.
    static func fingerprint(url: String, inboxPub: [UInt8], deviceID: DeviceID, kAuth: [UInt8], label: String) -> String {
        var h = SHA256()
        func field(_ s: String) {
            let b = Array(s.utf8)
            h.update(data: [UInt8(truncatingIfNeeded: b.count >> 8), UInt8(truncatingIfNeeded: b.count)])
            h.update(data: b)
        }
        field(url)
        h.update(data: inboxPub)
        h.update(data: deviceID.rawBytes)
        h.update(data: kAuth)
        field(label)
        return h.finalize().prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    public func publicInfo() -> PublicPairing? {
        guard let data = try? files.read(from: publicURL, level: .afterFirstUnlock) else { return nil }
        return try? JSONDecoder().decode(PublicPairing.self, from: data)
    }

    /// Removes the secrets, the device_id and the saved address. Call it inside `Outbox.replaceIdentity`; the caller
    /// also clears the history.
    public func remove() throws {
        try secrets.deleteAll()
        try? FileManager.default.removeItem(at: publicURL)
    }
}

/// iOS Data Protection level applied to files in the App Group container.
public enum FileProtectionLevel: Equatable, Sendable {
    /// Class A (`FileProtectionType.complete`): readable only while the phone is unlocked.
    case complete
    /// Class C (`FileProtectionType.completeUntilFirstUserAuthentication`): readable after first unlock.
    /// Reserved exclusively for files that background uploads must access while the device is locked.
    case afterFirstUnlock
}

/// Applies file protection and backup exclusion to files we write, and mediates protected I/O.
public protocol FileProtecting: Sendable {
    func protect(_ url: URL, level: FileProtectionLevel) throws
    func write(_ data: Data, to url: URL, level: FileProtectionLevel) throws
    func read(from url: URL, level: FileProtectionLevel) throws -> Data
}

public extension FileProtecting {
    func protect(_ url: URL) throws { try protect(url, level: .complete) }

    func write(_ data: Data, to url: URL, level: FileProtectionLevel) throws {
        try data.write(to: url, options: .atomic)
        try protect(url, level: level)
    }

    func read(from url: URL, level: FileProtectionLevel) throws -> Data {
        try Data(contentsOf: url)
    }
}

public struct NoProtection: FileProtecting {
    public init() {}
    public func protect(_ url: URL, level: FileProtectionLevel) throws {}
}

/// iOS: applies the requested Data Protection class (Class A `.complete` or Class C `.afterFirstUnlock`)
/// and excludes every file from device backups. (On macOS, for tests, sets only the backup flag.)
public struct StandardFileProtection: FileProtecting {
    public init() {}

    public func protect(_ url: URL, level: FileProtectionLevel) throws {
        var u = url
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        try u.setResourceValues(v)
        #if os(iOS)
        let protection: FileProtectionType = level == .complete ? .complete : .completeUntilFirstUserAuthentication
        try FileManager.default.setAttributes([.protectionKey: protection], ofItemAtPath: url.path)
        #endif
    }

    public func write(_ data: Data, to url: URL, level: FileProtectionLevel) throws {
        #if os(iOS)
        let protection: Data.WritingOptions = level == .complete ? .completeFileProtection : .completeFileProtectionUntilFirstUserAuthentication
        try data.write(to: url, options: [.atomic, protection])
        #else
        try data.write(to: url, options: .atomic)
        #endif
        try protect(url, level: level)
    }
}
