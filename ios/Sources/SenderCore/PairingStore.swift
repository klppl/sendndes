import CryptoKit
import Foundation

/// The paired configuration: what is not secret (address, label, fingerprint) lives in the shared container,
/// the secrets in the Keychain. Both the app and the share extension read it; only the app writes it.
public struct Pairing: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "Pairing(\(server.host), \(label), check \(fingerprint))" }
    public var debugDescription: String { description }
    public let server: ServerURL
    public let label: String
    public let fingerprint: String
    public let inboxPub: [UInt8]
    public let kAuth: [UInt8]
    public let token: String
}

public struct PublicPairing: Codable, Equatable, Sendable {
    public let url: String
    public let label: String
    public let fp: String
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

    public func save(_ p: SenderPayload) throws {
        guard let token = p.token else { throw SecretStoreError(status: -50) }   // a pairing code has no token yet
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        // Class C (afterFirstUnlock): background URLSession uploads must traverse config/ to read pairing.json while locked.
        try files.protect(directory, level: .afterFirstUnlock)
        // The saved address and check value go last: a failure half way leaves a pairing `state()` rejects
        // (the check value must match the key), never new keys with an old address.
        try? FileManager.default.removeItem(at: publicURL)
        try secrets.write(.token, Data(token.utf8))
        try secrets.write(.kAuth, Data(p.kAuth))
        try secrets.write(.inboxPub, Data(p.inboxPub))
        let pub = PublicPairing(url: p.server.canonical, label: p.label, fp: p.fingerprint)
        // Class C (afterFirstUnlock): background uploads need the server address and pairing fingerprint while locked.
        try files.write(try JSONEncoder().encode(pub), to: publicURL, level: .afterFirstUnlock)
    }

    public enum State: Equatable, Sendable {
        case notPaired
        /// Saved, but the Keychain will not give the keys out now (the phone is locked).
        case keychainLocked
        case paired(Pairing)
    }

    /// The pairing state. A partial or damaged pairing counts as not paired; a locked Keychain is told apart.
    public func state() -> State {
        guard let data = try? files.read(from: publicURL, level: .afterFirstUnlock), let pub = try? JSONDecoder().decode(PublicPairing.self, from: data),
              let server = try? ServerURL.parse(pub.url) else { return .notPaired }
        func read(_ i: SecretItem) -> (Data?, locked: Bool) {
            do { return (try secrets.read(i), false) }
            catch let e as SecretStoreError { return (nil, e.status == -25308 || e.status == -25293 || e.status == -25295) }
            catch { return (nil, false) }
        }
        let (t, l1) = read(.token), (a, l2) = read(.kAuth), (k, l3) = read(.inboxPub)
        if l1 || l2 || l3 { return .keychainLocked }
        guard let t, let token = String(data: t, encoding: .utf8), let a, a.count == 32, let k, k.count == 32 else { return .notPaired }
        // The saved check value must belong to the saved key.
        guard PairingStore.fingerprint(of: [UInt8](k)) == pub.fp else { return .notPaired }
        return .paired(Pairing(server: server, label: pub.label, fingerprint: pub.fp, inboxPub: [UInt8](k), kAuth: [UInt8](a), token: token))
    }

    public func load() -> Pairing? {
        if case .paired(let p) = state() { return p }
        return nil
    }

    /// What an upload needs: the address, the token (readable after the first unlock) and the check value. Not the
    /// sealing keys, which are only readable while the phone is unlocked.
    public struct UploadInfo: Equatable, Sendable { public let server: ServerURL; public let token: String; public let fingerprint: String }

    public func loadUploadInfo() -> UploadInfo? {
        guard let data = try? files.read(from: publicURL, level: .afterFirstUnlock), let pub = try? JSONDecoder().decode(PublicPairing.self, from: data),
              let server = try? ServerURL.parse(pub.url),
              let t = try? secrets.read(.token), let token = String(data: t, encoding: .utf8) else { return nil }
        return UploadInfo(server: server, token: token, fingerprint: pub.fp)
    }

    static func fingerprint(of pub: [UInt8]) -> String {
        SHA256.hash(data: Data(pub)).prefix(4).map { String(format: "%02x", $0) }.joined()
    }

    public func publicInfo() -> PublicPairing? {
        guard let data = try? files.read(from: publicURL, level: .afterFirstUnlock) else { return nil }
        return try? JSONDecoder().decode(PublicPairing.self, from: data)
    }

    /// Removes the secrets and the saved address. The caller also clears the outbox and the history.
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
