import Foundation
import SenderCore

/// Where the app and its share extension keep things. The identifiers come from the Info.plist (project.yml), which
/// derives them from `APP_ID_PREFIX` (Base.xcconfig / Local.xcconfig): App Group `group.<prefix>`, keychain group
/// `$(AppIdentifierPrefix)<prefix>.shared`, background session `<prefix>.ios.upload`.
public struct SenderEnvironment: Sendable {
    public let appGroup: String
    public let keychainGroup: String?
    public let uploadSessionIdentifier: String
    public let container: URL

    public init(appGroup: String, keychainGroup: String?, uploadSessionIdentifier: String, container: URL) {
        self.appGroup = appGroup
        self.keychainGroup = keychainGroup
        self.uploadSessionIdentifier = uploadSessionIdentifier
        self.container = container
    }

    /// The real one, with the identifiers read from the bundle's Info.plist (keys `AppGroup`, `KeychainAccessGroup`,
    /// `UploadSessionIdentifier`). Without those keys (SwiftPM builds of the entry points) it uses the owner's defaults.
    public static func live(bundle: Bundle = .main) -> SenderEnvironment {
        func value(_ key: String) -> String? {
            guard let s = bundle.object(forInfoDictionaryKey: key) as? String, !s.isEmpty, !s.contains("$(") else { return nil }
            return s
        }
        return live(appGroup: value("AppGroup") ?? "group.se.klippel.sendndes",
                    keychainGroup: value("KeychainAccessGroup"),
                    sessionIdentifier: value("UploadSessionIdentifier") ?? "se.klippel.sendndes.ios.upload")
    }

    /// The real one: the App Group container, falling back to Application Support (previews, tests).
    public static func live(appGroup: String, keychainGroup: String?, sessionIdentifier: String) -> SenderEnvironment {
        let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return SenderEnvironment(appGroup: appGroup, keychainGroup: keychainGroup, uploadSessionIdentifier: sessionIdentifier, container: base)
    }

    var outboxDirectory: URL { container.appendingPathComponent("outbox", isDirectory: true) }
    var configDirectory: URL { container.appendingPathComponent("config", isDirectory: true) }
    var settingsURL: URL { container.appendingPathComponent("config/settings.json") }
}

/// Plaintext workspaces shared with the app solely so either process can clean up after a crash.
enum ShareScratch {
    static var privateAttributes: [FileAttributeKey: Any] {
        var attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        attributes[.protectionKey] = FileProtectionType.complete
        #endif
        return attributes
    }

    private static func root(_ env: SenderEnvironment) -> URL {
        env.container.appendingPathComponent("scratch", isDirectory: true)
    }

    static func create(_ env: SenderEnvironment) throws -> (URL, Int32) {
        var directory = root(env)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: privateAttributes)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        let job = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: job, withIntermediateDirectories: false,
                                                attributes: privateAttributes)
        let fd = open(job.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            remove(job)
            throw SealError.cannotRead
        }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            close(fd)
            remove(job)
            throw SealError.cannotRead
        }
        return (job, fd)
    }

    static func remove(_ job: URL) {
        try? FileManager.default.removeItem(at: job)
    }

    static func sweep(_ env: SenderEnvironment, includingActive: Bool = false) {
        let jobs = (try? FileManager.default.contentsOfDirectory(at: root(env), includingPropertiesForKeys: nil)) ?? []
        for job in jobs {
            if includingActive {
                remove(job)
                continue
            }
            // A live extension holds the lock. The kernel releases it even on jetsam.
            let fd = open(job.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { continue }
            if flock(fd, LOCK_EX | LOCK_NB) == 0 { remove(job) }
            close(fd)
        }
    }

    // Clean up directories created by versions predating the App Group workspace.
    static func sweepLegacyTemporaries() {
        let tmp = FileManager.default.temporaryDirectory
        let directories = (try? FileManager.default.contentsOfDirectory(at: tmp, includingPropertiesForKeys: nil)) ?? []
        for directory in directories where directory.lastPathComponent.hasPrefix("share-") { remove(directory) }
    }
}

/// Non-secret settings shared by the app and the share extension.
public struct SenderSettings: Codable, Equatable, Sendable {
    public var folder: String = SenderLimits.defaultFolder
    public var wifiOnly: Bool = false
    public var keepOriginalMetadata: Bool = false

    init() {}

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        folder = try values.decode(String.self, forKey: .folder)
        wifiOnly = try values.decode(Bool.self, forKey: .wifiOnly)
        keepOriginalMetadata = try values.decodeIfPresent(Bool.self, forKey: .keepOriginalMetadata) ?? false
    }

    static func loadIfReadable(_ env: SenderEnvironment, files: FileProtecting = StandardFileProtection()) -> SenderSettings? {
        guard let d = try? files.read(from: env.settingsURL, level: .complete),
              let s = try? JSONDecoder().decode(SenderSettings.self, from: d) else { return nil }
        var out = s
        if FileNames.validateFolder(out.folder) == nil { out.folder = SenderLimits.defaultFolder }
        return out
    }

    static func load(_ env: SenderEnvironment, files: FileProtecting = StandardFileProtection()) -> SenderSettings {
        loadIfReadable(env, files: files) ?? SenderSettings()
    }

    func save(_ env: SenderEnvironment, files: FileProtecting = StandardFileProtection()) {
        try? FileManager.default.createDirectory(at: env.configDirectory, withIntermediateDirectories: true)
        // Class C (afterFirstUnlock) on config/: pairing.json lives here too and must be reachable while locked.
        try? files.protect(env.configDirectory, level: .afterFirstUnlock)
        if let d = try? JSONEncoder().encode(self) {
            // Class A (complete): settings.json holds the vault target folder and is foreground-only.
            try? files.write(d, to: env.settingsURL, level: .complete)
        }
    }
}
