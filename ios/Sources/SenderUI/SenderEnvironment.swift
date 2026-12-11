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

    static func load(_ env: SenderEnvironment) -> SenderSettings {
        guard let d = try? Data(contentsOf: env.settingsURL), let s = try? JSONDecoder().decode(SenderSettings.self, from: d) else { return SenderSettings() }
        var out = s
        if FileNames.validateFolder(out.folder) == nil { out.folder = SenderLimits.defaultFolder }
        return out
    }

    func save(_ env: SenderEnvironment) {
        try? FileManager.default.createDirectory(at: env.configDirectory, withIntermediateDirectories: true)
        if let d = try? JSONEncoder().encode(self) {
            try? d.write(to: env.settingsURL, options: .atomic)
            try? StandardFileProtection().protect(env.settingsURL)
        }
    }
}
