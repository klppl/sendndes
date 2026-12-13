import CryptoKit
import Foundation
import NdesCore
import Observation

/// Holds the passphrase between unlock and lock. A Swift String cannot be wiped; dropping the
/// reference is the most that can be done.
final class PassphraseBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: String?
    func get() -> String? { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ v: String?) { lock.lock(); value = v; lock.unlock() }
}

/// Holds the vault key (VK in recovery-key form) between unlock and lock: the session key that every helper
/// job gets on stdin (`--vault-key-stdin`), so Argon2id runs once per unlock and not once per job (SPEC 4.6).
/// The bytes live in one fixed allocation that is overwritten in place with memset_s (not a Swift array,
/// whose copy-on-write would zero a copy and free the original unwiped). Each job still gets a short-lived
/// String copy for the pipe.
final class VaultKeyBox: @unchecked Sendable {
    static let capacity = 128  // a recovery key is about 70 bytes
    private let lock = NSLock()
    private let ptr = UnsafeMutableRawPointer.allocate(byteCount: VaultKeyBox.capacity, alignment: 16)
    private var length: Int?

    init() { _ = memset_s(ptr, Self.capacity, 0, Self.capacity) }
    deinit { _ = memset_s(ptr, Self.capacity, 0, Self.capacity); ptr.deallocate() }

    func get() -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let n = length else { return nil }
        return String(decoding: UnsafeRawBufferPointer(start: ptr, count: n), as: UTF8.self)
    }

    /// Replaces the key (nil clears it). A key that does not fit is refused, leaving the box empty.
    func set(_ key: String?) {
        lock.lock(); defer { lock.unlock() }
        _ = memset_s(ptr, Self.capacity, 0, Self.capacity)
        length = nil
        guard var k = key else { return }
        k.withUTF8 { u in
            guard u.count <= Self.capacity, let base = u.baseAddress else { return }
            ptr.copyMemory(from: base, byteCount: u.count)
            length = u.count
        }
    }

    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return length != nil }

    /// Tests: the raw storage, to check that clearing overwrote it.
    func withStorageForTests<R>(_ body: (UnsafeRawBufferPointer) -> R) -> R {
        lock.lock(); defer { lock.unlock() }
        return body(UnsafeRawBufferPointer(start: ptr, count: Self.capacity))
    }
}

public enum LockState: Equatable { case noFolder, locked, unlocking, unlocked }

@MainActor @Observable
public final class AppModel {
    // Settings
    public private(set) var serverURLText: String
    public private(set) var vaultPath: String
    public private(set) var tokenIsSet: Bool
    /// M3: a token is saved but not for the server address now configured (for example UserDefaults was
    /// edited from outside). The token is not sent until it is typed in again in Settings.
    public private(set) var tokenNeedsReentry = false

    // Vault
    public private(set) var lockState: LockState
    public private(set) var entries: [FileEntry] = []
    public private(set) var listingProblems = 0
    public private(set) var listingStale = false
    public private(set) var busy = false           // a helper job is running
    public var vaultMessage: String?

    // Pull
    public private(set) var pullRunning = false
    public private(set) var pullItems: [PullItem] = []
    public private(set) var arrivedIDs: Set<String> = []
    public private(set) var pullSummary: String?
    public private(set) var pullMessage: String?
    /// The vault pane hides the "new files arrived" banner a few seconds after showing it; the "new" marks stay.
    public var pullNoticeShown = false

    // Inbox watcher: brings in new files by itself while the vault is unlocked (see watchInbox).
    /// The key predates the watcher: it was "check the inbox when the vault unlocks", which the watcher's
    /// first check now does, so a Mac that had it off keeps everything automatic off.
    public static let autoPullKey = "pullOnUnlock"
    public var autoPull: Bool {
        didSet {
            guard autoPull != oldValue else { return }
            defaults.set(autoPull, forKey: Self.autoPullKey)
            restartInboxWatcher()
        }
    }
    /// The watcher is running (for a note in the UI).
    public private(set) var inboxWatching = false
    /// Seconds between `GET /inbox` checks on a server without the long poll. Injectable for tests.
    var watchPollInterval: TimeInterval = 30
    /// Pause after a failed check or pull, doubling up to the maximum. Injectable for tests.
    var watchBackoff: (first: TimeInterval, max: TimeInterval) = (30, 120)
    private var watcherTask: Task<Void, Never>?
    private var watcherGeneration = 0
    private var autoPullRunning = false   // the running pull was started by the watcher

    // Vault creation
    public private(set) var creating = false
    public private(set) var recoveryKey: String?   // shown once, until the user confirms it is stored
    public var createMessage: String?
    public var recoveryMessage: String?

    // Add to vault (encrypted locally by `ndes add`; the server is not involved)
    public private(set) var addItems: [SendItem] = []
    public private(set) var adding = false
    public private(set) var addNotes: [String] = []

    // Export and open (decrypted copies leave the vault; see the notes in the UI)
    public private(set) var exporting = false
    public private(set) var exportMessage: String?
    public private(set) var exportFolder: String?
    public var openMessage: String?
    /// "Open in Default App" warns every time unless skipped for this unlock; locking brings the warning back.
    /// Never stored: the old permanent "don't ask again" keys are deleted at launch.
    public private(set) var openWarningSkipped = false
    public var openNeedsWarning: Bool { !openWarningSkipped }
    public func skipOpenWarningUntilLock() { if lockState == .unlocked { openWarningSkipped = true } }
    static let legacyOpenWarningKeys = ["skipOpenWarning", "skipOpenInDefaultAppWarning"]
    /// The file that was too large to view in the app; the UI offers Export for it.
    public private(set) var exportOffer: FileEntry?
    /// A file is being decrypted into memory for the viewer.
    public private(set) var decrypting = false
    /// Largest file the in-app viewer decrypts into memory. Bigger ones are exported instead.
    public static let maxViewBytes: Int64 = 512 << 20
    /// The cap in force (tests lower it).
    var viewLimit: Int64 = AppModel.maxViewBytes
    /// Most bytes held by all viewer windows together.
    public static let maxOpenBytes: Int64 = 1 << 30
    var openLimit: Int64 = AppModel.maxOpenBytes
    /// Called at the end of `lock()` (the UI clears what it put on the pasteboard).
    public var onLock: (() -> Void)?
    /// Files decrypted into memory and shown in viewer windows. All are closed and zeroed on lock.
    public private(set) var openFiles: [DecryptedFile] = []

    // Verify and change passphrase
    public private(set) var verifying = false
    public private(set) var verifyReport: VerifyReport?
    public var verifyMessage: String?
    public private(set) var changingPassphrase = false

    public var passphraseMessage: String?
    private var configSHA256: String?

    // Connect this Mac to the server by approval, and approve phones
    public enum ConnectState: Equatable { case idle, asking, waitingForWindow, waiting(code: String), failed(String), connected }
    public private(set) var connectState: ConnectState = .idle
    public private(set) var phonePairing: PairingState?
    public private(set) var deviceList: [DeviceEntry] = []
    public var devicesMessage: String?
    public private(set) var deviceAccessMessage: String?
    var pairPollInterval: TimeInterval = 2
    /// How often to ask again while the server's pairing window is closed. The server lets one address ask
    /// five times, then once every 20 s; a 429 while waiting just means "ask later".
    var pairWindowRetryInterval: TimeInterval = 10
    private var connectTask: Task<Void, Never>?
    private var connectGeneration = 0

    // Add device (QR pairing for the phone app)
    public private(set) var pairing: DevicePairing?
    public private(set) var pairingBusy = false
    public var pairingMessage: String?
    /// How long a pairing stays on screen. Injectable for tests.
    var pairingLifetime: TimeInterval = 60
    private var pairingTask: Task<Void, Never>?

    // Bind the vault to this Mac (SPEC 4.7)
    /// vault.json is bound to a device key: read from the file, so it is known while locked too.
    /// nil: no vault, or vault.json could not be read.
    public private(set) var vaultBound: Bool?
    /// This Mac's Keychain has the device key the bound vault.json names.
    public private(set) var deviceKeyHere = false
    /// Which keychain holds that device key (read from the Keychain, not assumed), for Settings.
    public private(set) var deviceKeyLocation: DeviceKeyLocation?
    public var bindingNeedsLoginKeychain: Bool { deviceKeys?.needsLoginKeychain ?? false }
    public var protectedKeychainAvailable: Bool { ProtectedKeychain.available }
    public var bindAvailable: Bool { deviceKeys != nil }
    public private(set) var bindBusy = false
    public var bindMessage: String?
    /// The session was opened with the recovery key: no passphrase is held, so the app offers to set a new one.
    public private(set) var sessionFromRecoveryKey = false
    /// The "Set a new passphrase" sheet after a recovery-key unlock.
    public private(set) var newPassphraseOffered = false
    public var newPassphraseMessage: String?
    public static let boundElsewhereMessage = "This vault is bound to another Mac. Unlock with the recovery key."

    // Touch ID
    public private(set) var touchIDAvailable = false
    public private(set) var touchIDEnabled = false     // a passphrase is saved for the current vault
    public var touchIDMessage: String?

    public let sendQueue: SendQueue

    // Server copy of the vault (storage mode vault, SPEC 8.1). See VaultCopy.swift.
    public internal(set) var vaultCopy: VaultCopyAvailability = .unknown
    public internal(set) var pushRunning = false
    public internal(set) var pushSummary: String?
    public var pushMessage: String?
    public internal(set) var lastPush: Date?
    /// The last push stopped because it would have deleted most of the server's copy.
    public internal(set) var massDeletePending = false
    var pushTask: Task<Void, Never>?
    var pushAgain = false
    /// Keep the server's copy up to date from this Mac (default on; only matters when the server offers one).
    public var syncVaultCopy: Bool {
        didSet {
            defaults.set(syncVaultCopy, forKey: Self.syncVaultCopyKey)
            if syncVaultCopy { schedulePush() } else { pushTask?.cancel() }
        }
    }
    /// The vault key QR code for a reader device, while it is shown.
    public internal(set) var readerHandover: ReaderKeyHandover?
    public var readerMessage: String?

    // Auto-lock (M1): minutes without input in the app; default 10.
    public static let autoLockKey = "autoLockMinutes"
    public static let autoLockRange = 1...120
    public var autoLockMinutes: Int {
        didSet {
            let v = min(max(autoLockMinutes, Self.autoLockRange.lowerBound), Self.autoLockRange.upperBound)
            if v != autoLockMinutes { autoLockMinutes = v; return }
            defaults.set(v, forKey: Self.autoLockKey)
        }
    }
    private var lastActivity = Date()

    let defaults: UserDefaults
    private let secrets: SecretStoring
    let runner: HelperRunner
    private let biometric: BiometricUnlocking?
    private let deviceKeys: DeviceKeyStoring?
    private let tempBase: String?
    private let box = PassphraseBox()
    let keyBox = VaultKeyBox()  // internal for tests
    var generation = 0

    let routeGuard: RouteGuard
    /// Legacy server preference, removed when path storage is disabled.
    public static let urlKey = "serverURL"
    /// Server address per vault path. The token is scoped per vault in the secret store.
    public static let urlsKey = "serverURLByVault"
    public static let vaultKey = "vaultPath"
    nonisolated public static let recentVaultsKey = "recentVaults"
    nonisolated public static let rememberVaultsKey = "rememberVaults"
    /// On unless turned off in Settings: without it the app forgets the vault and server on every launch.
    nonisolated public static func remembersVaults(_ defaults: UserDefaults) -> Bool {
        defaults.object(forKey: rememberVaultsKey) as? Bool ?? true
    }
    private var sessionURLs: [String: String] = [:]
    public var rememberVaults: Bool {
        didSet {
            defaults.set(rememberVaults, forKey: Self.rememberVaultsKey)
            if rememberVaults {
                defaults.set(vaultPath, forKey: Self.vaultKey)
                defaults.set(sessionURLs, forKey: Self.urlsKey)
            } else {
                Self.clearVaultPreferences(defaults)
            }
        }
    }

    private static func clearVaultPreferences(_ defaults: UserDefaults) {
        for key in [vaultKey, urlsKey, urlKey, recentVaultsKey] {
            defaults.removeObject(forKey: key)
        }
    }

    public init(defaults: UserDefaults = .standard, secrets: SecretStoring, runner: HelperRunner, biometric: BiometricUnlocking? = nil,
                deviceKeys: DeviceKeyStoring? = nil, tempBase: String? = nil) {
        self.defaults = defaults
        self.biometric = biometric
        self.deviceKeys = deviceKeys
        self.secrets = secrets
        self.runner = runner
        self.tempBase = tempBase
        let remember = Self.remembersVaults(defaults)
        rememberVaults = remember
        if !remember { Self.clearVaultPreferences(defaults) }
        for key in Self.legacyOpenWarningKeys { defaults.removeObject(forKey: key) }
        let vault = defaults.string(forKey: Self.vaultKey) ?? ""
        let urls = defaults.dictionary(forKey: Self.urlsKey) as? [String: String] ?? [:]
        sessionURLs = urls
        secrets.select(vault: vault, adoptLegacy: false)
        let url = urls[vault] ?? (vault.isEmpty ? "" : secrets.credential()?.server ?? "")
        let stored = defaults.integer(forKey: Self.autoLockKey)
        autoLockMinutes = stored == 0 ? 10 : min(max(stored, Self.autoLockRange.lowerBound), Self.autoLockRange.upperBound)
        autoPull = defaults.object(forKey: Self.autoPullKey) as? Bool ?? true
        syncVaultCopy = defaults.object(forKey: Self.syncVaultCopyKey) as? Bool ?? true
        serverURLText = url
        vaultPath = vault
        tokenIsSet = false
        lockState = vault.isEmpty ? .noFolder : .locked
        let defs = defaults
        routeGuard = RouteGuard(extraInterfaces: { RouteGuard.parseInterfaceList(defs.string(forKey: RouteGuard.defaultsKey) ?? "") })
        sendQueue = SendQueue(client: ServerClient(route: routeGuard), credentials: { nil })
        sendQueue.canQueue = { [weak self] in self?.lockState == .unlocked }
        sendQueue.credentials = { [weak self] in await self?.sendCredentials() }
        sendQueue.credentialsProblem = { [weak self] in self?.credentialsProblem() ?? "Set the server address and token in Settings first." }
        refreshTokenState()
        refreshTouchID()
        refreshBinding()
    }

    private func refreshTokenState() {
        let c = secrets.credential()
        tokenIsSet = c != nil
        let u = try? URLPolicy.parse(serverURLText)
        tokenNeedsReentry = c != nil && (u == nil || c?.server != u?.canonical)
    }

    /// The server URL (validated again) and token for an upload or pull. The token is only returned for
    /// the server it was saved with (M3); otherwise nil.
    func credentials() -> (ServerURL, String)? {
        guard let u = try? URLPolicy.parse(serverURLText), let c = secrets.credential() else { return nil }
        guard c.server == u.canonical else { refreshTokenState(); return nil }
        return (u, c.token)
    }

    private var macSealer: InboxSealer?
    private var macSenderMessage: String?
    private var macSenderReapproved = false
    public private(set) var vaultDevices: [VaultDevice] = []
    public private(set) var revokingDevice = false

    /// A non-secret installation label links this Mac's vault device to its server approval.
    private var macSenderLabel: String {
        let key = "macSenderLabel"
        if let label = defaults.string(forKey: key) { return label }
        let suffix = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(12)
        let label = String(Self.deviceLabel().prefix(19)) + "-" + suffix
        defaults.set(label, forKey: key)
        return label
    }

    /// Register on first send; in later sessions derive the sender key from VK and the vault record.
    func sendCredentials() async -> (ServerURL, String, InboxSealer)? {
        guard lockState == .unlocked, !revokingDevice, let (server, token) = credentials() else { return nil }
        if let macSealer { return (server, token, macSealer) }

        let gen = generation
        let label = macSenderLabel
        do {
            let entries = try await readVaultDevices()
            guard gen == generation, !Task.isCancelled else { return nil }
            let deviceID: DeviceID
            if let device = entries.first(where: { $0.label == label && !$0.revoked }) {
                deviceID = try DeviceID(hex: device.id)
            } else {
                guard macSenderReapproved || !entries.contains(where: { $0.label == label }) else {
                    macSenderMessage = "This Mac’s sender was revoked. Reconnect in Settings to register it again."
                    return nil
                }
                // device add requires an HTTPS DNS name even though this payload stays on this Mac.
                // The URL is never used for a request or shown as a QR code.
                let local = "https://mac.invalid"
                let payload = try await addVaultDevice(label: label, server: local)
                deviceID = try PairingPayload.parse(payload.payload).deviceID
                if gen == generation { macSenderReapproved = false }
            }
            guard gen == generation, !Task.isCancelled, !revokingDevice,
                  let key = keyBox.get(), let (currentServer, currentToken) = credentials(),
                  currentServer == server, currentToken == token else { return nil }
            let sealer = try Vault(recoveryKey: key).makeInboxSealer(deviceID: deviceID)
            macSealer = sealer
            macSenderMessage = nil
            return (server, token, sealer)
        } catch {
            if gen == generation { macSenderMessage = "Could not register this Mac as a vault sender. Try again." }
            return nil
        }
    }

    /// Why the send queue needs to pause.
    func credentialsProblem() -> String {
        refreshTokenState()
        if lockState != .unlocked { return "Unlock the vault to send files." }
        if credentials() != nil, let macSenderMessage { return macSenderMessage }
        return tokenNeedsReentry
            ? "The server address no longer matches the one the token was saved for. Enter the token again in Settings."
            : "Set the server address and token in Settings first."
    }

    // MARK: Settings

    public enum SettingsError: Error, Equatable {
        case badURL(String), badToken, tokenRequiredForNewHost, keychain
        public var message: String {
            switch self {
            case .badURL(let m): return m
            case .badToken: return "The token must be 32–512 printable characters without spaces."
            case .tokenRequiredForNewHost: return "The server address is not the one the token was saved for; enter the token again."
            case .keychain: return "The token could not be saved in the Keychain."
            }
        }
    }

    /// A nil token keeps the stored one. Changing the server requires re-entering the token.
    public func saveSettings(serverURL: String, token: String?, vaultPath newVault: String) throws {
        let parsed: ServerURL
        do { parsed = try URLPolicy.parseTyped(serverURL) } catch let e as URLPolicyError { throw SettingsError.badURL(e.message) }
        if let t = token, !t.isEmpty {
            guard (32...512).contains(t.utf8.count), t.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }) else { throw SettingsError.badToken }
        }
        // With no vault open yet, the settings belong to the vault being chosen.
        let scopeVault = vaultPath.isEmpty ? newVault : vaultPath
        if vaultPath.isEmpty, !newVault.isEmpty { secrets.select(vault: newVault, adoptLegacy: false) }
        // M3: the token belongs to scheme+host+port as saved. Any other address needs the token typed again.
        let stored = secrets.credential()
        if let stored, stored.server != parsed.canonical, (token ?? "").isEmpty { throw SettingsError.tokenRequiredForNewHost }
        let effectiveToken = (token != nil && !token!.isEmpty) ? token! : stored?.token
        if let t = effectiveToken {
            do { try secrets.setCredential(token: t, server: parsed.canonical) } catch { throw SettingsError.keychain }
        }
        serverURLText = parsed.canonical
        storeURL(parsed.canonical, for: scopeVault)
        refreshTokenState()
        if newVault != vaultPath {
            switchVault(to: newVault)
        }
        restartInboxWatcher() // the address or token may have changed
        requestPairingCleanup()
        resetVaultCopyState()
        schedulePush()
    }

    /// Another vault or server: what was known about the server's copy no longer holds.
    func resetVaultCopyState() {
        pushTask?.cancel()
        vaultCopy = .unknown
        pushSummary = nil
        pushMessage = nil
        lastPush = nil
        massDeletePending = false
    }

    private func storeURL(_ url: String, for vault: String) {
        guard !vault.isEmpty else { return }
        sessionURLs[vault] = url
        if rememberVaults { defaults.set(sessionURLs, forKey: Self.urlsKey) }
    }

    /// Each vault has its own server address and token.
    private func switchVault(to path: String) {
        lock()
        resetVaultCopyState()
        vaultPath = path
        cancelConnect()
        if rememberVaults { defaults.set(path, forKey: Self.vaultKey) }
        secrets.select(vault: path, adoptLegacy: false)
        serverURLText = sessionURLs[path] ?? (path.isEmpty ? "" : secrets.credential()?.server ?? "")
        lockState = path.isEmpty ? .noFolder : .locked
        refreshTokenState()
        refreshTouchID()
        refreshBinding()
    }

    // MARK: Create a vault

    /// Runs `ndes init` in an empty (or new) folder, then unlocks the new vault. The recovery key is kept in
    /// `recoveryKey` until `acknowledgeRecoveryKey()`; the vault already exists at that point.
    public func createVault(at folder: String, passphrase: String, repeated: String) async {
        guard lockState == .noFolder || lockState == .locked, !creating, recoveryKey == nil else { return }
        createMessage = nil
        guard !folder.isEmpty else { createMessage = "Choose a folder for the vault."; return }
        guard passphrase == repeated else { createMessage = "The two passphrases are different."; return }
        // The strength check only warns (in the form); the passphrase is the user's choice.
        guard !passphrase.isEmpty else { createMessage = "Type a passphrase."; return }
        creating = true
        defer { creating = false }
        let gen = generation
        let acc = InitAccumulator()
        do {
            let o = try await runner.run(args: ["init", "--json", "--passphrase-stdin", "--allow-weak-passphrase", "--", folder],
                                         passphrase: { passphrase }, onLine: { acc.feed($0) })
            guard gen == generation, !Task.isCancelled else { return }
            guard o.exitStatus == 0, !o.outputViolation, acc.endSeen, acc.errorCode == nil, let key = acc.recoveryKey else {
                createMessage = acc.errorCode == "not-empty"
                    ? "That folder isn't empty. Choose or create an empty folder."
                    : "The vault could not be created."
                return
            }
            setVaultPath(folder)
            recoveryKey = key
            recoveryExpiry = Task { [weak self] in
                try? await Task.sleep(for: .seconds(60))
                if !Task.isCancelled { self?.acknowledgeRecoveryKey() }
            }
        } catch {
            createMessage = Self.message(for: error)
            return
        }
        await unlock(passphrase: passphrase)
    }

    private var recoveryExpiry: Task<Void, Never>?

    /// Removes the recovery key shown after creation.
    public func acknowledgeRecoveryKey() {
        recoveryExpiry?.cancel()
        recoveryExpiry = nil
        recoveryKey = nil
    }

    public func setVaultPath(_ path: String) {
        switchVault(to: path)
    }

    /// Forgets the current vault on this Mac: it is locked, and its Touch ID passphrase, server address,
    /// token is deleted. The vault folder itself is left alone. Then switches to `next`
    /// (another vault) or, when `next` is empty, to no vault.
    public func forgetVault(switchingTo next: String = "") {
        let path = vaultPath
        guard !path.isEmpty, next != path else { return }
        lock()
        biometric?.remove(vault: path)
        secrets.select(vault: path, adoptLegacy: false)
        secrets.deleteToken()
        sessionURLs[path] = nil
        if rememberVaults { defaults.set(sessionURLs, forKey: Self.urlsKey) }
        switchVault(to: next)
    }

    // MARK: Touch ID

    private func refreshTouchID() {
        touchIDAvailable = biometric?.isAvailable ?? false
        touchIDEnabled = touchIDAvailable && !vaultPath.isEmpty && (biometric?.hasPassphrase(vault: vaultPath) ?? false)
    }

    /// Saves the current passphrase (held while unlocked) for Touch ID unlock.
    public func enableTouchID() {
        touchIDMessage = nil
        guard lockState == .unlocked, let b = biometric, b.isAvailable, let p = box.get() else {
            touchIDMessage = "Unlock the vault first."; return
        }
        do { try b.save(passphrase: p, vault: vaultPath) } catch { touchIDMessage = "The passphrase could not be saved in the Keychain."; return }
        refreshTouchID()
    }

    public func disableTouchID() {
        touchIDMessage = nil
        biometric?.remove(vault: vaultPath)
        refreshTouchID()
    }

    /// Unlocks with the saved passphrase after a Touch ID check. A saved passphrase that no longer works
    /// (changed with `ndes passwd`) is forgotten.
    public func unlockWithTouchID() async {
        guard lockState == .locked, touchIDEnabled, let b = biometric else { return }
        let path = vaultPath
        let gen = generation
        guard let p = await b.load(vault: path, reason: "unlock your vault"),
              gen == generation, path == vaultPath, !Task.isCancelled else { return }
        await unlock(passphrase: p)
        if gen == generation, lockState == .locked, vaultMessage?.hasPrefix("Wrong passphrase.") == true {
            b.remove(vault: path)
            refreshTouchID()
            vaultMessage = "The saved passphrase no longer works. Type the passphrase."
        }
    }

    // MARK: Bind the vault to this Mac (SPEC 4.7)

    enum DeviceSecretLookup { case unbound, here(DeviceSecretBox), missing }

    /// Reads and checks vault.json of the current vault (no KDF). nil if it is missing or not valid.
    func readVaultConfig(at path: String? = nil) -> VaultConfig? {
        let vaultPath = path ?? self.vaultPath
        guard !vaultPath.isEmpty else { return nil }
        let fd = open(vaultPath + "/vault.json", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= VaultConfig.maxFileSize else { return nil }
        var buf = [UInt8](repeating: 0, count: VaultConfig.maxFileSize + 1)
        var n = 0
        while n < buf.count {
            let r = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress! + n, $0.count - n) }
            if r < 0, errno == EINTR { continue }
            guard r >= 0 else { return nil }
            if r == 0 { break }
            n += r
        }
        return try? VaultConfig.parse(buf[0..<n])
    }

    /// Re-reads whether vault.json is bound and whether this Mac has its device key.
    public func refreshBinding() {
        let cfg = readVaultConfig()
        vaultBound = cfg?.isBound
        if let kid = cfg?.bindKID, let location = deviceKeys?.location(kid: kid) {
            deviceKeyHere = true
            deviceKeyLocation = location
        } else {
            deviceKeyHere = false
            deviceKeyLocation = nil
        }
    }

    /// The device key a passphrase job on the current vault needs. The caller wipes it after the job.
    func deviceSecretForCurrentVault() -> DeviceSecretLookup {
        deviceSecret(for: readVaultConfig())
    }

    private func deviceSecret(for config: VaultConfig?) -> DeviceSecretLookup {
        guard let kid = config?.bindKID else { return .unbound }
        guard let s = deviceKeys?.load(kid: kid) else { return .missing }
        return .here(s)
    }

    /// The helper's stdin with the device key first (`--device-secret-stdin`), when there is one.
    nonisolated static func stdin(_ secret: DeviceSecretBox?, _ rest: String) -> String {
        guard let secret else { return rest }
        return secret.base64() + "\n" + rest
    }

    /// Turns "Bind vault to this Mac" on. The user types the passphrase and the recovery key: the recovery key
    /// must be this vault's (checked here and by the helper), so nobody makes the vault depend on this Mac
    /// without holding the one key that opens it elsewhere. A new device key is stored in the Keychain and read
    /// back before `ndes bind` re-wraps vault.json with it. An ambiguous helper result leaves the key in place.
    @discardableResult
    public func bindToThisMac(passphrase: String, recoveryKey typed: String, allowLoginKeychain: Bool = false) async -> Bool {
        bindMessage = nil
        guard lockState == .unlocked, !bindBusy, !changingPassphrase, let store = deviceKeys, let held = box.get(), let session = keyBox.get() else {
            bindMessage = "Unlock the vault with its passphrase first."; return false
        }
        guard !store.needsLoginKeychain || allowLoginKeychain else {
            bindMessage = "Confirm login-keychain storage before binding."; return false
        }
        guard Self.sameSecret(passphrase, held) else { bindMessage = "The passphrase is wrong."; return false }
        guard !typed.contains("\n"), !typed.contains("\r") else { bindMessage = "The recovery key can't contain line breaks."; return false }
        do {
            var a = try Vault(recoveryKey: typed).exportVK()
            var b = try Vault(recoveryKey: session).exportVK()
            defer {
                a.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
                b.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
            }
            guard a.count == b.count, zip(a, b).reduce(UInt8(0), { $0 | ($1.0 ^ $1.1) }) == 0 else {
                bindMessage = "That is not this vault's recovery key."; return false
            }
        } catch {
            bindMessage = (error as? NdesError) == .recoveryTypo
                ? "The recovery key has a typo (its checksum does not match)."
                : "That is not a recovery key: it has 56 letters and digits in groups of four."
            return false
        }
        guard let config = pinnedConfig() else { bindMessage = Self.configChangedMessage; return false }
        if config.isBound {
            refreshBinding()
            bindMessage = deviceKeyHere ? "This vault is already bound to this Mac." : Self.boundElsewhereMessage
            return deviceKeyHere
        }
        guard let secret = DeviceSecretBox.random() else { bindMessage = "No random bytes for the device key. Nothing was changed."; return false }
        defer { secret.wipe() }
        let kid = secret.kid()
        do { try store.save(secret, kid: kid, allowLoginKeychain: allowLoginKeychain) } catch {
            bindMessage = "The device key could not be saved in the Keychain. Nothing was changed."; return false
        }
        guard let back = store.load(kid: kid), back.same(as: secret) else {
            store.remove(kid: kid)
            bindMessage = "The device key could not be read back from the Keychain. Nothing was changed."; return false
        }
        back.wipe()
        let gen = generation
        let path = vaultPath
        bindBusy = true
        defer { bindBusy = false }
        let acc = BindAccumulator()
        var spawnError: Error?
        var helperSucceeded = false
        do {
            let outcome = try await runner.run(
                args: ["bind", "--json", "--device-secret-stdin", "--vault-key-stdin", "--expect-config-sha256=\(config.sha256Hex)", "--vault=\(path)"],
                passphrase: { [keyBox] in keyBox.get().map { Self.stdin(secret, "\($0)\n\(passphrase)") } },
                onLine: { acc.feed($0) })
            helperSucceeded = outcome.exitStatus == 0 && !outcome.outputViolation
        } catch { spawnError = error }
        if acc.errorCode == "config_changed" { store.remove(kid: kid) }
        // A cloud update or interrupted helper can hide the winning config. Retain the key if the result is uncertain.
        let nowBound = readVaultConfig(at: path)?.bindKID == kid
        if nowBound { defaults.set(Data(kid), forKey: Self.bindingRecordKey(session)) }
        refreshBinding()
        guard gen == generation else { return nowBound }
        if helperSucceeded, acc.succeeded, acc.bound == true, nowBound {
            configSHA256 = acc.configSHA256
            bindMessage = "This vault is now bound to this Mac."
        } else if let spawnError {
            bindMessage = Self.message(for: spawnError)
        } else {
            bindMessage = Self.message(forBindError: acc.errorCode)
        }
        return helperSucceeded && acc.succeeded && nowBound
    }

    /// Turns the binding off: `ndes unbind` re-wraps vault.json without the device key (same passphrase and
    /// cost). The Keychain item is deleted only after vault.json on disk is verified to be unbound.
    @discardableResult
    public func unbindFromThisMac(passphrase: String) async -> Bool {
        bindMessage = nil
        guard lockState == .unlocked, !bindBusy, !changingPassphrase, let store = deviceKeys, let held = box.get(), let session = keyBox.get() else {
            bindMessage = "Unlock the vault with its passphrase first."; return false
        }
        guard Self.sameSecret(passphrase, held) else { bindMessage = "The passphrase is wrong."; return false }
        guard let config = pinnedConfig() else { bindMessage = Self.configChangedMessage; return false }
        guard let kid = config.bindKID else {
            refreshBinding(); bindMessage = "This vault is not bound."; return true
        }
        guard let secret = store.load(kid: kid) else { bindMessage = Self.boundElsewhereMessage; return false }
        defer { secret.wipe() }
        let gen = generation
        let path = vaultPath
        bindBusy = true
        defer { bindBusy = false }
        let acc = BindAccumulator()
        var spawnError: Error?
        var helperSucceeded = false
        do {
            let outcome = try await runner.run(
                args: ["unbind", "--json", "--device-secret-stdin", "--vault-key-stdin", "--expect-config-sha256=\(config.sha256Hex)", "--vault=\(path)"],
                passphrase: { [keyBox] in keyBox.get().map { Self.stdin(secret, "\($0)\n\(passphrase)") } },
                onLine: { acc.feed($0) })
            helperSucceeded = outcome.exitStatus == 0 && !outcome.outputViolation && !outcome.killedByUs && !outcome.stdinFailed
        } catch { spawnError = error }
        let cfg = readVaultConfig(at: path)
        let unbound = helperSucceeded && acc.succeeded && acc.bound == false && cfg?.sha256Hex == acc.configSHA256
        if unbound {
            store.remove(kid: kid)
            defaults.removeObject(forKey: Self.bindingRecordKey(session))
        }
        refreshBinding()
        guard gen == generation else { return unbound }
        if unbound {
            configSHA256 = acc.configSHA256
            bindMessage = "The vault is no longer bound to this Mac. The passphrase opens it anywhere again."
        } else if let spawnError {
            bindMessage = Self.message(for: spawnError)
        } else {
            bindMessage = Self.message(forBindError: acc.errorCode)
        }
        return unbound
    }

    private static let configChangedMessage = "The vault settings changed on disk. Lock and unlock the vault again."

    private func pinnedConfig() -> VaultConfig? {
        guard let config = readVaultConfig(), config.sha256Hex == configSHA256 else { return nil }
        return config
    }

    static func message(forBindError code: String?) -> String {
        switch code {
        case "wrong-recovery-key": return "That is not this vault's recovery key. Nothing was changed."
        case "recovery-typo": return "The recovery key has a typo. Nothing was changed."
        case "wrong-passphrase": return "The passphrase no longer opens vault.json (was it changed elsewhere?). Lock and unlock again."
        case "bound-elsewhere", "device-bound": return boundElsewhereMessage
        case "read-only": return "The vault folder is read-only, so vault.json could not be replaced. Nothing was changed."
        case "config_changed", "changed": return configChangedMessage
        default: return "vault.json could not be rewritten. Nothing was changed."
        }
    }

    private static func vaultIdentity(_ canonicalKey: String) -> String {
        SHA256.hash(data: Data(("ndes/mac/vault-identity/" + canonicalKey).utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    private static func bindingRecordKey(_ canonicalKey: String) -> String {
        "vaultBinding." + vaultIdentity(canonicalKey)
    }

    public var recoveryBindingMissing: Bool {
        guard sessionFromRecoveryKey, let key = keyBox.get(), let config = pinnedConfig(), !config.isBound else { return false }
        return defaults.data(forKey: Self.bindingRecordKey(key)) != nil
    }

    /// Opens the "Set a new passphrase" sheet again (Settings, after a recovery-key unlock).
    public func offerNewPassphrase() {
        guard lockState == .unlocked, sessionFromRecoveryKey else { return }
        newPassphraseMessage = nil
        newPassphraseOffered = true
    }

    /// "Later": the vault stays open with the recovery key; Settings can open the sheet again.
    public func dismissNewPassphrase() { newPassphraseOffered = false }

    /// Replaces the wrapper once, preserving an available key or binding to a new one.
    @discardableResult
    public func setPassphraseAfterRecovery(new: String, repeated: String, bindAgain: Bool,
                                           allowLoginKeychain: Bool = false, confirmUnbound: Bool = false) async -> Bool {
        newPassphraseMessage = nil
        guard lockState == .unlocked, sessionFromRecoveryKey, !changingPassphrase, !bindBusy, !busy,
              let key = keyBox.get() else { return false }
        guard new == repeated else { newPassphraseMessage = "The two passphrases are different."; return false }
        guard !new.isEmpty else { newPassphraseMessage = "Type a passphrase."; return false }
        let path = vaultPath
        guard let config = pinnedConfig() else { newPassphraseMessage = Self.configChangedMessage; return false }
        let recordKey = Self.bindingRecordKey(key)
        let oldKID = config.bindKID
        var secret: DeviceSecretBox?
        var newKID: [UInt8]?
        defer { secret?.wipe() }
        var arguments = ["passwd", "--json", "--vault-key-stdin", "--allow-weak-passphrase", "--expect-config-sha256=\(config.sha256Hex)", "--vault=\(path)"]

        if let oldKID, deviceKeys?.location(kid: oldKID) != nil {
            guard let local = deviceKeys?.load(kid: oldKID) else {
                newPassphraseMessage = "Could not open this Mac's device key. Try again to keep the binding."
                return false
            }
            secret = local
            arguments.append("--device-secret-stdin")
        } else if bindAgain {
            guard let store = deviceKeys else {
                newPassphraseMessage = "Device key storage is unavailable on this Mac."; return false
            }
            guard !store.needsLoginKeychain || allowLoginKeychain else {
                newPassphraseMessage = "Confirm login-keychain storage before binding."; return false
            }
            guard let generated = DeviceSecretBox.random() else {
                newPassphraseMessage = "No random bytes for the device key. Nothing was changed."; return false
            }
            secret = generated
            let kid = generated.kid()
            do { try store.save(generated, kid: kid, allowLoginKeychain: allowLoginKeychain) } catch {
                store.remove(kid: kid)
                newPassphraseMessage = "The device key could not be saved in the Keychain. Nothing was changed."; return false
            }
            guard let back = store.load(kid: kid), back.same(as: generated) else {
                store.remove(kid: kid)
                newPassphraseMessage = "The device key could not be read back from the Keychain. Nothing was changed."; return false
            }
            back.wipe()
            newKID = kid
            arguments += ["--bind-new", "--device-secret-stdin"]
        } else {
            if oldKID == nil, defaults.data(forKey: recordKey) != nil, !confirmUnbound {
                newPassphraseMessage = "This Mac previously bound the vault. Its binding is missing from vault.json. Confirm before saving an unbound vault."
                return false
            }
            if oldKID != nil { arguments.append("--unbind") }
        }
        let expectedKID = secret?.kid()
        let inputSecret = secret
        var verifiedRewrite = false
        defer {
            if let newKID, !verifiedRewrite {
                if readVaultConfig(at: path)?.bindKID == newKID {
                    defaults.set(Data(newKID), forKey: recordKey)
                } else {
                    deviceKeys?.remove(kid: newKID)
                }
            }
        }
        let gen = generation
        changingPassphrase = true
        defer { if gen == generation { changingPassphrase = false } }
        let acc = BindAccumulator()
        do {
            let o = try await runner.run(
                args: arguments,
                passphrase: { [keyBox] in keyBox.get().map { Self.stdin(inputSecret, "\($0)\n\(new)") } },
                onLine: { acc.feed($0) })
            guard gen == generation else { return false }
            guard !o.outputViolation, o.exitStatus == 0, acc.succeeded,
                  acc.bound == (expectedKID != nil), let rewritten = readVaultConfig(at: path),
                  rewritten.sha256Hex == acc.configSHA256, rewritten.bindKID == expectedKID else {
                newPassphraseMessage = Self.message(forBindError: acc.errorCode); return false
            }
        } catch {
            if gen == generation { newPassphraseMessage = Self.message(for: error) }
            return false
        }
        verifiedRewrite = true
        if let expectedKID {
            defaults.set(Data(expectedKID), forKey: recordKey)
        } else {
            defaults.removeObject(forKey: recordKey)
        }
        configSHA256 = acc.configSHA256
        box.set(new)
        sessionFromRecoveryKey = false
        newPassphraseOffered = false
        if touchIDEnabled, let b = biometric {
            do { try b.save(passphrase: new, vault: vaultPath) } catch { b.remove(vault: vaultPath); refreshTouchID() }
        }
        refreshBinding()
        passphraseMessage = "New passphrase set. The recovery key is the same."
        return true
    }

    // MARK: Recovery key (shown again on request)

    /// The recovery key is the vault key in another encoding, so the helper can print it again for an unlocked
    /// vault. Needs the passphrase typed again (or Touch ID, when enabled). The key is returned, never stored.
    public func revealRecoveryKey(passphrase: String?) async -> String? {
        touchIDMessage = nil
        guard lockState == .unlocked, !vaultPath.isEmpty, let held = box.get() else { return nil }
        let gen = generation  // a lock at any await below means: show nothing
        if let typed = passphrase {
            guard Self.sameSecret(typed, held) else { recoveryMessage = "Wrong passphrase."; return nil }
        } else {
            guard touchIDEnabled, let b = biometric,
                  let p = await b.load(vault: vaultPath, reason: "show your recovery key"),
                  gen == generation, Self.sameSecret(p, held) else { return nil }
        }
        let lines = LineCollector()
        do {
            let o = try await runner.run(
                args: ["recovery-key", "--vault-key-stdin", "--vault=\(vaultPath)"],
                passphrase: { [keyBox] in keyBox.get() },
                onLine: { lines.add($0) })
            guard gen == generation, lockState == .unlocked else { return nil }
            guard !o.outputViolation, o.exitStatus == 0, lines.values.count == 1,
                  InitAccumulator.plausibleKey(lines.values[0]) else {
                recoveryMessage = "Could not read the recovery key."; return nil
            }
            recoveryMessage = nil
            return lines.values[0]
        } catch {
            if gen == generation { recoveryMessage = Self.message(for: error) }
            return nil
        }
    }

    static func sameSecret(_ a: String, _ b: String) -> Bool {
        let (x, y) = (Array(a.utf8), Array(b.utf8))
        guard x.count == y.count else { return false }
        return zip(x, y).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }

    // MARK: Connect to the server by approval

    /// A short name for this Mac on the server's page ("alex-macbook"): letters, digits and hyphens, at most 32.
    static func deviceLabel() -> String {
        let host = ProcessInfo.processInfo.hostName.split(separator: ".").first.map(String.init) ?? "mac"
        var out = ""
        for u in host.lowercased().unicodeScalars {
            let ok = (u.value >= 0x61 && u.value <= 0x7A) || (u.value >= 0x30 && u.value <= 0x39) || u == "-" || u == "_"
            let c: Character = ok ? Character(u) : "-"
            if out.isEmpty, c == "-" || c == "_" { continue }
            if c == "-", out.last == "-" { continue }
            out.append(c)
        }
        out = String(out.prefix(32)).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return out.isEmpty ? "mac" : out
    }

    /// Asks the server to connect this Mac. The server shows the owner a code; when it is approved there, the
    /// token arrives here and is saved in the Keychain. Nothing is typed or copied.
    public func connect(to address: String) {
        guard connectTask == nil else { return }
        let server: ServerURL
        do { server = try URLPolicy.parseTyped(address) }
        catch let e as URLPolicyError { connectState = .failed(e.message); return }
        catch { connectState = .failed(URLPolicyError.invalid.message); return }
        guard server.isPrivate else {
            connectState = .failed(PairFailure.privatePairingRequired.message)
            return
        }
        // The server's address and this Mac's token are kept per vault.
        guard !vaultPath.isEmpty else { connectState = .failed("Create or open a vault first: the connection to your server is saved with the vault."); return }
        let path = vaultPath
        let route = routeGuard
        connectState = .asking
        let interval = pairPollInterval
        let retry = pairWindowRetryInterval
        connectGeneration += 1
        let gen = connectGeneration
        connectTask = Task { [weak self] in
            // A cancelled attempt that ends late must not forget the task of a newer one.
            defer { if self?.connectGeneration == gen { self?.connectTask = nil } }
            if let self, let (currentServer, token) = self.credentials(), currentServer == server {
                if case .failure(let failure) = await PairClient.ownerAction(
                    server: server, token: token, method: "POST", path: "/v1/pair/open",
                    json: ["minutes": 5, "role": "both"], route: route),
                   failure == .ownerViaProxy, !Task.isCancelled {
                    self.connectState = .failed(failure.message)
                    return
                }
            }
            guard let label = self?.macSenderLabel else { return }
            let req: PairRequestInfo
            // A closed pairing window is the usual first-run case: keep asking until the owner opens it.
            let windowDeadline = Date().addingTimeInterval(5 * 60)
            var waitedForWindow = false
            while true {
                let result = await PairClient.request(server: server, label: label, role: "both", route: route)
                if Task.isCancelled { return }
                if case .success(let r) = result { req = r; break }
                guard case .failure(let f) = result else { return }
                let keepWaiting = f == .closed || (waitedForWindow && f == .busy)
                guard keepWaiting else { self?.connectState = .failed(f.message); return }
                guard Date() < windowDeadline else { self?.connectState = .failed(PairFailure.closed.message); return }
                waitedForWindow = true
                self?.connectState = .waitingForWindow
                try? await Task.sleep(nanoseconds: UInt64(retry * 1_000_000_000))
                if Task.isCancelled { return }
            }
            self?.connectState = .waiting(code: req.spacedCode)
            let deadline = Date().addingTimeInterval(5 * 60)
            var failures = 0
            while !Task.isCancelled, Date() < deadline {
                try? await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
                if Task.isCancelled { return }
                let status = await PairClient.status(server: server, request: req, route: route)
                guard !Task.isCancelled else { return }
                switch status {
                case .success(.pending): failures = 0
                case .success(.done): self?.connectState = .failed("The token was already collected. Connect again."); return
                case .success(.approved(let token, let role, let approvedLabel)):
                    guard let self, self.vaultPath == path, self.connectGeneration == gen, !Task.isCancelled else { return }
                    guard role == "both", approvedLabel == label else {
                        self.connectState = .failed("The server did not approve this Mac for send and pull access.")
                        return
                    }
                    do {
                        try self.saveSettings(serverURL: server.canonical, token: token, vaultPath: path)
                        self.macSenderReapproved = true
                        self.connectState = .connected
                    } catch {
                        self.connectState = .failed("The token could not be saved in your Keychain.")
                    }
                    return
                case .failure(let f):
                    if f == .unreachable || f == .busy { failures += 1; if failures < 5 { continue } }
                    self?.connectState = .failed(f.message); return
                }
            }
            if !Task.isCancelled { self?.connectState = .failed(PairFailure.expired.message) }
        }
    }

    public func cancelConnect() {
        connectTask?.cancel()
        connectTask = nil
        connectState = .idle
    }

    // MARK: Devices (this Mac approves phones)

    private enum DeviceCommandError: Error { case failed }

    private func readVaultDevices() async throws -> [VaultDevice] {
        let lines = LineCollector(limit: ListingAccumulator.maxFiles + 1)
        let outcome = try await runner.run(
            args: ["device", "list", "--json", "--vault-key-stdin", "--vault=\(vaultPath)"],
            passphrase: { [keyBox] in keyBox.get() }, onLine: { lines.add($0) })
        let records = lines.values
        guard outcome.exitStatus == 0, !outcome.outputViolation,
              let last = records.last, decodeRaw(Data(last.utf8))?.type == "end" else { throw DeviceCommandError.failed }
        return try records.dropLast().map { line in
            let data = Data(line.utf8)
            guard decodeRaw(data)?.type == "device",
                  let device = try? JSONDecoder().decode(VaultDevice.self, from: data),
                  isValidID(device.id) else { throw DeviceCommandError.failed }
            return device
        }
    }

    public func refreshDevices() async {
        let gen = generation
        if lockState == .unlocked {
            do {
                let list = try await readVaultDevices()
                guard gen == generation else { return }
                vaultDevices = list
                if list.contains(where: { $0.id == macSealer?.deviceID.hex && $0.revoked }) { macSealer = nil }
            } catch {
                if gen == generation { deviceAccessMessage = "Could not read the vault’s device list." }
                return
            }
        }
        guard let (server, token) = credentials() else { deviceAccessMessage = "Connect to the server to manage its access tokens."; return }
        let result = await PairClient.pairingState(server: server, token: token, route: routeGuard)
        guard gen == generation, credentials()?.0 == server, credentials()?.1 == token else { return }
        deviceAccessMessage = nil
        switch result {
        case .success(let state): phonePairing = state
        case .failure(let failure): phonePairing = nil; deviceAccessMessage = failure.message
        }
        let devices = await PairClient.devices(server: server, token: token, route: routeGuard)
        guard gen == generation, credentials()?.0 == server, credentials()?.1 == token else { return }
        switch devices {
        case .success(let list): deviceList = list
        case .failure(let failure): deviceList = []; deviceAccessMessage = failure.message
        }
        await cleanUpPairings()
    }

    public func openPairingWindow(minutes: Int = 10) async {
        guard let (server, token) = credentials() else { devicesMessage = "Connect to the server first."; return }
        let gen = generation
        let result = await PairClient.ownerAction(server: server, token: token, method: "POST", path: "/v1/pair/open",
                                                  json: ["minutes": minutes, "role": "upload"], route: routeGuard)
        guard gen == generation else { return }
        if case .failure(let failure) = result { devicesMessage = failure.message; return }
        devicesMessage = nil
        await refreshDevices()
    }

    public func decidePair(_ id: String, approve: Bool, confirmedRole: String? = nil) async {
        guard isValidID(id) else { return }
        if approve {
            guard let request = phonePairing?.requests.first(where: { $0.id == id }),
                  request.isPhone || confirmedRole == request.role else { return }
        }
        guard let (server, token) = credentials() else { return }
        let gen = generation
        let result = await PairClient.ownerAction(server: server, token: token, method: "POST",
                                                   path: "/v1/pair/\(id)/\(approve ? "approve" : "deny")", route: routeGuard)
        guard gen == generation else { return }
        if case .failure(let failure) = result { devicesMessage = failure.message; return }
        devicesMessage = nil
        await refreshDevices()
    }

    public func revokeDevice(_ device: VaultDevice) async {
        guard lockState == .unlocked, !revokingDevice, isValidID(device.id) else { return }
        let gen = generation
        revokingDevice = true
        defer { if gen == generation { revokingDevice = false } }
        do {
            try await revokeVaultSender(device.id)
            guard gen == generation else { return }
        } catch {
            if gen == generation { devicesMessage = "Could not revoke the vault sender." }
            return
        }
        if device.label == macSenderLabel {
            macSealer = nil
            macSenderReapproved = false
            sendQueue.clearOnLock()
        }
        await revokeServerToken(device.label, vaultRevoked: true)
    }

    public func revokeServerToken(_ label: String) async {
        guard !revokingDevice else { return }
        if let device = vaultDevices.first(where: { $0.label == label && !$0.revoked }) {
            await revokeDevice(device)
        } else {
            await revokeServerToken(label, vaultRevoked: false)
        }
    }

    private func revokeServerToken(_ label: String, vaultRevoked: Bool) async {
        let gen = generation
        let prefix = vaultRevoked ? "Vault sender revoked. " : ""
        guard let (server, token) = credentials(),
              let encoded = label.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."))
        else {
            await refreshDevices()
            if gen == generation { devicesMessage = prefix + "Connect to the server to remove its token." }
            return
        }
        let result = await PairClient.ownerAction(server: server, token: token, method: "DELETE", path: "/v1/devices/" + encoded, route: routeGuard)
        guard gen == generation else { return }
        await refreshDevices()
        guard gen == generation else { return }
        if case .failure(let failure) = result, failure != .expired {
            devicesMessage = prefix + "Server token could not be revoked. " + failure.message
        } else {
            devicesMessage = prefix + "Server token removed."
        }
    }

    private func revokeVaultSender(_ id: String) async throws {
        let lines = LineCollector()
        let outcome = try await runner.run(
            args: ["device", "revoke", "--json", "--vault-key-stdin", "--vault=\(vaultPath)", id],
            passphrase: { [keyBox] in keyBox.get() }, onLine: { lines.add($0) })
        guard outcome.exitStatus == 0, !outcome.outputViolation,
              lines.values.last.flatMap({ decodeRaw(Data($0.utf8))?.type }) == "end" else {
            throw DeviceCommandError.failed
        }
    }

    private var pairingCleanupRunning = false
    private var pairingCleanupRequested = false

    struct PairingDraft: Codable {
        let id: String
        let label: String
        let ownerServer: String
        /// When the QR code was made. A draft from an older version has none and counts as old.
        var created: Date? = nil
    }

    /// How long an unfinished phone pairing is kept after its QR code closes: the phone may already have scanned it
    /// and be waiting for approval (a request lives 5 minutes on the server, and the owner may approve it in the
    /// browser, which takes the focus away from this app and closes the QR code).
    static let pairingDraftGrace: TimeInterval = 15 * 60

    /// Whether an unfinished pairing may be revoked now: its QR code is gone, the grace period is over, and the
    /// server has no pairing request for its label still waiting.
    static func draftIsAbandoned(_ d: PairingDraft, live: String?, pendingLabels: Set<String>, now: Date = Date(),
                                 grace: TimeInterval = pairingDraftGrace) -> Bool {
        guard d.id != live, !pendingLabels.contains(d.label) else { return false }
        guard let created = d.created else { return true }
        return now.timeIntervalSince(created) > grace
    }

    /// `pairingDraftGrace`, shortened by tests.
    var pairingGrace: TimeInterval = AppModel.pairingDraftGrace

    private func pairingDrafts(for storageKey: String) -> [PairingDraft] {
        defaults.data(forKey: storageKey).flatMap { try? JSONDecoder().decode([PairingDraft].self, from: $0) } ?? []
    }

    private func updatePairingDrafts(for storageKey: String, _ change: (inout [PairingDraft]) -> Void) {
        var drafts = pairingDrafts(for: storageKey)
        change(&drafts)
        if drafts.isEmpty { defaults.removeObject(forKey: storageKey) }
        else { defaults.set(try? JSONEncoder().encode(drafts), forKey: storageKey) }
    }

    /// The server only lists a pairing token after collection. A draft can be cleared
    /// after a lock or app exit, so the non-secret IDs survive until the next unlock.
    func cleanUpPairings() async {
        guard lockState == .unlocked, !pairingBusy, !pairingCleanupRunning,
              let key = keyBox.get(), let (owner, token) = credentials() else { return }
        let storageKey = "pairingDrafts." + Self.vaultIdentity(key)
        let drafts = pairingDrafts(for: storageKey).filter { $0.ownerServer == owner.canonical }
        guard !drafts.isEmpty else { return }

        pairingCleanupRunning = true
        defer {
            pairingCleanupRunning = false
            if pairingCleanupRequested { requestPairingCleanup() }
        }
        let gen = generation
        let liveID = pairing?.deviceID
        do {
            let vaultDevices = try await readVaultDevices()
            guard gen == generation,
                  case .success(let serverDevices) = await PairClient.devices(server: owner, token: token, route: routeGuard),
                  gen == generation, credentials()?.0 == owner, credentials()?.1 == token,
                  // Requests still waiting on the server: their phones have scanned and must not be revoked yet.
                  case .success(let pending) = await PairClient.pairingState(server: owner, token: token, route: routeGuard),
                  gen == generation else { return }
            let pendingLabels = Set(pending.requests.map(\.label))
            for draft in drafts {
                if serverDevices.contains(where: { $0.label == draft.label && ($0.role == "upload" || $0.role == "upload+read") }) {
                    updatePairingDrafts(for: storageKey) { $0.removeAll { $0.id == draft.id } }
                    if pairing?.deviceID == draft.id { clearPairing() }
                } else if Self.draftIsAbandoned(draft, live: liveID, pendingLabels: pendingLabels, grace: pairingGrace) {
                    if vaultDevices.contains(where: { $0.id == draft.id && !$0.revoked }) {
                        try await revokeVaultSender(draft.id)
                        guard gen == generation else { return }
                    }
                    updatePairingDrafts(for: storageKey) { $0.removeAll { $0.id == draft.id } }
                }
            }
        } catch {
            if gen == generation { devicesMessage = "Could not revoke an unfinished vault pairing. The app will retry." }
        }
    }

    static func deviceAddArguments(vault: String, server: String, label: String) -> [String] {
        ["device", "add", "--json", "--vault-key-stdin", "--vault=\(vault)", "--server=\(server)", "--label=\(label)"]
    }

    private func addVaultDevice(label: String, server: String, deviceID: String? = nil) async throws -> DevicePairing {
        let acc = PairingAccumulator()
        let outcome = try await runner.run(
            args: Self.deviceAddArguments(vault: vaultPath, server: server, label: label)
                + (deviceID.map { ["--device-id=\($0)"] } ?? []),
            passphrase: { [keyBox] in keyBox.get() }, onLine: { acc.feed($0) })
        guard !outcome.outputViolation, outcome.exitStatus == 0,
              let result = acc.result(label: label, server: server, expires: Date().addingTimeInterval(pairingLifetime)),
              deviceID == nil || result.deviceID == deviceID
        else { throw DeviceCommandError.failed }
        return result
    }

    @discardableResult
    public func createPairing(label: String, serverURL: String) async -> Bool {
        pairingMessage = nil
        guard lockState == .unlocked, !pairingBusy, !vaultPath.isEmpty, let key = keyBox.get() else { pairingMessage = "Unlock the vault first."; return false }
        let label = label.trimmingCharacters(in: .whitespaces)
        guard label != macSenderLabel, !label.contains(".."), label.range(of: #"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$"#, options: .regularExpression) != nil else {
            pairingMessage = "Name the device with 1 to 32 characters, without spaces (letters, digits, - _ . are fine)."; return false
        }
        // The same rules as the iPhone app, so the phone never scans a code it then refuses.
        let server: String
        switch URLPolicy.phoneAddress(serverURL) {
        case .success(let s): server = s
        case .failure(let p): pairingMessage = p.message; return false
        }
        guard let (owner, token) = credentials() else {
            pairingMessage = "Connect this Mac to the server first so it can check device labels."
            return false
        }
        let storageKey = "pairingDrafts." + Self.vaultIdentity(key)
        let gen = generation
        pairingBusy = true
        defer {
            pairingBusy = false
            if pairing == nil || pairingCleanupRequested { requestPairingCleanup() }
        }
        do {
            let vaultDevices = try await readVaultDevices()
            let serverDevices = try await PairClient.devices(server: owner, token: token, route: routeGuard).get()
            guard gen == generation, !Task.isCancelled, credentials()?.0 == owner, credentials()?.1 == token else { return false }
            guard !vaultDevices.contains(where: { $0.label == label && !$0.revoked }),
                  !serverDevices.contains(where: { $0.label == label }) else {
                pairingMessage = PairFailure.labelInUse.message
                return false
            }
            clearPairing()
            let id = DeviceID.random().hex
            updatePairingDrafts(for: storageKey) { $0.append(PairingDraft(id: id, label: label, ownerServer: owner.canonical, created: Date())) }
            let payload = try await addVaultDevice(label: label, server: server, deviceID: id)
            guard gen == generation, !Task.isCancelled else { return false }
            pairing = payload
        } catch {
            if gen == generation {
                pairingMessage = (error as? PairFailure)?.message ?? "Could not create the pairing. Check whether the name is already in use in the device list."
            }
            return false
        }
        // Open the server’s window for the phone after the vault sender is registered.
        Task { await self.openPairingWindow(minutes: 10) }
        pairingTask = Task { [weak self, lifetime = pairingLifetime] in
            try? await Task.sleep(nanoseconds: UInt64(lifetime * 1_000_000_000))
            if !Task.isCancelled { self?.clearPairing() }
        }
        return true
    }

    /// Drops the payload from memory: the 60 s timer, Close, lock, and the app losing focus all end up here.
    public func clearPairing() {
        pairingTask?.cancel()
        pairingTask = nil
        let hadPairing = pairing != nil
        pairing = nil
        if hadPairing { requestPairingCleanup() }
    }

    private func requestPairingCleanup() {
        if pairingBusy || pairingCleanupRunning {
            pairingCleanupRequested = true
        } else {
            pairingCleanupRequested = false
            Task { await self.cleanUpPairings() }
        }
    }

    // MARK: Verify

    /// Authenticates every object and inbox file in the vault (`ndes verify`). Reads each file once, so a
    /// big vault on a "stream" cloud folder can take a while and make the sync client download everything.
    public func verifyVault() async {
        guard lockState == .unlocked, !verifying, !busy else { return }
        let gen = generation
        verifying = true
        verifyReport = nil
        verifyMessage = nil
        let acc = VerifyAccumulator()
        do {
            let o = try await runner.run(
                args: ["verify", "--vault-key-stdin", "--vault=\(vaultPath)"],
                passphrase: { [keyBox] in keyBox.get() },
                onLine: { acc.feed($0) })
            guard gen == generation else { return }
            verifying = false
            if o.outputViolation { verifyMessage = "The helper produced unexpected output."; return }
            guard let r = acc.report else { verifyMessage = "The check did not finish (the helper failed, exit \(o.exitStatus))."; return }
            verifyReport = r
        } catch {
            guard gen == generation else { return }
            verifying = false
            verifyMessage = Self.message(for: error)
        }
    }

    // MARK: Change passphrase

    /// `ndes passwd`: the vault key stays the same, only vault.json is rewritten, so every object and the
    /// recovery key keep working. The current passphrase is typed again to confirm; the saved Touch ID
    /// passphrase, if any, is replaced.
    @discardableResult
    public func changePassphrase(current: String, new: String, repeated: String) async -> Bool {
        passphraseMessage = nil
        guard lockState == .unlocked, !changingPassphrase, !bindBusy, !busy, let held = box.get() else {
            passphraseMessage = "Unlock the vault first."; return false
        }
        guard Self.sameSecret(current, held) else { passphraseMessage = "The current passphrase is wrong."; return false }
        guard new == repeated else { passphraseMessage = "The two new passphrases are different."; return false }
        guard !new.isEmpty else { passphraseMessage = "Type a new passphrase."; return false }
        guard !Self.sameSecret(new, held) else { passphraseMessage = "That is the passphrase you already use."; return false }
        // A bound vault stays bound: the helper needs this Mac's device key for that (SPEC 4.7).
        guard let config = pinnedConfig() else { passphraseMessage = Self.configChangedMessage; return false }
        let secret: DeviceSecretBox?
        switch deviceSecret(for: config) {
        case .unbound: secret = nil
        case .here(let s): secret = s
        case .missing: passphraseMessage = Self.boundElsewhereMessage; return false
        }
        defer { secret?.wipe() }
        let gen = generation
        changingPassphrase = true
        defer { if gen == generation { changingPassphrase = false } }
        let acc = BindAccumulator()
        do {
            // The helper reads the device key (bound vaults), the vault key (the current passphrase was checked
            // above), then the new passphrase, one per line.
            let o = try await runner.run(
                args: ["passwd", "--json", "--vault-key-stdin", "--allow-weak-passphrase", "--expect-config-sha256=\(config.sha256Hex)"] + (secret != nil ? ["--device-secret-stdin"] : []) + ["--vault=\(vaultPath)"],
                passphrase: { [keyBox] in keyBox.get().map { Self.stdin(secret, "\($0)\n\(new)") } },
                onLine: { acc.feed($0) })
            guard gen == generation else { return false }
            guard !o.outputViolation, o.exitStatus == 0, acc.succeeded else {
                passphraseMessage = Self.message(forBindError: acc.errorCode); return false
            }
        } catch {
            if gen == generation { passphraseMessage = Self.message(for: error) }
            return false
        }
        configSHA256 = acc.configSHA256
        box.set(new)
        if touchIDEnabled, let b = biometric {
            do { try b.save(passphrase: new, vault: vaultPath) } catch { b.remove(vault: vaultPath); refreshTouchID() }
        }
        passphraseMessage = "Passphrase changed. The recovery key is the same."
        schedulePush()  // vault.json changed
        return true
    }

    public private(set) var deleting = false

    public func delete(_ entry: FileEntry) async {
        guard lockState == .unlocked, !deleting, !busy, isValidID(entry.id),
              entries.contains(where: { $0.id == entry.id }) else { return }
        let gen = generation
        deleting = true
        vaultMessage = nil
        defer { if gen == generation { deleting = false } }
        let lines = LineCollector()
        do {
            let outcome = try await runner.run(
                args: ["rm", "--json", "--vault-key-stdin", "--vault=\(vaultPath)", entry.id],
                passphrase: { [keyBox] in keyBox.get() }, onLine: { lines.add($0) })
            guard gen == generation else { return }
            if outcome.exitStatus == 0, !outcome.outputViolation,
               lines.values.contains(where: {
                   let record = decodeRaw(Data($0.utf8))
                   return record?.type == "removed" && record?.id == entry.id
               }) {
                entries.removeAll { $0.id == entry.id }
                arrivedIDs.remove(entry.id)
                verifyReport = nil
            } else {
                vaultMessage = "Could not finish deleting this file. Refresh the vault and try again."
            }
        } catch {
            if gen == generation { vaultMessage = Self.message(for: error) }
        }
    }

    // MARK: Add files straight into the vault

    /// Files and folders are encrypted one by one with `ndes add`.
    public func addToVault(urls: [URL]) {
        guard lockState == .unlocked else { return }
        let exp = InputExpander.expand(urls)
        addNotes = []
        if exp.tooMany { addNotes.append("More than \(InputExpander.maxFiles) files: nothing beyond the first \(InputExpander.maxFiles) was added.") }
        if !exp.skipped.isEmpty {
            addNotes.append("Skipped (not regular files): " + exp.skipped.prefix(5).joined(separator: ", ") + (exp.skipped.count > 5 ? " …" : ""))
        }
        for s in exp.specs {
            addItems.append(SendItem(spec: s, displayName: DisplayName.sanitize(s.dir.isEmpty ? s.name : s.dir + "/" + s.name)))
        }
        guard !adding else { return }
        let gen = generation
        adding = true
        busy = true
        Task { await runAdds(gen) }
    }

    public func clearAddFinished() { addItems.removeAll { $0.state == .sent } }

    /// Waits until no add is running (for tests).
    public func waitForAdds() async {
        while adding || busy { try? await Task.sleep(nanoseconds: 20_000_000) }
    }

    private func runAdds(_ gen: Int) async {
        var any = false
        while gen == generation, let i = addItems.firstIndex(where: { $0.state == .waiting }) {
            addItems[i].state = .sending
            let spec = addItems[i].spec
            let acc = AddAccumulator()
            var failure: String?
            do {
                let o = try await runner.run(
                    args: ["add", "--json", "--vault-key-stdin", "--vault=\(vaultPath)",
                           "--name=\(spec.name)", "--dir=\(spec.dir)", "--", spec.url.path],
                    passphrase: { [keyBox] in keyBox.get() },
                    onLine: { acc.feed($0) })
                if o.outputViolation { failure = "The helper produced unexpected output." }
                else if !acc.succeeded { failure = Self.message(forAddError: acc.errorCode) }
            } catch { failure = Self.message(for: error) }
            guard gen == generation else { return } // locked meanwhile: lock() reset the state
            guard let j = addItems.firstIndex(where: { $0.id == addItems[i].id }) else { continue }
            if let f = failure { addItems[j].state = .failed(f) } else { addItems[j].state = .sent; any = true }
        }
        guard gen == generation else { return }
        adding = false
        busy = false
        if any { await rebuildListing() }
    }

    static func message(forAddError code: String?) -> String {
        switch code {
        case "bad-name": return "The name or folder isn't allowed in a vault."
        case "file-changed": return "The file changed while it was being read; nothing was added."
        case "wrong-passphrase": return "Wrong passphrase."
        default: return "Could not add this file."
        }
    }

    // MARK: Export and open

    /// A safe file name for a decrypted copy: display-cleaned, no path separators, never "." or "..",
    /// at most about 200 bytes, and never an existing name in the folder.
    static func exportFileName(for e: FileEntry, taken: Set<String>, folder: String) -> String {
        var base = e.name.replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: ":", with: "_")
        if base == "." || base == ".." || base == "(unnamed)" { base = "file" }
        if base.utf8.count > 200 {
            let ext = (base as NSString).pathExtension
            let stem = String((base as NSString).deletingPathExtension.prefix(60))
            base = ext.isEmpty || ext.utf8.count > 20 ? stem : stem + "." + ext
        }
        func free(_ n: String) -> Bool { !taken.contains(n) && lstatMissing(folder + "/" + n) }
        if free(base) { return base }
        let ext = (base as NSString).pathExtension
        let stem = (base as NSString).deletingPathExtension
        let alt = ext.isEmpty ? "\(stem) (\(e.shortID))" : "\(stem) (\(e.shortID)).\(ext)"
        if free(alt) { return alt }
        return "\(e.id)" + (ext.isEmpty ? "" : "." + ext)
    }

    private static func lstatMissing(_ p: String) -> Bool { var st = stat(); return lstat(p, &st) != 0 && errno == ENOENT }

    private func get(_ e: FileEntry, to path: String) async -> String? {
        do {
            let o = try await runner.run(
                args: ["get", "--vault-key-stdin", "--vault=\(vaultPath)", "-o=\(path)", "--", e.id],
                passphrase: { [keyBox] in keyBox.get() }, onLine: { _ in true })
            if o.exitStatus == 0 && !o.outputViolation && !o.killedByUs { return nil }
            if o.killedByUs { return "Locked." }
            let last = String(decoding: o.stderrTail, as: UTF8.self).split(separator: "\n").last.map(String.init) ?? ""
            switch last {
            case "ndes: wrong passphrase or altered vault.json": return "Wrong passphrase."
            case "ndes: wrong recovery key or altered vault.json", "ndes: vault.json has been altered":
                return "vault.json changed since the vault was unlocked. Lock and unlock again."
            case "ndes: the output file already exists (use --force to replace it)": return "A file with that name already exists."
            case "ndes: refusing to write inside the vault directory; choose another output location with -o":
                return "Choose a folder outside the vault."
            default: return "The helper failed (exit \(o.exitStatus))."
            }
        } catch { return Self.message(for: error) }
    }

    /// Writes decrypted copies into `folder` (chosen by the user). Never replaces an existing file.
    public func export(_ entries: [FileEntry], toFolder folder: String) async {
        guard lockState == .unlocked, !exporting, !entries.isEmpty else { return }
        let gen = generation
        exporting = true
        exportMessage = nil
        exportFolder = folder
        defer { if gen == generation { exporting = false } }
        var ok = 0
        var failures: [String] = []
        var taken = Set<String>()
        for e in entries {
            let name = Self.exportFileName(for: e, taken: taken, folder: folder)
            taken.insert(name)
            let err = await get(e, to: folder + "/" + name)
            guard gen == generation else { return }
            if let err { failures.append(err) } else { ok += 1 }
        }
        var m = "\(ok) exported"
        if !failures.isEmpty { m += ", \(failures.count) failed (\(failures[0]))" }
        exportMessage = m + "."
    }

    /// Decrypts one file into memory for the in-app viewer. Nothing is written to disk. The helper streams the
    /// plaintext (`--unverified-stream`) and the bytes are shown only after it exits 0, when the whole file has
    /// been authenticated; on any failure, or a lock meanwhile, the buffer is zeroed and nil is returned.
    public func openInApp(_ e: FileEntry) async -> DecryptedFile? {
        guard lockState == .unlocked, !decrypting else { return nil }
        openMessage = nil
        exportOffer = nil
        // Already open: the same window comes forward, nothing is decrypted again.
        if let f = openFiles.first(where: { $0.entry.id == e.id && !$0.closed }) { return f }
        let name = Self.exportFileName(for: e, taken: [], folder: "/nonexistent")
        guard let kind = ViewerKind.of(fileName: name) else {
            openMessage = "This file type isn't shown in the app (it could run code). Use Export instead."
            return nil
        }
        let fileLimit = min(viewLimit, Int64(kind.inputLimit ?? Int.max))
        guard e.size <= fileLimit else {
            openMessage = "This file is too large to view in the app (over \(ByteCountFormatter.string(fromByteCount: fileLimit, countStyle: .memory))). Export it instead."
            exportOffer = e
            return nil
        }
        let held = openFiles.reduce(Int64(0)) { $0 + Int64($1.byteCount) }
        guard held + e.size <= openLimit else {
            openMessage = "Too much is open in the app (\(ByteCountFormatter.string(fromByteCount: openLimit, countStyle: .memory)) at most). Close a viewer window first, or export the file."
            exportOffer = e
            return nil
        }
        let gen = generation
        decrypting = true
        defer { if gen == generation { decrypting = false } }
        // The cap is what is still free under both limits, so a file larger than its listing can't pass either.
        let buf = SecureBuffer(expected: Int(e.size), limit: Int(min(fileLimit, openLimit - held)))
        let outcome: HelperOutcome
        do {
            outcome = try await runner.capture(
                args: ["get", "--vault-key-stdin", "--vault=\(vaultPath)", "-o=-", "--unverified-stream", "--", e.id],
                passphrase: { [keyBox] in keyBox.get() }, into: buf)
        } catch {
            buf.wipe()
            if gen == generation { openMessage = Self.message(for: error) }
            return nil
        }
        guard gen == generation else { buf.wipe(); return nil } // locked meanwhile
        guard outcome.exitStatus == 0, !outcome.outputViolation, !outcome.killedByUs, !outcome.stdinFailed else {
            buf.wipe()
            if outcome.outputViolation {
                openMessage = "This file is larger than its listing said, so it isn't shown. Export it instead."
                exportOffer = e
            } else {
                let last = String(decoding: outcome.stderrTail, as: UTF8.self).split(separator: "\n").last.map(String.init) ?? ""
                openMessage = last == "ndes: wrong passphrase or altered vault.json" ? "Wrong passphrase."
                    : last == "ndes: wrong recovery key or altered vault.json" || last == "ndes: vault.json has been altered"
                    ? "vault.json changed since the vault was unlocked. Lock and unlock again."
                    : "The file could not be decrypted and checked (exit \(outcome.exitStatus)). Verify the vault."
            }
            return nil
        }
        let f = DecryptedFile(entry: e, name: name, kind: kind, buffer: buf)
        f.onRelease = { [weak self] f in self?.openFiles.removeAll { $0 === f } }
        openFiles.append(f)
        return f
    }

    /// Fallback: decrypts one file into a private temporary folder and returns its URL for the caller to hand
    /// to another app (explicit "Open in default app"). The copy is deleted on lock and quit. Only harmless file
    /// types are offered (see `OpenPolicy`).
    public func prepareOpen(_ e: FileEntry) async -> URL? {
        guard lockState == .unlocked, !busy else { return nil }
        openMessage = nil
        let name = Self.exportFileName(for: e, taken: [], folder: "/nonexistent")
        guard OpenPolicy.canOpen(fileName: name) else {
            openMessage = "This file type isn't opened automatically (it could run code). Use Export instead."
            return nil
        }
        let gen = generation
        let dir: PrivateDir
        do { dir = try PrivateDir.create(base: tempBase) } catch { openMessage = "Could not create the temporary folder."; return nil }
        let path = dir.copyPath(forFileName: name)
        let err = await get(e, to: path)
        guard gen == generation else { dir.remove(); return nil }
        if let err { openMessage = err; dir.remove(); return nil }
        return URL(fileURLWithPath: path)
    }

    // MARK: Lock / unlock

    public func unlock(passphrase: String) async {
        guard lockState == .locked, !vaultPath.isEmpty else { return }
        guard !passphrase.isEmpty, !passphrase.contains("\n"), !passphrase.contains("\r") else {
            vaultMessage = "The passphrase can't be empty or contain line breaks."
            return
        }
        // A vault bound to a Mac needs that Mac's device key next to the passphrase (SPEC 4.7). Without it
        // the passphrase cannot work, so say so instead of running Argon2id and reporting a wrong passphrase.
        refreshBinding()
        let secret: DeviceSecretBox?
        switch deviceSecretForCurrentVault() {
        case .unbound: secret = nil
        case .here(let s): secret = s
        case .missing: vaultMessage = Self.boundElsewhereMessage; return
        }
        defer { secret?.wipe() }
        lockState = .unlocking
        vaultMessage = nil
        let gen = generation
        box.set(passphrase)
        if let m = await openSession(generation: gen, deviceSecret: secret) {
            guard gen == generation else { return } // locked meanwhile
            box.set(nil)
            lockState = .locked
            vaultMessage = (secret != nil && m == "Wrong passphrase.")
                ? "Wrong passphrase. A copy of vault.json may also have been altered." : m
            return
        }
        await finishUnlock(generation: gen)
    }

    /// Unlocks with the recovery key (SPEC 4.3): it is the vault key, so it opens the vault without the
    /// passphrase and without a device key, on any Mac. The session holds no passphrase, so the app then
    /// offers to set a new one, which also removes a binding to another Mac (SPEC 4.7).
    public func unlock(recoveryKey typed: String) async {
        guard lockState == .locked, !vaultPath.isEmpty else { return }
        guard !typed.contains("\n"), !typed.contains("\r") else { vaultMessage = "The recovery key can't contain line breaks."; return }
        // The canonical form (14 groups of 4, 69 bytes) goes into the key box: a typed key with extra spaces
        // could exceed its capacity and be refused there.
        let canonical: String
        do { canonical = try Vault(recoveryKey: typed).recoveryKey } catch {
            vaultMessage = (error as? NdesError) == .recoveryTypo
                ? "The recovery key has a typo (its checksum does not match)."
                : "That is not a recovery key: it has 56 letters and digits in groups of four."
            return
        }
        lockState = .unlocking
        vaultMessage = nil
        let gen = generation
        keyBox.set(canonical)
        let acc = InitAccumulator()
        do {
            let o = try await runner.run(
                args: ["recovery-key", "--json", "--vault-key-stdin", "--vault=\(vaultPath)"],
                passphrase: { [keyBox] in keyBox.get() },
                onLine: { acc.feed($0) })
            guard gen == generation else { return }
            guard o.exitStatus == 0, !o.outputViolation, acc.endSeen, acc.errorCode == nil, let key = acc.recoveryKey, acc.configSHA256 != nil else {
                keyBox.set(nil)
                lockState = .locked
                switch acc.errorCode {
                case "vault-unreadable": vaultMessage = "That recovery key does not open this vault (or vault.json was altered)."
                case nil: vaultMessage = "The vault could not be unlocked (the helper failed, exit \(o.exitStatus))."
                default: vaultMessage = Self.message(forListingError: acc.errorCode)
                }
                return
            }
            keyBox.set(key)
            configSHA256 = acc.configSHA256
        } catch {
            guard gen == generation else { return }
            keyBox.set(nil)
            lockState = .locked
            vaultMessage = Self.message(for: error)
            return
        }
        sessionFromRecoveryKey = true
        await finishUnlock(generation: gen)
        if gen == generation, lockState == .unlocked {
            newPassphraseOffered = true
        }
    }

    /// The listing after the session key is held; unlocks, or locks again.
    private func finishUnlock(generation gen: Int) async {
        let r = await runListing()
        guard gen == generation else { return } // locked meanwhile
        switch r {
        case .success(let res) where res.endSeen && res.errorCode == nil:
            apply(res)
            lockState = .unlocked
            refreshBinding()
            await cleanUpPairings()
            if gen == generation { restartInboxWatcher() }
        case .success(let res):
            box.set(nil)
            keyBox.set(nil)
            configSHA256 = nil
            sessionFromRecoveryKey = false
            lockState = .locked
            vaultMessage = Self.message(forListingError: res.errorCode)
        case .failure(let m):
            box.set(nil)
            keyBox.set(nil)
            configSHA256 = nil
            sessionFromRecoveryKey = false
            lockState = .locked
            vaultMessage = m
        }
    }

    /// Runs Argon2id once and records the session key and digest of the configuration the helper unlocked.
    private func openSession(generation gen: Int, deviceSecret secret: DeviceSecretBox?) async -> String? {
        let acc = InitAccumulator()
        do {
            let o = try await runner.run(
                args: ["recovery-key", "--json", "--passphrase-stdin"] + (secret != nil ? ["--device-secret-stdin"] : []) + ["--vault=\(vaultPath)"],
                passphrase: { [box] in box.get().map { Self.stdin(secret, $0) } },  // nil after a lock, so the job does not start
                onLine: { acc.feed($0) })
            if o.outputViolation { return "The helper produced unexpected output." }
            guard o.exitStatus == 0, acc.endSeen, acc.errorCode == nil, let key = acc.recoveryKey, acc.configSHA256 != nil else {
                return acc.errorCode == nil ? "The vault could not be unlocked (the helper failed, exit \(o.exitStatus))."
                                            : Self.message(forListingError: acc.errorCode)
            }
            guard gen == generation else { return "Locked." } // never hold a key past a lock
            keyBox.set(key)
            configSHA256 = acc.configSHA256
            if let kid = secret?.kid(), pinnedConfig()?.bindKID == kid {
                defaults.set(Data(kid), forKey: Self.bindingRecordKey(key))
            }
            return nil
        } catch { return Self.message(for: error) }
    }

    /// User input in the app resets the inactivity timer.
    public func noteActivity() { lastActivity = Date() }

    /// True while something that uses the passphrase or the network is running. A pull the watcher started
    /// does not count: background work never keeps the vault unlocked (the lock cuts it off; the files that
    /// were not brought in stay on the server and come in after the next unlock).
    public var workRunning: Bool { deleting || revokingDevice || bindBusy || (pullRunning && !autoPullRunning) || busy || decrypting || adding || exporting || creating || verifying || changingPassphrase || pairingBusy || !sendQueue.isIdle }

    /// Called every few seconds. Locks after `autoLockMinutes` without input, but not while work is running
    /// (the lock then comes on the first tick after it finishes). Sleep, screen lock and session resign
    /// do not wait: see `lockForSystemEvent`. Returns true if it locked.
    @discardableResult
    public func inactivityTick(now: Date = Date()) -> Bool {
        guard lockState == .unlocked || lockState == .unlocking else { return false }
        guard now.timeIntervalSince(lastActivity) >= Double(autoLockMinutes) * 60 else { return false }
        guard !workRunning else { return false }
        lock()
        return true
    }

    /// Sleep, screen sleep/lock, screensaver, fast user switch: lock now and cancel whatever is running.
    public func lockForSystemEvent() { lock() }

    public func lock() {
        let hadPull = pullRunning && !autoPullRunning
        stopInboxWatcher()
        autoPullRunning = false
        let hadVaultJob = adding || exporting
        sendQueue.clearOnLock()
        acknowledgeRecoveryKey()
        lastActivity = Date()
        generation += 1
        box.set(nil)
        keyBox.set(nil)
        configSHA256 = nil
        macSealer = nil
        macSenderReapproved = false
        macSenderMessage = nil
        let stopEpoch = runner.terminateNow()
        Task { await runner.terminateAll(upTo: stopEpoch) }
        PrivateDir.removeAll()
        openFiles.forEach { $0.close() }
        openFiles = []
        decrypting = false
        exportOffer = nil
        exportMessage = nil
        exportFolder = nil
        exporting = false
        openMessage = nil
        openWarningSkipped = false
        readerHandover = nil
        readerMessage = nil
        clearPairing()
        pairingMessage = nil
        phonePairing = nil
        deviceList = []
        vaultDevices = []
        revokingDevice = false
        devicesMessage = nil
        deviceAccessMessage = nil
        verifying = false
        verifyReport = nil
        verifyMessage = nil
        changingPassphrase = false
        passphraseMessage = nil
        sessionFromRecoveryKey = false
        newPassphraseOffered = false
        newPassphraseMessage = nil
        bindMessage = nil
        entries = []
        listingProblems = 0
        listingStale = false
        pullItems = []
        arrivedIDs = []
        pullSummary = nil
        pullMessage = nil
        pullRunning = false
        busy = false
        adding = false
        deleting = false
        addItems = []
        addNotes = []
        vaultMessage = nil
        recoveryMessage = nil
        if lockState != .noFolder { lockState = vaultPath.isEmpty ? .noFolder : .locked }
        // Say what was cut off; the messages show after the next unlock.
        if hadPull { pullMessage = "Interrupted: the app was locked during the pull. Files already ingested stay in the vault; the rest are still on the server." }
        if hadVaultJob { vaultMessage = "Interrupted: the app was locked while files were being added or exported." }
        onLock?()
    }

    public func rebuildListing() async {
        guard lockState == .unlocked, !busy, !deleting else { return }
        let gen = generation
        busy = true
        vaultMessage = nil
        let r = await runListing()
        guard gen == generation else { return }
        busy = false
        switch r {
        case .success(let res) where res.endSeen && res.errorCode == nil: apply(res)
        case .success(let res): vaultMessage = Self.message(forListingError: res.errorCode)
        case .failure(let m): vaultMessage = m
        }
    }

    private func apply(_ res: ListingResult) {
        entries = res.entries.sorted { ($0.dir, $0.name, $0.id) < ($1.dir, $1.name, $1.id) }
        listingProblems = res.problems
        listingStale = false
        schedulePush()  // whatever changed the vault, the server's copy follows
        vaultMessage = res.invalidRecords > 0 ? "\(res.invalidRecords) lines of the helper's output were not understood." : nil
    }

    enum ListingOutcome { case success(ListingResult), failure(String) }

    private func runListing() async -> ListingOutcome {
        let acc = ListingAccumulator()
        do {
            let o = try await runner.run(
                args: ["ls", "--json", "--vault-key-stdin", "--vault=\(vaultPath)"],
                passphrase: { [keyBox] in keyBox.get() },
                onLine: { acc.feed($0) })
            if o.outputViolation { return .failure("The helper produced unexpected output.") }
            let res = acc.result
            if !res.endSeen && res.errorCode == nil { return .failure("The listing is incomplete (the helper failed, exit \(o.exitStatus)).") }
            return .success(res)
        } catch { return .failure(Self.message(for: error)) }
    }

    static func message(for error: Error) -> String {
        switch error as? HelperError {
        case .locked?, .cancelled?: return "Locked."
        case .refused?: return "The app's helper failed its integrity check. Reinstall send n*des from the download page."
        default: return "The helper could not be started."
        }
    }

    static func message(forListingError code: String?) -> String {
        switch code {
        case "device-bound": return boundElsewhereMessage
        case "wrong-passphrase": return "Wrong passphrase."
        case "not-a-vault": return "This folder isn't a vault. Choose the folder that contains vault.json, or create a new vault."
        case "vault-unreadable": return "The vault could not be read (damaged or unsupported)."
        default: return "The helper failed."
        }
    }

    // MARK: Pull

    public func pull() async { await runPull(automatic: false) }

    /// Pull, then refresh the list: arrivals show up by name, and the button doubles as Refresh.
    public func pullAndRefresh() async {
        await pull()
        if lockState == .unlocked { await rebuildListing() }
    }

    /// Runs `ndes pull`. Returns true when the helper finished (whatever happened to each file). An automatic
    /// pull (the watcher's) shows no error, and leaves the last result on screen unless a file was added or
    /// failed: one that only finds files already in the vault makes no noise.
    @discardableResult
    func runPull(automatic: Bool) async -> Bool {
        guard lockState == .unlocked, !pullRunning else { return false }
        func fail(_ m: @autoclosure () -> String) { if !automatic { pullMessage = m() } }
        guard let (server, token) = credentials() else {
            fail(credentialsProblem())
            return false
        }
        guard routeGuard.allows(server) else {
            fail(RouteGuard.routeMessage)
            return false
        }
        let gen = generation
        pullRunning = true
        autoPullRunning = automatic
        if !automatic { pullItems = []; arrivedIDs = []; pullSummary = nil; pullMessage = nil }
        defer { if gen == generation { pullRunning = false; autoPullRunning = false } }

        let acc = PullAccumulator()
        let outcome: HelperOutcome
        do {
            outcome = try await runner.run(
                args: ["pull", "--json", "--vault-key-stdin", "--vault=\(vaultPath)",
                       "--server=\(server.canonical)", "--token-stdin"]
                    + (routeGuard.extraInterfaces().isEmpty ? [] : ["--tailscale-interfaces=\(routeGuard.extraInterfaces().joined(separator: ","))"]),
                passphrase: { [keyBox] in keyBox.get().map { $0 + "\n" + token } },
                onLine: { acc.feed($0) })
        } catch {
            if gen == generation { fail(Self.message(for: error)) }
            return false
        }
        guard gen == generation else { return false }
        let r = acc.result
        if !automatic { pullItems = r.items }
        if outcome.outputViolation { fail("The helper produced unexpected output."); return false }
        if let code = r.errorCode {
            if code == "unauthorized", !server.isPrivate,
               case .failure(.ownerViaProxy) = await ServerClient(route: routeGuard).listInbox(server: server, token: token) {
                guard gen == generation else { return false }
                fail(PairFailure.ownerViaProxy.message)
            } else {
                guard gen == generation else { return false }
                fail(Self.message(forPullError: code))
            }
            return false
        }
        guard r.complete else {
            fail("The pull did not finish (the helper failed, exit \(outcome.exitStatus)).")
            return false
        }
        if r.ingested > 0 || r.already > 0 { listingStale = true }
        if automatic {
            guard r.ingested > 0 || r.replays > 0 || r.failed > 0 || r.deleteFailed > 0 else { return true }
            pullItems = r.items
            pullMessage = nil
        }
        if let key = keyBox.get(), let vault = try? Vault(recoveryKey: key) {
            arrivedIDs = Set(r.items.compactMap { item in
                guard item.kind == .ingested, let inboxID = try? FileID(inboxPath: item.id + ".inb") else { return nil }
                return vault.ingestID(inboxID).hex
            })
        }
        var parts = ["\(r.ingested) added", "\(r.already) already in the vault"]
        if r.replays > 0 { parts.append("\(r.replays) deleted file replays refused") }
        let na = r.items.filter { $0.kind == .notAuthentic }.count
        if na > 0 { parts.append("\(na) rejected as not authentic and left on the server") }
        let other = r.failed - na
        if other > 0 { parts.append("\(other) failed") }
        if r.deleteFailed > 0 { parts.append("\(r.deleteFailed) could not be deleted from the server (the next pull will absorb them)") }
        pullSummary = parts.joined(separator: ", ") + "."
        pullNoticeShown = false
        if !automatic { listingStale = r.ingested > 0 || r.already > 0 }
        return true
    }

    // MARK: Inbox watcher

    /// (Re)starts the watcher when the vault is unlocked, automatic pulls are on and the server is set up;
    /// otherwise just stops it. Called on unlock, settings changes and the autoPull toggle.
    func restartInboxWatcher() {
        stopInboxWatcher()
        guard autoPull, lockState == .unlocked, credentials() != nil else { return }
        let wgen = watcherGeneration, gen = generation
        inboxWatching = true
        watcherTask = Task { [weak self] in
            await self?.watchInbox(watcher: wgen, generation: gen)
        }
    }

    private func stopInboxWatcher() {
        watcherTask?.cancel()
        watcherTask = nil
        watcherGeneration += 1
        inboxWatching = false
    }

    /// Checks the inbox at once, then long-polls it (GET /v1/inbox/wait; GET /inbox every
    /// `watchPollInterval` on a server without it) and pulls when an id shows up that was not there after
    /// the last pull. Ids that a pull left behind (not authentic, say) are not pulled again until something
    /// new arrives. Never starts a pull while one runs. Errors only pause it (no message): the manual
    /// Check Inbox still reports them. Ends on lock, on a new generation of settings, and when cancelled.
    private func watchInbox(watcher wgen: Int, generation gen: Int) async {
        let client = ServerClient(route: routeGuard)
        var known = Set<String>()   // ids seen after the last pull: not pulled again by themselves
        var waitOffered = true
        var listNow = true           // list at once instead of waiting
        var failures = 0
        func alive() -> Bool { !Task.isCancelled && gen == generation && wgen == watcherGeneration && lockState == .unlocked }
        func nap(_ s: TimeInterval) async { try? await Task.sleep(nanoseconds: UInt64(max(s, 0) * 1_000_000_000)) }
        func backoff() async {
            failures += 1
            await nap(min(watchBackoff.first * pow(2, Double(min(failures - 1, 10))), watchBackoff.max))
            listNow = true
        }
        defer { if wgen == watcherGeneration { inboxWatching = false } }
        while alive() {
            // A pull is running (Check Inbox): it takes what is there; look again once it is done.
            if pullRunning { await nap(0.25); listNow = true; continue }
            guard let (server, token) = credentials() else { return }
            var ids: Set<String>
            if listNow || !waitOffered {
                if !listNow {
                    await nap(watchPollInterval)
                    guard alive() else { return }
                    if pullRunning { continue }
                }
                switch await client.listInbox(server: server, token: token) {
                case .success(let l): ids = Set(l)
                case .failure(let failure):
                    guard alive() else { return }
                    if failure == .ownerViaProxy { pullMessage = failure.message }
                    await backoff()
                    continue
                }
            } else {
                let asked = Date()
                switch await client.waitInbox(server: server, token: token) {
                case .success(let w) where !w.supported:
                    waitOffered = false
                    continue
                case .success(let w):
                    ids = Set(w.ids)
                    // A reply that comes back at once with nothing new is not a working long poll (a proxy
                    // in between, say): do not spin on it.
                    if !w.arrived, Date().timeIntervalSince(asked) < 1 { await nap(5) }
                case .failure(let failure):
                    guard alive() else { return }
                    if failure == .ownerViaProxy { pullMessage = failure.message }
                    await backoff()
                    continue
                }
            }
            guard alive() else { return }
            if pullMessage == PairFailure.ownerViaProxy.message { pullMessage = nil }
            listNow = false
            failures = 0
            if ids.isSubset(of: known) { known = ids; continue }
            if pullRunning { listNow = true; continue }
            let ok = await runPull(automatic: true)
            guard alive() else { return }
            if listingStale { await rebuildListing() }
            guard alive() else { return }
            if ok {
                // What is still there now and was in `ids` could not be brought in; anything else arrived
                // during the pull, and the immediate list below pulls it.
                known = ids
                listNow = true
            } else {
                await backoff()
            }
        }
    }

    static func message(forPullError code: String) -> String {
        switch code {
        case "wrong-passphrase": return "Wrong passphrase."
        case "not-a-vault": return "This folder isn't a vault. Choose the folder that contains vault.json, or create a new vault."
        case "vault-unreadable": return "The vault could not be read (damaged or unsupported)."
        case "token-file": return "The helper could not read the server token from stdin."
        case "server-url": return "The helper refused the server address."
        case "unauthorized": return "The server rejected the token."
        case "rate-limited": return "The server is refusing requests for a while (too many failed logins or uploads)."
        case "unreachable": return "Can't reach the server. Is Tailscale on?"
        case "route": return RouteGuard.routeMessage
        default: return "The pull failed."
        }
    }
}

final class LineCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []
    private let limit: Int

    init(limit: Int = 4) { self.limit = limit }

    func add(_ d: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard lines.count < limit, let s = String(data: d, encoding: .utf8) else { return false }
        lines.append(s); return true
    }
    var values: [String] { lock.lock(); defer { lock.unlock() }; return lines }
}

/// The result of `ndes verify`: the summary line plus how many FAIL and warn lines came before it.
public struct VerifyReport: Equatable, Sendable {
    public let objects: Int
    public let stateRecords: Int
    public let problems: Int
    public let junk: Int
    public let warnings: Int
    public var clean: Bool { problems == 0 }
}

/// Reads `verify` output without keeping names: counts `warn  ` lines and parses the exact summary line.
final class VerifyAccumulator: @unchecked Sendable {
    private let lock = NSLock()
    private var warn = 0
    private var last: String?
    private static let summary = try! NSRegularExpression(
        pattern: #"^checked (\d+) object\(s\) and (\d+) state record\(s\): (\d+) problem\(s\), (\d+) junk file\(s\) ignored$"#)
    func feed(_ d: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let s = String(data: d, encoding: .utf8) else { return false }
        if s.hasPrefix("warn  ") { warn += 1 }
        last = s
        return true
    }
    var report: VerifyReport? {
        lock.lock(); defer { lock.unlock() }
        guard let l = last else { return nil }
        let r = NSRange(l.startIndex..., in: l)
        guard let m = Self.summary.firstMatch(in: l, range: r), m.numberOfRanges == 5 else { return nil }
        func n(_ i: Int) -> Int? { Range(m.range(at: i), in: l).flatMap { Int(l[$0]) } }
        guard let o = n(1), let i = n(2), let p = n(3), let j = n(4) else { return nil }
        return VerifyReport(objects: o, stateRecords: i, problems: p, junk: j, warnings: warn)
    }
}
