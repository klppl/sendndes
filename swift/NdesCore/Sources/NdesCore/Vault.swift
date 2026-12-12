import CryptoKit
import Foundation

/// Passphrase encoding (SPEC 3): valid UTF-8, then NFC, then its UTF-8 bytes.
/// No trimming, no case folding.
enum Passphrase {
    static func normalizedUTF8(_ s: String) -> [UInt8] {
        // A Swift String is always valid Unicode, so only NFC is needed here.
        Array(s.precomposedStringWithCanonicalMapping.utf8)
    }

    static func normalizedUTF8<D: DataProtocol>(bytes d: D) throws -> [UInt8] {
        var raw = [UInt8](d)
        defer { wipe(&raw) }
        guard isValidUTF8(raw) else { throw NdesError.malformed("passphrase is not valid UTF-8") }
        return normalizedUTF8(String(decoding: raw, as: UTF8.self))
    }
}

/// An unlocked vault: VK and the keys derived from it (SPEC 3).
///
/// `Vault.unlock`, `Vault.create` and `makeVaultJSON` run Argon2id. Nothing
/// else does: `Vault(vk:)` takes raw VK bytes (for example from the Keychain
/// in a File Provider extension, SPEC 9), and every object, inbox and state
/// operation works from an existing `Vault`.
public final class Vault: Sendable {
    let vk: SymmetricKey
    let kWrap: SymmetricKey
    /// K_state, the key of the state records (SPEC 4.8).
    let kState: SymmetricKey
    let inboxPrivateKey: Curve25519.KeyAgreement.PrivateKey
    /// `inbox_pub` = X25519(inbox private key, 9). It is not in vault.json;
    /// it travels only in pairing payloads (SPEC 3, 6.4).
    public let inboxPublicKey: [UInt8]

    init(vkKey: SymmetricKey) throws {
        guard vkKey.bitCount == 256 else { throw NdesError.malformed("VK must be 32 bytes") }
        vk = vkKey
        kWrap = hkdf32(vkKey, info: Label.wrap)
        kState = hkdf32(vkKey, info: Label.state)
        var priv = keyBytes(hkdf32(vkKey, info: Label.inboxX25519))
        X25519.clamp(&priv)
        inboxPrivateKey = try X25519.privateKey(&priv)
        inboxPublicKey = [UInt8](inboxPrivateKey.publicKey.rawRepresentation)
    }

    /// Opens a vault from raw VK bytes without running Argon2 (SPEC 9).
    /// Nothing in vault.json can confirm VK; a caller that needs that uses
    /// `Vault.unlock(vaultJSON:recoveryKey:stateRecords:objects:)`.
    public convenience init<K: ContiguousBytes>(vk raw: K) throws {
        let key = raw.withUnsafeBytes { SymmetricKey(data: $0) }
        try self.init(vkKey: key)
    }

    /// The raw VK, for storing in the Keychain. Wipe the returned buffer after use.
    public func exportVK() -> [UInt8] {
        keyBytes(vk)
    }

    /// K_auth_d of sender device `device` (SPEC 3): HKDF(VK, salt = device_id,
    /// info = "ndes/v4/inbox-auth").
    func senderKey(_ device: DeviceID) -> SymmetricKey {
        hkdf32(vk, salt: device.bytes, info: Label.inboxAuth)
    }

    /// The sealer of sender device `device`: `inbox_pub`, the device_id and
    /// its own K_auth_d (SPEC 6.2). The Mac seals as its own device with
    /// this; a phone gets the same three values from its pairing payload.
    public func makeInboxSealer(deviceID device: DeviceID) -> InboxSealer {
        InboxSealer(inboxPub: inboxPublicKey, deviceID: device, kAuth: senderKey(device))
    }

    /// The object id an inbox file gets when it is ingested (SPEC 6.3): the
    /// first 16 bytes of HKDF(VK, salt = inbox file_id, info = "ndes/v4/ingest-id").
    public func ingestID(_ inboxID: FileID) -> FileID {
        var full = keyBytes(hkdf32(vk, salt: inboxID.bytes, info: Label.ingestID))
        defer { wipe(&full) }
        return FileID(bytes: Array(full.prefix(16)))
    }

    // MARK: Passphrase unlock (SPEC 4.3)

    /// Unlocks a vault with a passphrase string. Because Swift `String` values
    /// are immutable and cannot be wiped in place, callers that want to wipe
    /// passphrase bytes in memory after unlock should prefer
    /// `unlock(vaultJSON:passphraseUTF8:)` and wipe their own buffer.
    ///
    /// A device-bound vault (SPEC 4.7) also needs `deviceSecret`, the 32 bytes
    /// its `bind.kid` names; without it, or with another one, this throws
    /// `.deviceBound` before the KDF runs. An unbound vault ignores it.
    public static func unlock<D: DataProtocol>(vaultJSON: D, passphrase: String, deviceSecret: [UInt8]? = nil) throws -> Vault {
        let config = try VaultConfig.parse(vaultJSON)  // before the KDF runs
        var pw = Passphrase.normalizedUTF8(passphrase)
        defer { wipe(&pw) }
        return try unlock(config: config, normalizedPassphrase: pw, deviceSecret: deviceSecret)
    }

    /// For passphrases read as bytes (stdin): rejects invalid UTF-8, then NFC.
    public static func unlock<D: DataProtocol, P: DataProtocol>(vaultJSON: D, passphraseUTF8: P, deviceSecret: [UInt8]? = nil) throws -> Vault {
        let config = try VaultConfig.parse(vaultJSON)
        var pw = try Passphrase.normalizedUTF8(bytes: passphraseUTF8)
        defer { wipe(&pw) }
        return try unlock(config: config, normalizedPassphrase: pw, deviceSecret: deviceSecret)
    }

    /// `bind.kid` for a device secret (SPEC 4.7): the first 16 bytes of
    /// HKDF-SHA256(ikm = secret, salt = empty, info = "ndes/v4/bind-kid").
    public static func bindKID(deviceSecret: [UInt8]) -> [UInt8] {
        precondition(deviceSecret.count == 32, "a device secret is 32 bytes")
        var full = keyBytes(hkdf32(SymmetricKey(data: deviceSecret), info: Label.bindKID))
        defer { wipe(&full) }
        return Array(full.prefix(16))
    }

    /// SPEC 4.7: a bound config needs the secret its kid names.
    static func checkDevice(_ config: VaultConfig, _ secret: [UInt8]?) throws {
        guard let kid = config.bindKID else { return }
        guard let secret, secret.count == 32, constantTimeEqual(bindKID(deviceSecret: secret), kid) else {
            throw NdesError.deviceBound
        }
    }

    /// SPEC 4.3 step 2: refuse a cost above half of physical memory.
    static func checkKDFMemory(_ kdf: KDFParams, physicalMemory: UInt64 = ProcessInfo.processInfo.physicalMemory) throws {
        guard physicalMemory > 0 else { return }
        if UInt64(kdf.mKiB) * 1024 > physicalMemory / 2 {
            throw NdesError.kdfMemory("it asks for \(kdf.mKiB / 1024) MiB and this machine has \(physicalMemory >> 20) MiB; the recovery key opens the vault without the KDF")
        }
    }

    /// The KEK of a config: Argon2id, and for a bound one HKDF of it with
    /// the device secret as salt (SPEC 4.7).
    static func kek(_ config: VaultConfig, normalizedPassphrase pw: [UInt8], deviceSecret: [UInt8]?) throws -> SymmetricKey {
        let argon = try Argon2id.deriveKEK(passphraseUTF8: pw, salt: config.salt, params: config.kdf)
        guard config.isBound, let deviceSecret else { return argon }
        return hkdf32(argon, salt: deviceSecret, info: Label.kekDeviceBound)
    }

    static func unlock(config: VaultConfig, normalizedPassphrase pw: [UInt8], deviceSecret: [UInt8]? = nil) throws -> Vault {
        try checkDevice(config, deviceSecret)
        try checkKDFMemory(config.kdf)
        let kek = try kek(config, normalizedPassphrase: pw, deviceSecret: deviceSecret)
        let nonce = config.wrappedVK.copy(from: 0, count: 12)
        let sealed = config.wrappedVK.copy(from: 12, count: 48)
        var vkData: Data
        do {
            vkData = try AEAD.open(sealed, key: kek, nonce: nonce, aad: config.configAAD, what: "wrapped_vk")
        } catch {
            throw NdesError.wrongPassphrase
        }
        defer { wipe(&vkData) }
        return try Vault(vkKey: SymmetricKey(data: vkData))
    }

    // MARK: Creating and re-wrapping (SPEC 4.3 init, 4.4, 4.5 step 3)

    public struct Created: Sendable {
        public let vault: Vault
        /// The vault.json bytes to write (SPEC 8), read back and unlock.
        public let vaultJSON: Data
        /// Show once; the caller must confirm it was written out (SPEC 4.3).
        public let recoveryKey: String
    }

    /// Generates VK, salt and nonce and builds vault.json in memory (SPEC 4.3
    /// init step 1) with KDF cost `kdf`. Writing the first device record is
    /// the caller's step (`vault.sealRecord(.device(...))`).
    public static func create(passphrase: String, allowWeakPassphrase: Bool = false, kdf: KDFParams = .default) throws -> Created {
        if !allowWeakPassphrase, let refusal = PassphrasePolicy.assess(passphrase).refusal {
            throw NdesError.weakPassphrase(refusal)
        }
        var pw = Passphrase.normalizedUTF8(passphrase)
        defer { wipe(&pw) }
        var vkRaw = Random.bytes(32, for: .vk)
        let vault = try Vault(vkKey: takeKey(&vkRaw))
        let json = try vault.wrap(normalizedPassphrase: pw, kdf: kdf)
        return Created(vault: vault, vaultJSON: json, recoveryKey: vault.recoveryKey)
    }

    /// A new vault.json (KDF cost `kdf`) for this VK under a passphrase, with
    /// a fresh random salt and wrap nonce (SPEC 4.4, 4.5 step 3). With
    /// `deviceSecret` (32 bytes) the file is bound to it (SPEC 4.7).
    public func makeVaultJSON(passphrase: String, allowWeakPassphrase: Bool = false, kdf: KDFParams = .default,
                              deviceSecret: [UInt8]? = nil) throws -> Data {
        if !allowWeakPassphrase, let refusal = PassphrasePolicy.assess(passphrase).refusal {
            throw NdesError.weakPassphrase(refusal)
        }
        var pw = Passphrase.normalizedUTF8(passphrase)
        defer { wipe(&pw) }
        return try wrap(normalizedPassphrase: pw, kdf: kdf, deviceSecret: deviceSecret)
    }

    private func wrap(normalizedPassphrase pw: [UInt8], kdf: KDFParams, deviceSecret: [UInt8]? = nil) throws -> Data {
        guard kdf.isValid else { throw NdesError.unsupported("KDF parameters out of bounds") }
        if let deviceSecret, deviceSecret.count != 32 { throw NdesError.malformed("a device secret is 32 bytes") }
        let kid = deviceSecret.map { Vault.bindKID(deviceSecret: $0) }
        let salt = Random.bytes(KDFParams.saltBytes, for: .kdfSalt)
        let nonce = Random.bytes(12, for: .vkWrapNonce)
        // config_aad needs the salt; the ciphertext is filled in below.
        let draft = VaultConfig(kdf: kdf, salt: salt, bindKID: kid, wrappedVK: [UInt8](repeating: 0, count: 60))
        let kek = try Vault.kek(draft, normalizedPassphrase: pw, deviceSecret: deviceSecret)
        let sealed = vk.withUnsafeBytes { AEAD.seal($0, key: kek, nonce: nonce, aad: draft.configAAD) }
        let config = VaultConfig(kdf: kdf, salt: salt, bindKID: kid, wrappedVK: nonce + sealed)
        return config.serialized()
    }
}
