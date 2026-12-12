import CryptoKit
import Foundation
import Testing
@testable import NdesCore

@Suite struct VaultTests {
    @Test func vaultJSONParsesAndReserializesIdentically() throws {
        let cfg = try VaultConfig.parse(vaultJSONBytes)
        #expect(cfg.serialized() == vaultJSONBytes)
        #expect([UInt8](vaultJSONBytes) == hex(vaultVector["vault_json_hex"]))
        #expect(cfg.salt == hex(vaultVector["salt"]))
        #expect(cfg.wrappedVK == hex(vaultVector["wrapped_vk"]))
        #expect(cfg.kdf == KDFParams(t: UInt32(vaultVector["t"] as! Int), mKiB: UInt32(vaultVector["m_kib"] as! Int)))
        #expect(cfg.kdf == .default)
        #expect(!cfg.isBound)
        #expect(cfg.configAAD == hex(vaultVector["config_aad"]))
        #expect(cfg.configAAD.count == 52)
        #expect(Array(cfg.configAAD.prefix(14)) == Array("ndes-config-v4".utf8))
        // The production floor accepts it too.
        _ = try VaultConfig.parse(vaultJSONBytes, mKiBFloor: KDFParams.productionMinMKiB)
    }

    @Test func configPinIsTheSHA256OfTheExactBytes() throws {
        let cfg = try VaultConfig.parse(vaultJSONBytes)
        let want = sha256hex(vaultJSONBytes)
        #expect(cfg.sha256Hex == want)
        #expect(VaultConfig.sha256Hex(of: vaultJSONBytes) == want)
        #expect(want.count == 64 && want == want.lowercased())
        let bound = vfile(boundVector["file"] as! String)
        #expect(try VaultConfig.parse(bound).sha256Hex == sha256hex(bound))
        #expect(sha256hex(bound) != want)
    }

    @Test func subkeysMatchVectors() throws {
        let v = try Vault(vk: hex(vaultVector["vk"]))
        #expect(keyBytes(v.kWrap) == hex(vaultVector["k_wrap"]))
        #expect(keyBytes(v.kState) == hex(vaultVector["k_state"]))
        #expect(keyBytes(hkdf32(v.vk, info: Label.inboxX25519)) == hex(vaultVector["inbox_priv_unclamped"]))
        #expect([UInt8](v.inboxPrivateKey.rawRepresentation) == hex(vaultVector["inbox_priv"]))
        #expect(v.inboxPublicKey == hex(vaultVector["inbox_pub"]))
        for d in deviceVectors {
            let id = try DeviceID(hex: d["device_id"] as! String)
            #expect(keyBytes(v.senderKey(id)) == hex(d["k_auth"]), "\(d["label"]!)")
        }
    }

    /// CryptoKit's HKDF with an empty salt must equal RFC 5869's 32 zero bytes.
    @Test func emptyHKDFSaltEqualsZeroSalt() {
        let ikm = SymmetricKey(data: hex(vaultVector["vk"]))
        let a = keyBytes(hkdf32(ikm, salt: [], info: Label.wrap))
        let b = keyBytes(hkdf32(ikm, salt: [UInt8](repeating: 0, count: 32), info: Label.wrap))
        #expect(a == b)
        #expect(a == hex(vaultVector["k_wrap"]))
    }

    /// One Argon2id run at 1 GiB, as the vector file asks.
    @Test func passphraseUnlockAndKEK() throws {
        let cfg = try VaultConfig.parse(vaultJSONBytes)
        let kek = try Argon2id.deriveKEK(passphraseUTF8: Passphrase.normalizedUTF8(passphrase), salt: cfg.salt, params: cfg.kdf)
        #expect(keyBytes(kek) == hex(vaultVector["kek"]))
        let v = try Vault.unlock(vaultJSON: vaultJSONBytes, passphraseUTF8: hex(vaultVector["passphrase_hex"]))
        #expect(v.exportVK() == hex(vaultVector["vk"]))
    }

    @Test func passphraseNormalization() throws {
        let pn = vaultVector["passphrase_normalization"] as! JSONObject
        let nfd = hex(pn["nfd_hex"]), nfc = hex(pn["nfc_hex"])
        #expect(nfd != nfc)
        #expect(try Passphrase.normalizedUTF8(bytes: nfd) == nfc)
        #expect(Passphrase.normalizedUTF8(String(decoding: nfd, as: UTF8.self)) == nfc)
        let salt = hex(pn["salt"])
        let params = KDFParams(t: UInt32(pn["t"] as! Int), mKiB: UInt32(pn["m_kib"] as! Int))
        let k1 = try Argon2id.deriveKEK(passphraseUTF8: Passphrase.normalizedUTF8(bytes: nfd), salt: salt, params: params)
        let k2 = try Argon2id.deriveKEK(passphraseUTF8: Passphrase.normalizedUTF8(bytes: nfc), salt: salt, params: params)
        #expect(keyBytes(k1) == hex(pn["kek"]))
        #expect(keyBytes(k2) == hex(pn["kek"]))
    }

    @Test func invalidUTF8PassphraseRejected() {
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: vaultJSONBytes, passphraseUTF8: [0x61, 0xFF]) } == "malformed")
        // A lone surrogate encoded in UTF-8 and an overlong "/" are invalid too.
        #expect(!isValidUTF8([0xED, 0xA0, 0x80]))
        #expect(!isValidUTF8([0xC0, 0xAF]))
        #expect(!isValidUTF8([0xF4, 0x90, 0x80, 0x80]))
        #expect(isValidUTF8(Array("Räksmörgås 한국 😀".utf8)))
    }

    @Test func vkInitializerChecksLength() throws {
        #expect(try Vault(vk: hex(vaultVector["vk"])).exportVK() == hex(vaultVector["vk"]))
        #expect(errorClass { _ = try Vault(vk: [UInt8](repeating: 1, count: 31)) } == "malformed")
    }

    @Test func kdfMemoryCheck() throws {
        try Vault.checkKDFMemory(.default, physicalMemory: 4 << 30)
        #expect(errorClass { try Vault.checkKDFMemory(.default, physicalMemory: (2 << 30) - 1) } == "kdf-memory")
        try Vault.checkKDFMemory(.default, physicalMemory: 0)  // unknown: skipped
    }

    @Test func createAndRewrap() throws {
        let created = try Vault.create(passphrase: "vagabond-unshackle-emporium-acrobat", kdf: .minimum)
        let v = try Vault.unlock(vaultJSON: created.vaultJSON, passphrase: "vagabond-unshackle-emporium-acrobat")
        #expect(v.exportVK() == created.vault.exportVK())
        #expect(try Vault(recoveryKey: created.recoveryKey).exportVK() == v.exportVK())

        let raised = KDFParams(t: 4, mKiB: KDFParams.minimum.mKiB + 32768)
        let json2 = try v.makeVaultJSON(passphrase: "snowplow-canary-ivory-pancreas", kdf: raised)
        let c1 = try VaultConfig.parse(created.vaultJSON), c2 = try VaultConfig.parse(json2)
        #expect(c1.kdf == .minimum)
        #expect(c2.kdf == raised)
        #expect(c1.salt != c2.salt)
        #expect(c1.wrappedVK.prefix(12) != c2.wrappedVK.prefix(12))
        #expect(c1.sha256Hex != c2.sha256Hex)
        #expect(try Vault.unlock(vaultJSON: json2, passphrase: "snowplow-canary-ivory-pancreas").exportVK() == v.exportVK())
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: json2, passphrase: "vagabond-unshackle-emporium-acrobat") } == "wrong_passphrase")
    }

    @Test func weakPassphraseRefusedUnlessOverridden() throws {
        #expect(errorClass { _ = try Vault.create(passphrase: "short") } == "weak_passphrase")
        // 11 code points after NFC, although the NFD input has more.
        let elevenNFD = "a\u{0308}" + String(repeating: "b", count: 10)
        #expect(errorClass { _ = try Vault.create(passphrase: elevenNFD) } == "weak_passphrase")
        _ = try Vault.create(passphrase: "short", allowWeakPassphrase: true, kdf: .minimum)
    }

    @Test func vaultJSONSizeCap() {
        var big = [UInt8](vaultJSONBytes)
        big.insert(contentsOf: [UInt8](repeating: 0x20, count: 4096), at: 2)
        #expect(errorClass { _ = try VaultConfig.parse(big) } == "malformed")
    }

    @Test func nonCanonicalBase64Rejected() {
        // "AB==" decodes to one byte but has nonzero unused bits.
        #expect(Base64.decodeCanonical(Array("AB==".utf8)) == nil)
        #expect(Base64.decodeCanonical(Array("AA==".utf8)) == [0])
        #expect(Base64.decodeCanonical(Array("AA=A".utf8)) == nil)
        #expect(Base64.decodeCanonical(Array("AA".utf8)) == nil)
        #expect(Base64.decodeCanonical(Array("A A=".utf8)) == nil)
        let s = String(decoding: vaultJSONBytes, as: UTF8.self)
        let salt = Base64.encode(hex(vaultVector["salt"]))  // 16 bytes: ends in "=="
        var chars = Array(salt)
        let last = chars[chars.count - 3]
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        chars[chars.count - 3] = alphabet[(alphabet.firstIndex(of: last)! + 1) % 64]  // sets an unused bit
        let tampered = s.replacingOccurrences(of: salt, with: String(chars))
        #expect(tampered != s)
        #expect(errorClass { _ = try VaultConfig.parse(Data(tampered.utf8)) } == "malformed")
    }

    @Test func boundVaultVector() throws {
        let data = vfile(boundVector["file"] as! String)
        #expect([UInt8](data) == hex(boundVector["vault_json_hex"]))
        let cfg = try VaultConfig.parse(data)
        #expect(cfg.isBound)
        #expect(cfg.serialized() == data)
        let secret = hex(boundVector["device_secret"])
        #expect(cfg.bindKID == hex(boundVector["kid"]))
        #expect(Vault.bindKID(deviceSecret: secret) == hex(boundVector["kid"]))
        #expect(cfg.configAAD == hex(boundVector["config_aad"]))
        #expect(cfg.configAAD.count == 68)
        let pw = Passphrase.normalizedUTF8(boundVector["passphrase"] as! String)
        let argon = try Argon2id.deriveKEK(passphraseUTF8: pw, salt: cfg.salt, params: cfg.kdf)
        #expect(keyBytes(argon) == hex(boundVector["argon2id_out"]))
        #expect(keyBytes(hkdf32(argon, salt: secret, info: Label.kekDeviceBound)) == hex(boundVector["kek"]))
        let pass = boundVector["passphrase"] as! String
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: data, passphrase: pass) } == "device_bound")
        let v = try Vault.unlock(vaultJSON: data, passphrase: pass, deviceSecret: secret)
        #expect(v.exportVK() == hex(vaultVector["vk"]))
        // The recovery key needs no device secret (SPEC 4.7).
        #expect(try Vault.unlock(vaultJSON: data, recoveryKey: vaultVector["recovery_key"] as! String,
                                 stateRecords: stateCandidates, objects: []).exportVK() == hex(vaultVector["vk"]))
        // A writer round trip: bound, and readable only with the secret.
        let again = try v.makeVaultJSON(passphrase: "x", allowWeakPassphrase: true, kdf: .minimum, deviceSecret: secret)
        #expect(try VaultConfig.parse(again).bindKID == cfg.bindKID)
        #expect(try Vault.unlock(vaultJSON: again, passphrase: "x", deviceSecret: secret).exportVK() == v.exportVK())
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: again, passphrase: "x", deviceSecret: [UInt8](repeating: 7, count: 32)) } == "device_bound")
    }

    private func withKDF(t: String, m: String) -> Data {
        let s = String(decoding: vaultJSONBytes, as: UTF8.self)
        return Data(s.replacingOccurrences(of: "\"t\": 3,", with: "\"t\": \(t),")
                     .replacingOccurrences(of: "\"m_kib\": 1048576,", with: "\"m_kib\": \(m),").utf8)
    }

    @Test func kdfBoundsAreInclusiveAndCheckedBeforeTheKDF() throws {
        let prod = KDFParams.productionMinMKiB
        // The ceiling parses (no KDF runs in parse); one past it does not.
        #expect(try VaultConfig.parse(withKDF(t: "10", m: "4194304"), mKiBFloor: prod).kdf == KDFParams(t: 10, mKiB: 4194304))
        #expect(try VaultConfig.parse(withKDF(t: "3", m: "1048576"), mKiBFloor: prod).kdf == .default)
        for (t, m) in [("11", "1048576"), ("2", "1048576"), ("3", "4194305"), ("3", "1048575"), ("3", "65536"),
                       ("4294967299", "1048576"), ("3", "4295032832"), ("-3", "1048576")] {
            #expect(errorClass { _ = try VaultConfig.parse(withKDF(t: t, m: m), mKiBFloor: prod) } == "unsupported", "\(t) \(m)")
        }
        // A 4 GiB-plus cost never reaches libsodium, from parse or from a writer.
        #expect(errorClass { _ = try Argon2id.deriveKEK(passphraseUTF8: [1], salt: [UInt8](repeating: 0, count: 16),
                                                         params: KDFParams(t: 3, mKiB: 1 << 31)) } == "unsupported")
        #expect(errorClass { _ = try testVault.makeVaultJSON(passphrase: "x", allowWeakPassphrase: true,
                                                               kdf: KDFParams(t: 3, mKiB: 1 << 31)) } == "unsupported")
    }

    /// The floor is the production one unless the test trait is on.
    @Test func floorDependsOnTheTrait() throws {
        let cheap = withKDF(t: "3", m: "65536")
        #if NDES_TESTVECTORS
        #expect(KDFParams.minimum == KDFParams(t: 3, mKiB: 65536))
        #expect(try VaultConfig.parse(cheap).kdf == KDFParams(t: 3, mKiB: 65536))
        #else
        #expect(KDFParams.minimum == .default)
        #expect(errorClass { _ = try VaultConfig.parse(cheap) } == "unsupported")
        #endif
        #expect(KDFParams.default == KDFParams(t: 3, mKiB: 1048576))
    }

    @Test func versionIsCheckedFirstAndAlone() {
        let s = String(decoding: vaultJSONBytes, as: UTF8.self)
        func sub(_ a: String, _ b: String) -> Data { Data(s.replacingOccurrences(of: a, with: b).utf8) }
        // Any other version is unsupported, whatever else the file carries.
        #expect(errorClass { _ = try VaultConfig.parse(sub("\"v\": 4", "\"v\": 3")) } == "unsupported")
        #expect(errorClass { _ = try VaultConfig.parse(sub("\"v\": 4,", "\"v\": 5, \"x\": [true, null, 1.5],")) } == "unsupported")
        #expect(errorClass { _ = try VaultConfig.parse(sub("\"v\": 4", "\"v\": \"4\"")) } == "malformed")
        #expect(errorClass { _ = try VaultConfig.parse(sub("\"v\": 4", "\"v\": 4.0")) } == "malformed")
        #expect(errorClass { _ = try VaultConfig.parse(sub("\"v\": 4,", "")) } == "malformed")
        #expect(errorClass { _ = try VaultConfig.parse(Data("[4]".utf8)) } == "malformed")
        // Reordered keys reach the bounds check, then fail as non-canonical.
        let reordered = sub("\"t\": 3, \"m_kib\": 1048576", "\"m_kib\": 1048576, \"t\": 3")
        #expect(errorClass { _ = try VaultConfig.parse(reordered) } == "malformed")
    }

    #if NDES_TESTVECTORS
    @Test func makeVaultJSONReproducesBoundVaultExactly() throws {
        let (json, source) = try TestHooks.withFixedRandom([
            .kdfSalt: [hex(boundVector["salt"])],
            .vkWrapNonce: [hex(boundVector["wrap_nonce"])],
        ]) { try testVault.makeVaultJSON(passphrase: passphrase, allowWeakPassphrase: true, kdf: .default,
                                         deviceSecret: hex(boundVector["device_secret"])) }
        #expect(source.isExhausted)
        #expect(json == vfile(boundVector["file"] as! String))
    }

    @Test func createReproducesVaultJSONExactly() throws {
        let (created, source) = try TestHooks.withFixedRandom([
            .vk: [hex(vaultVector["vk"])],
            .kdfSalt: [hex(vaultVector["salt"])],
            .vkWrapNonce: [hex(vaultVector["wrap_nonce"])],
        ]) { try Vault.create(passphrase: passphrase, allowWeakPassphrase: true, kdf: .default) }
        #expect(source.isExhausted)
        #expect(created.vaultJSON == vaultJSONBytes)
        #expect(created.recoveryKey == vaultVector["recovery_key"] as! String)
    }
    #endif
}
