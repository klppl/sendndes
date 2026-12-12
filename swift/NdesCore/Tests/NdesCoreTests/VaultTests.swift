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
        #expect(cfg.inboxPublicKey == hex(vaultVector["inbox_pub"]))
        #expect(cfg.configAAD == hex(vaultVector["config_aad"]))
        #expect(cfg.configAAD.count == 83)
    }

    @Test func subkeysMatchVectors() throws {
        let v = try Vault(vk: hex(vaultVector["vk"]))
        #expect(keyBytes(v.kWrap) == hex(vaultVector["k_wrap"]))
        #expect(keyBytes(v.kAuth) == hex(vaultVector["k_auth"]))
        #expect(keyBytes(hkdf32(v.vk, info: Label.inboxX25519)) == hex(vaultVector["inbox_priv_unclamped"]))
        #expect([UInt8](v.inboxPrivateKey.rawRepresentation) == hex(vaultVector["inbox_priv"]))
        #expect(v.inboxPublicKey == hex(vaultVector["inbox_pub"]))
    }

    /// CryptoKit's HKDF with an empty salt must equal RFC 5869's 32 zero bytes.
    @Test func emptyHKDFSaltEqualsZeroSalt() {
        let ikm = SymmetricKey(data: hex(vaultVector["vk"]))
        let a = keyBytes(hkdf32(ikm, salt: [], info: Label.wrap))
        let b = keyBytes(hkdf32(ikm, salt: [UInt8](repeating: 0, count: 32), info: Label.wrap))
        #expect(a == b)
        #expect(a == hex(vaultVector["k_wrap"]))
    }

    @Test func passphraseUnlock() throws {
        let v = try Vault.unlock(vaultJSON: vaultJSONBytes, passphrase: passphrase)
        #expect(v.exportVK() == hex(vaultVector["vk"]))
        let v2 = try Vault.unlock(vaultJSON: vaultJSONBytes, passphraseUTF8: hex(vaultVector["passphrase_hex"]))
        #expect(v2.exportVK() == hex(vaultVector["vk"]))
    }

    @Test func kekMatchesVector() throws {
        let kek = try Argon2id.deriveKEK(passphraseUTF8: Passphrase.normalizedUTF8(passphrase),
                                         salt: hex(vaultVector["salt"]), params: .v1)
        #expect(keyBytes(kek) == hex(vaultVector["kek"]))
    }

    @Test func passphraseNormalization() throws {
        let pn = vaultVector["passphrase_normalization"] as! JSONObject
        let nfd = hex(pn["nfd_hex"]), nfc = hex(pn["nfc_hex"])
        #expect(nfd != nfc)
        #expect(try Passphrase.normalizedUTF8(bytes: nfd) == nfc)
        #expect(Passphrase.normalizedUTF8(String(decoding: nfd, as: UTF8.self)) == nfc)
        let salt = hex(vaultVector["salt"])
        let k1 = try Argon2id.deriveKEK(passphraseUTF8: Passphrase.normalizedUTF8(bytes: nfd), salt: salt, params: .v1)
        let k2 = try Argon2id.deriveKEK(passphraseUTF8: Passphrase.normalizedUTF8(bytes: nfc), salt: salt, params: .v1)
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

    @Test func vkInitializerRunsNoArgon2AndChecksInboxPub() throws {
        _ = try Vault(vk: hex(vaultVector["vk"]), vaultJSON: vaultJSONBytes)
        var other = hex(vaultVector["vk"])
        other[0] ^= 1
        #expect(errorClass { _ = try Vault(vk: other, vaultJSON: vaultJSONBytes) } == "inbox_key_mismatch")
        #expect(errorClass { _ = try Vault(vk: [UInt8](repeating: 1, count: 31)) } == "malformed")
    }

    @Test func createAndRewrap() throws {
        let created = try Vault.create(passphrase: "vagabond-unshackle-emporium-acrobat", kdf: .minimum)
        let v = try Vault.unlock(vaultJSON: created.vaultJSON, passphrase: "vagabond-unshackle-emporium-acrobat")
        #expect(v.exportVK() == created.vault.exportVK())
        #expect(try Vault(recoveryKey: created.recoveryKey).exportVK() == v.exportVK())

        let raised = KDFParams(t: 4, mKiB: 98304)
        let json2 = try v.makeVaultJSON(passphrase: "snowplow-canary-ivory-pancreas", kdf: raised)
        let c1 = try VaultConfig.parse(created.vaultJSON), c2 = try VaultConfig.parse(json2)
        #expect(c1.version == 2 && c1.kdf == .minimum)
        #expect(c2.version == 2 && c2.kdf == raised)
        #expect(c2.upgradeTarget(raised) == nil)
        #expect(c1.salt != c2.salt)
        #expect(c1.wrappedVK.prefix(12) != c2.wrappedVK.prefix(12))
        #expect(c1.inboxPublicKey == c2.inboxPublicKey)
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
        let pub = Base64.encode(hex(vaultVector["inbox_pub"]))  // ends in "="
        var chars = Array(pub)
        let last = chars[chars.count - 2]
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        chars[chars.count - 2] = alphabet[alphabet.firstIndex(of: last)! + 1]  // sets an unused bit
        let tampered = s.replacingOccurrences(of: pub, with: String(chars))
        #expect(errorClass { _ = try VaultConfig.parse(Data(tampered.utf8)) } == "malformed")
    }

    // MARK: vault.json version 2 (SPEC 4.2)

    @Test func v2VectorParsesUnlocksAndReserializes() throws {
        let data = vfile(vaultV2Vector["file"] as! String)
        #expect([UInt8](data) == hex(vaultV2Vector["vault_json_hex"]))
        let cfg = try VaultConfig.parse(data)
        #expect(cfg.version == 2)
        #expect(cfg.kdf == KDFParams(t: UInt32(vaultV2Vector["t"] as! Int), mKiB: UInt32(vaultV2Vector["m_kib"] as! Int)))
        #expect(cfg.kdf != .v1)
        #expect(cfg.serialized() == data)
        #expect(cfg.salt == hex(vaultV2Vector["salt"]))
        #expect(cfg.wrappedVK == hex(vaultV2Vector["wrapped_vk"]))
        #expect(cfg.configAAD == hex(vaultV2Vector["config_aad"]))
        #expect(cfg.configAAD.count == 83)
        #expect(Array(cfg.configAAD.prefix(14)) == Array("ndes-config-v2".utf8))
        let kek = try Argon2id.deriveKEK(passphraseUTF8: Passphrase.normalizedUTF8(passphrase), salt: cfg.salt, params: cfg.kdf)
        #expect(keyBytes(kek) == hex(vaultV2Vector["kek"]))
        let v = try Vault.unlock(vaultJSON: data, passphrase: vaultV2Vector["passphrase"] as! String)
        #expect(v.exportVK() == hex(vaultV2Vector["vk"]))
        #expect(v.exportVK() == hex(vaultVector["vk"]))
    }

    @Test func vaultV3BoundVector() throws {
        let data = vfile(vaultV3Vector["file"] as! String)
        #expect([UInt8](data) == hex(vaultV3Vector["vault_json_hex"]))
        let cfg = try VaultConfig.parse(data)
        #expect(cfg.version == 3 && cfg.isBound)
        #expect(cfg.serialized() == data)
        let secret = hex(vaultV3Vector["device_secret"])
        #expect(cfg.bindKID == hex(vaultV3Vector["kid"]))
        #expect(Vault.bindKID(deviceSecret: secret) == hex(vaultV3Vector["kid"]))
        #expect(cfg.configAAD == hex(vaultV3Vector["config_aad"]))
        #expect(cfg.configAAD.count == 99)
        #expect(Array(cfg.configAAD.prefix(14)) == Array("ndes-config-v3".utf8))
        let pw = Passphrase.normalizedUTF8(vaultV3Vector["passphrase"] as! String)
        let argon = try Argon2id.deriveKEK(passphraseUTF8: pw, salt: cfg.salt, params: cfg.kdf)
        #expect(keyBytes(argon) == hex(vaultV3Vector["argon2id_out"]))
        #expect(keyBytes(try Vault.kek(cfg, normalizedPassphrase: pw, deviceSecret: secret)) == hex(vaultV3Vector["kek"]))
        let pass = vaultV3Vector["passphrase"] as! String
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: data, passphrase: pass) } == "device_bound")
        let v = try Vault.unlock(vaultJSON: data, passphrase: pass, deviceSecret: secret)
        #expect(v.exportVK() == hex(vaultVector["vk"]))
        // The recovery key needs no device secret (SPEC 4.7).
        #expect(try Vault.unlock(vaultJSON: data, recoveryKey: vaultVector["recovery_key"] as! String, sampleObject: nil).exportVK() == hex(vaultVector["vk"]))
        #expect(cfg.upgradeTarget(.minimum) == nil)
        // A writer round trip: bound, and readable only with the secret.
        let again = try v.makeVaultJSON(passphrase: "x", allowWeakPassphrase: true, kdf: .minimum, deviceSecret: secret)
        #expect(try VaultConfig.parse(again).bindKID == cfg.bindKID)
        #expect(try Vault.unlock(vaultJSON: again, passphrase: "x", deviceSecret: secret).exportVK() == v.exportVK())
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: again, passphrase: "x", deviceSecret: [UInt8](repeating: 7, count: 32)) } == "device_bound")
    }

    @Test func kdfBoundsAreInclusiveAndCheckedBeforeTheKDF() throws {
        let s = String(decoding: vfile(vaultV2Vector["file"] as! String), as: UTF8.self)
        func with(t: String, m: String) -> Data {
            Data(s.replacingOccurrences(of: "\"t\": 4,", with: "\"t\": \(t),")
                  .replacingOccurrences(of: "\"m_kib\": 98304,", with: "\"m_kib\": \(m),").utf8)
        }
        // The ceiling parses (no KDF runs in parse); one past it does not.
        #expect(try VaultConfig.parse(with(t: "10", m: "4194304")).kdf == KDFParams(t: 10, mKiB: 4194304))
        #expect(try VaultConfig.parse(with(t: "3", m: "65536")).kdf == .minimum)
        for (t, m) in [("11", "65536"), ("2", "65536"), ("3", "4194305"), ("3", "65535"), ("4294967299", "65536"), ("3", "4295032832")] {
            #expect(errorClass { _ = try VaultConfig.parse(with(t: t, m: m)) } == "unsupported")
        }
        // A 4 GiB-plus cost never reaches libsodium, from parse or from a writer.
        #expect(errorClass { _ = try Argon2id.deriveKEK(passphraseUTF8: [1], salt: [UInt8](repeating: 0, count: 16),
                                                         params: KDFParams(t: 3, mKiB: 1 << 31)) } == "unsupported")
        #expect(errorClass { _ = try testVault.makeVaultJSON(passphrase: "x", allowWeakPassphrase: true,
                                                               kdf: KDFParams(t: 3, mKiB: 1 << 31)) } == "unsupported")
    }

    @Test func upgradeTarget() throws {
        let v1 = try VaultConfig.parse(vaultJSONBytes)
        #expect(v1.upgradeTarget() == .default)
        #expect(v1.upgradeTarget(.minimum) == .minimum)  // same cost, but v1 -> v2
        let v2 = try VaultConfig.parse(vfile(vaultV2Vector["file"] as! String))  // t=4, 96 MiB
        #expect(v2.upgradeTarget() == KDFParams(t: 4, mKiB: 1048576))  // t kept, m raised
        #expect(v2.upgradeTarget(.minimum) == nil)  // never lowered
    }

    #if NDES_TESTVECTORS
    @Test func makeVaultJSONReproducesVaultV3Exactly() throws {
        let kdf = KDFParams(t: UInt32(vaultV3Vector["t"] as! Int), mKiB: UInt32(vaultV3Vector["m_kib"] as! Int))
        let (json, source) = try TestHooks.withFixedRandom([
            .kdfSalt: [hex(vaultV3Vector["salt"])],
            .vkWrapNonce: [hex(vaultV3Vector["wrap_nonce"])],
        ]) { try testVault.makeVaultJSON(passphrase: passphrase, allowWeakPassphrase: true, kdf: kdf,
                                         deviceSecret: hex(vaultV3Vector["device_secret"])) }
        #expect(source.isExhausted)
        #expect(json == vfile(vaultV3Vector["file"] as! String))
    }

    @Test func createReproducesVaultV2JSONExactly() throws {
        let kdf = KDFParams(t: UInt32(vaultV2Vector["t"] as! Int), mKiB: UInt32(vaultV2Vector["m_kib"] as! Int))
        let (created, source) = try TestHooks.withFixedRandom([
            .vk: [hex(vaultVector["vk"])],
            .kdfSalt: [hex(vaultV2Vector["salt"])],
            .vkWrapNonce: [hex(vaultV2Vector["wrap_nonce"])],
        ]) { try Vault.create(passphrase: passphrase, allowWeakPassphrase: true, kdf: kdf) }
        #expect(source.isExhausted)
        #expect(created.vaultJSON == vfile(vaultV2Vector["file"] as! String))
        #expect(created.recoveryKey == vaultVector["recovery_key"] as! String)
    }
    #endif
}
