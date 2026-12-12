import XCTest
import NdesCore
@testable import AppCore

/// SPEC 4.7: binding the vault to this Mac, against the real helper, with the device keys in memory.
@MainActor
final class BindTests: XCTestCase {
    var env: Env!

    override func setUpWithError() throws { env = try Env(startServer: false) }
    override func tearDown() async throws { env?.teardown() }

    var model: AppModel { env.model }

    func recoveryKey() -> String {
        let r = runTool(env.helper, ["recovery-key", "--vault=\(env.vault)", "--passphrase-stdin"], stdin: passphrase + "\n")
        XCTAssertEqual(r.status, 0)
        return String(decoding: r.out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func vaultJSON() throws -> Data { try Data(contentsOf: URL(fileURLWithPath: env.vault + "/vault.json")) }
    func config() throws -> VaultConfig { try VaultConfig.parse(vaultJSON()) }

    func watchSpawns() -> KDFSessionTests.Spawns {
        let s = KDFSessionTests.Spawns()
        env.runner.afterSpawn = { pid in
            s.add(String(decoding: runTool("/bin/ps", ["-ww", "-p", String(pid), "-o", "command="]).out, as: UTF8.self))
        }
        return s
    }

    func bind() async throws -> String {
        let rk = recoveryKey()
        await env.unlock()
        XCTAssertEqual(model.lockState, .unlocked)
        XCTAssertEqual(model.vaultBound, false)
        let ok = await model.bindToThisMac(passphrase: passphrase, recoveryKey: rk)
        XCTAssertTrue(ok, model.bindMessage ?? "nil")
        return rk
    }

    func testBindNeedsPassphraseAndThisVaultsRecoveryKey() async throws {
        let rk = recoveryKey()
        await env.unlock()
        let before = try vaultJSON()
        // Another vault's key.
        let other = env.tmp + "/other"
        XCTAssertEqual(runTool(env.helper, ["init", other, "--passphrase-stdin", "--allow-weak-passphrase"], stdin: passphrase + "\n").status, 0)
        let otherKey = String(decoding: runTool(env.helper, ["recovery-key", "--vault=\(other)", "--passphrase-stdin"], stdin: passphrase + "\n").out,
                              as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        var ok = await model.bindToThisMac(passphrase: passphrase, recoveryKey: otherKey)
        XCTAssertFalse(ok)
        XCTAssertEqual(model.bindMessage, "That is not this vault's recovery key.")
        var typo = Array(rk.utf8)
        typo[0] = typo[0] == UInt8(ascii: "A") ? UInt8(ascii: "B") : UInt8(ascii: "A")
        ok = await model.bindToThisMac(passphrase: passphrase, recoveryKey: String(decoding: typo, as: UTF8.self))
        XCTAssertFalse(ok)
        XCTAssertTrue(model.bindMessage?.contains("typo") == true, model.bindMessage ?? "nil")
        ok = await model.bindToThisMac(passphrase: "not it", recoveryKey: rk)
        XCTAssertFalse(ok)
        XCTAssertEqual(model.bindMessage, "The passphrase is wrong.")
        // The Keychain refusing: nothing written.
        env.deviceKeys.failSave = true
        ok = await model.bindToThisMac(passphrase: passphrase, recoveryKey: rk)
        XCTAssertFalse(ok)
        env.deviceKeys.failSave = false
        XCTAssertEqual(try vaultJSON(), before)
        XCTAssertTrue(env.deviceKeys.items.isEmpty)
        XCTAssertEqual(model.vaultBound, false)
    }

    func testBindingRequiresConsentBeforeUsingLoginKeychain() async throws {
        let key = recoveryKey()
        await env.unlock()
        env.deviceKeys.needsLoginKeychain = true
        let configBefore = try vaultJSON()
        let refused = await model.bindToThisMac(passphrase: passphrase, recoveryKey: key)
        XCTAssertFalse(refused)
        XCTAssertEqual(try vaultJSON(), configBefore)
        XCTAssertTrue(env.deviceKeys.items.isEmpty)
        let accepted = await model.bindToThisMac(passphrase: passphrase, recoveryKey: key, allowLoginKeychain: true)
        XCTAssertTrue(accepted)
    }

    func testBoundVaultUnlocksWithTheDeviceKeyAndKeepsItThroughPasswd() async throws {
        _ = try await bind()
        let cfg = try config()
        XCTAssertEqual(model.vaultBound, true)
        XCTAssertTrue(model.deviceKeyHere)
        XCTAssertEqual(env.deviceKeys.items.count, 1)
        XCTAssertEqual(env.deviceKeys.items.keys.first, cfg.bindKID)
        XCTAssertEqual(model.deviceKeyLocation, .loginKeychain, "the label comes from the store, not an assumption")
        env.deviceKeys.where_ = .thisMacOnly
        model.refreshBinding()
        XCTAssertEqual(model.deviceKeyLocation?.label, "This Mac only (not in backups)")

        model.lock()
        let spawns = watchSpawns()
        await env.unlock()
        XCTAssertEqual(model.lockState, .unlocked, model.vaultMessage ?? "nil")
        let lines = spawns.all
        XCTAssertTrue(lines[0].contains("recovery-key --json --passphrase-stdin --device-secret-stdin"), lines[0])
        for l in lines.dropFirst() { XCTAssertFalse(l.contains("--device-secret-stdin"), l) }

        // passwd keeps the binding (the app hands the helper the device key).
        let next = "vagabond-unshackle-emporium-acrobat"
        let changed = await model.changePassphrase(current: passphrase, new: next, repeated: next)
        XCTAssertTrue(changed, model.passphraseMessage ?? "nil")
        XCTAssertEqual(try config().bindKID, cfg.bindKID)
        model.lock()
        await model.unlock(passphrase: next)
        XCTAssertEqual(model.lockState, .unlocked, model.vaultMessage ?? "nil")
    }

    /// Another Mac (no device key): the passphrase is refused without running the helper, the recovery key
    /// opens it, and a new passphrase removes the binding.
    func testBoundToAnotherMac() async throws {
        let rk = try await bind()
        model.lock()
        env.deviceKeys.items.removeAll()
        model.refreshBinding()
        XCTAssertEqual(model.vaultBound, true)
        XCTAssertFalse(model.deviceKeyHere)
        let spawns = watchSpawns()
        await env.unlock()
        XCTAssertEqual(model.lockState, .locked)
        XCTAssertEqual(model.vaultMessage, AppModel.boundElsewhereMessage)
        XCTAssertTrue(spawns.all.isEmpty, "no helper (and no KDF) for a passphrase that cannot work")
        // The helper says the same if asked anyway.
        let r = runTool(env.helper, ["recovery-key", "--json", "--vault=\(env.vault)", "--passphrase-stdin"], stdin: passphrase + "\n")
        XCTAssertTrue(String(decoding: r.out, as: UTF8.self).contains(#""code":"device-bound""#))

        await model.unlock(recoveryKey: "NOT-A-KEY")
        XCTAssertEqual(model.lockState, .locked)
        await model.unlock(recoveryKey: rk.lowercased())
        XCTAssertEqual(model.lockState, .unlocked, model.vaultMessage ?? "nil")
        XCTAssertTrue(model.sessionFromRecoveryKey)
        XCTAssertTrue(model.newPassphraseOffered)
        XCTAssertFalse(model.entries.isEmpty && model.listingProblems > 0)
        // Binding needs a passphrase first.
        let bound = await model.bindToThisMac(passphrase: passphrase, recoveryKey: rk)
        XCTAssertFalse(bound)

        let next = "vagabond-unshackle-emporium-acrobat"
        let set = await model.setPassphraseAfterRecovery(new: next, repeated: next, bindAgain: false)
        XCTAssertTrue(set, model.newPassphraseMessage ?? "nil")
        XCTAssertFalse(model.sessionFromRecoveryKey)
        XCTAssertEqual(model.vaultBound, false)
        model.lock()
        await model.unlock(passphrase: next)
        XCTAssertEqual(model.lockState, .unlocked, model.vaultMessage ?? "nil")
    }

    func testRecoveryPreservesBindingOnThisMac() async throws {
        let rk = try await bind()
        let oldKID = try config().bindKID
        model.lock()
        await model.unlock(recoveryKey: rk)
        XCTAssertEqual(model.lockState, .unlocked)
        let next = "vagabond-unshackle-emporium-acrobat"
        let set = await model.setPassphraseAfterRecovery(new: next, repeated: next, bindAgain: true)
        XCTAssertTrue(set)
        let cfg = try config()
        XCTAssertEqual(cfg.bindKID, oldKID)
        XCTAssertEqual(Array(env.deviceKeys.items.keys), [cfg.bindKID!], "the original binding's key is kept")
        model.lock()
        await model.unlock(passphrase: next)
        XCTAssertEqual(model.lockState, .unlocked, model.vaultMessage ?? "nil")
    }

    func testRecoveryRebindOnAnotherMacWritesOnlyABoundWrapper() async throws {
        let rk = try await bind()
        let oldKID = try config().bindKID
        model.lock()
        env.deviceKeys.items.removeAll()
        await model.unlock(recoveryKey: rk)
        let spawns = watchSpawns()
        let next = "vagabond-unshackle-emporium-acrobat"
        let set = await model.setPassphraseAfterRecovery(new: next, repeated: next, bindAgain: true)
        XCTAssertTrue(set, model.newPassphraseMessage ?? "")
        let rewrite = try XCTUnwrap(spawns.all.first)
        XCTAssertEqual(spawns.all.count, 1, "the app must never run a second wrapper writer")
        XCTAssertTrue(rewrite.contains("passwd") && rewrite.contains("--bind-new"))
        XCTAssertFalse(rewrite.contains("--unbind"))
        let kid = try XCTUnwrap(config().bindKID)
        XCTAssertNotEqual(kid, oldKID)
        XCTAssertNotNil(env.deviceKeys.items[kid])
        let passphraseOnly = runTool(env.helper, ["recovery-key", "--vault=\(env.vault)", "--passphrase-stdin"], stdin: next + "\n")
        XCTAssertNotEqual(passphraseOnly.status, 0)
        model.lock()
        await model.unlock(passphrase: next)
        XCTAssertEqual(model.lockState, .unlocked)
    }

    func testRecoveryWithBindingRemovedRequiresConsentToWriteUnbound() async throws {
        let rk = try await bind()
        model.lock()
        let altered = String(decoding: try vaultJSON(), as: UTF8.self)
            .split(separator: "\n", omittingEmptySubsequences: false)
            .filter { !$0.hasPrefix("  \"bind\":") }
            .joined(separator: "\n")
        let bytes = Data(altered.utf8)
        try bytes.write(to: URL(fileURLWithPath: env.vault + "/vault.json"))
        await model.unlock(recoveryKey: rk)
        XCTAssertTrue(model.recoveryBindingMissing)
        let next = "vagabond-unshackle-emporium-acrobat"
        let refused = await model.setPassphraseAfterRecovery(new: next, repeated: next, bindAgain: false)
        XCTAssertFalse(refused)
        XCTAssertEqual(try vaultJSON(), bytes)
        XCTAssertTrue(model.newPassphraseMessage?.contains("binding is missing") == true)
        let accepted = await model.setPassphraseAfterRecovery(new: next, repeated: next, bindAgain: false, confirmUnbound: true)
        XCTAssertTrue(accepted, model.newPassphraseMessage ?? "")
        XCTAssertNil(try config().bindKID)
    }

    func testRecoveryRebindDiscardsNewKeyWhenPinIsRejected() async throws {
        let beforeBind = try vaultJSON()
        let rk = try await bind()
        model.lock()
        env.deviceKeys.items.removeAll()
        await model.unlock(recoveryKey: rk)
        let configURL = URL(fileURLWithPath: env.vault + "/vault.json")
        env.runner.beforeSpawn = { try? beforeBind.write(to: configURL, options: .atomic) }
        defer { env.runner.beforeSpawn = nil }
        let next = "vagabond-unshackle-emporium-acrobat"
        let set = await model.setPassphraseAfterRecovery(new: next, repeated: next, bindAgain: true)
        XCTAssertFalse(set)
        XCTAssertTrue(env.deviceKeys.items.isEmpty)
        XCTAssertEqual(model.newPassphraseMessage, "The vault settings changed on disk. Lock and unlock the vault again.")
        XCTAssertEqual(try vaultJSON(), beforeBind)
    }

    func testUnbind() async throws {
        _ = try await bind()
        var ok = await model.unbindFromThisMac(passphrase: "wrong")
        XCTAssertFalse(ok)
        XCTAssertEqual(env.deviceKeys.items.count, 1)
        ok = await model.unbindFromThisMac(passphrase: passphrase)
        XCTAssertTrue(ok, model.bindMessage ?? "nil")
        XCTAssertTrue(env.deviceKeys.items.isEmpty, "the key goes only after vault.json is unbound")
        XCTAssertEqual(model.vaultBound, false)
        model.lock()
        await env.unlock()
        XCTAssertEqual(model.lockState, .unlocked)
    }

    /// An interrupted bind leaves the candidate key available even when the file still looks unbound.
    func testLockDuringBindRetainsTheCandidateKey() async throws {
        let rk = recoveryKey()
        await env.unlock()
        let before = try vaultJSON()
        let gate = DispatchSemaphore(value: 0)
        let reached = expectation(description: "about to spawn")
        env.runner.beforeSpawn = { reached.fulfill(); gate.wait() }
        let m = model
        let t = Task { await m.bindToThisMac(passphrase: passphrase, recoveryKey: rk) }
        await fulfillment(of: [reached], timeout: 30)
        XCTAssertEqual(env.deviceKeys.items.count, 1, "the key is saved before vault.json depends on it")
        model.lock()
        gate.signal()
        let ok = await t.value
        env.runner.beforeSpawn = nil
        XCTAssertFalse(ok)
        XCTAssertEqual(try vaultJSON(), before)
        XCTAssertEqual(env.deviceKeys.items.count, 1)
        XCTAssertFalse(model.bindBusy)
    }

    func testSwitchingVaultsWhileUnbindingKeepsTheOriginalKey() async throws {
        _ = try await bind()
        let before = try vaultJSON()
        let kid = try XCTUnwrap(config().bindKID)
        let other = env.tmp + "/other"
        let initialized = runTool(env.helper, ["init", other, "--passphrase-stdin", "--allow-weak-passphrase"],
                                  stdin: passphrase + "\n")
        XCTAssertEqual(initialized.status, 0)
        let gate = DispatchSemaphore(value: 0)
        let reached = expectation(description: "about to unbind")
        env.runner.beforeSpawn = { reached.fulfill(); gate.wait() }
        let m = model
        let attempt = Task { await m.unbindFromThisMac(passphrase: passphrase) }
        await fulfillment(of: [reached], timeout: 30)
        model.setVaultPath(other)
        gate.signal()
        let unbound = await attempt.value
        env.runner.beforeSpawn = nil
        XCTAssertFalse(unbound)
        XCTAssertEqual(try vaultJSON(), before)
        XCTAssertNotNil(env.deviceKeys.items[kid])
    }

    func testRecoveryUnlockWithSpacedKey() async throws {
        let rk = recoveryKey()
        let spaced = rk.replacingOccurrences(of: "-", with: "   -   ")
        XCTAssertGreaterThan(spaced.utf8.count, VaultKeyBox.capacity)
        await model.unlock(recoveryKey: spaced)
        XCTAssertEqual(model.lockState, .unlocked, model.vaultMessage ?? "nil")
        XCTAssertEqual(model.keyBox.get(), rk)
    }

    func testSessionWritersRefuseAConfigReplacedAfterUnlock() async throws {
        let recovery = recoveryKey()
        await env.unlock()
        let replacement = "vagabond-unshackle-emporium-acrobat"
        let change = runTool(env.helper, ["passwd", "--vault=\(env.vault)", "--passphrase-stdin"],
                             stdin: passphrase + "\n" + replacement + "\n")
        XCTAssertEqual(change.status, 0)
        let bytes = try vaultJSON()
        let bound = await model.bindToThisMac(passphrase: passphrase, recoveryKey: recovery)
        XCTAssertFalse(bound)
        XCTAssertTrue(model.bindMessage?.contains("Lock and unlock") == true)
        let changed = await model.changePassphrase(current: passphrase, new: "satchel-postage-exposure-macaw",
                                                   repeated: "satchel-postage-exposure-macaw")
        XCTAssertFalse(changed)
        XCTAssertTrue(model.passphraseMessage?.contains("Lock and unlock") == true)
        XCTAssertEqual(try vaultJSON(), bytes)
        XCTAssertTrue(env.deviceKeys.items.isEmpty)
    }

    func testPassphraseWriterChecksPinAfterItStarts() async throws {
        let configURL = URL(fileURLWithPath: env.vault + "/vault.json")
        let original = try vaultJSON()
        let replacement = "vagabond-unshackle-emporium-acrobat"
        let change = runTool(env.helper, ["passwd", "--vault=\(env.vault)", "--passphrase-stdin"],
                             stdin: passphrase + "\n" + replacement + "\n")
        XCTAssertEqual(change.status, 0)
        let updated = try vaultJSON()
        try original.write(to: configURL, options: .atomic)
        await env.unlock()
        env.runner.beforeSpawn = { try? updated.write(to: configURL, options: .atomic) }
        defer { env.runner.beforeSpawn = nil }
        let changed = await model.changePassphrase(current: passphrase, new: "satchel-postage-exposure-macaw",
                                                   repeated: "satchel-postage-exposure-macaw")
        XCTAssertFalse(changed)
        XCTAssertEqual(model.passphraseMessage, "The vault settings changed on disk. Lock and unlock the vault again.")
        XCTAssertEqual(try vaultJSON(), updated)
    }

    func testDeviceSecretBoxWipes() {
        let b = DeviceSecretBox.random()!
        XCTAssertFalse(b.isZeroForTests)
        let c = DeviceSecretBox.copying(b.withBytes { Data($0) })!
        XCTAssertTrue(b.same(as: c))
        XCTAssertEqual(b.kid(), c.kid())
        XCTAssertEqual(b.kid().count, 16)
        XCTAssertEqual(Data(base64Encoded: b.base64())?.count, 32)
        b.wipe()
        XCTAssertTrue(b.isZeroForTests, "wiped in place")
        XCTAssertFalse(b.same(as: c))
        XCTAssertNil(DeviceSecretBox.copying(Data(count: 31)))
    }
}

/// One real-Keychain round trip. Off by default: it writes to the login keychain, which can prompt on some
/// setups. Run with NDES_KEYCHAIN_SMOKE=1 scripts/test-app.sh --filter KeychainDeviceKeySmokeTests.
final class KeychainDeviceKeySmokeTests: XCTestCase {
    func testRoundTrip() throws {
        guard ProcessInfo.processInfo.environment["NDES_KEYCHAIN_SMOKE"] == "1" else { throw XCTSkip("NDES_KEYCHAIN_SMOKE not set") }
        let store = KeychainDeviceKeyStore(service: "se.klippel.sendndes.device-key.test")
        let s = DeviceSecretBox.random()!
        let kid = s.kid()
        defer { store.remove(kid: kid) }
        try store.save(s, kid: kid, allowLoginKeychain: true)
        let back = try XCTUnwrap(store.load(kid: kid))
        XCTAssertTrue(back.same(as: s))
        XCTAssertNotNil(store.location(kid: kid))
        store.remove(kid: kid)
        XCTAssertNil(store.location(kid: kid))
        XCTAssertNil(store.load(kid: kid))
    }
}
