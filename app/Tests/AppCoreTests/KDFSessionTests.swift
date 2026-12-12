import XCTest
@testable import AppCore

/// SPEC 4.6: Argon2id runs once per unlock; every later job gets the vault key, which lock drops. A vault.json
/// below the current KDF cost is never raised by an unlock: the app offers it, and only "Upgrade" rewrites it.
@MainActor
final class KDFSessionTests: XCTestCase {
    var env: Env!

    override func setUpWithError() throws { env = try Env(startServer: false) }
    override func tearDown() async throws { env?.teardown() }

    static let vectors = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../../testvectors").standardized

    /// Spawned helpers' command lines, in order.
    final class Spawns: @unchecked Sendable {
        private let lock = NSLock()
        private var list: [String] = []
        func add(_ s: String) { lock.lock(); list.append(s); lock.unlock() }
        var all: [String] { lock.lock(); defer { lock.unlock() }; return list }
    }

    func watchSpawns() -> Spawns {
        let s = Spawns()
        env.runner.afterSpawn = { pid in
            s.add(String(decoding: runTool("/bin/ps", ["-ww", "-p", String(pid), "-o", "command="]).out, as: UTF8.self))
        }
        return s
    }

    func testOneKDFPerUnlockThenTheVaultKey() async throws {
        let spawns = watchSpawns()
        await env.unlock()
        XCTAssertEqual(env.model.lockState, .unlocked, env.model.vaultMessage ?? "nil")
        XCTAssertTrue(env.model.keyBox.isSet)
        await env.model.rebuildListing()
        _ = await env.model.serverKeys()
        let lines = spawns.all
        XCTAssertGreaterThanOrEqual(lines.count, 4, lines.joined(separator: "\n"))
        // Only the first job of the session reads the passphrase.
        XCTAssertTrue(lines[0].contains(" recovery-key --json --passphrase-stdin"), lines[0])
        for l in lines.dropFirst() {
            XCTAssertTrue(l.contains("--vault-key-stdin"), l)
            XCTAssertFalse(l.contains("--passphrase-stdin"), l)
        }
    }

    func testLockDropsTheVaultKey() async throws {
        await env.unlock()
        XCTAssertNotNil(env.model.keyBox.get())
        env.model.lock()
        XCTAssertFalse(env.model.keyBox.isSet)
        XCTAssertNil(env.model.keyBox.get())
        // A job that asks for the session key after the lock does not start.
        let kb = env.model.keyBox
        do {
            _ = try await env.runner.run(args: ["ls", "--json", "--vault-key-stdin", "--vault=\(env.vault)"],
                                         passphrase: { kb.get() }, onLine: { _ in true })
            XCTFail("ran after lock")
        } catch { XCTAssertEqual(error as? HelperError, .locked) }
        // And the next unlock needs the passphrase again.
        await env.model.unlock(passphrase: "not-the-passphrase")
        XCTAssertEqual(env.model.lockState, .locked)
        XCTAssertEqual(env.model.vaultMessage, "Wrong passphrase.")
        XCTAssertFalse(env.model.keyBox.isSet)
    }

    func testVaultKeyBoxWipes() {
        let b = VaultKeyBox()
        XCTAssertNil(b.get())
        b.set("ABCD-EFGH")
        XCTAssertEqual(b.get(), "ABCD-EFGH")
        b.set("IJKL")
        XCTAssertEqual(b.get(), "IJKL")
        b.set(nil)
        XCTAssertNil(b.get())
        XCTAssertFalse(b.isSet)
        // Clearing overwrites the one allocation in place (review: a Swift array's copy-on-write zeroed a copy).
        let key = String(repeating: "ABCDEFGH-", count: 7)
        b.set(key)
        XCTAssertTrue(b.withStorageForTests { Array($0.prefix(key.utf8.count)) } == Array(key.utf8))
        b.set(nil)
        XCTAssertTrue(b.withStorageForTests { $0.allSatisfy { $0 == 0 } }, "storage not wiped")
        b.set("SHORT")
        XCTAssertTrue(b.withStorageForTests { $0.dropFirst(5).allSatisfy { $0 == 0 } }, "old key bytes left after a shorter one")
        b.set(String(repeating: "X", count: VaultKeyBox.capacity + 1))
        XCTAssertFalse(b.isSet, "an oversized key must be refused, not truncated")
    }

    /// Review: a lock while the helper job is pending must not show the recovery key (or a stale message).
    func testLockDuringRecoveryRevealShowsNothing() async throws {
        await env.unlock()
        XCTAssertEqual(env.model.lockState, .unlocked)
        let gate = DispatchSemaphore(value: 0)
        let reached = expectation(description: "about to spawn")
        env.runner.beforeSpawn = { reached.fulfill(); gate.wait() }
        let model = env.model
        let t = Task { await model.revealRecoveryKey(passphrase: passphrase) }
        await fulfillment(of: [reached], timeout: 30)
        env.model.lock()
        gate.signal()
        let key = await t.value
        env.runner.beforeSpawn = nil
        XCTAssertNil(key)
        XCTAssertNil(env.model.recoveryMessage)

        // Same for changing the passphrase: no message after the lock, nothing written.
        await env.unlock()
        let reached2 = expectation(description: "about to spawn passwd")
        env.runner.beforeSpawn = { reached2.fulfill(); gate.wait() }
        let before = try Data(contentsOf: URL(fileURLWithPath: env.vault + "/vault.json"))
        let t2 = Task { await model.changePassphrase(current: passphrase, new: "vagabond-unshackle-emporium-acrobat", repeated: "vagabond-unshackle-emporium-acrobat") }
        await fulfillment(of: [reached2], timeout: 30)
        env.model.lock()
        gate.signal()
        let changed = await t2.value
        env.runner.beforeSpawn = nil
        XCTAssertFalse(changed)
        XCTAssertNil(env.model.passphraseMessage)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: env.vault + "/vault.json")), before)
    }

    func makeV1Vault() throws -> (path: String, original: Data) {
        let v1 = env.tmp + "/v1vault"
        for d in ["", "/objects", "/inbox"] {
            try FileManager.default.createDirectory(atPath: v1 + d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        let original = try Data(contentsOf: Self.vectors.appendingPathComponent("vault/vault.json"))
        XCTAssertTrue(String(decoding: original, as: UTF8.self).contains("\"v\": 1,"))
        try original.write(to: URL(fileURLWithPath: v1 + "/vault.json"))
        try env.model.saveSettings(serverURL: "http://127.0.0.1:\(env.port)", token: nil, vaultPath: v1)
        return (v1, original)
    }

    static let v1Pass = "correct horse battery staple"

    func vaultJSON(_ dir: String) throws -> String {
        String(decoding: try Data(contentsOf: URL(fileURLWithPath: dir + "/vault.json")), as: UTF8.self)
    }

    /// A vault at the current cost: no offer, "strong" in Settings.
    func testNoOfferForANewVault() async throws {
        await env.unlock()
        XCTAssertEqual(env.model.lockState, .unlocked, env.model.vaultMessage ?? "nil")
        XCTAssertFalse(env.model.kdfUpgradeAvailable)
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        env.model.offerKDFUpgrade()
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
    }

    /// The v1 test-vector vault: unlocking never rewrites it; the sheet is offered; "Not now" asks again at
    /// the next unlock; "Upgrade" rewrites it once (same VK, objects untouched), after which nothing is offered.
    func testV1VaultIsOfferedAndUpgradedOnlyOnConfirm() async throws {
        let (v1, original) = try makeV1Vault()
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.lockState, .unlocked, env.model.vaultMessage ?? "nil")
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: v1 + "/vault.json")), original, "the unlock rewrote vault.json")
        XCTAssertTrue(env.model.kdfUpgradeAvailable)
        XCTAssertEqual(env.model.kdfUpgrade, .offered)
        XCTAssertFalse(env.model.kdfUpgradeFromSettings)

        env.model.declineKDFUpgrade(dontAskAgain: false)
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: v1 + "/vault.json")), original)
        env.model.lock()
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.kdfUpgrade, .offered, "Not now must ask again at the next unlock")

        await env.model.upgradeKDF()
        XCTAssertEqual(env.model.kdfUpgrade, .succeeded)
        XCTAssertFalse(env.model.kdfUpgradeAvailable)
        let upgraded = try vaultJSON(v1)
        XCTAssertTrue(upgraded.contains("\"v\": 2,"), upgraded)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: v1).sorted(), ["inbox", "objects", "vault.json"])
        env.model.dismissKDFUpgrade()
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        // The session key still works (VK unchanged).
        await env.model.rebuildListing()
        XCTAssertEqual(env.model.lockState, .unlocked)

        env.model.lock()
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.lockState, .unlocked, env.model.vaultMessage ?? "nil")
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        XCTAssertFalse(env.model.kdfUpgradeAvailable)
        XCTAssertEqual(try vaultJSON(v1), upgraded, "upgraded twice")
    }

    /// "Don't ask again" is stored per vault path; Settings can still open the sheet.
    func testDontAskAgainAndSettings() async throws {
        let (v1, original) = try makeV1Vault()
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.kdfUpgrade, .offered)
        env.model.declineKDFUpgrade(dontAskAgain: true)
        let stored = UserDefaults(suiteName: env.defaultsName)!.dictionary(forKey: AppModel.kdfUpgradeDeclinedKey) as? [String: Bool]
        XCTAssertEqual(stored, [v1: true])
        env.model.lock()
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.lockState, .unlocked)
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        XCTAssertTrue(env.model.kdfUpgradeAvailable)

        env.model.offerKDFUpgrade()
        XCTAssertEqual(env.model.kdfUpgrade, .offered)
        XCTAssertTrue(env.model.kdfUpgradeFromSettings)
        env.model.declineKDFUpgrade(dontAskAgain: false)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: v1 + "/vault.json")), original)
    }

    /// Locking with the sheet open closes it and changes nothing; Upgrade after a lock does nothing.
    func testLockClosesTheSheet() async throws {
        let (v1, original) = try makeV1Vault()
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.kdfUpgrade, .offered)
        env.model.lock()
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        XCTAssertFalse(env.model.kdfUpgradeAvailable)
        await env.model.upgradeKDF()
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: v1 + "/vault.json")), original)
    }

    /// Locking while the upgrade runs stops the helper: vault.json is then the old file or the new one, never
    /// anything else, and no temp file stays behind. Either way the passphrase still opens it.
    func testLockDuringUpgrade() async throws {
        let (v1, original) = try makeV1Vault()
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.kdfUpgrade, .offered)
        let spawned = expectation(description: "upgrade-kdf spawned")
        env.runner.afterSpawn = { _ in spawned.fulfill() }
        let model = env.model
        let t = Task { await model.upgradeKDF() }
        await fulfillment(of: [spawned], timeout: 30)
        XCTAssertEqual(env.model.kdfUpgrade, .running)
        XCTAssertTrue(env.model.workRunning, "auto-lock must wait for the upgrade")
        env.model.lock()
        XCTAssertEqual(env.model.kdfUpgrade, .hidden)
        await t.value
        XCTAssertEqual(env.model.kdfUpgrade, .hidden, "a late result must not reopen the sheet")
        env.runner.afterSpawn = nil
        // Let the stopped helper finish exiting (SIGTERM cleanup), then look at the folder.
        for _ in 0..<100 where (try FileManager.default.contentsOfDirectory(atPath: v1)).count > 3 {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: v1).sorted(), ["inbox", "objects", "vault.json"])
        let now = try vaultJSON(v1)
        XCTAssertTrue(now == String(decoding: original, as: UTF8.self) || now.contains("\"v\": 2,"), now)
        await env.model.unlock(passphrase: Self.v1Pass)
        XCTAssertEqual(env.model.lockState, .unlocked, env.model.vaultMessage ?? "nil")
    }
}
