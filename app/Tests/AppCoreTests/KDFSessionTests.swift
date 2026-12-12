import XCTest
@testable import AppCore

/// SPEC 4.6: Argon2id runs once per unlock; every later job gets the vault key, which lock drops. A vault.json
/// below the current KDF cost is never raised by an unlock: the app offers it, and only "Upgrade" rewrites it.
@MainActor
final class KDFSessionTests: XCTestCase {
    var env: Env!

    override func setUpWithError() throws { env = try Env(startServer: false) }
    override func tearDown() async throws { env?.teardown() }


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
        _ = await env.model.sendCredentials()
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

}
