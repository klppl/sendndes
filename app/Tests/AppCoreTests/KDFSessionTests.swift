import XCTest
@testable import AppCore

/// SPEC 4.6: Argon2id runs once per unlock; every later job gets the vault key, which lock drops. A vault.json
/// below the current KDF cost is raised by that one unlock, once.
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
    }

    /// The v1 test-vector vault: the app's unlock rewrites it as v2 once (same VK, objects untouched), and
    /// later unlocks leave it alone.
    func testV1VaultIsUpgradedOnceByTheUnlock() async throws {
        let v1 = env.tmp + "/v1vault"
        for d in ["", "/objects", "/inbox"] {
            try FileManager.default.createDirectory(atPath: v1 + d, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        let original = try Data(contentsOf: Self.vectors.appendingPathComponent("vault/vault.json"))
        XCTAssertTrue(String(decoding: original, as: UTF8.self).contains("\"v\": 1,"))
        try original.write(to: URL(fileURLWithPath: v1 + "/vault.json"))
        try env.model.saveSettings(serverURL: "http://127.0.0.1:\(env.port)", token: nil, vaultPath: v1)

        await env.model.unlock(passphrase: "correct horse battery staple")
        XCTAssertEqual(env.model.lockState, .unlocked, env.model.vaultMessage ?? "nil")
        let upgraded = try Data(contentsOf: URL(fileURLWithPath: v1 + "/vault.json"))
        XCTAssertTrue(String(decoding: upgraded, as: UTF8.self).contains("\"v\": 2,"), String(decoding: upgraded, as: UTF8.self))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: v1).sorted(), ["inbox", "objects", "vault.json"])

        env.model.lock()
        await env.model.unlock(passphrase: "correct horse battery staple")
        XCTAssertEqual(env.model.lockState, .unlocked, env.model.vaultMessage ?? "nil")
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: v1 + "/vault.json")), upgraded, "upgraded twice")
    }
}
