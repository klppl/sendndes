import XCTest
import NdesCore
@testable import AppCore

/// The inbox watcher: files arrive in the vault by themselves while it is unlocked.
@MainActor
final class InboxWatcherTests: XCTestCase {
    var env: Env!
    override func setUpWithError() throws { env = try Env() }
    override func tearDown() async throws { env?.model.lock(); env?.teardown() }

    func waitFor(_ what: String, timeout: TimeInterval = 20, _ cond: @escaping () -> Bool) async {
        let end = Date().addingTimeInterval(timeout)
        while !cond() && Date() < end { try? await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertTrue(cond(), what)
    }

    func nap(_ s: TimeInterval) async { try? await Task.sleep(nanoseconds: UInt64(s * 1_000_000_000)) }

    var server: ServerURL { try! URLPolicy.parse("http://127.0.0.1:\(env.port)") }

    private var phoneSealer: InboxSealer?

    func send(_ name: String) async throws {
        if phoneSealer == nil {
            let result = runTool(env.helper, ["device", "add", "--json", "--passphrase-stdin",
                                             "--vault=\(env.vault)", "--label=test-phone", "--server=https://inbox.example.com"],
                                 stdin: passphrase + "\n")
            XCTAssertEqual(result.status, 0)
            let acc = PairingAccumulator()
            for line in result.out.split(separator: 10) { XCTAssertTrue(acc.feed(Data(line))) }
            let payload = try XCTUnwrap(acc.result(label: "test-phone", server: "https://inbox.example.com", expires: Date()))
            phoneSealer = try PairingPayload.parse(payload.payload).makeSealer()
        }
        let f = env.writeSource(name, Data("hello \(name)".utf8))
        let r = await ServerClient().upload(file: f, name: name, dir: "", server: server, token: goodToken, sealer: phoneSealer)
        guard case .success = r else { return XCTFail("upload: \(r)") }
    }

    func testListAndWaitCalls() async throws {
        let c = ServerClient()
        guard case .success(let empty) = await c.listInbox(server: server, token: goodToken) else { return XCTFail("list") }
        XCTAssertEqual(empty, [])
        try await send("a.txt")
        guard case .success(let one) = await c.listInbox(server: server, token: goodToken) else { return XCTFail("list") }
        XCTAssertEqual(one.count, 1)
        if case .success = await c.listInbox(server: server, token: "wrong-token-wrong-token-wrong-token-1234") { XCTFail("a wrong token listed") }
        // The long poll wakes on an upload that completes while it waits.
        let waiting = Task { await ServerClient().waitInbox(server: server, token: goodToken) }
        await nap(0.5)
        try await send("b.txt")
        guard case .success(let w) = await waiting.value else { return XCTFail("wait") }
        XCTAssertTrue(w.supported)
        XCTAssertTrue(w.arrived)
        XCTAssertEqual(w.ids.count, 2)
        XCTAssertTrue(Set(w.ids).isSuperset(of: one))
    }

    func testFileWaitingAtUnlockAndFileSentWhileOpenComeInByThemselves() async throws {
        try await send("before.txt")
        env.model.autoPull = true
        await env.unlock()
        XCTAssertTrue(env.model.inboxWatching)
        await waitFor("the waiting file came in") { self.env.model.entries.contains { $0.name == "before.txt" } }
        XCTAssertEqual(env.inboxFiles.count, 0)
        // Now the watcher long-polls; a new file comes in well before the server's 50 s timeout.
        await nap(1)
        let sent = Date()
        try await send("later.txt")
        await waitFor("the new file came in", timeout: 30) { self.env.model.entries.contains { $0.name == "later.txt" } }
        XCTAssertLessThan(Date().timeIntervalSince(sent), 30)
        XCTAssertEqual(env.inboxFiles.count, 0)
        XCTAssertNil(env.model.pullMessage)
        XCTAssertFalse(env.model.listingStale)
        XCTAssertTrue(env.model.arrivedIDsForTest.count == 1, "the arrival is marked new")
    }

    func testStopsOnLockAndWhenTurnedOff() async throws {
        env.model.autoPull = true
        await env.unlock()
        XCTAssertTrue(env.model.inboxWatching)
        env.model.lock()
        XCTAssertFalse(env.model.inboxWatching)
        try await send("x.txt")
        await nap(1.5)
        XCTAssertEqual(env.inboxFiles.count, 1, "nothing pulled while locked")
        XCTAssertNil(env.model.pullMessage, "no interruption note for background work")

        // Unlocked again it comes in; turned off, the next one stays.
        await env.unlock()
        await waitFor("came in after unlock") { self.env.inboxFiles.isEmpty }
        env.model.autoPull = false
        XCTAssertFalse(env.model.inboxWatching)
        try await send("y.txt")
        await nap(1.5)
        XCTAssertEqual(env.inboxFiles.count, 1)
        XCTAssertEqual(UserDefaults(suiteName: env.defaultsName)!.object(forKey: AppModel.autoPullKey) as? Bool, false)
    }

    func testOffWithoutServer() async {
        env.secrets.deleteToken()
        env.model.autoPull = true
        await env.unlock()
        XCTAssertFalse(env.model.inboxWatching)
    }
}

/// The watcher against fake servers: an old server without the long poll, and auto-lock.
@MainActor
final class InboxWatcherFakeServerTests: XCTestCase {
    var env: Env!
    override func setUpWithError() throws { env = try Env(startServer: false) }
    override func tearDown() async throws { env?.model.lock(); env?.teardown() }

    func waitFor(_ what: String, timeout: TimeInterval = 20, _ cond: @escaping () -> Bool) async {
        let end = Date().addingTimeInterval(timeout)
        while !cond() && Date() < end { try? await Task.sleep(nanoseconds: 20_000_000) }
        XCTAssertTrue(cond(), what)
    }

    func nap(_ s: TimeInterval) async { try? await Task.sleep(nanoseconds: UInt64(s * 1_000_000_000)) }

    final class IDs: @unchecked Sendable {
        private let lock = NSLock()
        private var v: [String] = []
        var value: [String] { get { lock.lock(); defer { lock.unlock() }; return v } set { lock.lock(); v = newValue; lock.unlock() } }
    }

    nonisolated static func respond(_ fd: Int32, _ srv: FakeServer, status: String, body: String) {
        srv.write(fd, "HTTP/1.1 \(status)\r\nContent-Type: text/plain\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)")
    }

    /// An old ndesd: no /v1/inbox/wait (404), GET /inbox lists `ids`, downloads fail.
    func oldServer(_ ids: IDs) -> FakeServer {
        FakeServer { fd, srv in
            let line = srv.requests.last ?? ""
            if line.hasPrefix("GET /inbox ") {
                let list = ids.value.map { "\"\($0)\"" }.joined(separator: ",")
                Self.respond(fd, srv, status: "200 OK", body: "{\"ids\":[\(list)]}")
            } else {
                Self.respond(fd, srv, status: "404 Not Found", body: "not found\n")
            }
        }
    }

    func testFallsBackToPollingAndDoesNotPullTheSameIDsAgain() async throws {
        let ids = IDs()
        let srv = oldServer(ids); defer { srv.shutdown() }
        try env.model.saveSettings(serverURL: "http://127.0.0.1:\(srv.port)", token: goodToken, vaultPath: env.vault)
        env.model.watchPollInterval = 0.2
        env.model.watchBackoff = (5, 5)
        env.model.autoPull = true
        await env.unlock()
        await waitFor("polling") { srv.requests.filter { $0.hasPrefix("GET /inbox ") }.count >= 3 }
        XCTAssertEqual(srv.requests.filter { $0.hasPrefix("GET /v1/inbox/wait") }.count, 1, "asked once, then polled")

        let id = String(repeating: "b", count: 32)
        ids.value = [id]
        await waitFor("the helper tried to download it") { srv.requests.contains { $0.hasPrefix("GET /inbox/\(id)") } }
        await waitFor("pull over") { !self.env.model.pullRunning }
        await nap(1.5)
        XCTAssertEqual(srv.requests.filter { $0.hasPrefix("GET /inbox/\(id)") }.count, 1, "a file that did not come in is not pulled again by itself")
        XCTAssertNil(env.model.pullMessage, "no error banner from the background")
    }

    func testWaitingNeverKeepsTheVaultUnlocked() async throws {
        let srv = FakeServer { fd, srv in
            if srv.requests.last?.hasPrefix("GET /inbox ") == true {
                srv.write(fd, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"ids\":[]}")
            } else {
                Thread.sleep(forTimeInterval: 10) // the long poll: hold
            }
        }
        defer { srv.shutdown() }
        try env.model.saveSettings(serverURL: "http://127.0.0.1:\(srv.port)", token: goodToken, vaultPath: env.vault)
        env.model.autoPull = true
        await env.unlock()
        await waitFor("long poll sent") { srv.requests.contains { $0.hasPrefix("GET /v1/inbox/wait") } }
        XCTAssertFalse(env.model.workRunning)
        env.model.autoLockMinutes = 1
        XCTAssertTrue(env.model.inactivityTick(now: Date().addingTimeInterval(3600)))
        XCTAssertEqual(env.model.lockState, .locked)
        XCTAssertFalse(env.model.inboxWatching)
    }
}

extension AppModel {
    var arrivedIDsForTest: [String] { pullItems.filter { $0.kind == .ingested }.map(\.id) }
}
