import CryptoKit
import XCTest
@testable import AppCore

/// The Mac connects to a real ndesd by approval (no token is typed), then approves a "phone".
@MainActor
final class ConnectTests: XCTestCase {
    var env: Env!
    var server: Process?
    var ownerToken = ""

    override func setUpWithError() throws {
        env = try Env(startServer: false)
        ownerToken = "owner-" + UUID().uuidString.replacingOccurrences(of: "-", with: "") + "-token"
        let hash = SHA256.hash(data: Data(ownerToken.utf8)).map { String(format: "%02x", $0) }.joined()
        let tokens = env.tmp + "/device-tokens"
        FileManager.default.createFile(atPath: tokens, contents: Data("both owner-test \(hash)\n".utf8), attributes: [.posixPermissions: 0o600])
        let p = Process()
        p.executableURL = URL(fileURLWithPath: env.binDir + "/ndesd")
        p.arguments = ["--tokens-file", tokens, "--pairing", "--pairing-open-minutes", "5", "--pairing-open-role", "both", "--inbox", env.inbox, "--listen", "127.0.0.1:\(env.port)"]
        let logPath = env.tmp + "/ndesd.log"
        FileManager.default.createFile(atPath: logPath, contents: nil)
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle(forWritingAtPath: logPath)
        try p.run()
        server = p
        for _ in 0..<100 { if portOpen(env.port) { return }; Thread.sleep(forTimeInterval: 0.05) }
        XCTFail("ndesd did not start: " + ((try? String(contentsOfFile: logPath, encoding: .utf8)) ?? "no log"))
    }

    override func tearDown() async throws {
        server?.terminate(); server?.waitUntilExit()
        env?.teardown()
    }

    private var address: String { "http://127.0.0.1:\(env.port)" }

    private func waitFor(_ what: String, timeout: TimeInterval = 10, _ cond: () -> Bool) async {
        let end = Date().addingTimeInterval(timeout)
        while !cond(), Date() < end { try? await Task.sleep(nanoseconds: 50_000_000) }
        XCTAssertTrue(cond(), what)
    }

    func testMacConnectsByApprovalAndApprovesAPhone() async throws {
        let m = env.model
        env.secrets.value = nil; env.secrets.server = nil
        m.pairPollInterval = 0.2
        let server = try URLPolicy.parse(address)

        m.connect(to: address)
        await waitFor("the Mac shows a code") { if case .waiting = m.connectState { return true }; return false }
        guard case .waiting(let shown) = m.connectState else { return }
        // The server lists the same code for the owner.
        guard case .success(let st) = await PairClient.pairingState(server: server, token: ownerToken) else { return XCTFail("owner view") }
        XCTAssertEqual(st.requests.count, 1)
        XCTAssertEqual(st.requests[0].spacedCode, shown, "the code on the Mac and on the server match")
        XCTAssertEqual(st.requests[0].role, "both")
        // Not approved yet: nothing was saved.
        XCTAssertNil(m.credentials())
        XCTAssertNil(env.secrets.value)
        // The owner approves on the server; the Mac collects its token by itself.
        _ = await PairClient.ownerAction(server: server, token: ownerToken, method: "POST", path: "/v1/pair/\(st.requests[0].id)/approve")
        await waitFor("connected") { m.connectState == .connected }
        XCTAssertEqual(env.secrets.value?.count, 43)
        XCTAssertNotNil(m.credentials())
        XCTAssertEqual(m.serverURLText, server.canonical)

        // With its own token the Mac can use the owner functions: open the window, approve a phone.
        await env.unlock()
        let created = await m.createPairing(label: "iphone-test", serverURL: "https://inbox.example.com")
        XCTAssertTrue(created, m.pairingMessage ?? "")
        await m.openPairingWindow(minutes: 5)
        let elevated = await PairClient.request(server: server, label: "second-mac", role: "both")
        XCTAssertEqual(elevated, .failure(.closed))
        XCTAssertNil(m.devicesMessage, m.devicesMessage ?? "")
        let phone = try await requirePhoneRequest(server)
        await m.refreshDevices()
        XCTAssertEqual(m.phonePairing?.requests.count, 1)
        XCTAssertEqual(m.phonePairing?.requests.first?.spacedCode, phone.spacedCode)
        XCTAssertEqual(m.phonePairing?.requests.first?.isPhone, true)
        // The QR code closes before approval (the owner switched to the browser to approve): the phone has
        // scanned and is waiting, so its vault sender must survive the cleanup.
        m.clearPairing()
        await m.cleanUpPairings()
        await m.refreshDevices()
        XCTAssertEqual(m.vaultDevices.first { $0.label == "iphone-test" }?.revoked, false, "a phone waiting for approval was revoked")
        await m.decidePair(m.phonePairing!.requests[0].id, approve: true)
        guard case .success(.approved(let token, let role, let label)) = await PairClient.status(server: server, request: phone) else { return XCTFail("phone not approved") }
        XCTAssertEqual(role, "upload"); XCTAssertEqual(label, "iphone-test"); XCTAssertEqual(token.count, 43)
        await m.refreshDevices()
        XCTAssertTrue(m.deviceList.contains { $0.label == "iphone-test" && $0.role == "upload" })
        m.clearPairing()
        await m.cleanUpPairings()
        await m.refreshDevices()
        XCTAssertEqual(m.vaultDevices.first { $0.label == "iphone-test" }?.revoked, false)
        // The phone's token works, only for sending.
        let up = await ping(token)
        XCTAssertEqual(up, 204)
        // Revoke from the Mac: it stops at once.
        let sender = try XCTUnwrap(m.vaultDevices.first { $0.label == "iphone-test" })
        await m.revokeDevice(sender)
        XCTAssertEqual(m.vaultDevices.first { $0.id == sender.id }?.revoked, true)
        XCTAssertFalse(m.deviceList.contains { $0.label == "iphone-test" })
        let gone = await ping(token)
        XCTAssertEqual(gone, 401)
        // The window closes: a later phone is turned away with words a person can follow.
        _ = await PairClient.ownerAction(server: server, token: ownerToken, method: "POST", path: "/v1/pair/close")
        if case .failure(let f) = await PairClient.request(server: server, label: "late", role: "upload") { XCTAssertEqual(f, .closed); XCTAssertTrue(f.message.contains("Add a device")) }
        else { XCTFail("a closed window accepted a request") }
    }

    func testUnfinishedPairingIsRevokedOnlyWhenAbandoned() {
        typealias D = AppModel.PairingDraft
        let now = Date()
        let fresh = D(id: "a", label: "iphone", ownerServer: "s", created: now.addingTimeInterval(-60))
        let old = D(id: "b", label: "iphone", ownerServer: "s", created: now.addingTimeInterval(-AppModel.pairingDraftGrace - 1))
        let legacy = D(id: "c", label: "iphone", ownerServer: "s")
        XCTAssertFalse(AppModel.draftIsAbandoned(fresh, live: nil, pendingLabels: [], now: now), "within the grace period")
        XCTAssertTrue(AppModel.draftIsAbandoned(old, live: nil, pendingLabels: [], now: now))
        XCTAssertFalse(AppModel.draftIsAbandoned(old, live: nil, pendingLabels: ["iphone"], now: now), "a request is still waiting")
        XCTAssertFalse(AppModel.draftIsAbandoned(old, live: "b", pendingLabels: [], now: now), "its QR code is on screen")
        XCTAssertTrue(AppModel.draftIsAbandoned(legacy, live: nil, pendingLabels: [], now: now))
    }

    func testElevatedPairingRequiresExplicitRoleConfirmation() async throws {
        let model = env.model
        try model.saveSettings(serverURL: address, token: ownerToken, vaultPath: env.vault)
        let server = try URLPolicy.parse(address)
        model.pairPollInterval = 0.2
        let result = await PairClient.request(server: server, label: "second-mac", role: "both")
        let pair = try result.get()
        await model.refreshDevices()
        XCTAssertEqual(model.phonePairing?.requests.first?.role, "both")
        await model.decidePair(pair.id, approve: true)
        let pending = await PairClient.status(server: server, request: pair)
        XCTAssertEqual(pending, .success(.pending))
        await model.decidePair(pair.id, approve: true, confirmedRole: "both")
        guard case .success(.approved(_, "both", _)) = await PairClient.status(server: server, request: pair) else {
            return XCTFail("The confirmed request was not approved")
        }
    }

    /// With the server's pairing window closed the Mac waits for it instead of failing, and can be cancelled.
    func testWaitsForThePairingWindow() async throws {
        let m = env.model
        env.secrets.value = nil; env.secrets.server = nil
        m.pairPollInterval = 0.2
        m.pairWindowRetryInterval = 0.3
        let server = try URLPolicy.parse(address)
        _ = await PairClient.ownerAction(server: server, token: ownerToken, method: "POST", path: "/v1/pair/close")
        m.connect(to: address + "/")
        await waitFor("waiting for the window") { m.connectState == .waitingForWindow }
        _ = await PairClient.ownerAction(server: server, token: ownerToken, method: "POST", path: "/v1/pair/open", json: ["minutes": 5, "role": "both"])
        await waitFor("the code once the window opens") { if case .waiting = m.connectState { return true }; return false }
        m.cancelConnect()
        XCTAssertEqual(m.connectState, .idle)

        // Cancel while still waiting for the window.
        _ = await PairClient.ownerAction(server: server, token: ownerToken, method: "POST", path: "/v1/pair/close")
        m.connect(to: address)
        await waitFor("waiting again") { m.connectState == .waitingForWindow }
        m.cancelConnect()
        XCTAssertEqual(m.connectState, .idle)
        try await Task.sleep(nanoseconds: 600_000_000)
        XCTAssertEqual(m.connectState, .idle, "a cancelled wait stays cancelled")
    }

    func testDenyAndCancel() async throws {
        let m = env.model
        env.secrets.value = nil; env.secrets.server = nil
        m.pairPollInterval = 0.2
        let server = try URLPolicy.parse(address)
        m.connect(to: address)
        await waitFor("code") { if case .waiting = m.connectState { return true }; return false }
        guard case .success(let st) = await PairClient.pairingState(server: server, token: ownerToken) else { return XCTFail() }
        _ = await PairClient.ownerAction(server: server, token: ownerToken, method: "POST", path: "/v1/pair/\(st.requests[0].id)/deny")
        await waitFor("denied") { if case .failed(let msg) = m.connectState { return msg == PairFailure.denied.message }; return false }
        XCTAssertNil(m.credentials())
        // Cancel while waiting.
        m.connect(to: address)
        await waitFor("code again") { if case .waiting = m.connectState { return true }; return false }
        m.cancelConnect()
        XCTAssertEqual(m.connectState, .idle)
    }

    func testBadAddressesAndUnreachableServers() async throws {
        let m = env.model
        m.connect(to: "not a url")
        XCTAssertEqual({ if case .failed = m.connectState { return true }; return false }(), true)
        m.connect(to: "http://127.0.0.1:1")   // nothing listens there
        await waitFor("unreachable") { if case .failed(let msg) = m.connectState { return msg == PairFailure.unreachable.message }; return false }
    }

    func testMacPairingRejectsPublicAddressBeforeStarting() {
        env.model.connect(to: "https://inbox.example.com")
        XCTAssertEqual(env.model.connectState, .failed(PairFailure.privatePairingRequired.message))
    }

    func testApprovalConflictExplainsExactLabelIsTaken() async throws {
        let fake = FakeServer { fd, server in
            server.write(fd, "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        }
        defer { fake.shutdown() }
        let url = try URLPolicy.parse("http://127.0.0.1:\(fake.port)")
        let result = await PairClient.ownerAction(server: url, token: ownerToken, method: "POST",
                                                   path: "/v1/pair/" + String(repeating: "a", count: 32) + "/approve")
        guard case .failure(.labelInUse) = result else { return XCTFail("Expected a label conflict") }
        XCTAssertTrue(PairFailure.labelInUse.message.contains("Revoke the old device or choose another label"))
    }

    func testPairingRejectsNonHexIDAndUntrustedRoute() async throws {
        let response = #"{"id":"1111111111111111111111111111111/","code":"123456"}"#
        let server = FakeServer { fd, server in
            server.write(fd, "HTTP/1.1 201 Created\r\nContent-Length: \(response.utf8.count)\r\nConnection: close\r\n\r\n\(response)")
        }
        defer { server.shutdown() }
        let url = try URLPolicy.parse("http://127.0.0.1:\(server.port)")
        let malformed = await PairClient.request(server: url, label: "test", role: "upload")
        XCTAssertEqual(malformed, .failure(.unexpected))

        let tailnet = try URLPolicy.parse("http://100.64.0.1")
        let untrusted = RouteGuard(lookup: { _ in "en0" })
        let blocked = await PairClient.request(server: tailnet, label: "test", role: "upload", route: untrusted)
        XCTAssertEqual(blocked, .failure(.notTailscaleRoute))
        let localTestURL = ServerURL(canonical: url.canonical, host: tailnet.host)
        let deleted = await ServerClient(route: untrusted).deleteOwn(id: String(repeating: "a", count: 32),
                                                                      server: localTestURL, token: goodToken)
        XCTAssertFalse(deleted)
        XCTAssertFalse(server.requests.contains { $0.hasPrefix("DELETE ") })
    }

    func testOwner403OnPublicAddressExplainsProxyRestriction() async throws {
        let proxy = FakeServer { fd, server in
            server.write(fd, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        }
        defer { proxy.shutdown() }
        let loopback = try URLPolicy.parse("http://127.0.0.1:\(proxy.port)")
        let publicAddress = ServerURL(canonical: loopback.canonical, host: "inbox.example.com")
        let devices = await PairClient.devices(server: publicAddress, token: goodToken)
        XCTAssertEqual(devices, .failure(.ownerViaProxy))
        let inbox = await ServerClient().listInbox(server: publicAddress, token: goodToken)
        XCTAssertEqual(inbox, .failure(.ownerViaProxy))
        let privateInbox = await ServerClient().listInbox(server: loopback, token: goodToken)
        XCTAssertEqual(privateInbox, .failure(.tokenRejected))
    }

    func testRevokeEncodesTheDeviceLabelAsOnePathSegment() async throws {
        let server = FakeServer { fd, server in
            server.write(fd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        }
        defer { server.shutdown() }
        try env.model.saveSettings(serverURL: "http://127.0.0.1:\(server.port)", token: goodToken, vaultPath: env.vault)
        await env.model.revokeServerToken("device/next?x=y")
        XCTAssertTrue(server.requests.contains {
            $0.hasPrefix("DELETE /v1/devices/device%2Fnext%3Fx%3Dy HTTP/")
        }, "\(server.requests)")
    }

    func testDeviceLabelIsAcceptedByTheServer() {
        let l = AppModel.deviceLabel()
        XCTAssertTrue((1...32).contains(l.utf8.count) && l.utf8.allSatisfy { ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2D || $0 == 0x5F }, l)
    }

    private func requirePhoneRequest(_ server: ServerURL) async throws -> PairRequestInfo {
        guard case .success(let r) = await PairClient.request(server: server, label: "iphone-test", role: "upload") else { throw PairFailure.unexpected }
        return r
    }

    private func ping(_ token: String) async -> Int {
        var r = URLRequest(url: URL(string: address + "/v1/ping")!)
        r.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        return ((try? await URLSession.shared.data(for: r))?.1 as? HTTPURLResponse)?.statusCode ?? 0
    }
}
