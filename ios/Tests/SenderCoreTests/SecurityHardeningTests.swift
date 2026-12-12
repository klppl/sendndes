import Foundation
import Security
import Testing
import UniformTypeIdentifiers
@testable import SenderCore

/// Simulates iOS Data Protection Class A (`.complete`) vs Class C (`.afterFirstUnlock`) under device lock,
/// and records the protection class assigned to every written or protected path.
final class LockedDeviceFileProtection: FileProtecting, @unchecked Sendable {
    private let lock = NSLock()
    private var _locked = false
    private var _levels: [String: FileProtectionLevel] = [:]

    var isLocked: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _locked }
        set { lock.lock(); _locked = newValue; lock.unlock() }
    }

    func level(for url: URL) -> FileProtectionLevel? {
        lock.lock(); defer { lock.unlock() }
        return _levels[url.standardizedFileURL.path]
    }

    func protect(_ url: URL, level: FileProtectionLevel) throws {
        lock.lock()
        _levels[url.standardizedFileURL.path] = level
        lock.unlock()
    }

    func write(_ data: Data, to url: URL, level: FileProtectionLevel) throws {
        lock.lock()
        let locked = _locked
        lock.unlock()
        if locked && level == .complete {
            throw CocoaError(.fileWriteNoPermission)
        }
        try data.write(to: url, options: .atomic)
        try protect(url, level: level)
    }

    func read(from url: URL, level: FileProtectionLevel) throws -> Data {
        lock.lock()
        let locked = _locked
        lock.unlock()
        if locked && level == .complete {
            throw CocoaError(.fileReadNoPermission)
        }
        return try Data(contentsOf: url)
    }
}

/// Simulates Keychain with `.token` as AfterFirstUnlock and `.kAuth`/`.inboxPub` as WhenUnlocked.
final class LockableSecrets: SecretStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [SecretItem: Data] = [:]
    private var _locked = false

    var isLocked: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _locked }
        set { lock.lock(); _locked = newValue; lock.unlock() }
    }

    func read(_ item: SecretItem) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        if _locked && item != .token { throw SecretStoreError(status: -25308) }
        return items[item]
    }

    func write(_ item: SecretItem, _ data: Data) throws {
        lock.lock(); defer { lock.unlock() }
        if _locked && item != .token { throw SecretStoreError(status: -25308) }
        items[item] = data
    }

    func deleteAll() throws {
        lock.lock(); defer { lock.unlock() }
        items = [:]
    }
}

@Suite struct SecurityHardeningTests {
    // MARK: H4 — File protection classes and locked-device background uploads

    @Test func fileProtectionClassesMatchH4Policy() throws {
        let dir = tempDir("h4-classes")
        defer { try? FileManager.default.removeItem(at: dir) }
        let prot = LockedDeviceFileProtection()
        let secrets = LockableSecrets()
        let outboxDir = dir.appendingPathComponent("outbox")
        let configDir = dir.appendingPathComponent("config")
        let outbox = try Outbox(directory: outboxDir, files: prot)
        let store = PairingStore(directory: configDir, secrets: secrets, files: prot)
        try store.save(SenderPayload.parse(Fixture().payload()), token: testToken)

        let src = dir.appendingPathComponent("secret-vacation-photo.jpg")
        try pattern(250_000).write(to: src)
        let sealer = ShareSealer(pairing: try #require(store.load()), outbox: outbox, files: prot, folder: "PrivateFolder")
        let item = try sealer.seal(fileAt: src, suggestedName: "secret-vacation-photo.jpg")

        // Class A (.complete): item JSON.
        #expect(prot.level(for: outboxDir.appendingPathComponent("\(item.id).json")) == .complete)
        // Class C (.afterFirstUnlock): only what background upload needs while locked.
        #expect(prot.level(for: outboxDir) == .afterFirstUnlock)
        #expect(prot.level(for: outboxDir.appendingPathComponent(".lock")) == .afterFirstUnlock)
        #expect(prot.level(for: outbox.sealedURL(item.id)) == .afterFirstUnlock)
        #expect(prot.level(for: outboxDir.appendingPathComponent("queue.json")) == .afterFirstUnlock)
        #expect(prot.level(for: configDir) == .afterFirstUnlock)
        #expect(prot.level(for: configDir.appendingPathComponent("pairing.json")) == .afterFirstUnlock)

        // Complete upload and verify history.json is Class A (.complete) and <id>.json is deleted.
        outbox.apply(.stored, to: item.id)
        #expect(prot.level(for: outboxDir.appendingPathComponent("history.json")) == .complete)
        #expect(!FileManager.default.fileExists(atPath: outboxDir.appendingPathComponent("\(item.id).json").path))
        #expect(!FileManager.default.fileExists(atPath: outbox.sealedURL(item.id).path))

        // No filename or exact size in queue.json or history.json.
        let queueRaw = try String(contentsOf: outboxDir.appendingPathComponent("queue.json"), encoding: .utf8)
        let histRaw = try String(contentsOf: outboxDir.appendingPathComponent("history.json"), encoding: .utf8)
        #expect(!queueRaw.contains("secret-vacation-photo") && !queueRaw.contains("250000"))
        #expect(!histRaw.contains("secret-vacation-photo") && !histRaw.contains("250000") && !histRaw.contains(item.id))
    }

    @Test func backgroundUploadsCompleteAdvanceAndRecoverWhileDeviceIsLocked() async throws {
        let dir = tempDir("h4-locked")
        defer { try? FileManager.default.removeItem(at: dir) }
        let clock = Clock()
        let prot = LockedDeviceFileProtection()
        let secrets = LockableSecrets()
        let outboxDir = dir.appendingPathComponent("outbox")
        let outbox = try Outbox(directory: outboxDir, files: prot, now: { clock.now })
        let store = PairingStore(directory: dir.appendingPathComponent("config"), secrets: secrets, files: prot)
        try store.save(SenderPayload.parse(Fixture().payload()), token: testToken)
        let transport = FakeTransport()
        let coordinator = UploadCoordinator(outbox: outbox, pairings: store, transport: transport,
                                            wifiOnly: { outbox.wifiOnly() }, maxParallel: 2)

        func add(_ i: Int, kind: ItemKind = .photo) throws -> SealedItem {
            let id = String(format: "%032x", i + 1)
            try pattern(2048, seed: UInt8(i + 1)).write(to: outbox.sealedURL(id))
            try prot.protect(outbox.sealedURL(id), level: .afterFirstUnlock)
            return try outbox.add(id: id, kind: kind, sizeClass: .under100KB, sealedSize: 2048, pairing: store.loadUploadInfo()!.generation)
        }

        // Pre-lock: record one completed item in Class A history.json so we can prove locked completions
        // do not clobber existing history.
        let preLock = try add(0, kind: .document)
        coordinator.startPending()
        coordinator.handle(taskID: preLock.id, result: .response(status: 201, body: storedBody(preLock.id)))
        #expect(outbox.history().count == 1)
        outbox.setWifiOnly(true)

        // Queue 4 items while unlocked.
        let a = try add(1, kind: .photo)
        let b = try add(2, kind: .video)
        let c = try add(3, kind: .audio)
        let d = try add(4, kind: .file)

        // LOCK THE DEVICE: every Class A read/write now fails with EPERM, and Keychain sealing keys lock.
        prot.isLocked = true
        secrets.isLocked = true

        // 1. Starting pending uploads works while locked and respects wifiOnly (Class C) + maxParallel == 2.
        let started = coordinator.startPending()
        #expect(started == [a.id, b.id])
        #expect(transport.started.last?.request.allowsCellularAccess == false)

        // 2. Item `a` finishes `.stored` while locked:
        //    - `<id>.inb` and `<id>.json` are BOTH deleted immediately;
        //    - item `c` automatically starts uploading while still locked!
        clock.advance(10)
        coordinator.handle(taskID: a.id, result: .response(status: 201, body: storedBody(a.id)))
        #expect(!FileManager.default.fileExists(atPath: outbox.sealedURL(a.id).path))
        #expect(!FileManager.default.fileExists(atPath: outboxDir.appendingPathComponent("\(a.id).json").path))
        #expect(transport.started.map(\.id) == [preLock.id, a.id, b.id, c.id])

        // 3. Item `b` gets 429 (retryLater) and item `c` gets 507 (serverFull) while locked.
        clock.advance(10)
        coordinator.handle(taskID: b.id, result: .response(status: 429, body: Data()))
        coordinator.handle(taskID: c.id, result: .response(status: 507, body: Data()))

        // 4. Start `d`, then simulate an app kill/relaunch while locked with `recover()`.
        #expect(coordinator.startPending() == [d.id])
        transport.active = [] // `d` died in background
        await coordinator.recover()
        // `d` went back to sealed in Class C queue.json and can start again while locked.
        #expect(coordinator.startPending() == [d.id])

        // UNLOCK THE DEVICE: reconcile syncs locked transitions into Class A <id>.json and history.json.
        prot.isLocked = false
        secrets.isLocked = false
        outbox.reconcile()

        let history = outbox.history()
        // Contains preLock (.stored, .document), a (.stored), and c (.failed).
        #expect(history.count == 3)
        #expect(history.contains { $0.id == preLock.localID && $0.status == .stored && $0.kind == .document })
        #expect(history.contains { $0.id == a.localID && $0.status == .stored })
        #expect(history.contains { $0.id == c.localID && $0.status == .failed })

        // Locked state transitions were reconciled into Class A <id>.json files.
        #expect(outbox.item(a.id) == nil)
        #expect(outbox.item(b.id)?.state == .sealed && outbox.item(b.id)?.notBefore != nil)
        #expect(outbox.item(c.id)?.state == .failed && outbox.item(c.id)?.failure == .serverFull)
        #expect(outbox.item(d.id)?.state == .uploading)
    }

    // MARK: L9 (iOS) — SecRandomCopyBytes check & streaming response cap in PairClient

    @Test func pairClientFailsClosedWhenSecRandomFails() async throws {
        let server = try ServerURL.parseForTests("http://127.0.0.1:1")
        let res = await PairClient.request(server: server, label: "iphone-1") { _ in nil }
        #expect(res == .failure(.unexpected))
    }

    @Test func pairClientRejectsNonHexPairID() async throws {
        let server = try ServerURL.parseForTests("http://127.0.0.1:1")
        let badReq = PairRequest(id: "../../../../etc/passwd1234567890", code: "123456", secret: "sec")
        let res = await PairClient.status(server: server, request: badReq)
        #expect(res == .failure(.unexpected))
    }

    @Test func pairClientCapsOversizedResponseWhileReceiving() async throws {
        // Start a minimal loopback TCP server that replies with a 64 KiB body (both with Content-Length
        // and chunked without Content-Length) and verify PairClient rejects with `.unexpected`.
        for chunked in [false, true] {
            let (port, serverSocket) = try startOversizedHTTPServer(chunked: chunked)
            defer { close(serverSocket) }
            let server = try ServerURL.parseForTests("http://127.0.0.1:\(port)")
            let res = await PairClient.request(server: server, label: "iphone-1")
            #expect(res == .failure(.unexpected), "chunked=\(chunked)")
        }
    }

    // MARK: I5 — TLS 1.3 minimum and auth challenge rejection

    @Test func sessionsEnforceTLS13MinimumAndRejectNonServerTrustChallenges() {
        #expect(SessionSecurity.minimumTLSVersion == .TLSv13)
        let bgConfig = BackgroundUploader.makeConfiguration(identifier: "test.bg", groupIdentifier: nil)
        #expect(bgConfig.tlsMinimumSupportedProtocolVersion == .TLSv13)
        let pairConfig = PairClient.makeConfiguration()
        #expect(pairConfig.tlsMinimumSupportedProtocolVersion == .TLSv13)
        let ephemConfig = SessionSecurity.ephemeralConfiguration()
        #expect(ephemConfig.tlsMinimumSupportedProtocolVersion == .TLSv13)

        #expect(SessionSecurity.authChallengeDisposition(for: NSURLAuthenticationMethodServerTrust) == .performDefaultHandling)
        for rejected in [
            NSURLAuthenticationMethodHTTPBasic,
            NSURLAuthenticationMethodHTTPDigest,
            NSURLAuthenticationMethodNTLM,
            NSURLAuthenticationMethodNegotiate,
            NSURLAuthenticationMethodClientCertificate,
            NSURLAuthenticationMethodHTMLForm,
            NSURLAuthenticationMethodDefault,
        ] {
            #expect(SessionSecurity.authChallengeDisposition(for: rejected) == .cancelAuthenticationChallenge, "\(rejected)")
        }
    }

    // MARK: R3-14 — No plaintext staging needed for non-media files

    @Test func needsScrubbingClassifiesNonMediaWithoutStaging() throws {
        let dir = tempDir("r3-14")
        defer { try? FileManager.default.removeItem(at: dir) }

        let pdf = dir.appendingPathComponent("doc.pdf")
        try Data("%PDF-1.7\nhello\n".utf8).write(to: pdf)
        #expect(try MetadataScrubber.needsScrubbing(pdf, type: .pdf) == false)

        let txt = dir.appendingPathComponent("note.txt")
        try Data("just text".utf8).write(to: txt)
        #expect(try MetadataScrubber.needsScrubbing(txt, type: .plainText) == false)

        let avi = dir.appendingPathComponent("clip.bin")
        try Data("RIFF\u{10}\0\0\0AVI ".utf8).write(to: avi)
        #expect(throws: MetadataScrubber.Failure.cannotScrub) {
            _ = try MetadataScrubber.needsScrubbing(avi, type: UTType(filenameExtension: "bin"))
        }
    }

    // MARK: Minimal loopback TCP server for L9 streaming cap test

    private func startOversizedHTTPServer(chunked: Bool) throws -> (UInt16, Int32) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        try #require(fd >= 0)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        try #require(bound == 0)
        try #require(listen(fd, 4) == 0)
        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        let port = UInt16(bigEndian: boundAddr.sin_port)

        DispatchQueue.global(qos: .userInitiated).async {
            let client = accept(fd, nil, nil)
            guard client >= 0 else { return }
            defer { close(client) }
            // Drain request headers briefly.
            var buf = [UInt8](repeating: 0, count: 4096)
            _ = recv(client, &buf, buf.count, 0)
            let payload = Data(repeating: 0x41, count: 65_536)
            let response: Data
            if chunked {
                let header = "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n"
                let chunkHead = String(payload.count, radix: 16) + "\r\n"
                response = Data(header.utf8) + Data(chunkHead.utf8) + payload + Data("\r\n0\r\n\r\n".utf8)
            } else {
                let header = "HTTP/1.1 201 Created\r\nContent-Length: \(payload.count)\r\nContent-Type: application/json\r\n\r\n"
                response = Data(header.utf8) + payload
            }
            response.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var sent = 0
                while sent < response.count {
                    let n = send(client, base.advanced(by: sent), response.count - sent, 0)
                    if n <= 0 { break }
                    sent += n
                }
            }
        }
        return (port, fd)
    }
}
