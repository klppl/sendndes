import XCTest
@testable import AppCore

/// SecureBuffer and HelperRunner.capture against a fake helper (no NDES_TEST_BIN needed).
final class CaptureTests: XCTestCase {
    /// A shell script in a 0700 temp folder that reads the passphrase line, then does what $1 says.
    private func fakeHelper() throws -> HelperRunner {
        let dir = realTemp() + "/helper"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        let path = dir + "/ndes"
        let script = """
        #!/bin/sh
        read pass
        case "$1" in
          ok) printf 'hello, world' ;;
          fail) printf 'partial plaintext'; exit 3 ;;
          big) head -c 200000 /dev/zero ;;
          slow) printf 'x'; exec sleep 30 ;;
        esac
        """
        try Data(script.utf8).write(to: URL(fileURLWithPath: path))
        chmod(path, 0o755)
        return HelperRunner(helperPath: path, expectedSHA256: sha256Hex(of: path))
    }

    func testBufferGrowsWipesAndCaps() {
        let b = SecureBuffer(expected: 1, limit: 10_000)
        let chunk = [UInt8](repeating: 7, count: 3000)
        for _ in 0..<3 { XCTAssertTrue(chunk.withUnsafeBytes { b.append($0) }) }
        XCTAssertFalse(chunk.withUnsafeBytes { b.append($0) }, "past the cap")
        XCTAssertEqual(b.count, 9000)
        let view = b.data
        XCTAssertEqual(view, Data(repeating: 7, count: 9000))
        b.wipe()
        XCTAssertTrue(b.isWiped)
        XCTAssertEqual(b.count, 0)
        XCTAssertEqual(b.data, Data())
        XCTAssertEqual(view, Data(repeating: 0, count: 9000), "a view taken before the wipe reads zeros")
        XCTAssertFalse(chunk.withUnsafeBytes { b.append($0) }, "nothing is added after a wipe")
    }

    func testCaptureSuccess() async throws {
        let r = try fakeHelper()
        let b = SecureBuffer(expected: 0, limit: 1 << 20)
        let o = try await r.capture(args: ["ok"], passphrase: { "pw" }, into: b)
        XCTAssertEqual(o.exitStatus, 0)
        XCTAssertFalse(o.outputViolation)
        XCTAssertEqual(b.data, Data("hello, world".utf8))
    }

    func testCaptureNonzeroExitIsReported() async throws {
        let r = try fakeHelper()
        let b = SecureBuffer(expected: 0, limit: 1 << 20)
        let o = try await r.capture(args: ["fail"], passphrase: { "pw" }, into: b)
        XCTAssertEqual(o.exitStatus, 3)
    }

    func testCaptureOverCapStopsHelper() async throws {
        let r = try fakeHelper()
        let b = SecureBuffer(expected: 0, limit: 50_000)
        let o = try await r.capture(args: ["big"], passphrase: { "pw" }, into: b)
        XCTAssertTrue(o.outputViolation)
        XCTAssertLessThanOrEqual(b.count, 50_000)
    }

    func testCaptureTerminated() async throws {
        let r = try fakeHelper()
        r.afterSpawn = { _ in DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { r.terminateNow() } }
        let b = SecureBuffer(expected: 0, limit: 1 << 20)
        let o = try await r.capture(args: ["slow"], passphrase: { "pw" }, into: b)
        XCTAssertTrue(o.killedByUs)
        XCTAssertNotEqual(o.exitStatus, 0)
    }

    func testViewerKinds() {
        XCTAssertEqual(ViewerKind.of(fileName: "a.JPG"), .image)
        XCTAssertEqual(ViewerKind.of(fileName: "a.heic"), .image)
        XCTAssertEqual(ViewerKind.of(fileName: "a.pdf"), .pdf)
        XCTAssertEqual(ViewerKind.of(fileName: "a.txt"), .text)
        XCTAssertEqual(ViewerKind.of(fileName: "a.csv"), .text)
        XCTAssertEqual(ViewerKind.of(fileName: "a.rtf"), .rtf)
        XCTAssertEqual(ViewerKind.of(fileName: "a.mp4"), .media)
        XCTAssertEqual(ViewerKind.of(fileName: "a.m4a"), .media)
        XCTAssertEqual(ViewerKind.of(fileName: "a.mov"), .media)
        for refused in ["a.svg", "a.html", "a.command", "a.app", "a.zip", "a", "a.sh", "a.xyzzy"] {
            XCTAssertNil(ViewerKind.of(fileName: refused), refused)
        }
    }
}

/// AppModel.openInApp against a real vault and the real helper.
@MainActor
final class ViewerModelTests: XCTestCase {
    var env: Env!

    override func setUpWithError() throws { env = try Env(startServer: false) }
    override func tearDown() async throws { env?.teardown() }

    private func add(_ name: String, _ bytes: Data) async throws -> FileEntry {
        env.model.addToVault(urls: [env.writeSource(name, bytes)])
        await env.model.waitForAdds()
        return try XCTUnwrap(env.model.entries.first { $0.name == name })
    }

    func testOpenInMemoryThenLockReleases() async throws {
        await env.unlock()
        let m = env.model
        let payload = Data((0..<300_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        let e = try await add("pic.png", payload)
        let tmpBefore = env.tokenDirs
        let opened = await m.openInApp(e)
        let f = try XCTUnwrap(opened)
        XCTAssertEqual(f.kind, .image)
        XCTAssertEqual(f.data, payload)
        XCTAssertEqual(m.openFiles.count, 1)
        XCTAssertFalse(m.decrypting)
        XCTAssertEqual(env.tokenDirs, tmpBefore, "nothing decrypted on disk")
        var closedByLock = false
        f.onClose = { closedByLock = true }
        let view = f.data
        m.lock()
        XCTAssertTrue(closedByLock, "the window is told to close")
        XCTAssertTrue(f.closed)
        XCTAssertTrue(f.isWiped)
        XCTAssertEqual(f.data, Data())
        XCTAssertEqual(view, Data(repeating: 0, count: payload.count), "the bytes are zeroed")
        XCTAssertTrue(m.openFiles.isEmpty)
    }

    func testCloseReleasesOne() async throws {
        await env.unlock()
        let m = env.model
        let e = try await add("n.txt", Data("note".utf8))
        let oa = await m.openInApp(e)
        let ob = await m.openInApp(e)
        let a = try XCTUnwrap(oa), b = try XCTUnwrap(ob)
        XCTAssertEqual(a.kind, .text)
        a.close()
        XCTAssertTrue(a.isWiped)
        XCTAssertEqual(m.openFiles.map(\.id), [b.id])
        XCTAssertEqual(b.data, Data("note".utf8))
    }

    func testRefusedTypeAndOversize() async throws {
        await env.unlock()
        let m = env.model
        let script = try await add("run.command", Data("#!/bin/sh\n".utf8))
        let none = await m.openInApp(script)
        XCTAssertNil(none)
        XCTAssertTrue(m.openMessage?.contains("Use Export") == true)
        let e = try await add("big.txt", Data(repeating: 0x41, count: 5000))
        m.viewLimit = 4000
        let big = await m.openInApp(e)
        XCTAssertNil(big)
        XCTAssertEqual(m.exportOffer, e)
        XCTAssertTrue(m.openMessage?.contains("too large") == true, m.openMessage ?? "")
        XCTAssertTrue(m.openFiles.isEmpty)
    }

    func testTamperedFileShowsNothing() async throws {
        await env.unlock()
        let m = env.model
        // Several chunks, so the helper streams plaintext before it notices the damage at the end.
        let e = try await add("long.txt", Data(repeating: 0x42, count: 300_000))
        let obj = try XCTUnwrap(objectFile(for: e))
        let h = try FileHandle(forUpdating: URL(fileURLWithPath: obj))
        let end = try h.seekToEnd()
        try h.seek(toOffset: end - 5)
        let b = try XCTUnwrap(h.readData(ofLength: 1).first)
        try h.seek(toOffset: end - 5)
        h.write(Data([b ^ 0xFF]))
        try h.close()
        let f = await m.openInApp(e)
        XCTAssertNil(f)
        XCTAssertNotNil(m.openMessage)
        XCTAssertTrue(m.openFiles.isEmpty)
    }

    func testLockDuringDecryptDropsResult() async throws {
        await env.unlock()
        let m = env.model
        let e = try await add("v.mp4", Data(repeating: 1, count: 2_000_000))
        env.runner.afterSpawn = { _ in DispatchQueue.main.sync { MainActor.assumeIsolated { m.lock() } } }
        let f = await m.openInApp(e)
        env.runner.afterSpawn = nil
        XCTAssertNil(f)
        XCTAssertTrue(m.openFiles.isEmpty)
        XCTAssertFalse(m.decrypting)
        XCTAssertEqual(m.lockState, .locked)
        XCTAssertNil(m.openMessage)
    }

    /// The stored object for an entry: the vault file whose name contains its id.
    private func objectFile(for e: FileEntry) -> String? {
        let en = FileManager.default.enumerator(atPath: env.vault)
        while let p = en?.nextObject() as? String {
            if (p as NSString).lastPathComponent.contains(e.id) { return env.vault + "/" + p }
        }
        return nil
    }
}
