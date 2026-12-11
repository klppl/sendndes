import AVFoundation
import PDFKit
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
          mark) : > "$2" ;;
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

    /// A lock while the helper is checked or about to start (no process yet to kill) still stops it.
    func testTerminateBeforeSpawnStopsTheJob() async throws {
        let r = try fakeHelper()
        let marker = realTemp() + "/ran"
        r.beforeSpawn = { r.terminateNow() }
        do {
            _ = try await r.capture(args: ["mark", marker], passphrase: { "pw" }, into: SecureBuffer(expected: 0, limit: 1024))
            XCTFail("the job ran")
        } catch let e as HelperError { XCTAssertEqual(e, .cancelled) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker), "the helper was started")
        // The next job runs normally.
        r.beforeSpawn = nil
        let o = try await r.run(args: ["mark", marker], passphrase: { "pw" }, onLine: { _ in true })
        XCTAssertEqual(o.exitStatus, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: marker))
    }

    func testPassphraseGoneBeforeSpawnStopsTheJob() async throws {
        let r = try fakeHelper()
        let marker = realTemp() + "/ran"
        final class Box: @unchecked Sendable { let l = NSLock(); var v: String? = "pw"
            func get() -> String? { l.lock(); defer { l.unlock() }; return v }
            func clear() { l.lock(); v = nil; l.unlock() } }
        let box = Box()
        r.beforeSpawn = { box.clear() }
        do {
            _ = try await r.run(args: ["mark", marker], passphrase: { box.get() }, onLine: { _ in true })
            XCTFail("the job ran")
        } catch let e as HelperError { XCTAssertEqual(e, .cancelled) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
    }

    func testLoaderRanges() {
        typealias L = MemoryAssetLoader
        XCTAssertEqual(L.range(offset: 0, length: 10, start: 0, toEnd: false, size: 100), 0..<10)
        XCTAssertEqual(L.range(offset: 5, length: 10, start: 0, toEnd: false, size: 100), 5..<10, "resumes at currentOffset")
        XCTAssertEqual(L.range(offset: 90, length: 0, start: 90, toEnd: true, size: 100), 90..<100)
        XCTAssertEqual(L.range(offset: 100, length: 0, start: 100, toEnd: true, size: 100), 100..<100)
        XCTAssertNil(L.range(offset: 95, length: 10, start: 95, toEnd: false, size: 100), "past the end")
        XCTAssertNil(L.range(offset: 101, length: 0, start: 101, toEnd: true, size: 100))
        XCTAssertNil(L.range(offset: -1, length: 1, start: -1, toEnd: false, size: 100))
        XCTAssertNil(L.range(offset: 0, length: 1, start: 5, toEnd: false, size: 100), "offset before start")
        XCTAssertNil(L.range(offset: Int64.max - 1, length: Int.max, start: Int64.max - 1, toEnd: false, size: 100), "overflow")
    }

    /// A QuickTime reference movie (moov/rmra/rmda/rdrf with a URL) must not make the app fetch that URL.
    func testReferenceMovieFetchesNothing() async throws {
        let listener = FakeServer { fd, srv in srv.write(fd, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n") }
        defer { listener.shutdown() }
        func atom(_ t: String, _ body: [UInt8]) -> [UInt8] {
            withUnsafeBytes(of: UInt32(8 + body.count).bigEndian, Array.init) + Array(t.utf8) + body
        }
        let url = Array("http://127.0.0.1:\(listener.port)/x.mov".utf8) + [0]
        let rdrf = atom("rdrf", [0, 0, 0, 0] + Array("url ".utf8) + withUnsafeBytes(of: UInt32(url.count).bigEndian, Array.init) + url)
        let movie = Data(atom("moov", atom("rmra", atom("rmda", rdrf))))
        let loader = MemoryAssetLoader(data: movie, contentType: "com.apple.quicktime-movie")
        let asset = loader.asset(fileExtension: "mov")
        _ = try? await asset.load(.duration, .isPlayable)
        _ = try? await asset.load(.tracks)
        let item = AVPlayerItem(asset: asset)
        let player = AVPlayer(playerItem: item)
        player.play()
        try await Task.sleep(nanoseconds: 1_500_000_000)
        player.pause()
        loader.cancel()
        XCTAssertEqual(listener.requests, [], "the reference was followed")
    }

    func testPDFOutsideLinksStripped() throws {
        let img = NSImage(size: NSSize(width: 200, height: 200))
        img.lockFocus(); NSColor.white.setFill(); NSRect(x: 0, y: 0, width: 200, height: 200).fill(); img.unlockFocus()
        let doc = PDFDocument()
        doc.insert(try XCTUnwrap(PDFPage(image: img)), at: 0)
        doc.insert(try XCTUnwrap(PDFPage(image: img)), at: 1)
        let page = try XCTUnwrap(doc.page(at: 0))
        let web = PDFAnnotation(bounds: NSRect(x: 0, y: 0, width: 50, height: 50), forType: .link, withProperties: nil)
        web.url = URL(string: "https://example.invalid/track")
        page.addAnnotation(web)
        let remote = PDFAnnotation(bounds: NSRect(x: 60, y: 0, width: 50, height: 50), forType: .link, withProperties: nil)
        remote.action = PDFActionRemoteGoTo(pageIndex: 0, at: .zero, fileURL: URL(fileURLWithPath: "/tmp/other.pdf"))
        page.addAnnotation(remote)
        let inside = PDFAnnotation(bounds: NSRect(x: 120, y: 0, width: 50, height: 50), forType: .link, withProperties: nil)
        inside.action = PDFActionGoTo(destination: PDFDestination(page: try XCTUnwrap(doc.page(at: 1)), at: .zero))
        page.addAnnotation(inside)
        // Through bytes, as a received file would be.
        let reread = try XCTUnwrap(PDFDocument(data: try XCTUnwrap(doc.dataRepresentation())))
        XCTAssertEqual(reread.page(at: 0)?.annotations.count, 3)
        PDFSanitizer.stripOutsideActions(reread)
        let left = try XCTUnwrap(reread.page(at: 0)).annotations
        XCTAssertEqual(left.count, 1)
        XCTAssertTrue(left.first?.action is PDFActionGoTo)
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

    func testCloseReleasesOneAndOpenTwiceReuses() async throws {
        await env.unlock()
        let m = env.model
        let e1 = try await add("n.txt", Data("note".utf8))
        let e2 = try await add("m.txt", Data("other".utf8))
        let oa = await m.openInApp(e1)
        let again = await m.openInApp(e1)
        let ob = await m.openInApp(e2)
        let a = try XCTUnwrap(oa), b = try XCTUnwrap(ob)
        XCTAssertTrue(again === a, "an open file is reused, not decrypted again")
        XCTAssertEqual(m.openFiles.count, 2)
        XCTAssertEqual(a.kind, .text)
        a.close()
        XCTAssertTrue(a.isWiped)
        XCTAssertEqual(m.openFiles.map(\.id), [b.id])
        XCTAssertEqual(b.data, Data("other".utf8))
        let reopened = await m.openInApp(e1)
        XCTAssertFalse(reopened === a, "a closed file is decrypted afresh")
        XCTAssertEqual(reopened?.data, Data("note".utf8))
    }

    func testTotalOpenBytesCapped() async throws {
        await env.unlock()
        let m = env.model
        let e1 = try await add("a.txt", Data(repeating: 0x61, count: 3000))
        let e2 = try await add("b.txt", Data(repeating: 0x62, count: 3000))
        m.openLimit = 5000
        let a = await m.openInApp(e1)
        XCTAssertNotNil(a)
        let b = await m.openInApp(e2)
        XCTAssertNil(b)
        XCTAssertEqual(m.exportOffer, e2)
        XCTAssertTrue(m.openMessage?.contains("Close a viewer window") == true, m.openMessage ?? "")
        a?.close()
        let b2 = await m.openInApp(e2)
        XCTAssertNotNil(b2, "room again after a window closed")
    }

    func testLockRunsOnLockHook() async throws {
        await env.unlock()
        var called = 0
        env.model.onLock = { called += 1 }
        env.model.lock()
        XCTAssertEqual(called, 1)
    }

    /// A lock between the helper check and the start of the process: export writes nothing.
    func testLockBeforeSpawnWritesNothing() async throws {
        await env.unlock()
        let m = env.model
        let e = try await add("n.txt", Data("secret".utf8))
        let out = env.tmp + "/out"
        try FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
        env.runner.beforeSpawn = { DispatchQueue.main.sync { MainActor.assumeIsolated { m.lock() } } }
        await m.export([e], toFolder: out)
        env.runner.beforeSpawn = nil
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: out), [])
        XCTAssertEqual(m.lockState, .locked)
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
