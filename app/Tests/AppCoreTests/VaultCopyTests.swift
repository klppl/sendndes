import CryptoKit
import NdesCore
import XCTest
@testable import AppCore

let readerToken = "reader-token-0123456789abcdef0123456789ab"

/// The vault copy end to end: the Mac pushes to a real ndesd in storage mode vault, gives a reader the key,
/// and the reader (played here with URLSession and NdesCore, as the phone does it) lists and streams a file.
@MainActor
final class VaultCopyTests: XCTestCase {
    var env: Env!

    override func setUpWithError() throws {
        env = try Env(startServer: false)
        let hash = SHA256.hash(data: Data(readerToken.utf8)).map { String(format: "%02x", $0) }.joined()
        let tokens = env.tmp + "/ndesd.tokens"
        let h = try FileHandle(forWritingTo: URL(fileURLWithPath: tokens))
        h.seekToEndOfFile()
        h.write(Data("upload reader \(hash)\n".utf8))
        try h.close()
        try env.startServerProcess(extraArgs: ["--storage", "vault", "--vault-dir", env.tmp + "/copy", "--pairing"])
    }

    override func tearDown() async throws { env?.teardown() }

    private func call(_ method: String, _ path: String, token: String, range: String? = nil) async throws -> (Int, Data) {
        var r = URLRequest(url: URL(string: "http://127.0.0.1:\(env.port)" + path)!)
        r.httpMethod = method
        r.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        if let range { r.setValue(range, forHTTPHeaderField: "Range") }
        let (d, resp) = try await URLSession(configuration: .ephemeral).data(for: r)
        return ((resp as! HTTPURLResponse).statusCode, d)
    }

    private func copyFiles() -> [String: Data] {
        var out: [String: Data] = [:]
        let base = env.tmp + "/copy"
        for p in (FileManager.default.subpaths(atPath: base) ?? []) where p == "vault.json" || p.hasSuffix(".obj") || p.hasSuffix(".rec") {
            out[p] = FileManager.default.contents(atPath: base + "/" + p)
        }
        return out
    }

    private func vaultFiles() -> [String: Data] {
        var out: [String: Data] = [:]
        for p in (FileManager.default.subpaths(atPath: env.vault) ?? []) where p == "vault.json" || p.hasSuffix(".obj") || p.hasSuffix(".rec") {
            out[p] = FileManager.default.contents(atPath: env.vault + "/" + p)
        }
        return out
    }

    func testPushGiveKeyReadAndRevoke() async throws {
        let m = env.model
        await env.unlock()
        XCTAssertEqual(m.lockState, .unlocked)
        let content = Data((0..<150_000).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        m.addToVault(urls: [env.writeSource("film.mov", content)])
        await m.waitForAdds()

        // The Mac mirrors its vault.
        await m.pushVaultCopy()
        XCTAssertNil(m.pushMessage)
        XCTAssertEqual(m.vaultCopy, .offered)
        XCTAssertNotNil(m.pushSummary)
        XCTAssertEqual(copyFiles(), vaultFiles())
        XCTAssertTrue(copyFiles().keys.contains { $0.hasSuffix(".obj") })

        // The phone may not read yet.
        var (status, _) = try await call("GET", "/v1/vault/index", token: readerToken)
        XCTAssertEqual(status, 403)
        await m.showReaderKey(for: "reader")
        XCTAssertNil(m.readerHandover, "no key for a device that may not read")

        // Allow it, give it the key.
        await m.setReadAccess("reader", allow: true)
        XCTAssertEqual(m.deviceList.first { $0.label == "reader" }?.read, true)
        await m.showReaderKey(for: "reader")
        let shown = try XCTUnwrap(m.readerHandover, m.readerMessage ?? "")
        let ticket = try ReaderHandover.Ticket.parse(shown.payload)
        (status, _) = try await call("GET", "/v1/vault/handover/\(ticket.id)", token: goodToken)
        XCTAssertEqual(status, 403, "the owner's own token cannot collect it")
        let (s2, body) = try await call("GET", "/v1/vault/handover/\(ticket.id)", token: readerToken)
        XCTAssertEqual(s2, 200)
        let blob = try XCTUnwrap(Data(base64Encoded: (try JSONSerialization.jsonObject(with: body) as! [String: String])["blob"]!))
        let phoneVault = try ReaderHandover.open([UInt8](blob), with: ticket)
        XCTAssertEqual(phoneVault.recoveryKey, m.keyBox.get())
        (status, _) = try await call("GET", "/v1/vault/handover/\(ticket.id)", token: readerToken)
        XCTAssertEqual(status, 404, "only once")

        // The phone lists the vault from the index and streams the file chunk by chunk.
        let (s3, idxData) = try await call("GET", "/v1/vault/index", token: readerToken)
        XCTAssertEqual(s3, 200)
        let idx = try JSONSerialization.jsonObject(with: idxData) as! [String: Any]
        let objects = idx["objects"] as! [[String: Any]]
        XCTAssertEqual(objects.count, 1)
        let o = objects[0]
        let path = o["path"] as! String
        let seeker = try phoneVault.seekObject(header: Data(base64Encoded: o["header"] as! String)!,
                                               totalLength: (o["size"] as! NSNumber).int64Value,
                                               expected: try FileID(objectPath: path))
        XCTAssertEqual(seeker.metadata.name, "film.mov")
        var streamed = Data()
        for c in 0..<seeker.chunkCount {
            let r = seeker.storedRange(ofChunk: c)
            let (s, part) = try await call("GET", "/v1/vault/file/" + path, token: readerToken, range: "bytes=\(r.lowerBound)-\(r.upperBound - 1)")
            XCTAssertEqual(s, 206)
            streamed.append(try seeker.open(chunk: c, stored: part))
        }
        XCTAssertEqual(streamed, content)

        // The phone cannot write or delete.
        (status, _) = try await call("DELETE", "/v1/vault/file/" + path, token: readerToken)
        XCTAssertEqual(status, 403)

        // Delete on the Mac: the next push removes it from the server.
        let e = try XCTUnwrap(m.entries.first)
        await m.delete(e)
        await m.pushVaultCopy()
        XCTAssertEqual(copyFiles(), vaultFiles())
        XCTAssertFalse(copyFiles().keys.contains { $0.hasSuffix(".obj") })

        // Withdraw reading: the server stops serving the phone.
        await m.setReadAccess("reader", allow: false)
        (status, _) = try await call("GET", "/v1/vault/files", token: readerToken)
        XCTAssertEqual(status, 403)

        // Locking clears a key QR that is on screen.
        await m.setReadAccess("reader", allow: true)
        await m.showReaderKey(for: "reader")
        XCTAssertNotNil(m.readerHandover)
        m.lock()
        XCTAssertNil(m.readerHandover)
    }

    func testInboxServerIsReportedAsNoCopy() async throws {
        env.stopServer()
        try env.startServerProcess()
        await env.unlock()
        await env.model.pushVaultCopy()
        XCTAssertEqual(env.model.vaultCopy, .notOffered)
        XCTAssertTrue(env.model.pushMessage?.contains("storage mode is inbox") == true)
    }
}
