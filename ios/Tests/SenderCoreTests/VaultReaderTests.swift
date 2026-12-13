import CryptoKit
import Foundation
import NdesCore
import Testing
@testable import SenderCore

/// The phone as a reader of the server's vault copy (SPEC 8.1), against the real `ndes` (add, push, rm) and a
/// real `ndesd` in storage mode vault. Needs NDES_TEST_BIN; skipped otherwise.
final class ReaderEnv: @unchecked Sendable {
    let bin: String
    let dir: URL
    let vault: URL
    let copy: URL
    let port = Int.random(in: 20000..<40000)
    let pass = "correct horse battery staple"
    let phoneToken = b64url(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
    let macToken = b64url(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
    var server: Process?

    init?(phoneRole: String = "upload+read") throws {
        guard let b = ProcessInfo.processInfo.environment["NDES_TEST_BIN"] else { return nil }
        bin = b
        dir = tempDir("reader")
        vault = dir.appendingPathComponent("vault")
        copy = dir.appendingPathComponent("copy")
        let inbox = dir.appendingPathComponent("inbox")
        try FileManager.default.createDirectory(at: inbox, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Env.run(b + "/ndes", ["init", vault.path, "--passphrase-stdin", "--allow-weak-passphrase"], stdin: pass + "\n").ok()
        func hash(_ t: String) -> String { SHA256.hash(data: Data(t.utf8)).map { String(format: "%02x", $0) }.joined() }
        let tokens = dir.appendingPathComponent("tokens")
        try Data("\(phoneRole) phone \(hash(phoneToken))\nboth mac \(hash(macToken))\n".utf8).write(to: tokens)
        chmod(tokens.path, 0o600)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: b + "/ndesd")
        p.arguments = ["--tokens-file", tokens.path, "--inbox", inbox.path, "--listen", "127.0.0.1:\(port)",
                       "--storage", "vault", "--vault-dir", copy.path]
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run()
        server = p
        for _ in 0..<100 {
            if let s = try? Env.connect(port) { close(s); break }
            Thread.sleep(forTimeInterval: 0.05)
        }
    }

    deinit {
        if let s = server {
            s.terminate()
            let deadline = Date().addingTimeInterval(5)
            while s.isRunning && Date() < deadline { usleep(20_000) }
            if s.isRunning { kill(s.processIdentifier, SIGKILL) }
        }
        try? FileManager.default.removeItem(at: dir)
    }

    var base: String { "http://127.0.0.1:\(port)" }

    func ndes(_ args: [String]) throws -> Env.Result {
        try Env.run(bin + "/ndes", args + ["--vault", vault.path, "--passphrase-stdin"], stdin: pass + "\n").ok()
    }

    func add(_ name: String, _ data: Data, dir sub: String = "") throws -> String {
        let src = dir.appendingPathComponent("src-" + name)
        try data.write(to: src)
        try ndes(["add", src.path, "--name", name] + (sub.isEmpty ? [] : ["--dir", sub]))
        let ls = try ndes(["ls", "--json"])
        for line in ls.out.split(separator: "\n") {
            if let o = try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], o["name"] as? String == name, let id = o["id"] as? String { return id }
        }
        throw NSError(domain: "add", code: 1)
    }

    /// The owner's Mac mirrors the vault (no key involved).
    func push() throws {
        try Env.run(bin + "/ndes", ["push", "--json", "--vault=\(vault.path)", "--server=\(base)", "--token-stdin"], stdin: macToken + "\n").ok()
    }

    func ownerVault() throws -> Vault {
        let r = try ndes(["recovery-key", "--json"])
        for line in r.out.split(separator: "\n") {
            if let o = try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], let k = o["key"] as? String { return try Vault(recoveryKey: k) }
        }
        throw NSError(domain: "recovery-key", code: 1)
    }

    /// The Mac's side of the handover: seal VK for the ticket, leave it on the server.
    func handOver(_ ticket: ReaderHandover.Ticket) async throws -> Int {
        let blob = ReaderHandover.seal(try ownerVault(), for: ticket)
        var r = URLRequest(url: URL(string: base + "/v1/vault/handover")!)
        r.httpMethod = "POST"
        r.setValue("Bearer " + macToken, forHTTPHeaderField: "Authorization")
        r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        r.httpBody = try JSONSerialization.data(withJSONObject: ["id": ticket.id, "label": ticket.label, "blob": Data(blob).base64EncodedString()])
        let (_, resp) = try await URLSession(configuration: .ephemeral).data(for: r)
        return (resp as! HTTPURLResponse).statusCode
    }

    func reader(token: String? = nil) throws -> VaultReader {
        VaultReader(transport: HTTPReaderTransport(server: try ServerURL.parseForTests(base), token: token ?? phoneToken))
    }
}

@Suite(.serialized) struct VaultReaderTests {
    @Test func phoneGetsTheKeyListsAndReads() async throws {
        guard let env = try ReaderEnv() else { return }
        let small = Data("hello from the vault\n".utf8)
        let big = pattern(300_000, seed: 7)
        _ = try env.add("note.txt", small, dir: "notes")
        let bigID = try env.add("clip.mov", big, dir: "video")
        try env.push()

        // The key, once, only for this phone.
        let ticket = try ReaderHandover.Ticket.make(label: "phone")
        #expect(try await env.handOver(ticket) == 201)
        let reader = try env.reader()
        await #expect(throws: ReaderFailure.keyExpired) { _ = try await reader.fetchKey(ticket, serverLabel: "another-phone") }
        let vault = try await reader.fetchKey(ticket, serverLabel: "phone")
        #expect(vault.exportVK() == (try env.ownerVault()).exportVK())
        await #expect(throws: ReaderFailure.keyExpired) { _ = try await reader.fetchKey(ticket, serverLabel: "phone") }

        // Listing: names and folders come from the encrypted metadata.
        let list = try await reader.list(vault)
        #expect(list.unreadable == 0)
        #expect(list.entries.map(\.name) == ["note.txt", "clip.mov"])
        #expect(list.entries.map(\.dir) == ["notes", "video"])
        let note = list.entries[0], clip = list.entries[1]
        #expect(clip.id == bigID && clip.size == Int64(big.count))

        // Whole and ranged reads.
        #expect(try await reader.readAll(note, vault: vault) == small)
        #expect(try await reader.readAll(clip, vault: vault) == big)
        for r in [0..<10, 65_530..<65_550, 100_000..<250_000, 299_990..<300_000, 299_990..<400_000] as [Range<Int64>] {
            let got = try await reader.read(clip, vault: vault, range: r)
            #expect(got == big.subdata(in: Int(r.lowerBound)..<min(big.count, Int(r.upperBound))), "range \(r)")
        }

        // A deleted file disappears after the next push (its tombstone travels with it).
        try env.ndes(["rm", bigID])
        try env.push()
        #expect(try await reader.list(vault).entries.map(\.name) == ["note.txt"])
    }

    @Test func aChangedByteOnTheServerIsCaught() async throws {
        guard let env = try ReaderEnv() else { return }
        _ = try env.add("photo.jpg", pattern(200_000, seed: 3))
        try env.push()
        let vault = try env.ownerVault()
        let reader = try env.reader()
        let entry = try #require(try await reader.list(vault).entries.first)
        let file = env.copy.appendingPathComponent(entry.path)
        var bytes = try Data(contentsOf: file)
        bytes[bytes.count - 100] ^= 0x01
        try bytes.write(to: file)
        await #expect(throws: ReaderFailure.damaged) { _ = try await reader.readAll(entry, vault: vault) }
        // The start still reads: only the damaged chunk fails.
        #expect(try await reader.read(entry, vault: vault, range: 0..<1000).count == 1000)

        // Cut short: the final chunk is missing, and a read to the end notices.
        try bytes.prefix(Int(entry.storedSize) - 70_000).write(to: file)
        await #expect(throws: ReaderFailure.damaged) { _ = try await reader.readAll(entry, vault: vault) }
    }

    @Test func aPhoneWithoutReadAccessIsRefused() async throws {
        guard let env = try ReaderEnv(phoneRole: "upload") else { return }
        _ = try env.add("a.txt", Data("a".utf8))
        try env.push()
        let reader = try env.reader()
        await #expect(throws: ReaderFailure.notAllowed) { _ = try await reader.list(try env.ownerVault()) }
        // The Mac can't leave a key for a phone that may not read.
        let refused = try await env.handOver(try ReaderHandover.Ticket.make(label: "phone"))
        #expect(!(200...299).contains(refused))
    }

    /// A file the phone sent shows up for a reader at once, from the inbox, before the Mac brings it into the
    /// vault; afterwards it is a normal vault file, shown once.
    @Test func filesWaitingInTheInboxAreShown() async throws {
        guard let env = try ReaderEnv() else { return }
        let payload = try Env.deviceAdd(bin: env.bin, vault: env.vault, pass: env.pass, label: "phone")
        try env.push()
        let content = pattern(150_000, seed: 9)
        let sealer = InboxSealer(inboxPub: payload.inboxPub, deviceID: payload.deviceID, kAuthBytes: payload.kAuth)
        let out = DataOutput()
        let id = try sealer.seal(plaintext: DataInput(content), metadata: try Metadata(name: "beach.jpg", dir: "camera", mtime: 1_700_000_000_000_000_000, mime: "image/jpeg", rev: 1, size: Int64(content.count)), to: out)
        var put = URLRequest(url: URL(string: env.base + "/inbox/" + id.hex)!)
        put.httpMethod = "PUT"
        put.setValue("Bearer " + env.phoneToken, forHTTPHeaderField: "Authorization")
        let (_, resp) = try await URLSession(configuration: .ephemeral).upload(for: put, from: out.data)
        #expect((resp as! HTTPURLResponse).statusCode == 201)

        let vault = try env.ownerVault()
        let reader = try env.reader()
        let waiting = try await reader.list(vault)
        #expect(waiting.unreadable == 0)
        let e = try #require(waiting.entries.first)
        #expect(waiting.entries.count == 1 && e.pending && e.name == "beach.jpg" && e.dir == "phone/camera" && e.sender == "phone")
        #expect(try await reader.readAll(e, vault: vault) == content)
        #expect(try await reader.read(e, vault: vault, range: 1000..<2000) == content.subdata(in: 1000..<2000))

        // The Mac brings it in and pushes: the same file, now from the vault copy.
        try Env.run(env.bin + "/ndes", ["pull", "--vault", env.vault.path, "--server", env.base, "--passphrase-stdin", "--token-stdin"],
                    stdin: env.pass + "\n" + env.macToken + "\n").ok()
        try env.push()
        let after = try await reader.list(vault)
        let f = try #require(after.entries.first)
        #expect(after.entries.count == 1 && !f.pending && f.name == "beach.jpg" && f.dir == "phone/camera")
        #expect(try await reader.readAll(f, vault: vault) == content)
    }

    @Test func keyStoreFake() async throws {
        let s = MemoryReaderKey()
        #expect(!s.hasKey())
        try s.save(Array(repeating: 7, count: 32))
        #expect(s.hasKey())
        s.approve = false
        #expect(try await s.load(reason: "test") == nil)
        s.approve = true
        #expect(try await s.load(reason: "test") == Array(repeating: 7, count: 32))
        s.delete()
        #expect(!s.hasKey())
    }
}
