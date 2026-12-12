import Foundation
import Testing
@testable import NdesCore

@Suite struct ObjectSeekerTests {
    /// Every vector object read chunk by chunk, out of order, gives the same content as the sequential reader.
    @Test(arguments: ObjectTests.objects.indices)
    func randomAccessMatchesSequential(_ i: Int) throws {
        let o = ObjectTests.objects[i]
        let file = vfile(o["file"] as! String)
        let expected = try FileID(objectPath: o["path"] as! String)
        let reader = try testVault.openObject(DataInput(file), expected: expected)
        let headerLen = Int(reader.header.fixed.count + reader.header.metaLen)
        let seeker = try testVault.seekObject(header: file.prefix(headerLen), totalLength: Int64(file.count), expected: expected)
        #expect(seeker.metadata == reader.metadata)
        #expect(seeker.headerLength == Int64(headerLen))
        var parts = [Int64: Data]()
        for c in (0..<seeker.chunkCount).reversed() {
            let r = seeker.storedRange(ofChunk: c)
            parts[c] = try seeker.open(chunk: c, stored: file.subdata(in: Int(r.lowerBound)..<Int(r.upperBound)))
        }
        var all = Data()
        for c in 0..<seeker.chunkCount { all.append(parts[c]!) }
        #expect(all == vfile(o["plaintext_file"] as! String))
        #expect(seeker.chunk(containing: 0) == 0)
        #expect(seeker.chunk(containing: Int64.max / 2) == seeker.chunkCount - 1)
    }

    @Test func refusesMovedFlippedAndWrongLengthChunks() throws {
        let plain = Data((0..<200_000).map { UInt8(truncatingIfNeeded: $0 &* 7) })
        let out = DataOutput()
        let meta = try Metadata(name: "v.mp4", dir: "", mtime: 1, mime: "", rev: 1, size: Int64(plain.count))
        let id = try testVault.writeObject(plaintext: DataInput(plain), metadata: meta, to: out)
        let file = out.data
        let reader = try testVault.openObject(DataInput(file), expected: id)
        let headerLen = reader.header.fixed.count + reader.header.metaLen
        let s = try testVault.seekObject(header: file.prefix(headerLen), totalLength: Int64(file.count), expected: id)
        #expect(s.chunkCount == 4)
        func stored(_ c: Int64) -> Data { let r = s.storedRange(ofChunk: c); return file.subdata(in: Int(r.lowerBound)..<Int(r.upperBound)) }
        #expect(try s.open(chunk: 1, stored: stored(1)) == plain.subdata(in: 65536..<131072))
        #expect(throws: NdesError.self) { try s.open(chunk: 1, stored: stored(2)) }   // moved
        var flipped = stored(0); flipped[5] ^= 1
        #expect(throws: NdesError.self) { try s.open(chunk: 0, stored: flipped) }
        #expect(throws: NdesError.self) { try s.open(chunk: 0, stored: stored(0).dropLast()) }
        #expect(throws: NdesError.self) { try s.open(chunk: 9, stored: stored(0)) }
        // A server that reports a shorter file: the last chunk it claims is not the real last one.
        let cut = Int64(headerLen) + 2 * 65552 + 16 + 4096
        #expect(throws: Error.self) {
            let t = try testVault.seekObject(header: file.prefix(headerLen), totalLength: cut, expected: id)
            let r = t.storedRange(ofChunk: t.chunkCount - 1)
            _ = try t.open(chunk: t.chunkCount - 1, stored: file.subdata(in: Int(r.lowerBound)..<Int(r.upperBound)))
        }
        // Another vault cannot open it.
        let other = try Vault(vk: [UInt8](repeating: 9, count: 32))
        #expect(throws: NdesError.self) { try other.seekObject(header: file.prefix(headerLen), totalLength: Int64(file.count), expected: id) }
    }
}

@Suite struct ReaderHandoverTests {
    @Test func roundTrip() throws {
        let ticket = try ReaderHandover.Ticket.make(label: "iphone")
        let text = ticket.serialized()
        #expect(text.hasPrefix("ndes-reader1:"))
        #expect(!ticket.description.contains(Base64.encodeURLUnpadded(ticket.transferKey)))
        let scanned = try ReaderHandover.Ticket.parse(text)
        #expect(scanned == ticket)
        #expect(scanned.id.count == 32 && scanned.id == ticket.id)
        let blob = ReaderHandover.seal(testVault, for: ticket)
        #expect(blob.count == ReaderHandover.blobSize)
        let vault = try ReaderHandover.open(blob, with: scanned)
        #expect(vault.exportVK() == testVault.exportVK())
        // Fresh randomness every time.
        #expect(ReaderHandover.seal(testVault, for: ticket) != blob)
        #expect(try ReaderHandover.Ticket.make(label: "iphone").id != ticket.id)
    }

    @Test func refusesOtherTicketsLabelsAndTampering() throws {
        let ticket = try ReaderHandover.Ticket.make(label: "iphone")
        let blob = ReaderHandover.seal(testVault, for: ticket)
        let other = try ReaderHandover.Ticket.make(label: "iphone")
        #expect(throws: ReaderHandover.Failure.wrongTicket) { try ReaderHandover.open(blob, with: other) }
        let relabeled = ReaderHandover.Ticket(label: "ipad", transferKey: ticket.transferKey)
        #expect(throws: ReaderHandover.Failure.wrongTicket) { try ReaderHandover.open(blob, with: relabeled) }
        var bad = blob; bad[20] ^= 1
        #expect(throws: ReaderHandover.Failure.wrongTicket) { try ReaderHandover.open(bad, with: ticket) }
        #expect(throws: ReaderHandover.Failure.wrongTicket) { try ReaderHandover.open(Array(blob.dropLast()), with: ticket) }
    }

    @Test func parserIsStrict() throws {
        let good = try ReaderHandover.Ticket.make(label: "iphone").serialized()
        let body = String(good.dropFirst(ReaderHandover.prefix.count))
        let json = String(decoding: Base64.decodeURLUnpadded(Array(body.utf8))!, as: UTF8.self)
        func enc(_ s: String) -> String { ReaderHandover.prefix + Base64.encodeURLUnpadded(Array(s.utf8)) }
        #expect(throws: ReaderHandover.Failure.notATicket) { try ReaderHandover.Ticket.parse("ndes-sender3:" + body) }
        #expect(throws: (any Error).self) { try ReaderHandover.Ticket.parse(enc(json.replacingOccurrences(of: ",", with: ", "))) }
        #expect(throws: ReaderHandover.Failure.unsupportedVersion) { try ReaderHandover.Ticket.parse(enc(json.replacingOccurrences(of: "\"v\":1", with: "\"v\":2"))) }
        #expect(throws: (any Error).self) { try ReaderHandover.Ticket.parse(enc(json.replacingOccurrences(of: "iphone", with: "../x"))) }
        #expect(throws: (any Error).self) { try ReaderHandover.Ticket.parse(good + "A") }
        #expect(throws: ReaderHandover.Failure.badField("label")) { try ReaderHandover.Ticket.make(label: "") }
    }
}
