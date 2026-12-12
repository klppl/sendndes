import Foundation
import Testing
@testable import NdesCore

@Suite struct NegativeTests {
    nonisolated(unsafe) static let cases = vectors["negative"] as! [JSONObject]

    /// Runs one negative case the way a reader meets it and returns the error class.
    static func classOf(_ n: JSONObject) -> String? {
        let data = vfile(n["file"] as! String)
        switch n["kind"] as! String {
        case "vault":
            let secret = n["device_secret"].map { hex($0) }
            return errorClass {
                // The vectors are checked at the production m_kib floor, also in a test build.
                let cfg = try VaultConfig.parse(data, mKiBFloor: KDFParams.productionMinMKiB)
                var pw = try Passphrase.normalizedUTF8(bytes: Array((n["passphrase"] as! String).utf8))
                defer { wipe(&pw) }
                _ = try Vault.unlock(config: cfg, normalizedPassphrase: pw, deviceSecret: secret)
            }
        case "object":
            return errorClass {
                let id = try FileID(objectPath: n["path"] as! String)
                try testVault.verifyObject(DataInput(data), expected: id)
            }
        case "inbox":
            return errorClass {
                let id = try FileID(inboxPath: n["path"] as! String)
                try testVault.ingest(inbox: DataInput(data), expected: id, state: testState, to: DiscardOutput())
            }
        case "record":
            return errorClass {
                let id = try FileID(recordPath: n["path"] as! String)
                _ = try testVault.openRecord(data, expected: id)
            }
        default:
            return "unknown kind"
        }
    }

    @Test(arguments: cases.indices)
    func rejectedWithExpectedClass(_ i: Int) {
        let n = NegativeTests.cases[i]
        #expect(NegativeTests.classOf(n) == n["expect"] as? String, "\(n["name"]!): \(n["description"]!)")
    }

    /// Metadata negatives: check the plaintext the vector lists, too.
    @Test(arguments: cases.indices.filter { cases[$0]["meta_plaintext"] != nil })
    func metadataPlaintextRejected(_ i: Int) throws {
        let n = NegativeTests.cases[i]
        let pt = hex(n["meta_plaintext"])
        #expect(errorClass { _ = try Metadata.parse(padded: pt) } == "metadata", "\(n["name"]!)")
        // And the object's meta_blob really decrypts to it.
        let id = try FileID(objectPath: n["path"] as! String)
        let h = try FileHeader.read(DataInput(vfile(n["file"] as! String)), kind: .object, expected: id)
        let fk = try testVault.unwrapFK(h)
        #expect([UInt8](try h.openMetadataBytes(FileKeys(fk: fk).meta)) == pt)
    }

    /// Reading an inbox file (without ingesting it) rejects the inbox
    /// negatives with the same class, except a replay, which only ingest refuses.
    @Test(arguments: cases.indices.filter { cases[$0]["kind"] as! String == "inbox" && cases[$0]["expect"] as! String != "tombstoned" })
    func openInboxRejects(_ i: Int) {
        let n = NegativeTests.cases[i]
        let got = errorClass {
            let id = try FileID(inboxPath: n["path"] as! String)
            let r = try testVault.openInbox(DataInput(vfile(n["file"] as! String)), expected: id, state: testState)
            try r.decryptAll(to: DiscardOutput())
        }
        #expect(got == n["expect"] as? String, "\(n["name"]!)")
    }

    /// A record that fails is skipped by loadState, never merged.
    @Test func badRecordsAreSkipped() {
        let recs = NegativeTests.cases.filter { $0["kind"] as! String == "record" }
        let candidates = recs.map { n in
            let d = vfile(n["file"] as! String)
            return RecoveryCandidate(path: n["path"] as! String) { DataInput(d) }
        }
        let (st, skipped) = testVault.loadState(candidates)
        #expect(skipped.count == recs.count)
        #expect(st.allDevices.isEmpty)
    }
}
