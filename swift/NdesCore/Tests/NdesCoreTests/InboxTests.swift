import CryptoKit
import Foundation
import Testing
@testable import NdesCore

@Suite struct InboxTests {
    nonisolated(unsafe) static let ib = (vectors["inbox"] as! [JSONObject])[0]
    var ib: JSONObject { InboxTests.ib }
    var ingest: JSONObject { ib["ingest"] as! JSONObject }
    var inboxFile: Data { vfile(ib["file"] as! String) }
    var ingestedFile: Data { vfile(ingest["file"] as! String) }
    var expected: FileID { try! FileID(inboxPath: ib["path"] as! String) }
    var objectID: FileID { try! FileID(objectPath: ingest["path"] as! String) }
    var phone: DeviceID { try! DeviceID(hex: ib["device_id"] as! String) }

    @Test func opensInboxVector() throws {
        #expect(sha256hex(inboxFile) == ib["file_sha256"] as! String)
        let r = try testVault.openInbox(DataInput(inboxFile), expected: expected, state: testState)
        #expect(r.metadata == storedMetadata(ib["meta"] as! JSONObject))
        #expect(r.plaintextLength == Int64(ib["plaintext_len"] as! Int))
        #expect(r.sender.label == "phone")
        #expect(r.sender.id == phone)
        #expect(r.objectID == objectID)
        #expect(r.objectID.hex == ingest["object_id"] as! String)
        let out = DataOutput()
        try r.decryptAll(to: out)
        #expect(out.data == vfile(ib["plaintext_file"] as! String))

        #expect(keyBytes(r.keys.fk) == hex(ib["fk"]))
        #expect(keyBytes(r.keys.content) == hex(ib["k_content"]))
        #expect(keyBytes(r.keys.meta) == hex(ib["k_meta"]))
        #expect(r.header.deviceID == phone)
        #expect(r.header.ephPub == hex(ib["eph_pub"]))
        #expect(r.header.metaBlob == hex(ib["meta_blob"]))
        #expect(r.header.prefix == hex(ib["meta_aad"]))
        #expect(Array(inboxFile.prefix(hex(ib["header"]).count)) == hex(ib["header"]))
    }

    @Test func intermediateValues() throws {
        var eph = hex(ib["eph_priv"])
        let priv = try X25519.privateKey(&eph)
        #expect([UInt8](priv.publicKey.rawRepresentation) == hex(ib["eph_pub"]))
        let dh = try X25519.sharedSecret(priv, hex(ib["inbox_pub"]))
        #expect(dh == hex(ib["dh"]))
        // Both sides agree.
        #expect(try X25519.sharedSecret(testVault.inboxPrivateKey, hex(ib["eph_pub"])) == dh)
        let kAuth = testVault.senderKey(phone)
        #expect(keyBytes(kAuth) == hex(ib["k_auth"]))
        #expect(dh + keyBytes(kAuth) == hex(ib["hkdf_ikm"]))
        #expect(hex(ib["eph_pub"]) + testVault.inboxPublicKey + phone.bytes == hex(ib["hkdf_salt"]))
        let fk = inboxFK(dh: dh, kAuth: kAuth, ephPub: hex(ib["eph_pub"]), inboxPub: testVault.inboxPublicKey, device: phone)
        #expect(keyBytes(fk) == hex(ib["fk"]))
    }

    @Test func allZeroSharedSecretRejected() throws {
        // Low-order points give an all-zero X25519 result.
        let lowOrder: [[UInt8]] = [
            [UInt8](repeating: 0, count: 32),
            [1] + [UInt8](repeating: 0, count: 31),
        ]
        for p in lowOrder {
            #expect(errorClass { _ = try X25519.sharedSecret(testVault.inboxPrivateKey, p) } == "malformed")
        }
    }

    @Test func ingestedObjectVector() throws {
        #expect(sha256hex(ingestedFile) == ingest["file_sha256"] as! String)
        #expect(testVault.ingestID(expected) == objectID)
        let out = DataOutput()
        let reader = try testVault.openObject(DataInput(ingestedFile), expected: objectID)
        let m = reader.metadata
        #expect(m == storedMetadata(ingest["meta"] as! JSONObject))
        #expect(m.dir == "Inbox/phone/Scans")
        try reader.decryptAll(to: out)
        #expect(out.data == vfile(ib["plaintext_file"] as! String))
        #expect(keyBytes(try testVault.unwrapFK(reader.header)) == hex(ingest["fk"]))
        #expect(Array(ingestedFile.prefix(hex(ingest["header"]).count)) == hex(ingest["header"]))
        #expect([UInt8](try reader.header.openMetadataBytes(FileKeys(fk: testVault.unwrapFK(reader.header)).meta)) == hex(ingest["meta_plaintext"]))
    }

    #if NDES_TESTVECTORS
    @Test func sealReproducesInboxFile() throws {
        let out = DataOutput()
        let d = deviceVector("phone")
        let sealer = InboxSealer(inboxPub: hex(vaultVector["inbox_pub"]), deviceID: try DeviceID(hex: d["device_id"] as! String),
                                 kAuthBytes: hex(d["k_auth"]))
        let (id, source) = try TestHooks.withFixedRandom([
            .fileID: [hex(ib["file_id"])],
            .ephemeralKey: [hex(ib["eph_priv"])],
            .metaNonce: [hex(ib["meta_nonce"])],
        ]) {
            try sealer.seal(plaintext: DataInput(vfile(ib["plaintext_file"] as! String)),
                            metadata: storedMetadata(ib["meta"] as! JSONObject), to: out)
        }
        #expect(source.isExhausted)
        #expect(id.inboxName == ib["path"] as! String)
        #expect(out.data == inboxFile)
        // The vault's own sealer for that device is the same.
        let out2 = DataOutput()
        _ = try TestHooks.withFixedRandom([
            .fileID: [hex(ib["file_id"])], .ephemeralKey: [hex(ib["eph_priv"])], .metaNonce: [hex(ib["meta_nonce"])],
        ]) {
            try testVault.makeInboxSealer(deviceID: phone).seal(plaintext: DataInput(vfile(ib["plaintext_file"] as! String)),
                                                                metadata: storedMetadata(ib["meta"] as! JSONObject), to: out2)
        }
        #expect(out2.data == inboxFile)
    }

    @Test func ingestReproducesObject() throws {
        let out = DataOutput()
        let (r, source) = try TestHooks.withFixedRandom([
            .fk: [hex(ingest["fk"])],
            .fkWrapNonce: [hex(ingest["wrap_nonce"])],
            .metaNonce: [hex(ingest["meta_nonce"])],
        ]) {
            try testVault.ingest(inbox: DataInput(inboxFile), expected: expected, state: testState, to: out)
        }
        #expect(source.isExhausted)
        #expect(r.objectID == objectID)
        #expect(r.metadata == storedMetadata(ingest["meta"] as! JSONObject))
        #expect(out.data == ingestedFile)
    }
    #endif

    /// Ingest re-encrypts (M2): nothing of the inbox file's ciphertext survives.
    @Test func ingestReencrypts() throws {
        let out = DataOutput()
        let r = try testVault.ingest(inbox: DataInput(inboxFile), expected: expected, state: testState, to: out)
        #expect(r.objectID == objectID)
        #expect(out.data.count == ingestedFile.count)
        #expect(out.data.prefix(22) == ingestedFile.prefix(22))
        #expect(out.data.suffix(16) != ingestedFile.suffix(16))
        #expect(out.data.suffix(16) != inboxFile.suffix(16))
        let plain = DataOutput()
        try testVault.decryptObject(DataInput(out.data), expected: objectID, to: plain)
        #expect(plain.data == vfile(ib["plaintext_file"] as! String))
    }

    @Test func ingestRefusesATombstonedID() throws {
        var st = testState
        st.add(.tombstone(objectID), recordID: try FileID(recordPath: "state/00000000000000000000000000000000.rec"))
        #expect(errorClass { _ = try testVault.ingest(inbox: DataInput(inboxFile), expected: expected, state: st, to: DiscardOutput()) } == "tombstoned")
        #expect(errorClass { _ = try testVault.compareIngested(inbox: DataInput(inboxFile), existingObject: DataInput(ingestedFile),
                                                               expected: expected, state: st) } == "tombstoned")
    }

    @Test func unknownAndRevokedDevices() throws {
        #expect(errorClass { _ = try testVault.openInbox(DataInput(inboxFile), expected: expected, state: VaultState()) } == "unknown_device")
        var st = testState
        st.add(.revoke(phone), recordID: try FileID(recordPath: "state/ffffffffffffffffffffffffffffffff.rec"))
        #expect(errorClass { _ = try testVault.openInbox(DataInput(inboxFile), expected: expected, state: st) } == "revoked_device")
    }

    @Test func alreadyIngestedComparison() throws {
        #expect(try testVault.compareIngested(inbox: DataInput(inboxFile), existingObject: DataInput(ingestedFile),
                                              expected: expected, state: testState) == .alreadyIngested)
        // A rename (new meta_blob, same FK and chunks) still counts as ingested.
        let r = try testVault.openObject(DataInput(ingestedFile), expected: objectID)
        let fk = try testVault.unwrapFK(r.header)
        let renamed = try Metadata(name: "renamed.pdf", dir: "", mtime: 1, mime: "", rev: 2, size: r.metadata.size)
        let blob = try sealMetadata(renamed, key: FileKeys(fk: fk).meta, kind: .object, fileID: objectID)
        var obj = [UInt8](ingestedFile)
        obj.replaceSubrange(86..<(86 + blob.count), with: blob)
        #expect(try testVault.compareIngested(inbox: DataInput(inboxFile), existingObject: DataInput(obj),
                                              expected: expected, state: testState) == .alreadyIngested)
        // A fresh ingest (another FK, same content) is also the same content.
        let again = DataOutput()
        try testVault.ingest(inbox: DataInput(inboxFile), expected: expected, state: testState, to: again)
        #expect(try testVault.compareIngested(inbox: DataInput(inboxFile), existingObject: DataInput(again.data),
                                              expected: expected, state: testState) == .alreadyIngested)

        // A flipped chunk bit in the object is a conflict.
        var flipped = [UInt8](ingestedFile)
        flipped[flipped.count - 1] ^= 1
        #expect(try testVault.compareIngested(inbox: DataInput(inboxFile), existingObject: DataInput(flipped),
                                              expected: expected, state: testState) == .conflict)
        // Other content at that id is a conflict.
        let other = DataOutput()
        let fresh = SymmetricKey(size: .bits256)
        let keys = FileKeys(fk: fresh)
        let m = try Metadata(name: "x", dir: "", mtime: 0, mime: "", rev: 1, size: r.metadata.size)
        let mb = try sealMetadata(m, key: keys.meta, kind: .object, fileID: objectID)
        try other.write(Data(testVault.objectHeader(fileID: objectID, fk: fresh, metaLen: mb.count)))
        try other.write(Data(mb))
        try encryptChunks(from: DataInput(pattern(Int(r.metadata.size))), size: r.metadata.size, key: keys.content, fileID: objectID, to: other)
        _ = try testVault.verifyObject(DataInput(other.data), expected: objectID)
        #expect(try testVault.compareIngested(inbox: DataInput(inboxFile), existingObject: DataInput(other.data),
                                              expected: expected, state: testState) == .conflict)
    }

    @Test func alreadyIngestedRequiresAuthenticInbox() throws {
        var badMeta = [UInt8](inboxFile)
        badMeta[74] ^= 1
        var badChunk = [UInt8](inboxFile)
        badChunk[badChunk.count - 1] ^= 1
        for bad in [badMeta, badChunk] {
            #expect(errorClass {
                _ = try testVault.compareIngested(inbox: DataInput(bad), existingObject: DataInput(ingestedFile),
                                                  expected: expected, state: testState)
            } == "auth")
        }
    }

    /// A sender built from a pairing payload seals files the vault reads as that device's.
    @Test func sealerFromPayload() throws {
        let tablet = deviceVector("tablet")
        let payload = try PairingPayload(url: "https://inbox.example.com", inboxPub: testVault.inboxPublicKey,
                                         deviceID: DeviceID(hex: tablet["device_id"] as! String),
                                         kAuth: hex(tablet["k_auth"]), label: "tablet")
        let parsed = try PairingPayload.parse(payload.serialized())
        let plain = Data("standalone inbox sealer test".utf8)
        let meta = try Metadata(name: "test.txt", dir: "sub", mtime: 1234567, mime: "text/plain", rev: 1, size: Int64(plain.count))
        let out = DataOutput()
        let fileID = try parsed.makeSealer().seal(plaintext: DataInput(plain), metadata: meta, to: out)
        #expect(out.data.count >= 74)
        let reader = try testVault.openInbox(DataInput(out.data), expected: fileID, state: testState)
        #expect(reader.sender.label == "tablet.Kitchen_2-abcdefghijklmno")
        #expect(reader.metadata == meta)
        let dec = DataOutput()
        try reader.decryptAll(to: dec)
        #expect(dec.data == plain)
        // Another device's key under this device_id does not authenticate.
        let phoneKey = hex(deviceVector("phone")["k_auth"])
        let wrong = InboxSealer(inboxPub: testVault.inboxPublicKey, deviceID: parsed.deviceID, kAuthBytes: phoneKey)
        let out2 = DataOutput()
        let id2 = try wrong.seal(plaintext: DataInput(plain), metadata: meta, to: out2)
        #expect(errorClass { _ = try testVault.openInbox(DataInput(out2.data), expected: id2, state: testState) } == "auth")
    }
}
