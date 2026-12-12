import Foundation
import Testing
@testable import NdesCore

@Suite struct StateTests {
    @Test(arguments: stateVectors.indices)
    func opensRecordVector(_ i: Int) throws {
        let r = stateVectors[i]
        let file = vfile(r["file"] as! String)
        #expect([UInt8](file) == hex(r["file_hex"]))
        #expect(file.count == StateRecord.fileSize && file.count == 114)
        let id = try FileID(recordPath: r["path"] as! String)
        #expect(id.hex == r["record_id"] as! String)
        #expect(id.recordPath == r["path"] as! String)
        #expect(Array(file.prefix(22)) == hex(r["aad"]))
        let rec = try testVault.openRecord(file, expected: id)
        #expect(try rec.encode() == hex(r["plaintext"]))
        switch r["type"] as! String {
        case "device":
            #expect(rec == .device(id: try DeviceID(hex: r["device_id"] as! String), label: r["label"] as! String,
                                   created: i64(r["created"])))
        case "revoke":
            #expect(rec == .revoke(try DeviceID(hex: r["device_id"] as! String)))
        case "tombstone":
            #expect(rec == .tombstone(try FileID(objectPath: FileID(recordPath: "state/\(r["object_id"] as! String).rec").objectPath)))
        default:
            Issue.record("unknown type")
        }
    }

    #if NDES_TESTVECTORS
    @Test(arguments: stateVectors.indices)
    func sealsToIdenticalBytes(_ i: Int) throws {
        let r = stateVectors[i]
        let rec = try testVault.openRecord(vfile(r["file"] as! String), expected: FileID(recordPath: r["path"] as! String))
        let (out, source) = try TestHooks.withFixedRandom([
            .recordID: [hex(r["record_id"])],
            .recordNonce: [hex(r["nonce"])],
        ]) { try testVault.sealRecord(rec) }
        #expect(source.isExhausted)
        #expect(out.id.recordPath == r["path"] as! String)
        #expect(out.file == vfile(r["file"] as! String))
    }
    #endif

    @Test func mergedStateMatchesTheVectors() throws {
        let devs = testState.allDevices
        #expect(Set(devs.map(\.label)) == Set(stateVectors.filter { $0["type"] as! String == "device" }.map { $0["label"] as! String }))
        #expect(devs.count == 3)
        for d in deviceVectors {
            let id = try DeviceID(hex: d["device_id"] as! String)
            switch d["label"] as! String {
            case "phone", "tablet": #expect(try testState.sender(id).label.hasPrefix(d["label"] as! String))
            case "laptop": #expect(errorClass { _ = try testState.sender(id) } == "revoked_device")
            default: #expect(errorClass { _ = try testState.sender(id) } == "unknown_device")
            }
        }
        let tomb = stateVectors.first { $0["type"] as! String == "tombstone" }!
        let oid = try FileID(recordPath: "state/\(tomb["object_id"] as! String).rec")
        #expect(testState.isTombstoned(oid))
    }

    @Test func mergeIsOrderIndependentAndLowestRecordWins() throws {
        let dev = DeviceID.random()
        let a = try FileID(recordPath: "state/00000000000000000000000000000001.rec")
        let b = try FileID(recordPath: "state/ff000000000000000000000000000000.rec")
        var s1 = VaultState(), s2 = VaultState()
        s1.add(.device(id: dev, label: "first", created: 1), recordID: a)
        s1.add(.device(id: dev, label: "second", created: 2), recordID: b)
        s2.add(.device(id: dev, label: "second", created: 2), recordID: b)
        s2.add(.device(id: dev, label: "first", created: 1), recordID: a)
        #expect(s1.device(dev)?.label == "first")
        #expect(s2.device(dev)?.label == "first")
        s1.add(.revoke(dev), recordID: b)
        #expect(s1.device(dev)?.revoked == true)
        #expect(errorClass { _ = try s1.sender(dev) } == "revoked_device")
    }

    @Test func roundTripAndRules() throws {
        let dev = DeviceID.random()
        for rec: StateRecord in [.device(id: dev, label: "my-Phone_2.x", created: -5), .revoke(dev),
                                 .tombstone(try FileID(recordPath: "state/0123456789abcdef0123456789abcdef.rec"))] {
            let (id, file) = try testVault.sealRecord(rec)
            #expect(try testVault.openRecord(file, expected: id) == rec)
            let other = try Vault(vk: [UInt8](repeating: 3, count: 32))
            #expect(errorClass { _ = try other.openRecord(file, expected: id) } == "auth")
        }
        for bad in ["", ".x", "-x", "a/b", "a b", "å", String(repeating: "a", count: 33)] {
            #expect(!StateRecord.isValidLabel(bad), "\(bad)")
            #expect(errorClass { _ = try testVault.sealRecord(.device(id: dev, label: bad, created: 0)) } == "malformed")
        }
        for good in ["a", "A0", "phone", "x.y-z_1", String(repeating: "a", count: 32)] {
            #expect(StateRecord.isValidLabel(good), "\(good)")
        }
    }
}
