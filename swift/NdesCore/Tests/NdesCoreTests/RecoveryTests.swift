import Foundation
import Testing
@testable import NdesCore

@Suite struct RecoveryTests {
    @Test func encodeMatchesVector() {
        #expect(testVault.recoveryKey == vaultVector["recovery_key"] as! String)
        #expect(RecoveryKey.checksum(testVault.vk) == hex(vaultVector["recovery_checksum"]))
        #expect(testVault.recoveryKey.count == 56 + 13)
    }

    @Test(arguments: (vectors["recovery_keys"] as! [JSONObject]).indices)
    func decodeVectors(_ i: Int) {
        let rk = (vectors["recovery_keys"] as! [JSONObject])[i]
        let input = rk["input"] as! String
        if let vk = rk["vk"] {
            #expect(throws: Never.self) {
                let v = try Vault(recoveryKey: input)
                #expect(v.exportVK() == hex(vk), "\(rk["description"]!)")
            }
        } else {
            let got = errorClass { _ = try Vault(recoveryKey: input) }
            #expect(got == rk["error"] as? String, "\(rk["description"]!)")
        }
    }

    // MARK: SPEC 4.3 vault-key unlock

    func candidate(_ path: String, _ data: Data) -> RecoveryCandidate {
        RecoveryCandidate(path: path) { DataInput(data) }
    }

    var tiny: RecoveryCandidate {
        let o = (vectors["objects"] as! [JSONObject])[0]
        return candidate(o["path"] as! String, vfile(o["file"] as! String))
    }

    func negative(_ name: String) -> RecoveryCandidate {
        let n = (vectors["negative"] as! [JSONObject]).first { $0["name"] as! String == name }!
        return candidate(n["path"] as! String, vfile(n["file"] as! String))
    }

    @Test func vaultKeyUnlockConfirmedByARecordOrAnObject() throws {
        let rk = testVault.recoveryKey
        #expect(try Vault.unlock(vaultJSON: vaultJSONBytes, recoveryKey: rk, stateRecords: stateCandidates, objects: []).exportVK() == testVault.exportVK())
        #expect(try Vault.unlock(vaultJSON: vaultJSONBytes, recoveryKey: rk, stateRecords: [], objects: [tiny]).exportVK() == testVault.exportVK())
        // A planted record or object proves nothing, and nothing at all fails.
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: vaultJSONBytes, recoveryKey: rk,
                                                  stateRecords: [negative("rec_other_vault")], objects: [negative("obj_flipped_wrapped_fk")]) } == "wrong_recovery_key")
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: vaultJSONBytes, recoveryKey: rk,
                                                  stateRecords: [RecoveryCandidate](), objects: [RecoveryCandidate]()) } == "wrong_recovery_key")
        // vault.json must still parse.
        #expect(errorClass { _ = try Vault.unlock(vaultJSON: vfile("legacy/vault_v3_bound.json"), recoveryKey: rk,
                                                  stateRecords: stateCandidates, objects: []) } == "unsupported")
    }

    @Test func vaultKeyUnlockWithOtherKey() throws {
        let other = try Vault(vk: [UInt8](repeating: 7, count: 32))
        #expect(errorClass {
            _ = try Vault.unlock(vaultJSON: vaultJSONBytes, recoveryKey: other.recoveryKey, stateRecords: stateCandidates, objects: [tiny])
        } == "wrong_recovery_key")
    }

    // MARK: SPEC 4.5 cases

    @Test func case1VerifiedWithCount() {
        let bad = negative("obj_flipped_wrapped_fk")
        let unreadable = negative("obj_ct_zero")
        #expect(testVault.verifyRecoveredKey(stateRecords: [RecoveryCandidate](), objects: [tiny, bad, unreadable])
                == .verified(records: 0, unwrapping: 1, readable: 2))
        #expect(testVault.verifyRecoveredKey(stateRecords: stateCandidates, objects: [bad])
                == .verified(records: stateCandidates.count, unwrapping: 0, readable: 1))
    }

    @Test func case2CannotBeVerified() throws {
        let other = try Vault(vk: [UInt8](repeating: 7, count: 32))
        #expect(other.verifyRecoveredKey(stateRecords: stateCandidates, objects: [tiny]) == .cannotBeVerified(readable: 1))
        #expect(testVault.verifyRecoveredKey(stateRecords: [negative("rec_other_vault")], objects: [RecoveryCandidate]())
                == .cannotBeVerified(readable: 0))
    }

    @Test func case3NothingToCheck() {
        #expect(testVault.verifyRecoveredKey(stateRecords: [RecoveryCandidate](), objects: [RecoveryCandidate]()) == .nothingToCheck)
    }
}
