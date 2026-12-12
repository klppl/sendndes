import CryptoKit
import Foundation
import NdesCore
import Testing
@testable import SenderCore

/// The phone seals every file as its own device (SPEC 6.2): the inbox header carries the device_id from the pairing
/// code, and only the vault that knows that device (and has not revoked it) can open the file.
@Suite struct SealAsDeviceTests {
    struct Rig {
        let vk: [UInt8] = (0..<32).map { UInt8(truncatingIfNeeded: $0 &* 13 &+ 5) }
        let vault: Vault
        let device = DeviceID.random()
        let dir = tempDir("as-device")
        let store: PairingStore
        let outbox: Outbox

        init() throws {
            vault = try Vault(vk: vk)
            store = PairingStore(directory: dir.appendingPathComponent("config"), secrets: MemorySecrets())
            outbox = try Outbox(directory: dir.appendingPathComponent("outbox"))
        }

        /// K_auth_d = HKDF(VK, salt = device_id, info = "ndes/v4/inbox-auth") (SPEC 3), computed here independently.
        func kAuth(_ d: DeviceID) -> [UInt8] {
            let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: vk), salt: d.rawBytes,
                                           info: Data("ndes/v4/inbox-auth".utf8), outputByteCount: 32)
            return k.withUnsafeBytes { [UInt8]($0) }
        }

        /// What `ndes device add` makes, as the phone receives it: scan, confirm, approval, saved.
        func pair(label: String = "iphone-1") throws -> Pairing {
            let code = try PairingPayload(url: "https://inbox.example.com", inboxPub: vault.inboxPublicKey, deviceID: device,
                                          kAuth: kAuth(device), label: label).serialized()
            try store.save(SenderPayload.parse(code), token: testToken)
            return try #require(store.load())
        }

        func state(revoked: Bool = false) throws -> VaultState {
            var s = VaultState()
            let records: [StateRecord] = [.device(id: device, label: "iphone-1", created: 1)] + (revoked ? [.revoke(device)] : [])
            for r in records {
                let (id, file) = try vault.sealRecord(r)
                s.add(try vault.openRecord(file, expected: id), recordID: id)
            }
            return s
        }
    }

    @Test func theSealedHeaderCarriesThisPhonesDeviceIDAndTheVaultIngestsIt() throws {
        let rig = try Rig()
        let pairing = try rig.pair()
        #expect(pairing.deviceID == rig.device)
        let sealer = ShareSealer(pairing: pairing, outbox: rig.outbox, folder: "iPhone")
        let plain = pattern(150_000, seed: 3)
        let src = rig.dir.appendingPathComponent("holiday.jpg")
        try plain.write(to: src)
        let item = try sealer.seal(fileAt: src, suggestedName: "holiday.jpg")
        let sealed = try Data(contentsOf: rig.outbox.sealedURL(item.id))

        // Header (SPEC 6.1): magic, version, kind 0x02, file_id at 6, device_id at 22.
        #expect(sealed.prefix(4) == Data("NDES".utf8) && sealed[5] == 0x02)
        #expect(sealed[6..<22].map { String(format: "%02x", $0) }.joined() == item.id)
        #expect([UInt8](sealed[22..<38]) == rig.device.rawBytes)

        // The vault knows the device: the file authenticates, names the sender, and decrypts byte for byte.
        let state = try rig.state()
        let id = try FileID(inboxPath: item.id + ".inb")
        let reader = try rig.vault.openInbox(DataInput(sealed), expected: id, state: state)
        #expect(reader.sender.id == rig.device && reader.sender.label == "iphone-1")
        #expect(reader.metadata.name == "holiday.jpg" && reader.metadata.dir == "iPhone")
        let out = DataOutput()
        try reader.decryptAll(to: out)
        #expect(out.data == plain)
        // Ingest re-encrypts it into an object under Inbox/<label>/.
        let result = try rig.vault.ingest(inbox: DataInput(sealed), expected: id, state: state, to: DataOutput())
        #expect(result.sender.id == rig.device && result.metadata.dir == "Inbox/iphone-1/iPhone")
    }

    @Test func aVaultThatDoesNotKnowTheDeviceOrRevokedItRefusesTheFile() throws {
        let rig = try Rig()
        let sealer = ShareSealer(pairing: try rig.pair(), outbox: rig.outbox, folder: "iPhone")
        let item = try sealer.seal(data: Data("hello".utf8), suggestedName: "note.txt")
        let sealed = try Data(contentsOf: rig.outbox.sealedURL(item.id))
        let id = try FileID(inboxPath: item.id + ".inb")
        #expect(throws: NdesError.unknownDevice) { try rig.vault.ingest(inbox: DataInput(sealed), expected: id, state: VaultState(), to: DataOutput()) }
        #expect(throws: NdesError.revokedDevice) { try rig.vault.ingest(inbox: DataInput(sealed), expected: id, state: try rig.state(revoked: true), to: DataOutput()) }
        // Sealed under another device's id (a device_id swapped in the header) the file does not authenticate.
        var swapped = sealed
        swapped[22] ^= 0x01
        var s = try rig.state()
        let other = try DeviceID(rawBytes: [UInt8](swapped[22..<38]))
        let (rid, rfile) = try rig.vault.sealRecord(.device(id: other, label: "other", created: 2))
        s.add(try rig.vault.openRecord(rfile, expected: rid), recordID: rid)
        #expect(throws: (any Error).self) { try rig.vault.ingest(inbox: DataInput(swapped), expected: id, state: s, to: DataOutput()) }
    }

    @Test func afterRePairingFilesAreSealedAsTheNewDevice() throws {
        let rig = try Rig()
        _ = try rig.pair()
        let newDevice = DeviceID.random()
        let code = try PairingPayload(url: "https://inbox.example.com", inboxPub: rig.vault.inboxPublicKey, deviceID: newDevice,
                                      kAuth: rig.kAuth(newDevice), label: "iphone-2").serialized()
        try rig.store.save(SenderPayload.parse(code), token: testToken)
        let p = try #require(rig.store.load())
        let item = try ShareSealer(pairing: p, outbox: rig.outbox, folder: "iPhone").seal(data: Data("x".utf8), suggestedName: "x.txt")
        let sealed = try Data(contentsOf: rig.outbox.sealedURL(item.id))
        #expect([UInt8](sealed[22..<38]) == newDevice.rawBytes)
    }
}
