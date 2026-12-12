import CryptoKit
import Foundation

/// FK = HKDF-SHA256(ikm = DH | K_auth_d, salt = eph_pub | inbox_pub | device_id,
/// info = "ndes/v4/inbox-fk", L = 32)   (SPEC 6.2)
func inboxFK(dh: [UInt8], kAuth: SymmetricKey, ephPub: [UInt8], inboxPub: [UInt8], device: DeviceID) -> SymmetricKey {
    var ikm = dh + keyBytes(kAuth)
    defer { wipe(&ikm) }
    return hkdf32(SymmetricKey(data: ikm), salt: ephPub + inboxPub + device.bytes, info: Label.inboxFK)
}

/// The folder ingested files go to (SPEC 6.3): Inbox/<device label>/<dir>.
public let inboxFolder = "Inbox"

/// Seals files to a vault's inbox as one sender device (SPEC 6.2). Holds
/// only `inbox_pub`, the device_id and that device's own K_auth_d: it cannot
/// read anything, including what it sealed.
public struct InboxSealer: Sendable {
    let inboxPub: [UInt8]
    public let deviceID: DeviceID
    let kAuth: SymmetricKey

    public init(inboxPub: [UInt8], deviceID: DeviceID, kAuth: SymmetricKey) {
        precondition(inboxPub.count == 32)
        precondition(kAuth.bitCount == 256)
        self.inboxPub = inboxPub
        self.deviceID = deviceID
        self.kAuth = kAuth
    }

    public init(inboxPub: [UInt8], deviceID: DeviceID, kAuthBytes: [UInt8]) {
        precondition(kAuthBytes.count == 32)
        self.init(inboxPub: inboxPub, deviceID: deviceID, kAuth: SymmetricKey(data: kAuthBytes))
    }

    /// The sealer a pairing payload describes (SPEC 6.4).
    public init(payload: PairingPayload) {
        self.init(inboxPub: payload.inboxPub, deviceID: payload.deviceID, kAuthBytes: payload.kAuth)
    }

    /// Seals `plaintext`, which must be exactly `metadata.size` bytes, into a
    /// new inbox file with a random file_id and a fresh ephemeral key.
    /// `metadata.rev` must be 1. Returns the file_id; the file is named
    /// `fileID.inboxName`.
    public func seal(plaintext: NdesInput, metadata: Metadata, to output: NdesOutput) throws -> FileID {
        guard metadata.rev == 1 else { throw NdesError.metadata("inbox files are written with rev 1") }
        let fileID = FileID(bytes: Random.bytes(16, for: .fileID))
        var ephRaw = Random.bytes(32, for: .ephemeralKey)
        let eph = try X25519.privateKey(&ephRaw)
        let ephPub = [UInt8](eph.publicKey.rawRepresentation)
        var dh = try X25519.sharedSecret(eph, inboxPub)
        let keys = FileKeys(fk: inboxFK(dh: dh, kAuth: kAuth, ephPub: ephPub, inboxPub: inboxPub, device: deviceID))
        wipe(&dh)

        let metaBlob = try sealMetadata(metadata, key: keys.meta, kind: .inbox, fileID: fileID)
        var h = headerPrefix(.inbox, fileID) + deviceID.bytes + ephPub
        h.appendU32BE(UInt32(metaBlob.count))
        precondition(h.count == FileKind.inbox.fixedHeaderLength)
        try output.write(Data(h))
        try output.write(Data(metaBlob))
        try encryptChunks(from: plaintext, size: metadata.size, key: keys.content, fileID: fileID, to: output)
        // eph and keys go out of scope here; CryptoKit zeroes their storage.
        return fileID
    }
}

/// An opened inbox file (SPEC 6.3 steps 1 to 3): header and structural
/// check, a known and unrevoked sender, FK derived, metadata authenticated
/// and parsed, size checked.
public final class InboxReader {
    public let fileID: FileID
    /// The sender's metadata, as sealed.
    public let metadata: Metadata
    public let plaintextLength: Int64
    /// The device that sealed it, from the vault's state.
    public let sender: SenderDevice
    /// The id the ingested object gets (`Vault.ingestID`).
    public let objectID: FileID
    let header: FileHeader
    let keys: FileKeys
    private let stream: ChunkStream
    private var padding: PadSplitter

    init(vault: Vault, input: NdesInput, expected: FileID, state: VaultState) throws {
        let h = try FileHeader.read(input, kind: .inbox, expected: expected)
        // Step 2: before any key agreement.
        sender = try state.sender(h.deviceID)
        var dh = try X25519.sharedSecret(vault.inboxPrivateKey, h.ephPub)
        defer { wipe(&dh) }
        let k = FileKeys(fk: inboxFK(dh: dh, kAuth: vault.senderKey(h.deviceID), ephPub: h.ephPub,
                                     inboxPub: vault.inboxPublicKey, device: h.deviceID))
        header = h
        keys = k
        do {
            metadata = try h.openMetadata(k.meta)
        } catch NdesError.auth {
            throw NdesError.auth("inbox file is not authentic")
        }
        try h.layout.checkSize(metadata.size)
        fileID = h.fileID
        objectID = vault.ingestID(h.fileID)
        plaintextLength = metadata.size
        padding = PadSplitter(size: metadata.size)
        stream = ChunkStream(input: input, layout: h.layout, key: k.content, fileID: h.fileID)
    }

    /// Like `ObjectReader.nextChunk`.
    public func nextChunk() throws -> Data? {
        while let plain = try stream.next()?.plaintext {
            let data = try padding.split(plain)
            if !data.isEmpty { return data }
        }
        return nil
    }

    /// The next chunk's stored plaintext (content and padding), authenticated,
    /// with its padding checked.
    fileprivate func nextStoredPlaintext() throws -> Data? {
        guard let plain = try stream.next()?.plaintext else { return nil }
        _ = try padding.split(plain)
        return plain
    }

    public func decryptAll(to output: NdesOutput) throws {
        while let chunk = try nextChunk() {
            try output.write(chunk)
        }
    }
}

/// What ingest made of an inbox file.
public struct IngestResult: Sendable {
    /// The new object's id; its file belongs at `objectID.objectPath`.
    public let objectID: FileID
    /// The object's metadata: the sender's, under Inbox/<label>/, rev 1.
    public let metadata: Metadata
    public let sender: SenderDevice
}

/// Result of comparing an inbox file with an existing object at its ingest
/// id (SPEC 6.3, already ingested).
public enum IngestComparison: Equatable, Sendable {
    /// Both authenticate and hold the same content: delete the inbox file.
    case alreadyIngested
    /// Report a conflict and delete nothing.
    case conflict
}

extension Metadata {
    /// The metadata an ingested object gets (SPEC 6.3): `dir` moved under
    /// `Inbox/<label>/`, `rev` = 1. Written like any metadata (NFC, rules).
    func ingested(label: String) throws -> Metadata {
        var dir = Array("\(inboxFolder)/\(label)".utf8)
        if !dirUTF8.isEmpty { dir += [0x2F] + dirUTF8 }
        return try Metadata(nameUTF8: nameUTF8, dirUTF8: dir, mtime: mtime, mimeUTF8: mimeUTF8, rev: 1, size: size)
    }
}

extension Vault {
    /// Opens an inbox file for reading (SPEC 6.3 steps 1 to 3). `expected`
    /// comes from `FileID(inboxPath:)`; `state` is the vault's merged state
    /// records, which must know the sender and not have revoked it.
    public func openInbox(_ input: NdesInput, expected: FileID, state: VaultState) throws -> InboxReader {
        try InboxReader(vault: self, input: input, expected: expected, state: state)
    }

    /// Ingest (SPEC 6.3 steps 1 to 5): authenticates the inbox file, refuses
    /// a tombstoned ingest id (`.tombstoned`, before anything is written),
    /// and writes a new object `objectID` to `output`, re-encrypted under a
    /// fresh FK: each chunk is authenticated before its re-encryption is
    /// written. `output` must be a temp file; on any error discard it and keep
    /// the inbox file. Moving the object into place (no-replace), reading it
    /// back (`verifyObject`) and only then deleting the inbox file are the
    /// caller's steps 6 and 7.
    @discardableResult
    public func ingest(inbox input: NdesInput, expected: FileID, state: VaultState, to output: NdesOutput) throws -> IngestResult {
        let reader = try openInbox(input, expected: expected, state: state)
        let oid = reader.objectID
        if state.isTombstoned(oid) { throw NdesError.tombstoned }
        let meta = try reader.metadata.ingested(label: reader.sender.label)

        var fkRaw = Random.bytes(32, for: .fk)
        let okeys = FileKeys(fk: takeKey(&fkRaw))
        let metaBlob = try sealMetadata(meta, key: okeys.meta, kind: .object, fileID: oid)
        try output.write(Data(objectHeader(fileID: oid, fk: okeys.fk, metaLen: metaBlob.count)))
        try output.write(Data(metaBlob))
        let count = reader.header.layout.chunkCount
        var index: Int64 = 0
        while let plain = try reader.nextStoredPlaintext() {
            let nonce = chunkNonce(index, final: index == count - 1)
            try output.write(Data(AEAD.seal(plain, key: okeys.content, nonce: nonce, aad: oid.bytes)))
            index += 1
        }
        return IngestResult(objectID: oid, metadata: meta, sender: reader.sender)
    }

    /// SPEC 6.3, already ingested: is `existingObject` (the file at the inbox
    /// file's ingest id) the result of ingesting it? The inbox file is
    /// authenticated in full whatever the outcome, and any error in it (or
    /// `.tombstoned`) is thrown, so the caller keeps it. The object must
    /// authenticate in full and hold the same content (same size, same stored
    /// plaintext); its metadata may differ. Anything wrong with the object is
    /// a conflict.
    public func compareIngested(inbox: NdesInput, existingObject: NdesInput, expected: FileID,
                                state: VaultState) throws -> IngestComparison {
        let reader = try openInbox(inbox, expected: expected, state: state)
        let oid = reader.objectID
        if state.isTombstoned(oid) { throw NdesError.tombstoned }
        var ostream: ChunkStream?
        do {
            let oh = try FileHeader.read(existingObject, kind: .object, expected: oid)
            let okeys = FileKeys(fk: try unwrapFK(oh))
            let ometa = try oh.openMetadata(okeys.meta)
            try oh.layout.checkSize(ometa.size)
            if ometa.size == reader.metadata.size, oh.layout.ctTotal == reader.header.layout.ctTotal {
                ostream = ChunkStream(input: existingObject, layout: oh.layout, key: okeys.content, fileID: oid)
            }
        } catch let e as NdesError {
            if case .io = e { throw e }
        }
        var matches = ostream != nil
        while let plain = try reader.nextStoredPlaintext() {
            guard matches, let os = ostream else { continue }
            do {
                if let other = try os.next()?.plaintext, constantTimeEqual(other, plain) { continue }
            } catch let e as NdesError {
                if case .io = e { throw e }
            }
            matches = false
        }
        return matches ? .alreadyIngested : .conflict
    }
}
