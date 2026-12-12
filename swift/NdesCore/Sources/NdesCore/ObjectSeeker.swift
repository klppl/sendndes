import CryptoKit
import Foundation

/// An object read at random positions, for streaming from a server with Range requests (SPEC 8.1).
///
/// Built from the object's header (bytes 0..86+meta_len, which a server's reader index carries) and its total
/// length, so the structural check and the metadata are authenticated before any content is fetched. Each
/// chunk then authenticates on its own: its index and whether it is the last are in its nonce, so a chunk can
/// be neither moved nor cut short unnoticed. What the caller cannot know from one chunk is that the file has
/// not been truncated after it; `chunkCount` comes from the length the server reported, and the last chunk
/// authenticates only as the last. Plaintext handed out before every chunk was checked is valid only if all of
/// them authenticate (SPEC 5.3): show it, never store it as a verified copy.
public final class ObjectSeeker: @unchecked Sendable {
    public let fileID: FileID
    public let metadata: Metadata
    /// The real content length (the size in the metadata).
    public var plaintextLength: Int64 { metadata.size }
    /// Bytes before the first chunk.
    public let headerLength: Int64
    public let chunkCount: Int64
    public static let chunkPlaintextSize = Int64(Format.chunkPlain)
    let layout: ChunkLayout
    private let contentKey: SymmetricKey

    init(vault: Vault, header: Data, totalLength: Int64, expected: FileID) throws {
        let h = try FileHeader.read(HeaderInput(header, totalLength: totalLength), kind: .object, expected: expected)
        let keys = FileKeys(fk: try vault.unwrapFK(h))
        metadata = try h.openMetadata(keys.meta)
        try h.layout.checkSize(metadata.size)
        fileID = h.fileID
        layout = h.layout
        chunkCount = h.layout.chunkCount
        headerLength = Int64(h.fixed.count + h.metaLen)
        contentKey = keys.content
    }

    /// The bytes of the object file holding chunk `i` (ct | tag), for a Range request.
    public func storedRange(ofChunk i: Int64) -> Range<Int64> {
        let start = headerLength + i * Int64(Format.chunkStored)
        return start..<(start + Int64(layout.storedLength(ofChunk: i)))
    }

    /// The chunk holding content byte `offset`.
    public func chunk(containing offset: Int64) -> Int64 {
        min(max(0, offset) / Self.chunkPlaintextSize, chunkCount - 1)
    }

    /// Authenticates and decrypts chunk `i` from its stored bytes, and returns only content: the zero padding
    /// after the content is checked and dropped.
    public func open(chunk i: Int64, stored: Data) throws -> Data {
        guard i >= 0, i < chunkCount, stored.count == layout.storedLength(ofChunk: i) else {
            throw NdesError.malformed("chunk \(i) has the wrong length")
        }
        let plain = try AEAD.open([UInt8](stored), key: contentKey, nonce: chunkNonce(i, final: i == chunkCount - 1),
                                  aad: fileID.bytes, what: "chunk \(i)")
        let start = i * Self.chunkPlaintextSize
        let keep = Int(max(0, min(Int64(plain.count), metadata.size - start)))
        for b in plain.dropFirst(keep) where b != 0 {
            throw NdesError.malformed("padding is not zero")
        }
        return Data(plain.prefix(keep))
    }
}

extension Vault {
    /// Opens an object from its header and total length for random access (`ObjectSeeker`). `expected` comes
    /// from the object's path.
    public func seekObject(header: Data, totalLength: Int64, expected: FileID) throws -> ObjectSeeker {
        try ObjectSeeker(vault: self, header: header, totalLength: totalLength, expected: expected)
    }
}

/// The header bytes, reporting the object's full length (only the header is ever read from it).
private final class HeaderInput: NdesInput {
    private let data: Data
    private var offset = 0
    private let total: Int64

    init(_ data: Data, totalLength: Int64) {
        self.data = data
        total = totalLength
    }

    func read(upTo count: Int) throws -> Data {
        let n = min(count, data.count - offset)
        defer { offset += n }
        return data.subdata(in: data.startIndex + offset..<data.startIndex + offset + n)
    }

    func totalLength() throws -> Int64 { total }
}
