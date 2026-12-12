import CryptoKit
import Foundation

/// Giving a reader device the vault key (SPEC 8.1).
///
/// The owner's Mac draws a one-time transfer key T and shows it to the device as a QR code (the same
/// screen-to-camera channel that pairing uses). It seals VK under a key derived from T and leaves the 60-byte
/// result on the server under an id derived from T. The device scans the code, fetches the blob once with its
/// own token, and opens it. The server sees the id and the ciphertext, never T or VK; the QR code alone is
/// useless after two minutes or once the blob was fetched, and the blob alone is useless without T.
///
///     ticket  = "ndes-reader1:" + base64url({"v":1,"label":"<label>","t":"<base64url T>"})
///     id      = hex(first 16 bytes of HKDF-SHA256(T, info = "ndes/v4/handover-id"))
///     key     = HKDF-SHA256(T, info = "ndes/v4/handover-key")
///     blob    = nonce(12) | ChaCha20-Poly1305(key, nonce, VK, AAD = "ndes/v4/handover" | u16be len(label) | label)
public enum ReaderHandover {
    public static let prefix = "ndes-reader1:"
    public static let version = 1
    public static let blobSize = AEAD.nonceBytes + 32 + AEAD.tagBytes
    static let maxTicketCharacters = 512
    static let idInfo = Array("ndes/v4/handover-id".utf8)
    static let keyInfo = Array("ndes/v4/handover-key".utf8)
    static let aadPrefix = Array("ndes/v4/handover".utf8)

    public enum Failure: Error, Equatable, Sendable {
        case notATicket, badEncoding, badJSON, unsupportedVersion, badField(String)
        /// The blob does not open with this ticket: another ticket, another device, or tampering.
        case wrongTicket
    }

    /// What travels in the QR code. `transferKey` is a secret: `description` leaves it out.
    public struct Ticket: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
        public let label: String
        let transferKey: [UInt8]

        public var description: String { "ReaderHandover.Ticket(\(label), id \(id))" }
        public var debugDescription: String { description }

        /// A new ticket for the reader device `label` (its server label, SPEC 4.8 rule).
        public static func make(label: String) throws -> Ticket {
            guard StateRecord.isValidLabel(label) else { throw Failure.badField("label") }
            return Ticket(label: label, transferKey: Random.bytes(32, for: .handoverKey))
        }

        init(label: String, transferKey: [UInt8]) {
            self.label = label
            self.transferKey = transferKey
        }

        /// The id the blob is stored under: 32 lowercase hex characters.
        public var id: String {
            let k = hkdf32(SymmetricKey(data: transferKey), info: ReaderHandover.idInfo)
            return keyBytes(k).prefix(16).map { String(format: "%02x", $0) }.joined()
        }

        /// The QR code's text.
        public func serialized() -> String {
            let t = Base64.encodeURLUnpadded(transferKey)
            let json = #"{"v":1,"label":"\#(label)","t":"\#(t)"}"#
            return ReaderHandover.prefix + Base64.encodeURLUnpadded(Array(json.utf8))
        }

        /// Parses a scanned code. Exactly the writer's bytes are accepted (key order, no whitespace).
        public static func parse(_ text: String) throws -> Ticket {
            guard text.count <= ReaderHandover.maxTicketCharacters else { throw Failure.notATicket }
            guard text.hasPrefix(ReaderHandover.prefix) else { throw Failure.notATicket }
            guard let raw = Base64.decodeURLUnpadded(Array(text.dropFirst(ReaderHandover.prefix.count).utf8)),
                  let json = String(bytes: raw, encoding: .utf8) else { throw Failure.badEncoding }
            guard let o = (try? JSONSerialization.jsonObject(with: Data(raw))) as? [String: Any], o.count == 3 else {
                throw Failure.badJSON
            }
            guard (o["v"] as? Int) == ReaderHandover.version else { throw Failure.unsupportedVersion }
            guard let label = o["label"] as? String, StateRecord.isValidLabel(label) else { throw Failure.badField("label") }
            guard let t = o["t"] as? String, let key = Base64.decodeURLUnpadded(Array(t.utf8)), key.count == 32 else {
                throw Failure.badField("t")
            }
            let ticket = Ticket(label: label, transferKey: key)
            guard ticket.serialized() == text, json.utf8.count == raw.count else { throw Failure.badJSON }
            return ticket
        }
    }

    static func aad(label: String) -> [UInt8] {
        let l = Array(label.utf8)
        return aadPrefix + [UInt8(l.count >> 8), UInt8(l.count & 0xff)] + l
    }

    /// The Mac: seals this vault's VK for the ticket's device.
    public static func seal(_ vault: Vault, for ticket: Ticket) -> [UInt8] {
        var vk = vault.exportVK()
        defer { wipe(&vk) }
        let key = hkdf32(SymmetricKey(data: ticket.transferKey), info: keyInfo)
        let nonce = Random.bytes(AEAD.nonceBytes, for: .handoverNonce)
        return nonce + AEAD.seal(vk, key: key, nonce: nonce, aad: aad(label: ticket.label))
    }

    /// The reader: opens the blob it fetched with the ticket it scanned, and returns the vault.
    public static func open(_ blob: [UInt8], with ticket: Ticket) throws -> Vault {
        guard blob.count == blobSize else { throw Failure.wrongTicket }
        let key = hkdf32(SymmetricKey(data: ticket.transferKey), info: keyInfo)
        let nonce = Array(blob.prefix(AEAD.nonceBytes))
        guard var vk = try? [UInt8](AEAD.open(Array(blob.dropFirst(AEAD.nonceBytes)), key: key, nonce: nonce,
                                              aad: aad(label: ticket.label), what: "handover")) else {
            throw Failure.wrongTicket
        }
        defer { wipe(&vk) }
        return try Vault(vk: vk)
    }
}
