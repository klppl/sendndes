import Foundation
import UniformTypeIdentifiers

/// Broad category shown in the queue and history instead of the original file name.
public enum ItemKind: String, Codable, Equatable, Sendable {
    case photo, video, audio, document, text, link, file

    public var label: String {
        switch self {
        case .photo: return "Photo"
        case .video: return "Video"
        case .audio: return "Audio"
        case .document: return "Document"
        case .text: return "Text"
        case .link: return "Link"
        case .file: return "File"
        }
    }

    public static func infer(type: UTType? = nil, mime: String? = nil, filename: String? = nil) -> ItemKind {
        if let type {
            if let k = fromUTType(type) { return k }
        }
        if let mime = mime?.lowercased(), !mime.isEmpty {
            if mime == "application/internet-shortcut" { return .link }
            if mime.hasPrefix("image/") { return .photo }
            if mime.hasPrefix("video/") { return .video }
            if mime.hasPrefix("audio/") { return .audio }
            if mime == "application/pdf" { return .document }
            if mime.hasPrefix("text/") { return .text }
        }
        if let ext = filename.map({ ($0 as NSString).pathExtension.lowercased() }), !ext.isEmpty {
            switch ext {
            case "url": return .link
            case "txt", "md", "rtf": return .text
            case "pdf": return .document
            case "jpg", "jpeg", "heic", "heif", "png", "gif", "tif", "tiff", "webp", "dng": return .photo
            case "mov", "mp4", "m4v", "avi", "mkv", "webm": return .video
            case "m4a", "mp3", "wav", "aac", "flac", "ogg": return .audio
            default:
                if let t = UTType(filenameExtension: ext), let k = fromUTType(t) { return k }
            }
        }
        return .file
    }

    private static func fromUTType(_ type: UTType) -> ItemKind? {
        if type.conforms(to: .image) { return .photo }
        if type.conforms(to: .movie) || type.conforms(to: .video) { return .video }
        if type.conforms(to: .audio) { return .audio }
        if type.conforms(to: .pdf) { return .document }
        if type.conforms(to: .internetLocation) || type.conforms(to: .url) { return .link }
        if type.conforms(to: .text) { return .text }
        return nil
    }
}

/// Coarse size bucket shown in the queue and history instead of exact byte counts.
public enum SizeClass: String, Codable, Equatable, Sendable {
    case under100KB
    case under1MB
    case oneTo10MB
    case tenTo50MB
    case over50MB

    public init(bytes: Int64) {
        switch bytes {
        case ..<100_000: self = .under100KB
        case ..<1_000_000: self = .under1MB
        case ..<10_000_000: self = .oneTo10MB
        case ..<50_000_000: self = .tenTo50MB
        default: self = .over50MB
        }
    }

    public var label: String {
        switch self {
        case .under100KB: return "< 100 KB"
        case .under1MB: return "100 KB – 1 MB"
        case .oneTo10MB: return "1 – 10 MB"
        case .tenTo50MB: return "10 – 50 MB"
        case .over50MB: return "50 – 90 MB"
        }
    }
}

/// One sealed file waiting for (or past) its upload. The sealed bytes live next to it as `<id>.inb`, and are
/// never re-sealed: a retry sends the same bytes under the same id, which the server treats as idempotent.
/// No file name or exact plaintext size is persisted; the JSON record is stored under Class A (`complete`) protection
/// and deleted as soon as the upload is stored.
public struct SealedItem: Codable, Equatable, Sendable, Identifiable {
    public enum State: String, Codable, Sendable { case sealed, uploading, stored, failed }

    public enum FailureReason: String, Codable, Sendable {
        case tokenRejected, conflict, serverFull, tooLargeForServer, rejectedByServer, fileMissing, unexpected, pairedElsewhere

        public var message: String {
            switch self {
            case .tokenRejected: return "The server rejected the token. Scan the QR code again."
            case .conflict: return "The server already has a different file under this id. Discard it and share the file again."
            case .serverFull: return "The server is out of space."
            case .tooLargeForServer: return "The server (or the network in front of it) refused a file this large."
            case .rejectedByServer: return "The server did not accept the file."
            case .fileMissing: return "The encrypted file is gone from this phone."
            case .unexpected: return "The server's answer was not what send n*des expects (a login page or a redirect in front of it?). The file is kept; try again."
            case .pairedElsewhere: return "This file was locked for a different server or vault than the one this phone is paired with now. Discard it and share it again."
            }
        }
    }

    /// The file_id as 32 lowercase hex characters; also the server path and the `.inb` file name on disk.
    public let id: String
    /// Local random identifier used to deduplicate retry entries in history without storing `file_id` there.
    public let localID: UUID
    /// Broad item category shown in the queue (never the original file name).
    public let kind: ItemKind
    /// Coarse size bucket shown in the queue (never the exact plaintext byte size).
    public let sizeClass: SizeClass
    /// Padmé-padded ciphertext size on disk (same as `stat(<id>.inb)`), needed for `Content-Length`.
    public let sealedSize: Int64
    public var state: State
    public var failure: FailureReason?
    public var attempts: Int
    public let createdAt: Date
    public var updatedAt: Date
    /// The check value of the pairing it was locked for: a file is only ever sent to the server it was locked for.
    public var pairingFP: String?
    /// Which background session owns the running upload ("app" or "share").
    public var session: String?
    /// After a 429 or a 5xx the item waits until this time.
    public var notBefore: Date?

    public var isFinished: Bool { state == .stored }
}

/// Recent upload history entry, stored in Class A (`complete`) `history.json`.
/// Holds no file name, no exact size, and no server `file_id`.
public struct HistoryEntry: Codable, Equatable, Sendable, Identifiable {
    public enum Status: String, Codable, Sendable { case stored, failed, discarded, expired }
    public let id: UUID
    public let kind: ItemKind
    public let sizeClass: SizeClass?
    public let status: Status
    public let date: Date

    /// Honest wording: the server has the sealed file; nobody has opened it yet.
    public var statusText: String {
        switch status {
        case .stored: return "Stored on server"
        case .failed: return "Not sent"
        case .discarded: return "Discarded"
        case .expired: return "Gave up after 7 days"
        }
    }
}
