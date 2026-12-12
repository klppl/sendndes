import Foundation
import UniformTypeIdentifiers

/// Plaintext bytes held only in memory. Grows by copying into a new allocation and zeroing the old one,
/// so no stale copy is left behind by `realloc`. `wipe()` zeroes the bytes; the memory itself is freed when
/// the last `Data` handed out by `data` is gone (viewers may still hold one while their window closes).
public final class SecureBuffer: @unchecked Sendable {
    private final class Storage {
        let ptr: UnsafeMutableRawPointer
        let capacity: Int
        init(capacity: Int) {
            self.capacity = max(capacity, 1)
            ptr = UnsafeMutableRawPointer.allocate(byteCount: self.capacity, alignment: 16)
        }
        func zero(_ n: Int) { if n > 0 { _ = memset_s(ptr, capacity, 0, n) } }
        deinit { zero(capacity); ptr.deallocate() }
    }

    private let lock = NSLock()
    private var storage: Storage
    private var length = 0
    private var wiped = false
    public let limit: Int

    /// `expected` is a hint for the first allocation; `limit` is a hard cap that `append` refuses to pass.
    public init(expected: Int, limit: Int) {
        self.limit = limit
        storage = Storage(capacity: min(max(expected, 4096), limit))
    }

    public var count: Int { lock.lock(); defer { lock.unlock() }; return length }
    public var isWiped: Bool { lock.lock(); defer { lock.unlock() }; return wiped }

    /// Appends bytes. Returns false (and appends nothing) when the cap would be passed or after `wipe()`.
    @discardableResult
    public func append(_ bytes: UnsafeRawBufferPointer) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !wiped else { return false }
        guard bytes.count <= limit - length else { return false }
        if length + bytes.count > storage.capacity {
            var cap = storage.capacity
            while cap < length + bytes.count { cap = min(max(cap * 2, 4096), limit) }
            let next = Storage(capacity: cap)
            next.ptr.copyMemory(from: storage.ptr, byteCount: length)
            storage.zero(length)
            storage = next
        }
        if let base = bytes.baseAddress { (storage.ptr + length).copyMemory(from: base, byteCount: bytes.count) }
        length += bytes.count
        return true
    }

    /// The bytes without a copy. The returned `Data` keeps the memory alive; after `wipe()` it reads as zeros.
    /// Empty after `wipe()`.
    public var data: Data {
        lock.lock(); defer { lock.unlock() }
        if wiped || length == 0 { return Data() }
        let s = storage
        return Data(bytesNoCopy: s.ptr, count: length, deallocator: .custom { _, _ in withExtendedLifetime(s) {} })
    }

    /// Zeroes the bytes. Idempotent.
    public func wipe() {
        lock.lock(); defer { lock.unlock() }
        if wiped { return }
        wiped = true
        storage.zero(storage.capacity)
        length = 0
    }
}

/// How the in-app viewer shows a file. Follows `OpenPolicy`: nothing outside it is shown.
public enum ViewerKind: Equatable, Sendable {
    case image, pdf, text, rtf, media

    /// Largest text or RTF file shown (bytes); laid out in one text view.
    public static let maxTextBytes = 16 << 20

    public var inputLimit: Int? {
        switch self {
        case .image, .pdf: return 256 << 20
        case .text, .rtf: return Self.maxTextBytes
        case .media: return nil
        }
    }

    public static func of(fileName: String) -> ViewerKind? {
        guard OpenPolicy.canOpen(fileName: fileName) else { return nil }
        guard let t = UTType(filenameExtension: (fileName as NSString).pathExtension.lowercased()) else { return nil }
        if t == .pdf { return .pdf }
        if t == .rtf { return .rtf }
        if t.conforms(to: .image) { return .image }
        if t.conforms(to: .audiovisualContent) { return .media }
        if t.conforms(to: .plainText) || t == .commaSeparatedText { return .text }
        return nil
    }
}

/// One decrypted file shown in the app. Lives until its window closes or the app locks; both call `close()`,
/// which zeroes the bytes and tells the window to go away.
@MainActor
public final class DecryptedFile: Identifiable {
    public let id = UUID()
    public let entry: FileEntry
    public let name: String
    public let kind: ViewerKind
    private let buffer: SecureBuffer
    public private(set) var closed = false
    /// Set by the window that shows the file; called once from `close()`.
    public var onClose: (() -> Void)?
    var onRelease: ((DecryptedFile) -> Void)?

    init(entry: FileEntry, name: String, kind: ViewerKind, buffer: SecureBuffer) {
        self.entry = entry; self.name = name; self.kind = kind; self.buffer = buffer
    }

    /// The plaintext (no copy). Empty once closed.
    public var data: Data { buffer.data }
    public var byteCount: Int { buffer.count }
    public var isWiped: Bool { buffer.isWiped }

    /// Closes the window (if any) and zeroes the bytes. Idempotent.
    public func close() {
        guard !closed else { return }
        closed = true
        let cb = onClose
        onClose = nil
        cb?()
        buffer.wipe()
        onRelease?(self)
        onRelease = nil
    }
}
