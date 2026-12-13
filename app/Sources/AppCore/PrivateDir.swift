import AppKit
import Foundation
import UniformTypeIdentifiers

/// A private 0700 directory `<T>/sendndes-<pid>-<128-bit hex>/` holding one decrypted copy that is
/// opened in another app. Removed on lock, quit, signals and (for dead processes) at next launch by
/// `PrivateDir.sweep`, which matches the same directory pattern.
public final class PrivateDir {
    public let path: String
    let randomHex: String
    private var removed = false
    private let lock = NSLock()
    private static let activeLock = NSLock()
    private static var active: [PrivateDir] = []

    /// confstr(_CS_DARWIN_USER_TEMP_DIR): the per-user temp dir; $TMPDIR is ignored.
    public static var userTempDir: String {
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
        if confstr(_CS_DARWIN_USER_TEMP_DIR, &buf, buf.count) > 0 {
            var s = String(cString: buf)
            while s.count > 1 && s.hasSuffix("/") { s.removeLast() }
            return s
        }
        return NSTemporaryDirectory()
    }

    /// At launch: remove `sendndes-<pid>-*` directories whose pid is gone.
    /// lstat only, no following; a live instance's directory is never touched.
    public static func sweep(base: String? = nil) {
        let root = base ?? userTempDir
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: root) else { return }
        for n in names where n.hasPrefix("sendndes-") {
            let parts = n.split(separator: "-", omittingEmptySubsequences: false)
            guard parts.count == 3, let pid = Int32(parts[1]), pid > 0 else { continue }
            if kill(pid, 0) == 0 || errno != ESRCH { continue }
            let dir = "\(root)/\(n)"
            var st = stat()
            guard lstat(dir, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == geteuid() else { continue }
            for e in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] {
                var es = stat()
                if lstat("\(dir)/\(e)", &es) == 0, (es.st_mode & S_IFMT) != S_IFDIR { unlink("\(dir)/\(e)") }
            }
            rmdir(dir)
        }
    }

    public static func create(base: String? = nil) throws -> PrivateDir {
        let root = base ?? userTempDir
        var rnd = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, rnd.count, &rnd) == errSecSuccess else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(EIO)) }
        let randomHex = rnd.map { String(format: "%02x", $0) }.joined()
        let dir = "\(root)/sendndes-\(getpid())-\(randomHex)"
        if mkdir(dir, 0o700) != 0 { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        let mark = open("\(dir)/.metadata_never_index", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if mark >= 0 { close(mark) }
        let d = PrivateDir(path: dir, randomHex: randomHex)
        activeLock.lock(); active.append(d); activeLock.unlock()
        return d
    }

    private init(path: String, randomHex: String) { self.path = path; self.randomHex = randomHex }

    /// Where the decrypted copy of `fileName` goes: `<dir>/<random hex>.<ext>`. Only the extension of the real
    /// name survives (the default app needs it), so recents lists, the QuickLook cache index and other
    /// path-based OS records never see the plaintext name. An extension that isn't plain alphanumeric is dropped.
    public func copyPath(forFileName fileName: String) -> String {
        let ext = (fileName as NSString).pathExtension
        let safe = !ext.isEmpty && ext.count <= 16 && ext.unicodeScalars.allSatisfy { $0.isASCII && CharacterSet.alphanumerics.contains($0) }
        return path + "/" + randomHex + (safe ? "." + ext : "")
    }

    /// Idempotent. The directory only ever holds regular files made by the helper; anything else is left alone.
    public func remove() {
        lock.lock(); defer { lock.unlock() }
        if removed { return }
        removed = true
        for e in (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? [] {
            var st = stat()
            if lstat("\(path)/\(e)", &st) == 0, (st.st_mode & S_IFMT) != S_IFDIR { unlink("\(path)/\(e)") }
        }
        rmdir(path)
        PrivateDir.activeLock.lock()
        PrivateDir.active.removeAll { $0 === self }
        PrivateDir.activeLock.unlock()
    }

    public static func removeAll() {
        activeLock.lock(); let all = active; activeLock.unlock()
        all.forEach { $0.remove() }
    }
}

/// Which decrypted files the app hands to the default app. Anything that can run code or script a
/// browser (apps, scripts, installers, HTML, SVG, unknown types) is refused: use Export for those.
public enum OpenPolicy {
    static let allowedExact: [UTType] = [.plainText, .utf8PlainText, .rtf, .commaSeparatedText, .pdf]

    public static func canOpen(fileName: String) -> Bool {
        let ext = (fileName as NSString).pathExtension.lowercased()
        guard !ext.isEmpty, let t = UTType(filenameExtension: ext) else { return false }
        let refused: [UTType] = [.application, .executable, .script, .sourceCode, .html, .xml, .svg, .archive, .diskImage, .package, .bundle, .internetLocation, .urlBookmarkData]
        if refused.contains(where: { t.conforms(to: $0) }) { return false }
        if allowedExact.contains(where: { t == $0 }) { return true }
        if t.conforms(to: .image) || t.conforms(to: .audiovisualContent) { return true }
        return false
    }
}

/// Hands a decrypted copy to its default app.
public enum ExternalOpen {
    /// `addsToRecentItems = false` keeps the launch itself out of the system Recent Items. It does not stop the
    /// opened app from recording the document itself: Preview, for one, still adds it to its own recents list
    /// and to the system's recent documents (tested on macOS 26), which is why the copy has a random name.
    @MainActor
    public static func configuration() -> NSWorkspace.OpenConfiguration {
        let c = NSWorkspace.OpenConfiguration()
        c.addsToRecentItems = false
        c.activates = true
        return c
    }

    @MainActor
    public static func open(_ url: URL) {
        NSWorkspace.shared.open(url, configuration: configuration())
    }
}
