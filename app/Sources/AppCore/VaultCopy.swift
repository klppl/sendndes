import CryptoKit
import Foundation
import NdesCore

/// Whether the connected server keeps a copy of the vault (its storage mode, SPEC 8.1).
public enum VaultCopyAvailability: Equatable, Sendable {
    case unknown
    /// Storage mode inbox: nothing to push, no reader can read.
    case notOffered
    case offered
}

/// The vault key, on its way to a reader device: the QR code and when it stops working.
public struct ReaderKeyHandover: Equatable, Sendable {
    public let label: String
    public let payload: String
    public let expires: Date
}

/// `ndes push --json` output.
public struct PushResult: Equatable, Sendable {
    public var started = false
    public var planned: (upload: Int, bytes: Int64, delete: Int)? = nil
    public var uploaded = 0
    public var deleted = 0
    public var failed = 0
    public var unchanged = 0
    public var bytes: Int64 = 0
    public var errorCode: String?
    public var endSeen = false
    public var invalidRecords = 0

    public static func == (a: PushResult, b: PushResult) -> Bool {
        a.uploaded == b.uploaded && a.deleted == b.deleted && a.failed == b.failed && a.unchanged == b.unchanged
            && a.bytes == b.bytes && a.errorCode == b.errorCode && a.endSeen == b.endSeen
    }
}

public final class PushAccumulator: @unchecked Sendable {
    private struct Line: Decodable {
        var type: String
        var path: String?
        var code: String?
        var upload: Int?
        var upload_bytes: Int64?
        var delete: Int?
        var uploaded: Int?
        var deleted: Int?
        var failed: Int?
        var unchanged: Int?
        var bytes: Int64?
        var size: Int64?
    }

    private let lock = NSLock()
    private var r = PushResult()
    public var result: PushResult { lock.lock(); defer { lock.unlock() }; return r }

    public init() {}

    public func feed(_ data: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let l = try? JSONDecoder().decode(Line.self, from: data) else { r.invalidRecords += 1; return true }
        switch l.type {
        case "started": r.started = true
        case "plan":
            guard let u = l.upload, let b = l.upload_bytes, let d = l.delete else { r.invalidRecords += 1; return true }
            r.planned = (u, b, d)
        case "uploaded", "deleted": break
        case "error":
            if l.path != nil { break } // one file; the end record counts it
            r.errorCode = l.code ?? "other"
        case "end":
            guard let u = l.uploaded, let d = l.deleted, let f = l.failed, let n = l.unchanged, let b = l.bytes else {
                r.invalidRecords += 1; return true
            }
            (r.uploaded, r.deleted, r.failed, r.unchanged, r.bytes, r.endSeen) = (u, d, f, n, b, true)
        default: r.invalidRecords += 1
        }
        return true
    }
}

extension AppModel {
    public static let syncVaultCopyKey = "syncVaultCopy"
    /// How long the Mac waits after a change before it pushes, so a burst of changes is one push.
    static let pushDelay: UInt64 = 2_000_000_000

    // MARK: Push

    /// Pushes soon, unless the owner turned the server copy off or there is no server. Called after anything
    /// that changes the vault (a new listing is the common point) and after unlocking.
    public func schedulePush() {
        guard syncVaultCopy, vaultCopy != .notOffered, !vaultPath.isEmpty, credentials() != nil else { return }
        pushTask?.cancel()
        pushTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: AppModel.pushDelay)
            guard !Task.isCancelled else { return }
            await self?.pushVaultCopy(automatic: true)
        }
    }

    /// Runs `ndes push`. An automatic push says nothing unless it failed for a reason the owner can act on;
    /// `allowMassDelete` is only ever passed after the owner confirmed it.
    public func pushVaultCopy(automatic: Bool = false, allowMassDelete: Bool = false) async {
        guard !vaultPath.isEmpty else { return }
        if pushRunning { pushAgain = true; return }
        guard let (server, token) = credentials() else {
            if !automatic { pushMessage = credentialsProblem() }
            return
        }
        guard routeGuard.allows(server) else {
            if !automatic { pushMessage = RouteGuard.routeMessage }
            return
        }
        let path = vaultPath
        pushRunning = true
        if !automatic { pushMessage = nil }
        defer { pushRunning = false }
        let acc = PushAccumulator()
        let ifaces = routeGuard.extraInterfaces()
        var args = ["push", "--json", "--vault=\(path)", "--server=\(server.canonical)", "--token-stdin"]
        if let cache = Self.pushCachePath(vault: path) { args.append("--cache=\(cache)") }
        if !ifaces.isEmpty { args.append("--tailscale-interfaces=\(ifaces.joined(separator: ","))") }
        if allowMassDelete { args.append("--allow-mass-delete") }
        let outcome: HelperOutcome
        do {
            outcome = try await runner.run(args: args, passphrase: { token }, onLine: { acc.feed($0) })
        } catch {
            if !automatic, path == vaultPath { pushMessage = Self.message(for: error) }
            return
        }
        guard path == vaultPath else { return }
        let r = acc.result
        if outcome.outputViolation { pushMessage = "The helper produced unexpected output."; return }
        if let code = r.errorCode {
            switch code {
            case "not-offered":
                vaultCopy = .notOffered
                pushMessage = automatic ? nil : "This server keeps no copy of the vault (its storage mode is inbox)."
            case "mass-delete":
                massDeletePending = true
                pushMessage = "The server’s copy has many files this Mac’s vault doesn’t. If the vault folder is complete (not still syncing), choose Update anyway."
            case "unauthorized":
                pushMessage = "The server refused this Mac. Updating its copy needs this Mac’s own access (send and pull) on the server’s private or Tailscale address."
            case "server-full":
                pushMessage = "The server is out of space. Its copy is incomplete."
            case "route":
                pushMessage = automatic ? nil : RouteGuard.routeMessage
            case "unreachable":
                pushMessage = automatic ? nil : "Can’t reach the server."
            default:
                pushMessage = "The server’s copy could not be updated (\(code))."
            }
            return
        }
        guard r.endSeen else {
            if !automatic { pushMessage = "The update did not finish (exit \(outcome.exitStatus))." }
            return
        }
        vaultCopy = .offered
        massDeletePending = false
        lastPush = Date()
        pushMessage = r.failed > 0 ? "\(r.failed) file(s) could not be sent; the next update tries again." : nil
        if r.uploaded == 0 && r.deleted == 0 {
            pushSummary = "The server’s copy is up to date."
        } else {
            let size = ByteCountFormatter.string(fromByteCount: r.bytes, countStyle: .file)
            pushSummary = "The server’s copy is up to date: \(r.uploaded) sent (\(size)), \(r.deleted) removed."
        }
        if pushAgain {
            pushAgain = false
            schedulePush()
        }
    }

    /// Where push remembers each vault file's SHA-256: Application Support, never the (synced) vault. One file
    /// per vault path, named by its hash.
    static func pushCachePath(vault: String) -> String? {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        let dir = base.appendingPathComponent("sendndes/push", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch { return nil }
        let name = SHA256.hash(data: Data(vault.utf8)).map { String(format: "%02x", $0) }.joined().prefix(32)
        return dir.appendingPathComponent(name + ".json").path
    }

    /// Asks the server whether it keeps a vault copy (a cheap list call through push's own route checks is not
    /// needed: the device list call tells us the server is reachable, the push tells us the mode).
    public func checkVaultCopy() async {
        guard vaultCopy == .unknown, credentials() != nil else { return }
        await pushVaultCopy(automatic: true)
    }

    // MARK: Readers

    /// Lets a device read the server's copy of the vault, or stops it (POST /v1/devices/<label>/read). Stopping
    /// it ends the server's part: the device can no longer fetch anything. A key the device already holds stays
    /// on it until it forgets it.
    public func setReadAccess(_ label: String, allow: Bool) async {
        guard let (server, token) = credentials(),
              let encoded = label.addingPercentEncoding(withAllowedCharacters: CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."))
        else { devicesMessage = "Connect to the server first."; return }
        let gen = generation
        let result = await PairClient.ownerAction(server: server, token: token, method: "POST", path: "/v1/devices/\(encoded)/read",
                                                  json: ["allow": allow], route: routeGuard)
        guard gen == generation else { return }
        switch result {
        case .failure(let f): devicesMessage = f.message
        case .success:
            devicesMessage = allow
                ? "\(label) may read the server’s copy. Show it the vault key next."
                : "\(label) can no longer fetch the vault from the server. If it was lost, a key it already got still opens any copy someone took from it."
            if !allow, readerHandover?.label == label { clearReaderHandover() }
        }
        await refreshDevices()
    }

    /// Makes the one-time QR code that gives `label` the vault key (SPEC 8.1). The vault must be unlocked and
    /// the device allowed to read.
    public func showReaderKey(for label: String) async {
        guard lockState == .unlocked, let key = keyBox.get(), let vault = try? Vault(recoveryKey: key) else {
            readerMessage = "Unlock the vault first."; return
        }
        guard let (server, token) = credentials() else { readerMessage = "Connect to the server first."; return }
        let gen = generation
        let ticket: ReaderHandover.Ticket
        do { ticket = try ReaderHandover.Ticket.make(label: label) } catch {
            readerMessage = "That device name can’t receive the key."; return
        }
        var blob = ReaderHandover.seal(vault, for: ticket)
        let b64 = Data(blob).base64EncodedString()
        blob.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
        let result = await PairClient.ownerAction(server: server, token: token, method: "POST", path: "/v1/vault/handover",
                                                  json: ["id": ticket.id, "label": label, "blob": b64], route: routeGuard)
        guard gen == generation, lockState == .unlocked else { return }
        switch result {
        case .failure(.expired):
            readerMessage = "This server keeps no copy of the vault (storage mode inbox)."
        case .failure(let f):
            readerMessage = f.message
        case .success:
            readerMessage = nil
            let h = ReaderKeyHandover(label: label, payload: ticket.serialized(), expires: Date().addingTimeInterval(120))
            readerHandover = h
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 120_000_000_000)
                if self?.readerHandover == h { self?.clearReaderHandover() }
            }
        }
    }

    public func clearReaderHandover() {
        readerHandover = nil
    }
}
