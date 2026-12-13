import Foundation
import NdesCore
import Observation
import SenderCore

/// Reading the server's copy of the vault on this phone. The vault key is in the Keychain behind Face ID; open,
/// it is held in memory only, and it is dropped when the app goes to the background or the person locks.
@MainActor @Observable
public final class ReaderModel {
    public private(set) var hasKey: Bool
    public private(set) var listing: ReaderListing?
    public private(set) var busy = false
    public var message: String?
    public var isOpen: Bool { vault != nil }

    private var vault: Vault?
    private let keys: ReaderKeyStoring
    /// The pairing in force: its server, token and name on the server.
    private let pairing: @MainActor () -> Pairing?
    private var generation = 0

    public init(keys: ReaderKeyStoring, pairing: @escaping @MainActor () -> Pairing?) {
        self.keys = keys
        self.pairing = pairing
        hasKey = keys.hasKey()
    }

    /// One reader per pairing: it keeps the vault's state from the last listing, which opening a file still
    /// waiting in the inbox needs.
    private var cachedReader: (server: String, token: String, reader: VaultReader)?

    private func reader() -> (VaultReader, Pairing)? {
        guard let p = pairing() else { return nil }
        if let c = cachedReader, c.server == p.server.canonical, c.token == p.token { return (c.reader, p) }
        let r = VaultReader(transport: HTTPReaderTransport(server: p.server, token: p.token))
        cachedReader = (p.server.canonical, p.token, r)
        return (r, p)
    }

    /// A scanned `ndes-reader1:` code: collect the key from the server, keep it, open the vault.
    public func receiveKey(_ code: String) async {
        message = nil
        guard let (reader, p) = reader() else { message = "Pair this phone with your server first."; return }
        let ticket: ReaderHandover.Ticket
        do { ticket = try ReaderHandover.Ticket.parse(code) } catch { message = "That is not a vault key code."; return }
        busy = true
        defer { busy = false }
        let gen = generation
        do {
            let v = try await reader.fetchKey(ticket, serverLabel: p.serverLabel)
            guard gen == generation else { return }
            try keys.save(v.exportVK())
            hasKey = true
            vault = v
            await refresh()
        } catch let f as ReaderFailure {
            message = f.message
        } catch {
            message = "The key could not be saved on this phone. A passcode must be set to keep it."
        }
    }

    /// Asks for Face ID, then lists the vault.
    public func unlock() async {
        guard vault == nil else { await refresh(); return }
        message = nil
        busy = true
        defer { busy = false }
        let gen = generation
        do {
            guard var raw = try await keys.load(reason: "Open your vault") else { return }
            defer { for i in raw.indices { raw[i] = 0 } }
            guard gen == generation else { return }
            vault = try Vault(vk: raw)
        } catch {
            message = "The vault key could not be read. If you changed Face ID or the passcode, scan a new key code from your Mac."
            hasKey = keys.hasKey()
            return
        }
        await refresh()
    }

    public func refresh() async {
        guard let v = vault, let (reader, _) = reader() else { return }
        let gen = generation
        busy = true
        defer { if gen == generation { busy = false } }
        do {
            let l = try await reader.list(v)
            guard gen == generation else { return }
            listing = l
            message = l.unreadable > 0 ? "\(l.unreadable) file(s) on the server did not open with this key. If a phone was paired again, files it sent before can't be read." : nil
        } catch let f as ReaderFailure {
            if gen == generation { message = f.message }
        } catch {
            if gen == generation { message = ReaderFailure.unexpected.message }
        }
    }

    /// The whole file, decrypted in memory.
    public func data(for entry: ReaderEntry) async throws -> Data {
        guard let v = vault, let (reader, _) = reader() else { throw ReaderFailure.locked }
        return try await reader.readAll(entry, vault: v)
    }

    /// What a streaming player needs: the reader and the open vault. Nil when locked.
    func streamSource() -> (VaultReader, Vault)? {
        guard let v = vault, let (reader, _) = reader() else { return nil }
        return (reader, v)
    }

    /// Drops the key from memory and the list. Called on going to the background.
    public func lock() {
        generation += 1
        cachedReader?.reader.dropCache()
        cachedReader = nil
        vault = nil
        listing = nil
        busy = false
    }

    /// Deletes the key from this phone.
    public func forget() {
        lock()
        keys.delete()
        hasKey = false
        message = nil
    }
}
