import Foundation
import LocalAuthentication
import Security

/// Where this phone keeps the vault key once the owner gave it one. Behind a protocol so the logic is tested
/// with a fake.
public protocol ReaderKeyStoring: AnyObject, Sendable {
    /// Whether a key is saved, without asking for Face ID.
    func hasKey() -> Bool
    func save(_ vk: [UInt8]) throws
    /// Asks for Face ID or the passcode, then returns the key; nil when none is saved or the person cancelled.
    func load(reason: String) async throws -> [UInt8]?
    func delete()
}

/// One Keychain item: never synchronized, only on this device, only while a passcode is set, and readable only
/// after Face ID, Touch ID or the passcode (`.userPresence`). Its own service, apart from the pairing's items.
/// It names no access group, so iOS puts it in the app's default one (the first in its entitlements, which the
/// share extension shares); the extension never asks for it, and reading it needs Face ID either way.
/// Removing the passcode deletes it (iOS).
public final class KeychainReaderKey: ReaderKeyStoring, @unchecked Sendable {
    private let service: String

    public init(service: String = "se.klippel.sendndes.ios.reader") { self.service = service }

    private var base: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: "vault-key",
         kSecAttrSynchronizable as String: false]
    }

    public func hasKey() -> Bool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        var q = base
        q[kSecUseAuthenticationContext as String] = ctx
        q[kSecReturnAttributes as String] = true
        let st = SecItemCopyMatching(q as CFDictionary, nil)
        return st == errSecSuccess || st == errSecInteractionNotAllowed
    }

    public func save(_ vk: [UInt8]) throws {
        delete()
        var err: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, &err) else {
            throw SecretStoreError(status: errSecParam)
        }
        var add = base
        add[kSecValueData as String] = Data(vk)
        add[kSecAttrAccessControl as String] = access
        let st = SecItemAdd(add as CFDictionary, nil)
        guard st == errSecSuccess else { throw SecretStoreError(status: st) }
    }

    public func load(reason: String) async throws -> [UInt8]? {
        let ctx = LAContext()
        ctx.localizedReason = reason
        var q = base
        q[kSecUseAuthenticationContext as String] = ctx
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        let query = q
        return try await withCheckedThrowingContinuation { c in
            DispatchQueue.global(qos: .userInitiated).async {
                var out: CFTypeRef?
                let st = SecItemCopyMatching(query as CFDictionary, &out)
                switch st {
                case errSecSuccess:
                    guard let d = out as? Data, d.count == 32 else { c.resume(throwing: SecretStoreError(status: errSecDecode)); return }
                    c.resume(returning: [UInt8](d))
                case errSecItemNotFound, errSecUserCanceled, errSecAuthFailed: c.resume(returning: nil)
                default: c.resume(throwing: SecretStoreError(status: st))
                }
            }
        }
    }

    public func delete() {
        SecItemDelete(base as CFDictionary)
    }
}

/// A fake for tests and previews. `approve` stands in for Face ID.
public final class MemoryReaderKey: ReaderKeyStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var key: [UInt8]?
    public var approve = true
    public init() {}
    public func hasKey() -> Bool { lock.lock(); defer { lock.unlock() }; return key != nil }
    public func save(_ vk: [UInt8]) throws { lock.lock(); key = vk; lock.unlock() }
    public func load(reason: String) async throws -> [UInt8]? { current() }
    private func current() -> [UInt8]? { lock.lock(); defer { lock.unlock() }; return approve ? key : nil }
    public func delete() { lock.lock(); key = nil; lock.unlock() }
}
