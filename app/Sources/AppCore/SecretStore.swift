import Foundation
import Security

/// The bearer token together with the server it was saved for (M3): the canonical scheme+host+port.
/// `server` is nil for an item saved before the binding existed; such a token is never sent.
public struct StoredCredential: Equatable {
    public let token: String
    public let server: String?
    public init(token: String, server: String?) {
        self.token = token
        self.server = server
    }
}

public protocol SecretStoring: AnyObject {
    func credential() -> StoredCredential?
    func setCredential(token: String, server: String) throws
    func deleteToken()
    /// Scopes the credential to a vault: each vault has its own server address and token.
    func select(vault: String, adoptLegacy: Bool)
}

extension SecretStoring {
    public func select(vault: String, adoptLegacy: Bool) {}
}

public struct KeychainError: Error { public let status: OSStatus }

/// Server credentials live in the device-only data-protection keychain.
public final class KeychainSecretStore: SecretStoring {
    private let service: String
    private let legacyAccount: String
    private var account: String

    public init(service: String = "se.klippel.sendndes", account: String = "bearer-token") {
        self.service = service
        self.legacyAccount = account
        self.account = account
    }

    public func select(vault: String, adoptLegacy: Bool) {
        account = vault.isEmpty ? legacyAccount : legacyAccount + ":" + vault
    }

    private var base: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false].merging(ProtectedKeychain.attributes) { _, value in value }
    }

    private struct Payload: Codable {
        let v: Int
        let server: String
        let token: String
    }

    public func credential() -> StoredCredential? {
        var q = base
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        if let p = try? JSONDecoder().decode(Payload.self, from: d), p.v == 1 {
            return StoredCredential(token: p.token, server: p.server)
        }
        return nil
    }

    public func setCredential(token: String, server: String) throws {
        var q = base
        let payload = Payload(v: 1, server: server, token: token)
        let data = try JSONEncoder().encode(payload)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        var s = SecItemAdd(q as CFDictionary, nil)
        if s == errSecDuplicateItem {
            s = SecItemUpdate(base as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        }
        if s != errSecSuccess { throw KeychainError(status: s) }
    }

    public func deleteToken() {
        SecItemDelete(base as CFDictionary)
    }
}
