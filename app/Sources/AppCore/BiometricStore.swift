import Foundation
import LocalAuthentication
import Security
import CryptoKit

public protocol BiometricUnlocking: AnyObject {
    var isAvailable: Bool { get }
    func hasPassphrase(vault: String) -> Bool
    func save(passphrase: String, vault: String) throws
    /// Prompts for Touch ID; nil when cancelled or failed.
    func load(vault: String, reason: String) async -> String?
    func remove(vault: String)
}

enum ProtectedKeychain {
    static let group = "PGX5N2V7WQ.se.klippel.sendndes"
    static let attributes: [String: Any] = [
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrAccessGroup as String: group
    ]

    static let available: Bool = {
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String]
        else { return false }
        return groups.contains(group)
    }()

    static func biometricAccess() throws -> SecAccessControl {
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           .biometryCurrentSet, nil) else {
            throw KeychainError(status: errSecNotAvailable)
        }
        return access
    }
}

/// Touch ID is enforced by the data-protection keychain at item access.
public final class KeychainBiometricStore: BiometricUnlocking {
    private let service: String

    public init(service: String = "se.klippel.sendndes.vault-passphrase") {
        self.service = service
        let legacy = [kSecClass as String: kSecClassGenericPassword,
                      kSecAttrService as String: service,
                      kSecUseDataProtectionKeychain as String: false] as CFDictionary
        while SecItemDelete(legacy) == errSecSuccess {}
    }

    public var isAvailable: Bool {
        var err: NSError?
        return ProtectedKeychain.available && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    private func base(_ vault: String) -> [String: Any] {
        let id = SHA256.hash(data: Data(vault.utf8)).map { String(format: "%02x", $0) }.joined()
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: id,
                kSecAttrSynchronizable as String: false].merging(ProtectedKeychain.attributes) { _, value in value }
    }

    public func hasPassphrase(vault: String) -> Bool {
        var q = base(vault)
        let quiet = LAContext()
        quiet.interactionNotAllowed = true
        q[kSecUseAuthenticationContext as String] = quiet
        let s = SecItemCopyMatching(q as CFDictionary, nil)
        return s == errSecSuccess || s == errSecInteractionNotAllowed
    }

    public func save(passphrase: String, vault: String) throws {
        guard isAvailable else { throw KeychainError(status: errSecNotAvailable) }
        var q = base(vault)
        q[kSecAttrAccessControl as String] = try ProtectedKeychain.biometricAccess()
        remove(vault: vault)
        q[kSecValueData as String] = Data(passphrase.utf8)
        let s = SecItemAdd(q as CFDictionary, nil)
        if s != errSecSuccess { throw KeychainError(status: s) }
    }

    public func load(vault: String, reason: String) async -> String? {
        guard isAvailable else { return nil }
        return await Task.detached { [self] in
            var q = base(vault)
            let ctx = LAContext()
            ctx.localizedReason = reason
            ctx.localizedFallbackTitle = ""
            q[kSecUseAuthenticationContext as String] = ctx
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
            return String(data: d, encoding: .utf8)
        }.value
    }

    public func remove(vault: String) { SecItemDelete(base(vault) as CFDictionary) }
}
