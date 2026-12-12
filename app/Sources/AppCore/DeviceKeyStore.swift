import CryptoKit
import Foundation
import LocalAuthentication
import NdesCore
import Security

/// The 32-byte device secret of a vault bound to this Mac (SPEC 4.7), in one fixed allocation that is
/// overwritten in place with memset_s (not a Swift array, whose copy-on-write would zero a copy and free the
/// original unwiped). It is loaded from the Keychain for one job and wiped right after; the app never holds
/// it for the session. What leaves the box (the base64 line for the helper's stdin, the Data handed to the
/// Keychain) are short-lived copies.
public final class DeviceSecretBox: @unchecked Sendable {
    public static let size = 32
    private let lock = NSLock()
    private let ptr = UnsafeMutableRawPointer.allocate(byteCount: DeviceSecretBox.size, alignment: 16)

    private init() { _ = memset_s(ptr, Self.size, 0, Self.size) }
    deinit { _ = memset_s(ptr, Self.size, 0, Self.size); ptr.deallocate() }

    /// 32 bytes from the system CSPRNG; nil if it fails.
    public static func random() -> DeviceSecretBox? {
        let b = DeviceSecretBox()
        guard SecRandomCopyBytes(kSecRandomDefault, size, b.ptr) == errSecSuccess else { return nil }
        return b
    }

    /// A copy of exactly 32 bytes; nil for any other length.
    public static func copying<D: ContiguousBytes>(_ bytes: D) -> DeviceSecretBox? {
        bytes.withUnsafeBytes { raw -> DeviceSecretBox? in
            guard raw.count == size, let base = raw.baseAddress else { return nil }
            let b = DeviceSecretBox()
            b.ptr.copyMemory(from: base, byteCount: size)
            return b
        }
    }

    public func withBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        lock.lock(); defer { lock.unlock() }
        return try body(UnsafeRawBufferPointer(start: ptr, count: Self.size))
    }

    /// The line `ndes --device-secret-stdin` reads.
    public func base64() -> String { withBytes { Data($0).base64EncodedString() } }

    /// `bind.kid` for this secret (SPEC 4.7), used to derive the Keychain account.
    public func kid() -> [UInt8] {
        withBytes { raw in
            var tmp = [UInt8](raw)
            defer { tmp.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
            return Vault.bindKID(deviceSecret: tmp)
        }
    }

    /// Constant-time comparison.
    public func same(as other: DeviceSecretBox) -> Bool {
        withBytes { a in other.withBytes { b in zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0 } }
    }

    public func wipe() {
        lock.lock(); defer { lock.unlock() }
        _ = memset_s(ptr, Self.size, 0, Self.size)
    }

    /// Tests: whether every byte is zero.
    var isZeroForTests: Bool { withBytes { $0.allSatisfy { $0 == 0 } } }
}

/// Which keychain holds a device key (Settings says it in plain words).
public enum DeviceKeyLocation: Equatable, Sendable {
    /// The data-protection keychain, this device only: not in iCloud Keychain, backups or Migration Assistant.
    case thisMacOnly
    /// The login keychain (the fallback for builds without a keychain entitlement): never synchronized, but in
    /// Time Machine backups of the login keychain (encrypted with the Mac login password).
    case loginKeychain

    public var label: String {
        switch self {
        case .thisMacOnly: return "This Mac only (not in backups)"
        case .loginKeychain: return "Login keychain (included in Time Machine backups, protected by your Mac login password)"
        }
    }
}

/// Where the device secrets of vaults bound to this Mac live, one item per `bind.kid`.
public protocol DeviceKeyStoring: AnyObject {
    var needsLoginKeychain: Bool { get }
    func save(_ secret: DeviceSecretBox, kid: [UInt8], allowLoginKeychain: Bool) throws
    /// Which keychain holds the item for `kid`, found without reading the secret; nil if there is none.
    func location(kid: [UInt8]) -> DeviceKeyLocation?
    /// Stores `secret` under `kid`. Throws if it could not be stored.
    func save(_ secret: DeviceSecretBox, kid: [UInt8]) throws
    /// The secret stored under `kid`, or nil (none on this Mac, or the Keychain refused).
    func load(kid: [UInt8]) -> DeviceSecretBox?
    func remove(kid: [UInt8])
}

extension DeviceKeyStoring {
    public var needsLoginKeychain: Bool { false }
    public func save(_ secret: DeviceSecretBox, kid: [UInt8], allowLoginKeychain: Bool) throws {
        try save(secret, kid: kid)
    }
}

/// Uses biometric protection whenever the signed keychain access group is available.
public final class KeychainDeviceKeyStore: DeviceKeyStoring {
    private let service: String

    public init(service: String = "se.klippel.sendndes.device-key") { self.service = service }
    public var needsLoginKeychain: Bool { !ProtectedKeychain.available }

    private func query(account: String, dataProtection: Bool) -> [String: Any] {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        return dataProtection ? q.merging(ProtectedKeychain.attributes) { _, value in value } : q
    }

    private func read(_ base: [String: Any]) -> Data? {
        var q = base
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    private func base(_ kid: [UInt8], dataProtection: Bool, createSalt: Bool = false) -> [String: Any]? {
        let saltQuery = query(account: "account-salt-v1", dataProtection: dataProtection)
        var salt = read(saltQuery)
        if salt == nil, createSalt, let random = DeviceSecretBox.random() {
            var add = saltQuery
            if dataProtection { add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly }
            add[kSecValueData as String] = random.withBytes { Data($0) }
            let status = SecItemAdd(add as CFDictionary, nil)
            guard status == errSecSuccess || status == errSecDuplicateItem else { return nil }
            salt = read(saltQuery)
        }
        guard let salt, salt.count == DeviceSecretBox.size else { return nil }
        let account = HMAC<SHA256>.authenticationCode(for: Data(kid), using: SymmetricKey(data: salt))
            .map { String(format: "%02x", $0) }.joined()
        return query(account: account, dataProtection: dataProtection)
    }

    public func save(_ secret: DeviceSecretBox, kid: [UInt8]) throws {
        try save(secret, kid: kid, allowLoginKeychain: false)
    }

    public func save(_ secret: DeviceSecretBox, kid: [UInt8], allowLoginKeychain: Bool) throws {
        let dp = !needsLoginKeychain
        guard dp || allowLoginKeychain, var q = base(kid, dataProtection: dp, createSalt: true) else {
            throw KeychainError(status: errSecNotAvailable)
        }
        if dp { q[kSecAttrAccessControl as String] = try ProtectedKeychain.biometricAccess() }
        q[kSecAttrLabel as String] = "send n*des device key"
        var data = secret.withBytes { Data($0) }
        defer { data.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        q[kSecValueData as String] = data
        let status = SecItemAdd(q as CFDictionary, nil)
        if status != errSecSuccess { throw KeychainError(status: status) }
    }

    public func location(kid: [UInt8]) -> DeviceKeyLocation? {
        for dp in [true, false] {
            guard var q = base(kid, dataProtection: dp) else { continue }
            if dp {
                let context = LAContext()
                context.interactionNotAllowed = true
                q[kSecUseAuthenticationContext as String] = context
            }
            let status = SecItemCopyMatching(q as CFDictionary, nil)
            if status == errSecSuccess || (dp && status == errSecInteractionNotAllowed) {
                return dp ? .thisMacOnly : .loginKeychain
            }
        }
        return nil
    }

    public func load(kid: [UInt8]) -> DeviceSecretBox? {
        for dp in [true, false] {
            guard let q = base(kid, dataProtection: dp), let data = read(q) else { continue }
            if let b = DeviceSecretBox.copying(data), b.kid() == kid { return b }
        }
        return nil
    }

    public func remove(kid: [UInt8]) {
        for dp in [true, false] {
            if let q = base(kid, dataProtection: dp) { SecItemDelete(q as CFDictionary) }
        }
    }
}
