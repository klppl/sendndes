import Foundation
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

    /// `bind.kid` for this secret (SPEC 4.7), the Keychain item's name.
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
    /// Which keychain holds the item for `kid`, found without reading the secret; nil if there is none.
    func location(kid: [UInt8]) -> DeviceKeyLocation?
    /// Stores `secret` under `kid`. Throws if it could not be stored.
    func save(_ secret: DeviceSecretBox, kid: [UInt8]) throws
    /// The secret stored under `kid`, or nil (none on this Mac, or the Keychain refused).
    func load(kid: [UInt8]) -> DeviceSecretBox?
    func remove(kid: [UInt8])
}

/// Device secrets in the Keychain, never synchronizable. The item is first offered to the data-protection
/// keychain as `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (not in iCloud Keychain, not in backups, not
/// moved by Migration Assistant). A build without a keychain-access-group entitlement (the ad-hoc signed
/// app) is refused there (`errSecMissingEntitlement`), and the item goes to the login keychain instead, like
/// the app's other items: not synchronized, but part of a Time Machine backup of the login keychain (which is
/// encrypted with the Mac login password) and copied by Migration Assistant. Reads try both.
public final class KeychainDeviceKeyStore: DeviceKeyStoring {
    private let service: String

    public init(service: String = "se.klippel.sendndes.device-key") { self.service = service }

    private func base(_ kid: [UInt8], dataProtection: Bool) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: kid.map { String(format: "%02x", $0) }.joined(),
                                kSecAttrSynchronizable as String: false]
        if dataProtection { q[kSecUseDataProtectionKeychain as String] = true }
        return q
    }

    public func save(_ secret: DeviceSecretBox, kid: [UInt8]) throws {
        var data = secret.withBytes { Data($0) }
        defer { data.resetBytes(in: 0..<data.count) }
        var q = base(kid, dataProtection: true)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        q[kSecAttrLabel as String] = "send n*des device key"
        q[kSecAttrDescription as String] = "Unlocks a send n*des vault bound to this Mac. Deleting it leaves only the recovery key."
        q[kSecValueData as String] = data
        var s = SecItemAdd(q as CFDictionary, nil)
        if s == errSecMissingEntitlement {
            var legacy = base(kid, dataProtection: false)
            legacy[kSecAttrLabel as String] = q[kSecAttrLabel as String]
            legacy[kSecAttrDescription as String] = q[kSecAttrDescription as String]
            legacy[kSecValueData as String] = data
            s = SecItemAdd(legacy as CFDictionary, nil)
        }
        if s != errSecSuccess { throw KeychainError(status: s) }
    }

    public func location(kid: [UInt8]) -> DeviceKeyLocation? {
        for (dp, where_) in [(true, DeviceKeyLocation.thisMacOnly), (false, .loginKeychain)] {
            var q = base(kid, dataProtection: dp)
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            if SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess { return where_ }
        }
        return nil
    }

    public func load(kid: [UInt8]) -> DeviceSecretBox? {
        for dp in [true, false] {
            var q = base(kid, dataProtection: dp)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { continue }
            // The Keychain's own copy (d) is immutable and cannot be wiped here.
            if let b = DeviceSecretBox.copying(d), b.kid() == kid { return b }
        }
        return nil
    }

    public func remove(kid: [UInt8]) {
        SecItemDelete(base(kid, dataProtection: true) as CFDictionary)
        SecItemDelete(base(kid, dataProtection: false) as CFDictionary)
    }
}
