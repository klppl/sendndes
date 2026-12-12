/// Every error NdesCore throws. Messages describe structure only; they never
/// contain keys, passphrases, FKs or plaintext.
public enum NdesError: Error, Equatable, Sendable, CustomStringConvertible {
    /// Bad structure: magic, kind, meta_len, failed structural check,
    /// non-canonical vault.json, a bad state record plaintext, all-zero
    /// X25519 result, bad recovery-key syntax, a bad pairing payload.
    case malformed(String)
    /// A file version other than 0x03, a vault.json version other than 4, or
    /// KDF parameters outside the bounds (SPEC 4.2).
    case unsupported(String)
    /// An AEAD tag did not verify.
    case auth(String)
    /// Metadata decrypted but is not canonical or breaks a field rule (SPEC 5.2),
    /// or a writer was given metadata it must reject.
    case metadata(String)
    /// `wrapped_vk` did not open: wrong passphrase or altered vault.json.
    case wrongPassphrase
    /// A recovery key's checksum does not match.
    case recoveryTypo
    /// The path is not a valid object, inbox or record name, or does not match the header id.
    case path(String)
    /// A new passphrase failed the strength policy (SPEC 3).
    case weakPassphrase(String)
    /// Vault-key unlock (SPEC 4.3): no state record or object confirms the key.
    case wrongRecoveryKey
    /// The vault is bound to a device (SPEC 4.7) and no device secret, or not
    /// the one `bind.kid` names, was given. Checked before the KDF runs. The
    /// recovery key still unlocks the vault.
    case deviceBound
    /// The KDF would need more than half of this machine's memory (SPEC 4.3).
    case kdfMemory(String)
    /// An inbox file whose device_id has no device record (SPEC 6.3).
    case unknownDevice
    /// An inbox file whose device_id has a revoke record (SPEC 6.3).
    case revokedDevice
    /// An authentic inbox file whose ingest id has a tombstone: a replay of a
    /// deleted file (SPEC 6.3).
    case tombstoned
    /// Reading or writing failed.
    case io(String)

    /// The error class name used by testvectors/README.md.
    public var vectorClass: String {
        switch self {
        case .malformed: return "malformed"
        case .unsupported: return "unsupported"
        case .auth: return "auth"
        case .metadata: return "metadata"
        case .wrongPassphrase: return "wrong_passphrase"
        case .recoveryTypo: return "recovery_typo"
        case .path: return "path"
        case .weakPassphrase: return "weak_passphrase"
        case .wrongRecoveryKey: return "wrong_recovery_key"
        case .deviceBound: return "device_bound"
        case .kdfMemory: return "kdf-memory"
        case .unknownDevice: return "unknown_device"
        case .revokedDevice: return "revoked_device"
        case .tombstoned: return "tombstoned"
        case .io: return "io"
        }
    }

    public var description: String {
        switch self {
        case .malformed(let s): return "malformed: \(s)"
        case .unsupported(let s): return "unsupported: \(s)"
        case .auth(let s): return "authentication failed: \(s)"
        case .metadata(let s): return "invalid metadata: \(s)"
        case .wrongPassphrase: return "wrong passphrase or altered vault.json"
        case .recoveryTypo: return "recovery key has a typo"
        case .path(let s): return "path check failed: \(s)"
        case .weakPassphrase(let reason): return reason
        case .wrongRecoveryKey: return "wrong recovery key"
        case .deviceBound: return "this vault is bound to another Mac; unlock with the recovery key"
        case .kdfMemory(let s): return "vault.json asks for too much memory: \(s)"
        case .unknownDevice: return "the vault does not know the device that sealed it"
        case .revokedDevice: return "the device that sealed it is revoked"
        case .tombstoned: return "a replay of a deleted file"
        case .io(let s): return "I/O error: \(s)"
        }
    }
}
