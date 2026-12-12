// Package core implements the Ndes v4 file format (see SPEC.md).
package core

import "errors"

// Error classes. Every error returned by this package wraps one of these, so
// callers can use errors.Is.
var (
	// ErrMalformed: the file does not have a valid structure (bad magic or
	// kind, bad lengths, failed structural check, truncated read).
	ErrMalformed = errors.New("ndes: malformed or incomplete file")
	// ErrUnsupported: a version, or KDF parameters outside the bounds of
	// vault.json version 4 (SPEC 4.2).
	ErrUnsupported = errors.New("ndes: unsupported version or parameters")
	// ErrKDFMemory: vault.json asks for more Argon2id memory than this
	// machine should spend on it (more than half its RAM, SPEC 4.3). Checked
	// before the KDF runs. Not a format rule: the file may open elsewhere.
	ErrKDFMemory = errors.New("ndes: vault.json asks for more KDF memory than half of this machine's RAM")
	// ErrAuth: an AEAD authentication check failed.
	ErrAuth = errors.New("ndes: authentication failed")
	// ErrMetadata: metadata is not in canonical form or breaks a field rule.
	ErrMetadata = errors.New("ndes: invalid metadata")
	// ErrWrongPassphrase: wrapped_vk did not open (SPEC 4.3).
	ErrWrongPassphrase = errors.New("ndes: wrong passphrase or altered vault.json")
	// ErrWrongRecoveryKey: a vault key (recovery key or session key) that no
	// state record or object of this vault confirms (SPEC 4.3).
	ErrWrongRecoveryKey = errors.New("ndes: this key does not open this vault (wrong recovery key, or the vault's state records and objects are gone)")
	// ErrPathMismatch: a file's path is not a valid name for it, or does not
	// match the id in its header (SPEC 4.1).
	ErrPathMismatch = errors.New("ndes: file path does not match its id")
	// ErrKeyUnverifiable: nothing in the vault confirms the recovery key (SPEC 4.5 case 2).
	ErrKeyUnverifiable = errors.New("ndes: cannot be verified")
	// ErrRecoveryKeyTypo: the recovery key's checksum does not match.
	ErrRecoveryKeyTypo = errors.New("ndes: recovery key has a typo (checksum does not match)")
	// ErrDeviceBound: vault.json is bound to a device (SPEC 4.7) and no
	// device secret, or not the one bind.kid names, was given. Checked
	// before the KDF runs. The recovery key still unlocks the vault.
	ErrDeviceBound = errors.New("ndes: this vault is bound to a Mac, and that Mac's device key was not given; unlock with the recovery key")
	// ErrConflict: an object with the ingest id exists but is not this inbox file's ingest result.
	ErrConflict = errors.New("ndes: conflicting object with the same id")
	// ErrUnknownDevice: an inbox file names a device_id that no device record
	// of the vault knows (SPEC 6.3). Checked before any decryption.
	ErrUnknownDevice = errors.New("ndes: inbox file from a device this vault does not know")
	// ErrDeviceRevoked: an inbox file names a revoked device_id (SPEC 6.3).
	ErrDeviceRevoked = errors.New("ndes: inbox file from a revoked device")
	// ErrTombstoned: an inbox file's ingest id was deleted with `ndes rm`
	// (a tombstone record exists), so it is a replay (SPEC 6.3).
	ErrTombstoned = errors.New("ndes: inbox file is a replay of a deleted file")
)
