package core

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
)

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

const (
	recoveryChecksumLabel = "ndes/v4/recovery-checksum"
	recoveryChecksumSize  = 3
	recoveryKeyChars      = (KeySize + recoveryChecksumSize) * 8 / 5 // 56, no unused bits
)

func recoveryChecksum(vk *[KeySize]byte) []byte {
	h := sha256.New()
	h.Write([]byte(recoveryChecksumLabel))
	h.Write(vk[:])
	return h.Sum(nil)[:recoveryChecksumSize]
}

// EncodeRecoveryKey formats VK and its checksum as a recovery key (SPEC 3).
func EncodeRecoveryKey(vk [KeySize]byte) string {
	raw := append(append([]byte{}, vk[:]...), recoveryChecksum(&vk)...)
	s := recoveryEncoding.EncodeToString(raw)
	clear(raw)
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

// DecodeRecoveryKey parses a recovery key. Spaces and hyphens are ignored and
// ASCII letters are uppercased; nothing else is changed.
func DecodeRecoveryKey(s string) ([KeySize]byte, error) {
	var vk [KeySize]byte
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == ' ' || c == '-':
		case c >= 'a' && c <= 'z':
			b = append(b, c-'a'+'A')
		default:
			b = append(b, c)
		}
	}
	defer clear(b)
	if len(b) != recoveryKeyChars {
		return vk, fmt.Errorf("%w: a recovery key has %d characters, not counting hyphens", ErrMalformed, recoveryKeyChars)
	}
	raw := make([]byte, recoveryEncoding.DecodedLen(len(b)))
	defer clear(raw)
	n, err := recoveryEncoding.Decode(raw, b)
	if err != nil || n != KeySize+recoveryChecksumSize {
		return vk, fmt.Errorf("%w: the recovery key contains characters outside A-Z and 2-7", ErrMalformed)
	}
	copy(vk[:], raw[:KeySize])
	if subtle.ConstantTimeCompare(raw[KeySize:n], recoveryChecksum(&vk)) != 1 {
		clear(vk[:])
		return vk, ErrRecoveryKeyTypo
	}
	return vk, nil
}

// ObjectSample is the start of an existing object, used to check a recovery
// key against the vault. Prefix holds at least the first 86 bytes, Size is the
// full file length and ID the file_id from its path.
type ObjectSample struct {
	Prefix []byte
	Size   int64
	ID     FileID
}

// RecordSample is a state record file, used to check a vault key: Data is
// the whole file (RecordFileSize bytes when well formed) and ID the record
// id from its name.
type RecordSample struct {
	Data []byte
	ID   FileID
}

// RecoverySamples is what a vault key is checked against (SPEC 4.3, 4.5).
type RecoverySamples struct {
	Records []RecordSample
	Objects []ObjectSample
}

// Verification says how a recovery key was checked (SPEC 4.5).
type Verification int

const (
	Verified     Verification = iota + 1 // case 1: a state record or an object confirms it
	Unverifiable                         // case 2: accepted only with an explicit override
	ChecksumOnly                         // case 3: nothing to check against
)

// RecoveryCheck is the result of checking a vault key.
type RecoveryCheck struct {
	How       Verification
	Records   int // state records that authenticate with the key
	Readable  int // readable objects (SPEC 4.5)
	Unwrapped int // readable objects that unwrap with the key
}

// CheckVaultKey checks keys against the vault (SPEC 4.3, 4.5): it is
// Verified if at least one state record authenticates or one readable object
// unwraps with it. Nothing the host can plant counts against a key; files
// that fail prove nothing. Records are tried first and the first that
// authenticates ends the check, unless all is set (recover counts objects).
func CheckVaultKey(keys *VaultKeys, s RecoverySamples, all bool) RecoveryCheck {
	return checkVaultKey(keys, slices.Values(s.Records), slices.Values(s.Objects), all)
}

func checkVaultKey(keys *VaultKeys, records iter.Seq[RecordSample], objects iter.Seq[ObjectSample], all bool) RecoveryCheck {
	var rc RecoveryCheck
	for r := range records {
		rc.How = Unverifiable
		if _, err := OpenRecord(r.Data, r.ID, keys); err == nil {
			rc.Records++
			if !all {
				rc.How = Verified
				return rc
			}
		}
	}
	for o := range objects {
		rc.How = Unverifiable
		fk, err := o.unwrapFK(keys)
		switch {
		case err == nil:
			clear(fk[:])
			rc.Readable++
			rc.Unwrapped++
			if !all && rc.Records == 0 {
				rc.How = Verified
				return rc
			}
		case errors.Is(err, ErrAuth):
			rc.Readable++ // it passed every check before the unwrap
		}
	}
	switch {
	case rc.Records > 0 || rc.Unwrapped > 0:
		rc.How = Verified
	case rc.How == 0:
		rc.How = ChecksumOnly
	}
	return rc
}

// CheckRecoveryKey checks a recovery key against the vault in the order of
// SPEC 4.5. Nothing the host can plant makes it reject a correct key: when
// no state record and no object confirms it, it returns an error wrapping
// ErrKeyUnverifiable (case 2), which the user may override.
func CheckRecoveryKey(recoveryKey string, s RecoverySamples) (RecoveryCheck, error) {
	vk, err := DecodeRecoveryKey(recoveryKey)
	if err != nil {
		return RecoveryCheck{}, err
	}
	defer clear(vk[:])
	keys, err := DeriveVaultKeys(vk)
	if err != nil {
		return RecoveryCheck{}, err
	}
	defer keys.Wipe()
	rc := CheckVaultKey(keys, s, true)
	if rc.How == Unverifiable {
		return rc, fmt.Errorf("%w: no state record authenticates and 0 of %d readable objects unwrap with this key; the key may be wrong or the vault damaged",
			ErrKeyUnverifiable, rc.Readable)
	}
	return rc, nil
}

// RecoverVault rebuilds vault.json (unbound) from the recovery key and a new
// passphrase, with KDF parameters p (SPEC 4.5). It runs CheckRecoveryKey
// first and writes nothing on an error; case 2 is accepted only if
// allowUnverified is set. The interactive retype SPEC 4.5 asks for in cases
// 2 and 3 is the caller's job.
func RecoverVault(recoveryKey, newPassphrase string, p KDFParams, s RecoverySamples, allowUnverified bool) ([]byte, RecoveryCheck, error) {
	v, err := CheckRecoveryKey(recoveryKey, s)
	if errors.Is(err, ErrKeyUnverifiable) && allowUnverified {
		err = nil
	}
	if err != nil {
		return nil, v, err
	}
	vk, _ := DecodeRecoveryKey(recoveryKey)
	defer clear(vk[:])
	keys, err := DeriveVaultKeys(vk)
	if err != nil {
		return nil, v, err
	}
	defer keys.Wipe()
	data, err := WrapVaultKey(keys, newPassphrase, p, nil)
	return data, v, err
}

// UnlockWithVaultKey unlocks the vault from its key in recovery-key form
// (SPEC 4.3): the recovery key, or a client's session key. vault.json holds
// nothing to check VK against, so the key must be confirmed by the vault's
// own files: a state record that authenticates, or an object that unwraps.
// Otherwise it fails with ErrWrongRecoveryKey.
func UnlockWithVaultKey(key string, s RecoverySamples) (*VaultKeys, error) {
	return UnlockWithVaultKeySamples(key, slices.Values(s.Records), slices.Values(s.Objects))
}

// UnlockWithVaultKeySamples loads samples on demand, stopping at the first
// authenticating state record or object header.
func UnlockWithVaultKeySamples(key string, records iter.Seq[RecordSample], objects iter.Seq[ObjectSample]) (*VaultKeys, error) {
	vk, err := DecodeRecoveryKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(vk[:])
	keys, err := DeriveVaultKeys(vk)
	if err != nil {
		return nil, err
	}
	if checkVaultKey(keys, records, objects, false).How != Verified {
		keys.Wipe()
		return nil, ErrWrongRecoveryKey
	}
	return keys, nil
}
