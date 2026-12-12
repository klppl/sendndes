package core

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// KDF parameters (SPEC 4.2). v1 accepts exactly t=3, m_kib=65536; v2 accepts
// t and m_kib within the bounds below. p is always 1.
const (
	kdfAlg = "argon2id"
	kdfP   = 1

	kdfV1T    = 3
	kdfV1MKiB = 65536

	KDFMinT    = 3
	KDFMaxT    = 10
	KDFMinMKiB = 65536   // 64 MiB
	KDFMaxMKiB = 4194304 // 4 GiB

	SaltSize = 16
	// MaxConfigSize caps vault.json (SPEC 4.2); ParseConfig refuses larger
	// input before decoding it.
	MaxConfigSize = 4096
	wrappedVKSize = NonceSize + KeySize + TagSize
)

// config_aad labels (SPEC 4.2). The label names the vault.json version, so a
// file relabelled from one version to the other no longer unwraps.
var configAADLabels = map[int]string{1: "ndes-config-v1", 2: "ndes-config-v2"}

var b64 = base64.StdEncoding.Strict()

// KDFParams are the Argon2id cost parameters of a vault.json (p is always 1).
type KDFParams struct {
	T    uint32 // passes
	MKiB uint32 // memory in KiB
}

// DefaultKDF is what new vaults get, and what older ones are raised to after
// a passphrase unlock (SPEC 4.2, 4.6): t=3, 1 GiB.
func DefaultKDF() KDFParams { return KDFParams{T: 3, MKiB: 1 << 20} }

// v1KDF is the only parameter set a v1 vault.json may carry.
var v1KDF = KDFParams{T: kdfV1T, MKiB: kdfV1MKiB}

// Valid reports whether p is within the v2 bounds.
func (p KDFParams) Valid() bool {
	return p.T >= KDFMinT && p.T <= KDFMaxT && p.MKiB >= KDFMinMKiB && p.MKiB <= KDFMaxMKiB
}

// Config is a parsed vault.json.
type Config struct {
	V         int // 1 or 2
	KDF       KDFParams
	Salt      [SaltSize]byte
	WrappedVK [wrappedVKSize]byte
	InboxPub  [KeySize]byte
}

// ParseConfig parses and checks vault.json (SPEC 4.2). It does not run the
// KDF, and it rejects KDF parameters outside the bounds before anyone can.
func ParseConfig(data []byte) (*Config, error) {
	if len(data) > MaxConfigSize {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrMalformed, ConfigFile, MaxConfigSize)
	}
	var raw struct {
		V   *int64 `json:"v"`
		KDF *struct {
			Alg  *string `json:"alg"`
			Salt *string `json:"salt"`
			T    *int64  `json:"t"`
			MKiB *int64  `json:"m_kib"`
			P    *int64  `json:"p"`
		} `json:"kdf"`
		WrappedVK *string `json:"wrapped_vk"`
		InboxPub  *string `json:"inbox_pub"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("%w: vault.json: %v", ErrMalformed, err)
	}
	if raw.V == nil || raw.KDF == nil || raw.WrappedVK == nil || raw.InboxPub == nil ||
		raw.KDF.Alg == nil || raw.KDF.Salt == nil || raw.KDF.T == nil || raw.KDF.MKiB == nil || raw.KDF.P == nil {
		return nil, fmt.Errorf("%w: vault.json: missing field", ErrMalformed)
	}
	var c Config
	switch *raw.V {
	case 1, 2:
		c.V = int(*raw.V)
	default:
		return nil, fmt.Errorf("%w: vault.json version %d", ErrUnsupported, *raw.V)
	}
	t, m := *raw.KDF.T, *raw.KDF.MKiB
	if *raw.KDF.Alg != kdfAlg || *raw.KDF.P != kdfP {
		return nil, fmt.Errorf("%w: KDF parameters", ErrUnsupported)
	}
	switch c.V {
	case 1:
		if t != kdfV1T || m != kdfV1MKiB {
			return nil, fmt.Errorf("%w: KDF parameters", ErrUnsupported)
		}
	case 2:
		// Checked as int64, so no value can wrap around into the bounds.
		if t < KDFMinT || t > KDFMaxT || m < KDFMinMKiB || m > KDFMaxMKiB {
			return nil, fmt.Errorf("%w: KDF parameters out of bounds (t %d..%d, m_kib %d..%d)",
				ErrUnsupported, KDFMinT, KDFMaxT, KDFMinMKiB, KDFMaxMKiB)
		}
	}
	c.KDF = KDFParams{T: uint32(t), MKiB: uint32(m)}
	if err := decodeB64Exact(c.Salt[:], *raw.KDF.Salt); err != nil {
		return nil, fmt.Errorf("%w: vault.json salt", ErrMalformed)
	}
	if err := decodeB64Exact(c.WrappedVK[:], *raw.WrappedVK); err != nil {
		return nil, fmt.Errorf("%w: vault.json wrapped_vk", ErrMalformed)
	}
	if err := decodeB64Exact(c.InboxPub[:], *raw.InboxPub); err != nil {
		return nil, fmt.Errorf("%w: vault.json inbox_pub", ErrMalformed)
	}
	if !bytes.Equal(c.Marshal(), data) {
		return nil, fmt.Errorf("%w: vault.json is not in canonical form", ErrMalformed)
	}
	return &c, nil
}

func decodeB64Exact(dst []byte, s string) error {
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return ErrMalformed
	}
	copy(dst, b)
	return nil
}

// Marshal returns the canonical vault.json bytes (SPEC 4.2).
func (c *Config) Marshal() []byte {
	return fmt.Appendf(nil, "{\n"+
		"  \"v\": %d,\n"+
		"  \"kdf\": { \"alg\": \"%s\", \"salt\": \"%s\", \"t\": %d, \"m_kib\": %d, \"p\": %d },\n"+
		"  \"wrapped_vk\": \"%s\",\n"+
		"  \"inbox_pub\": \"%s\"\n"+
		"}\n",
		c.V, kdfAlg, b64.EncodeToString(c.Salt[:]), c.KDF.T, c.KDF.MKiB, kdfP,
		b64.EncodeToString(c.WrappedVK[:]), b64.EncodeToString(c.InboxPub[:]))
}

// configAAD builds the AAD of wrapped_vk (SPEC 4.2): 83 bytes for v1 and v2.
func (c *Config) configAAD() []byte {
	b := make([]byte, 0, 83)
	b = append(b, configAADLabels[c.V]...)
	b = append(b, byte(len(kdfAlg)))
	b = append(b, kdfAlg...)
	b = append(b, c.Salt[:]...)
	b = binary.BigEndian.AppendUint32(b, c.KDF.T)
	b = binary.BigEndian.AppendUint32(b, c.KDF.MKiB)
	b = binary.BigEndian.AppendUint32(b, kdfP)
	b = append(b, c.InboxPub[:]...)
	return b
}

// normalizePassphrase checks UTF-8 and returns the NFC form's bytes (SPEC 3).
func normalizePassphrase(passphrase string) ([]byte, error) {
	if !utf8.ValidString(passphrase) {
		return nil, fmt.Errorf("%w: passphrase is not valid UTF-8", ErrMalformed)
	}
	return []byte(norm.NFC.String(passphrase)), nil
}

// deriveKEK runs Argon2id on an already normalized passphrase. The caller
// has checked p against the bounds (ParseConfig, or a writer's own values).
func deriveKEK(passphrase []byte, salt *[SaltSize]byte, p KDFParams) [KeySize]byte {
	var kek [KeySize]byte
	k := argon2.IDKey(passphrase, salt[:], p.T, p.MKiB, kdfP, KeySize)
	copy(kek[:], k)
	clear(k)
	if p.MKiB > kdfV1MKiB {
		// Hand the work area back now: an upgrade or init runs Argon2id twice,
		// and without this the second run would find the first 1 GiB still
		// held and the process would peak at twice the cost.
		debug.FreeOSMemory()
	}
	return kek
}

// newConfig wraps vk under a KEK from a normalized passphrase and salt,
// binding inboxPub, as vault.json version v with KDF parameters p. It returns
// the KEK too, for the caller's self-check; the caller wipes it.
func newConfig(v int, p KDFParams, passphrase []byte, vk *[KeySize]byte, salt, wrapNonce []byte, inboxPub *[KeySize]byte) (*Config, [KeySize]byte) {
	c := &Config{V: v, KDF: p, InboxPub: *inboxPub}
	copy(c.Salt[:], salt)
	kek := deriveKEK(passphrase, &c.Salt, p)
	ct := seal(&kek, wrapNonce, vk[:], c.configAAD())
	copy(c.WrappedVK[:NonceSize], wrapNonce)
	copy(c.WrappedVK[NonceSize:], ct)
	return c, kek
}

// Unlock opens wrapped_vk with the passphrase and checks inbox_pub (SPEC 4.3).
func Unlock(c *Config, passphrase string) (*VaultKeys, error) {
	pass, err := normalizePassphrase(passphrase)
	if err != nil {
		return nil, err
	}
	if !(c.V == 1 && c.KDF == v1KDF) && !(c.V == 2 && c.KDF.Valid()) {
		// Only reachable with a Config that did not come from ParseConfig.
		clear(pass)
		return nil, fmt.Errorf("%w: KDF parameters", ErrUnsupported)
	}
	kek := deriveKEK(pass, &c.Salt, c.KDF)
	clear(pass)
	defer clear(kek[:])
	return openConfig(c, &kek)
}

func openConfig(c *Config, kek *[KeySize]byte) (*VaultKeys, error) {
	vkb, err := open(kek, c.WrappedVK[:NonceSize], c.WrappedVK[NonceSize:], c.configAAD())
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	var vk [KeySize]byte
	defer clear(vk[:])
	copy(vk[:], vkb)
	clear(vkb)
	return keysCheckingInboxPub(c, vk)
}

func keysCheckingInboxPub(c *Config, vk [KeySize]byte) (*VaultKeys, error) {
	defer clear(vk[:])
	keys, err := DeriveVaultKeys(vk)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(keys.InboxPub[:], c.InboxPub[:]) != 1 {
		keys.Wipe()
		return nil, ErrInboxKeyMismatch
	}
	return keys, nil
}

// UpgradeTarget returns the KDF parameters c should have (SPEC 4.6): each of
// t and m_kib raised to at least def, never lowered, and whether vault.json
// must be rewritten to get there (a v1 file always is).
func UpgradeTarget(c *Config, def KDFParams) (KDFParams, bool) {
	want := KDFParams{T: max(c.KDF.T, def.T), MKiB: max(c.KDF.MKiB, def.MKiB)}
	return want, c.V != VaultConfigVersion || want != c.KDF
}

// CreateVault generates a new VK and returns the vault.json bytes (version 2
// with KDF parameters p), the unlocked keys and the recovery key. The bytes
// are parsed back and opened with the KEK before they are returned; the
// caller still writes them, reads them back and unlocks them (SPEC 4.3).
func CreateVault(passphrase string, p KDFParams) (vaultJSON []byte, keys *VaultKeys, recoveryKey string, err error) {
	var vk [KeySize]byte
	randomBytes(vk[:])
	defer clear(vk[:])
	keys, err = DeriveVaultKeys(vk)
	if err != nil {
		return nil, nil, "", err
	}
	data, err := WrapVaultKey(keys, passphrase, p)
	if err != nil {
		keys.Wipe()
		return nil, nil, "", err
	}
	return data, keys, EncodeRecoveryKey(vk), nil
}

// WrapVaultKey builds a version 2 vault.json for keys under passphrase with
// KDF parameters p, a fresh random salt and a fresh random wrap nonce (SPEC
// 4.3 init, 4.5 step 3, 4.6). VK and inbox_pub are those of keys.
func WrapVaultKey(keys *VaultKeys, passphrase string, p KDFParams) ([]byte, error) {
	return wrapAs(VaultConfigVersion, p, keys, passphrase)
}

// RewrapKeepingCost builds a vault.json for keys under passphrase with the
// version and KDF parameters of c, a fresh random salt and a fresh random wrap
// nonce (passwd, SPEC 4.4: changing the passphrase never changes the format,
// so tools that read the old file still read the new one).
func RewrapKeepingCost(keys *VaultKeys, passphrase string, c *Config) ([]byte, error) {
	return wrapAs(c.V, c.KDF, keys, passphrase)
}

func wrapAs(v int, p KDFParams, keys *VaultKeys, passphrase string) ([]byte, error) {
	salt := make([]byte, SaltSize)
	nonce := make([]byte, NonceSize)
	randomBytes(salt)
	randomBytes(nonce)
	return writeAndVerifyConfig(v, p, passphrase, &keys.VK, salt, nonce, &keys.InboxPub)
}

// writeAndVerifyConfig builds vault.json, parses the bytes back and checks
// that they open to vk with the KEK just derived. It runs Argon2id once; the
// caller's read-back of the written file runs it again from scratch.
func writeAndVerifyConfig(v int, p KDFParams, passphrase string, vk *[KeySize]byte, salt, nonce []byte, inboxPub *[KeySize]byte) ([]byte, error) {
	if !(v == 1 && p == v1KDF) && !(v == 2 && p.Valid()) {
		return nil, fmt.Errorf("%w: KDF parameters out of bounds", ErrUnsupported)
	}
	pass, err := normalizePassphrase(passphrase)
	if err != nil {
		return nil, err
	}
	c, kek := newConfig(v, p, pass, vk, salt, nonce, inboxPub)
	clear(pass)
	defer clear(kek[:])
	data := c.Marshal()
	back, err := ParseConfig(data)
	if err != nil {
		return nil, fmt.Errorf("ndes: written vault.json does not parse: %w", err)
	}
	check, err := openConfig(back, &kek)
	if err != nil {
		return nil, fmt.Errorf("ndes: written vault.json does not unlock: %w", err)
	}
	defer check.Wipe()
	if subtle.ConstantTimeCompare(check.VK[:], vk[:]) != 1 {
		return nil, fmt.Errorf("ndes: written vault.json unlocks to a different key")
	}
	return data, nil
}
