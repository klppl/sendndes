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
	// BindKIDSize is the length of bind.kid in a version 3 vault.json, and
	// DeviceSecretSize that of the device secret it names (SPEC 4.7).
	BindKIDSize      = 16
	DeviceSecretSize = 32
	// MaxConfigSize caps vault.json (SPEC 4.2); ParseConfig refuses larger
	// input before decoding it.
	MaxConfigSize = 4096
	wrappedVKSize = NonceSize + KeySize + TagSize
)

// config_aad labels (SPEC 4.2). The label names the vault.json version, so a
// file relabelled from one version to the other no longer unwraps.
var configAADLabels = map[int]string{1: "ndes-config-v1", 2: "ndes-config-v2", 3: "ndes-config-v3"}

// HKDF labels of a device-bound vault (SPEC 4.7).
const (
	infoKEKBound = "ndes/v1/kek-device-bound"
	infoBindKID  = "ndes/v1/bind-kid"
)

// DeviceSecret is the 32-byte secret a device-bound vault mixes into its KEK
// (SPEC 4.7). It never leaves the device that holds it.
type DeviceSecret [DeviceSecretSize]byte

// KID is bind.kid: the first 16 bytes of HKDF(ikm = device secret, salt =
// empty, info = "ndes/v1/bind-kid"). It names the secret without revealing
// it, so a reader can tell "not this device" from a wrong passphrase before
// any KDF runs.
func (d *DeviceSecret) KID() [BindKIDSize]byte {
	full := hkdf32(d[:], nil, infoBindKID)
	var kid [BindKIDSize]byte
	copy(kid[:], full[:BindKIDSize])
	clear(full[:])
	return kid
}

// NewDeviceSecret returns 32 random bytes from the OS CSPRNG.
func NewDeviceSecret() *DeviceSecret {
	var d DeviceSecret
	randomBytes(d[:])
	return &d
}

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
	V         int // 1, 2 or 3 (device-bound, SPEC 4.7)
	KDF       KDFParams
	Salt      [SaltSize]byte
	KID       [BindKIDSize]byte // bind.kid; only in version 3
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
		Bind *struct {
			KID *string `json:"kid"`
		} `json:"bind"`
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
	case 1, 2, 3:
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
	case 2, 3:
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
	// bind is required in version 3 and absent otherwise (SPEC 4.7). A
	// missing one never falls back to an unbound unlock: v3's config_aad
	// label and KEK both differ from v2's.
	if (c.V == 3) != (raw.Bind != nil) {
		return nil, fmt.Errorf("%w: vault.json bind does not match version %d", ErrMalformed, c.V)
	}
	if raw.Bind != nil {
		if raw.Bind.KID == nil {
			return nil, fmt.Errorf("%w: vault.json: missing field", ErrMalformed)
		}
		if err := decodeB64Exact(c.KID[:], *raw.Bind.KID); err != nil {
			return nil, fmt.Errorf("%w: vault.json bind.kid", ErrMalformed)
		}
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

// Bound reports whether c is a device-bound (version 3) vault.json.
func (c *Config) Bound() bool { return c.V == 3 }

// Marshal returns the canonical vault.json bytes (SPEC 4.2, 4.7).
func (c *Config) Marshal() []byte {
	b := fmt.Appendf(nil, "{\n"+
		"  \"v\": %d,\n"+
		"  \"kdf\": { \"alg\": \"%s\", \"salt\": \"%s\", \"t\": %d, \"m_kib\": %d, \"p\": %d },\n",
		c.V, kdfAlg, b64.EncodeToString(c.Salt[:]), c.KDF.T, c.KDF.MKiB, kdfP)
	if c.Bound() {
		b = fmt.Appendf(b, "  \"bind\": { \"kid\": \"%s\" },\n", b64.EncodeToString(c.KID[:]))
	}
	return fmt.Appendf(b, "  \"wrapped_vk\": \"%s\",\n"+
		"  \"inbox_pub\": \"%s\"\n"+
		"}\n",
		b64.EncodeToString(c.WrappedVK[:]), b64.EncodeToString(c.InboxPub[:]))
}

// configAAD builds the AAD of wrapped_vk (SPEC 4.2, 4.7): 83 bytes for v1
// and v2; version 3 appends bind.kid (99 bytes).
func (c *Config) configAAD() []byte {
	b := make([]byte, 0, 83+BindKIDSize)
	b = append(b, configAADLabels[c.V]...)
	b = append(b, byte(len(kdfAlg)))
	b = append(b, kdfAlg...)
	b = append(b, c.Salt[:]...)
	b = binary.BigEndian.AppendUint32(b, c.KDF.T)
	b = binary.BigEndian.AppendUint32(b, c.KDF.MKiB)
	b = binary.BigEndian.AppendUint32(b, kdfP)
	b = append(b, c.InboxPub[:]...)
	if c.Bound() {
		b = append(b, c.KID[:]...)
	}
	return b
}

// validVersionKDF reports whether v and p go together (SPEC 4.2).
func validVersionKDF(v int, p KDFParams) bool {
	return (v == 1 && p == v1KDF) || ((v == 2 || v == 3) && p.Valid())
}

// checkDevice checks, before any KDF, that a bound c can be opened with
// secret: ErrDeviceBound if there is no secret or it is not the one bind.kid
// names (SPEC 4.7). An unbound c needs no secret and ignores one.
func checkDevice(c *Config, secret *DeviceSecret) error {
	if !c.Bound() {
		return nil
	}
	if secret == nil {
		return ErrDeviceBound
	}
	kid := secret.KID()
	if subtle.ConstantTimeCompare(kid[:], c.KID[:]) != 1 {
		return ErrDeviceBound
	}
	return nil
}

// bindKEK turns the Argon2id output into the KEK of a bound vault (SPEC
// 4.7): HKDF-SHA256(ikm = Argon2id output, salt = device secret, info =
// "ndes/v1/kek-device-bound"). It wipes k in place.
func bindKEK(k *[KeySize]byte, secret *DeviceSecret) {
	out := hkdf32(k[:], secret[:], infoKEKBound)
	*k = out
	clear(out[:])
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
	return newConfigBound(v, p, passphrase, vk, salt, wrapNonce, inboxPub, nil)
}

// newConfigBound is newConfig for any version: secret must be set exactly
// when v is 3, and then becomes part of the KEK and its kid part of the AAD.
func newConfigBound(v int, p KDFParams, passphrase []byte, vk *[KeySize]byte, salt, wrapNonce []byte, inboxPub *[KeySize]byte, secret *DeviceSecret) (*Config, [KeySize]byte) {
	if (v == 3) != (secret != nil) {
		panic("ndes: device secret given for an unbound version, or missing for a bound one")
	}
	c := &Config{V: v, KDF: p, InboxPub: *inboxPub}
	copy(c.Salt[:], salt)
	if secret != nil {
		c.KID = secret.KID()
	}
	kek := deriveKEK(passphrase, &c.Salt, p)
	if secret != nil {
		bindKEK(&kek, secret)
	}
	ct := seal(&kek, wrapNonce, vk[:], c.configAAD())
	copy(c.WrappedVK[:NonceSize], wrapNonce)
	copy(c.WrappedVK[NonceSize:], ct)
	return c, kek
}

// Unlock opens wrapped_vk with the passphrase and checks inbox_pub (SPEC
// 4.3). A device-bound vault fails with ErrDeviceBound before the KDF; use
// UnlockBound for it.
func Unlock(c *Config, passphrase string) (*VaultKeys, error) {
	return UnlockBound(c, passphrase, nil)
}

// UnlockBound is Unlock with this device's secret (SPEC 4.7). For an unbound
// vault the secret is not used, and may be nil. For a bound one it must be
// the secret bind.kid names, or it fails with ErrDeviceBound before the KDF.
func UnlockBound(c *Config, passphrase string, secret *DeviceSecret) (*VaultKeys, error) {
	pass, err := normalizePassphrase(passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	if !validVersionKDF(c.V, c.KDF) {
		// Only reachable with a Config that did not come from ParseConfig.
		return nil, fmt.Errorf("%w: KDF parameters", ErrUnsupported)
	}
	if err := checkDevice(c, secret); err != nil {
		return nil, err
	}
	kek := deriveKEK(pass, &c.Salt, c.KDF)
	clear(pass)
	defer clear(kek[:])
	if c.Bound() {
		bindKEK(&kek, secret)
	}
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
//
// A bound (version 3) file stays bound: only its cost is compared.
func UpgradeTarget(c *Config, def KDFParams) (KDFParams, bool) {
	want := KDFParams{T: max(c.KDF.T, def.T), MKiB: max(c.KDF.MKiB, def.MKiB)}
	return want, c.V == 1 || want != c.KDF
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
	return wrapAs(VaultConfigVersion, p, keys, passphrase, nil)
}

// UpgradeVaultKey is WrapVaultKey for upgrade-kdf (SPEC 4.6): a bound vault
// (c is version 3) stays bound to secret, any other becomes version 2.
func UpgradeVaultKey(keys *VaultKeys, passphrase string, c *Config, p KDFParams, secret *DeviceSecret) ([]byte, error) {
	if c.Bound() {
		if err := checkDevice(c, secret); err != nil {
			return nil, err
		}
		return wrapAs(3, p, keys, passphrase, secret)
	}
	return wrapAs(VaultConfigVersion, p, keys, passphrase, nil)
}

// RewrapKeepingCost builds a vault.json for keys under passphrase with the
// version and KDF parameters of c, a fresh random salt and a fresh random wrap
// nonce (passwd, SPEC 4.4: changing the passphrase never changes the format,
// so tools that read the old file still read the new one). A bound c stays
// bound and needs the secret its kid names (ErrDeviceBound otherwise).
func RewrapKeepingCost(keys *VaultKeys, passphrase string, c *Config, secret *DeviceSecret) ([]byte, error) {
	if c.Bound() {
		if err := checkDevice(c, secret); err != nil {
			return nil, err
		}
		return wrapAs(3, c.KDF, keys, passphrase, secret)
	}
	return wrapAs(c.V, c.KDF, keys, passphrase, nil)
}

// BindVaultKey builds a version 3 (device-bound) vault.json for keys under
// passphrase and secret, keeping c's KDF cost (SPEC 4.7).
func BindVaultKey(keys *VaultKeys, passphrase string, c *Config, secret *DeviceSecret) ([]byte, error) {
	if secret == nil {
		return nil, ErrDeviceBound
	}
	return wrapAs(3, c.KDF, keys, passphrase, secret)
}

// UnbindVaultKey builds a version 2 vault.json for keys under passphrase
// alone, keeping c's KDF cost (SPEC 4.7: turning the binding off, or setting
// a new passphrase after a recovery-key unlock).
func UnbindVaultKey(keys *VaultKeys, passphrase string, c *Config) ([]byte, error) {
	return wrapAs(VaultConfigVersion, c.KDF, keys, passphrase, nil)
}

func wrapAs(v int, p KDFParams, keys *VaultKeys, passphrase string, secret *DeviceSecret) ([]byte, error) {
	salt := make([]byte, SaltSize)
	nonce := make([]byte, NonceSize)
	randomBytes(salt)
	randomBytes(nonce)
	return writeAndVerifyConfig(v, p, passphrase, &keys.VK, salt, nonce, &keys.InboxPub, secret)
}

// writeAndVerifyConfig builds vault.json, parses the bytes back and checks
// that they open to vk with the KEK just derived. It runs Argon2id once; the
// caller's read-back of the written file runs it again from scratch.
func writeAndVerifyConfig(v int, p KDFParams, passphrase string, vk *[KeySize]byte, salt, nonce []byte, inboxPub *[KeySize]byte, secret *DeviceSecret) ([]byte, error) {
	if !validVersionKDF(v, p) {
		return nil, fmt.Errorf("%w: KDF parameters out of bounds", ErrUnsupported)
	}
	if (v == 3) != (secret != nil) {
		return nil, fmt.Errorf("%w: device secret and version %d do not go together", ErrUnsupported, v)
	}
	pass, err := normalizePassphrase(passphrase)
	if err != nil {
		return nil, err
	}
	c, kek := newConfigBound(v, p, pass, vk, salt, nonce, inboxPub, secret)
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
