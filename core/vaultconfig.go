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

// vault.json (SPEC 4.2). Version 4 is the only version: there is no reader
// for earlier ones.
const (
	VaultConfigVersion = 4

	kdfAlg = "argon2id"
	kdfP   = 1

	// KDF bounds of vault.json version 4. The memory floor equals the
	// default, so a file cheaper than a new vault is invalid.
	KDFMinT    = 3
	KDFMaxT    = 10
	KDFMinMKiB = 1048576 // 1 GiB
	KDFMaxMKiB = 4194304 // 4 GiB
	// KDFTestMinMKiB is the memory floor in test builds only (binaries built
	// by `go test`, or with the ndes_testkdf tag; SPEC 4.2): 64 MiB.
	KDFTestMinMKiB = 65536

	SaltSize = 16
	// BindKIDSize is the length of bind.kid, and DeviceSecretSize that of the
	// device secret it names (SPEC 4.7).
	BindKIDSize      = 16
	DeviceSecretSize = 32
	// MaxConfigSize caps vault.json (SPEC 4.2); ParseConfig refuses larger
	// input before decoding it.
	MaxConfigSize = 4096
	wrappedVKSize = NonceSize + KeySize + TagSize

	configAADLabel = "ndes-config-v4"
	// configAADSize is the length of config_aad for an unbound vault; a
	// bound one appends the 16 kid bytes.
	configAADSize = len(configAADLabel) + 1 + len(kdfAlg) + 12 + SaltSize + 1
)

// HKDF labels of a device-bound vault (SPEC 4.7).
const (
	infoKEKBound = "ndes/v4/kek-device-bound"
	infoBindKID  = "ndes/v4/bind-kid"
)

// kdfFloorMKiB is the m_kib floor ParseConfig enforces: KDFMinMKiB, except in
// test builds (kdffloor.go, testkdf.go), where it is KDFTestMinMKiB so tests
// do not spend 1 GiB per unlock.
var kdfFloorMKiB uint32 = KDFMinMKiB

// DeviceSecret is the 32-byte secret a device-bound vault mixes into its KEK
// (SPEC 4.7). It never leaves the device that holds it.
type DeviceSecret [DeviceSecretSize]byte

// KID is bind.kid: the first 16 bytes of HKDF(ikm = device secret, salt =
// empty, info = "ndes/v4/bind-kid"). It names the secret without revealing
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

// DefaultKDF is what new vaults get (SPEC 4.2): t=3, 1 GiB. It equals the floor.
func DefaultKDF() KDFParams { return KDFParams{T: 3, MKiB: KDFMinMKiB} }

// Valid reports whether p is within the bounds (with this build's floor).
func (p KDFParams) Valid() bool {
	return p.T >= KDFMinT && p.T <= KDFMaxT && p.MKiB >= kdfFloorMKiB && p.MKiB <= KDFMaxMKiB
}

// Config is a parsed vault.json.
type Config struct {
	KDF       KDFParams
	Salt      [SaltSize]byte
	Bound     bool              // a bind object is present (SPEC 4.7)
	KID       [BindKIDSize]byte // bind.kid; only when Bound
	WrappedVK [wrappedVKSize]byte
}

// ParseConfig parses and checks vault.json (SPEC 4.2). It does not run the
// KDF, and it rejects KDF parameters outside the bounds before anyone can.
func ParseConfig(data []byte) (*Config, error) {
	if len(data) > MaxConfigSize {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrMalformed, ConfigFile, MaxConfigSize)
	}
	// The version is looked at first, on its own, so a file of another
	// version is "unsupported" whatever else it carries.
	var ver struct {
		V *int64 `json:"v"`
	}
	if err := json.Unmarshal(data, &ver); err != nil {
		return nil, fmt.Errorf("%w: vault.json: %v", ErrMalformed, err)
	}
	if ver.V == nil {
		return nil, fmt.Errorf("%w: vault.json: missing field", ErrMalformed)
	}
	if *ver.V != VaultConfigVersion {
		return nil, fmt.Errorf("%w: vault.json version %d (this ndes reads version %d only)", ErrUnsupported, *ver.V, VaultConfigVersion)
	}
	var raw struct {
		V   *int64 `json:"v"`
		KDF *struct {
			Alg  *string `json:"alg"`
			T    *int64  `json:"t"`
			MKiB *int64  `json:"m_kib"`
			P    *int64  `json:"p"`
		} `json:"kdf"`
		Salt *string `json:"salt"`
		Bind *struct {
			KID *string `json:"kid"`
		} `json:"bind"`
		WrappedVK *string `json:"wrapped_vk"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("%w: vault.json: %v", ErrMalformed, err)
	}
	if raw.KDF == nil || raw.Salt == nil || raw.WrappedVK == nil ||
		raw.KDF.Alg == nil || raw.KDF.T == nil || raw.KDF.MKiB == nil || raw.KDF.P == nil {
		return nil, fmt.Errorf("%w: vault.json: missing field", ErrMalformed)
	}
	var c Config
	if *raw.KDF.Alg != kdfAlg || *raw.KDF.P != kdfP {
		return nil, fmt.Errorf("%w: KDF parameters", ErrUnsupported)
	}
	// Checked as int64, so no value can wrap around into the bounds.
	t, m := *raw.KDF.T, *raw.KDF.MKiB
	if t < KDFMinT || t > KDFMaxT || m < int64(kdfFloorMKiB) || m > KDFMaxMKiB {
		return nil, fmt.Errorf("%w: KDF parameters out of bounds (t %d..%d, m_kib %d..%d)",
			ErrUnsupported, KDFMinT, KDFMaxT, kdfFloorMKiB, KDFMaxMKiB)
	}
	c.KDF = KDFParams{T: uint32(t), MKiB: uint32(m)}
	if err := decodeB64Exact(c.Salt[:], *raw.Salt); err != nil {
		return nil, fmt.Errorf("%w: vault.json salt", ErrMalformed)
	}
	if raw.Bind != nil {
		if raw.Bind.KID == nil {
			return nil, fmt.Errorf("%w: vault.json: missing field", ErrMalformed)
		}
		if err := decodeB64Exact(c.KID[:], *raw.Bind.KID); err != nil {
			return nil, fmt.Errorf("%w: vault.json bind.kid", ErrMalformed)
		}
		c.Bound = true
	}
	if err := decodeB64Exact(c.WrappedVK[:], *raw.WrappedVK); err != nil {
		return nil, fmt.Errorf("%w: vault.json wrapped_vk", ErrMalformed)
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
	b := fmt.Appendf(nil, "{\n"+
		"  \"v\": %d,\n"+
		"  \"kdf\": { \"alg\": \"%s\", \"t\": %d, \"m_kib\": %d, \"p\": %d },\n"+
		"  \"salt\": \"%s\",\n",
		VaultConfigVersion, kdfAlg, c.KDF.T, c.KDF.MKiB, kdfP, b64.EncodeToString(c.Salt[:]))
	if c.Bound {
		b = fmt.Appendf(b, "  \"bind\": { \"kid\": \"%s\" },\n", b64.EncodeToString(c.KID[:]))
	}
	return fmt.Appendf(b, "  \"wrapped_vk\": \"%s\"\n}\n", b64.EncodeToString(c.WrappedVK[:]))
}

// configAAD builds the AAD of wrapped_vk (SPEC 4.2): 52 bytes, and 68 for a
// bound vault, whose kid follows the bound flag.
func (c *Config) configAAD() []byte {
	b := make([]byte, 0, configAADSize+BindKIDSize)
	b = append(b, configAADLabel...)
	b = append(b, byte(len(kdfAlg)))
	b = append(b, kdfAlg...)
	b = binary.BigEndian.AppendUint32(b, c.KDF.T)
	b = binary.BigEndian.AppendUint32(b, c.KDF.MKiB)
	b = binary.BigEndian.AppendUint32(b, kdfP)
	b = append(b, c.Salt[:]...)
	if c.Bound {
		b = append(b, 1)
		b = append(b, c.KID[:]...)
	} else {
		b = append(b, 0)
	}
	return b
}

// checkDevice checks, before any KDF, that a bound c can be opened with
// secret: ErrDeviceBound if there is no secret or it is not the one bind.kid
// names (SPEC 4.7). An unbound c needs no secret and ignores one.
func checkDevice(c *Config, secret *DeviceSecret) error {
	if !c.Bound {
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

// SecretMatches reports whether secret is the one a bound c names.
func (c *Config) SecretMatches(secret *DeviceSecret) bool {
	return c.Bound && secret != nil && checkDevice(c, secret) == nil
}

// bindKEK turns the Argon2id output into the KEK of a bound vault (SPEC
// 4.7): HKDF-SHA256(ikm = Argon2id output, salt = device secret, info =
// "ndes/v4/kek-device-bound"). It replaces k in place.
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

// physicalMemory reports this machine's RAM in bytes, 0 if unknown. Tests
// replace it.
var physicalMemory = physicalMemoryBytes

// checkKDFMemory refuses KDF parameters that would make Argon2id allocate
// more than half of this machine's RAM (SPEC 4.3, R3-18). Unknown RAM
// passes; the format bounds still cap it at 4 GiB.
func checkKDFMemory(p KDFParams) error {
	ram := physicalMemory()
	if ram == 0 {
		return nil
	}
	if uint64(p.MKiB)*1024 > ram/2 {
		return fmt.Errorf("%w: it asks for %d MiB and this machine has %d MiB; the recovery key opens the vault without the KDF",
			ErrKDFMemory, p.MKiB/1024, ram>>20)
	}
	return nil
}

// deriveKEK runs Argon2id on an already normalized passphrase. The caller
// has checked p against the bounds and against this machine's memory.
func deriveKEK(passphrase []byte, salt *[SaltSize]byte, p KDFParams) [KeySize]byte {
	var kek [KeySize]byte
	k := argon2.IDKey(passphrase, salt[:], p.T, p.MKiB, kdfP, KeySize)
	copy(kek[:], k)
	clear(k)
	// Hand the work area back now: a writer runs Argon2id twice (build and
	// read-back), and without this the second run would find the first
	// still held and the process would peak at twice the cost.
	debug.FreeOSMemory()
	return kek
}

// newConfig wraps vk under a KEK from a normalized passphrase and salt with
// KDF parameters p; with a device secret the file is bound to it. It
// returns the KEK too, for the caller's self-check; the caller wipes it.
func newConfig(p KDFParams, passphrase []byte, vk *[KeySize]byte, salt, wrapNonce []byte, secret *DeviceSecret) (*Config, [KeySize]byte) {
	c := &Config{KDF: p, Bound: secret != nil}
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

// Unlock opens wrapped_vk with the passphrase (SPEC 4.3). A device-bound
// vault fails with ErrDeviceBound before the KDF; use UnlockBound for it.
func Unlock(c *Config, passphrase string) (*VaultKeys, error) {
	return UnlockBound(c, passphrase, nil)
}

// UnlockBound is Unlock with this device's secret (SPEC 4.7). For an unbound
// vault the secret is not used, and may be nil. For a bound one it must be
// the secret bind.kid names, or it fails with ErrDeviceBound before the KDF.
// The AEAD unwrap of wrapped_vk is the whole check: vault.json holds nothing
// else derived from VK.
func UnlockBound(c *Config, passphrase string, secret *DeviceSecret) (*VaultKeys, error) {
	pass, err := normalizePassphrase(passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	if !c.KDF.Valid() {
		// Only reachable with a Config that did not come from ParseConfig.
		return nil, fmt.Errorf("%w: KDF parameters", ErrUnsupported)
	}
	if err := checkDevice(c, secret); err != nil {
		return nil, err
	}
	if err := checkKDFMemory(c.KDF); err != nil {
		return nil, err
	}
	kek := deriveKEK(pass, &c.Salt, c.KDF)
	clear(pass)
	defer clear(kek[:])
	if c.Bound {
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
	return DeriveVaultKeys(vk)
}

// CreateVault generates a new VK and returns the vault.json bytes (unbound,
// KDF parameters p), the unlocked keys and the recovery key. The bytes are
// parsed back and opened with the KEK before they are returned; the caller
// still writes them, reads them back and unlocks them (SPEC 4.3).
func CreateVault(passphrase string, p KDFParams) (vaultJSON []byte, keys *VaultKeys, recoveryKey string, err error) {
	var vk [KeySize]byte
	randomBytes(vk[:])
	defer clear(vk[:])
	keys, err = DeriveVaultKeys(vk)
	if err != nil {
		return nil, nil, "", err
	}
	data, err := WrapVaultKey(keys, passphrase, p, nil)
	if err != nil {
		keys.Wipe()
		return nil, nil, "", err
	}
	return data, keys, EncodeRecoveryKey(vk), nil
}

// WrapVaultKey builds a vault.json for keys under passphrase with KDF
// parameters p, a fresh random salt and a fresh random wrap nonce, bound to
// secret if it is not nil (SPEC 4.3, 4.4, 4.5, 4.7).
func WrapVaultKey(keys *VaultKeys, passphrase string, p KDFParams, secret *DeviceSecret) ([]byte, error) {
	salt := make([]byte, SaltSize)
	nonce := make([]byte, NonceSize)
	randomBytes(salt)
	randomBytes(nonce)
	return writeAndVerifyConfig(p, passphrase, &keys.VK, salt, nonce, secret)
}

// RewrapKeepingCost builds a vault.json for keys under passphrase with the
// KDF parameters of c (passwd, SPEC 4.4). A bound c stays bound and needs
// the secret its kid names (ErrDeviceBound otherwise).
func RewrapKeepingCost(keys *VaultKeys, passphrase string, c *Config, secret *DeviceSecret) ([]byte, error) {
	if c.Bound {
		if err := checkDevice(c, secret); err != nil {
			return nil, err
		}
		return WrapVaultKey(keys, passphrase, c.KDF, secret)
	}
	return WrapVaultKey(keys, passphrase, c.KDF, nil)
}

// writeAndVerifyConfig builds vault.json, parses the bytes back and checks
// that they open to vk with the KEK just derived. It runs Argon2id once; the
// caller's read-back of the written file runs it again from scratch.
func writeAndVerifyConfig(p KDFParams, passphrase string, vk *[KeySize]byte, salt, nonce []byte, secret *DeviceSecret) ([]byte, error) {
	if !p.Valid() {
		return nil, fmt.Errorf("%w: KDF parameters out of bounds", ErrUnsupported)
	}
	if err := checkKDFMemory(p); err != nil {
		return nil, err
	}
	pass, err := normalizePassphrase(passphrase)
	if err != nil {
		return nil, err
	}
	c, kek := newConfig(p, pass, vk, salt, nonce, secret)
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
