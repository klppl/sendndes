package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// Sizes fixed by the format.
const (
	KeySize      = 32
	NonceSize    = chacha20poly1305.NonceSize // 12
	TagSize      = chacha20poly1305.Overhead  // 16
	DeviceIDSize = 16
)

// HKDF info labels (SPEC 3). Every derivation outputs 32 bytes.
const (
	infoWrap        = "ndes/v4/wrap"
	infoInboxX25519 = "ndes/v4/inbox-x25519"
	infoState       = "ndes/v4/state"
	infoContent     = "ndes/v4/content"
	infoMeta        = "ndes/v4/meta"
	infoInboxAuth   = "ndes/v4/inbox-auth" // salt = device_id
	infoInboxFK     = "ndes/v4/inbox-fk"   // salt = eph_pub | inbox_pub | device_id
	infoIngestID    = "ndes/v4/ingest-id"  // salt = inbox file_id
)

// hkdf32 is HKDF-SHA256 with L=32. A nil salt is the empty salt.
func hkdf32(ikm, salt []byte, info string) [KeySize]byte {
	var out [KeySize]byte
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt, []byte(info)), out[:]); err != nil {
		panic("ndes: hkdf: " + err.Error()) // cannot happen for L=32
	}
	return out
}

// DeviceID names one sender of inbox files (SPEC 3, 6): 16 random bytes.
type DeviceID [DeviceIDSize]byte

func (d DeviceID) String() string { return hex.EncodeToString(d[:]) }

// NewDeviceID returns 16 random bytes from the OS CSPRNG.
func NewDeviceID() DeviceID {
	var d DeviceID
	randomBytes(d[:])
	return d
}

// ParseDeviceID parses exactly 32 lowercase hex characters.
func ParseDeviceID(s string) (DeviceID, error) {
	id, err := ParseFileID(s)
	if err != nil {
		return DeviceID{}, fmt.Errorf("%w: device_id must be 32 lowercase hex characters", ErrMalformed)
	}
	return DeviceID(id), nil
}

// VaultKeys holds VK and the keys derived from it. Call Wipe when done.
type VaultKeys struct {
	VK        [KeySize]byte
	Wrap      [KeySize]byte
	InboxPriv [KeySize]byte // clamped
	InboxPub  [KeySize]byte
	State     [KeySize]byte // K_state, for vault state records (SPEC 4.8)
}

// DeriveVaultKeys derives K_wrap, K_state and the inbox key pair from VK (SPEC 3).
func DeriveVaultKeys(vk [KeySize]byte) (*VaultKeys, error) {
	k := &VaultKeys{VK: vk}
	k.Wrap = hkdf32(vk[:], nil, infoWrap)
	k.State = hkdf32(vk[:], nil, infoState)
	k.InboxPriv = hkdf32(vk[:], nil, infoInboxX25519)
	clamp(&k.InboxPriv)
	pub, err := curve25519.X25519(k.InboxPriv[:], curve25519.Basepoint)
	if err != nil {
		k.Wipe()
		return nil, fmt.Errorf("ndes: derive inbox key: %w", err)
	}
	copy(k.InboxPub[:], pub)
	return k, nil
}

// SenderKey returns K_auth_d, the upload-authentication key of one sender
// device: HKDF(ikm = VK, salt = device_id, info = "ndes/v4/inbox-auth")
// (SPEC 3). Each device gets its own, so revoking one leaves the others.
func (k *VaultKeys) SenderKey(d DeviceID) [KeySize]byte {
	return hkdf32(k.VK[:], d[:], infoInboxAuth)
}

// IngestID returns the object id an inbox file with id inboxID gets when it
// is ingested: the first 16 bytes of HKDF(ikm = VK, salt = inbox file_id,
// info = "ndes/v4/ingest-id") (SPEC 6.3). It is deterministic, so a replayed
// inbox file maps to the same object id, and a tombstone for that id refuses
// it; the host cannot link the two ids without VK.
func (k *VaultKeys) IngestID(inboxID FileID) FileID {
	full := hkdf32(k.VK[:], inboxID[:], infoIngestID)
	var id FileID
	copy(id[:], full[:FileIDSize])
	clear(full[:])
	return id
}

// Wipe zeroes the key material.
func (k *VaultKeys) Wipe() {
	clear(k.VK[:])
	clear(k.Wrap[:])
	clear(k.InboxPriv[:])
	clear(k.State[:])
}

// clamp applies RFC 7748 clamping to an X25519 private key.
func clamp(b *[KeySize]byte) {
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
}

// fileKeys are the subkeys of one FK.
type fileKeys struct {
	content [KeySize]byte
	meta    [KeySize]byte
}

func deriveFileKeys(fk *[KeySize]byte) fileKeys {
	return fileKeys{
		content: hkdf32(fk[:], nil, infoContent),
		meta:    hkdf32(fk[:], nil, infoMeta),
	}
}

func (f *fileKeys) wipe() {
	clear(f.content[:])
	clear(f.meta[:])
}

// inboxFK derives an inbox file's FK (SPEC 6.2): HKDF(ikm = DH | K_auth_d,
// salt = eph_pub | inbox_pub | device_id, info = "ndes/v4/inbox-fk").
// kAuth is only nil when building negative test vectors.
func inboxFK(dh, kAuth []byte, ephPub, inboxPub *[KeySize]byte, device DeviceID) [KeySize]byte {
	salt := make([]byte, 0, 2*KeySize+DeviceIDSize)
	salt = append(salt, ephPub[:]...)
	salt = append(salt, inboxPub[:]...)
	salt = append(salt, device[:]...)
	ikm := make([]byte, 0, len(dh)+len(kAuth))
	ikm = append(ikm, dh...)
	ikm = append(ikm, kAuth...)
	defer clear(ikm)
	return hkdf32(ikm, salt, infoInboxFK)
}

// x25519 computes a shared secret, rejecting an all-zero result.
func x25519(priv, pub []byte) ([]byte, error) {
	dh, err := curve25519.X25519(priv, pub)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 with a low-order point", ErrMalformed)
	}
	return dh, nil
}

func seal(key *[KeySize]byte, nonce, plaintext, aad []byte) []byte {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		panic("ndes: chacha20poly1305: " + err.Error())
	}
	return aead.Seal(nil, nonce, plaintext, aad)
}

func open(key *[KeySize]byte, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		panic("ndes: chacha20poly1305: " + err.Error())
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuth
	}
	return pt, nil
}

// randomBytes fills b from the OS CSPRNG.
func randomBytes(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic("ndes: crypto/rand: " + err.Error())
	}
}
