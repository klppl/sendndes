package core

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// The committed test vectors live in ../testvectors. vectors.json describes
// every vector; binary files sit next to it. See testvectors/README.md.
const vectorDir = "../testvectors"

// hexBytes is a byte slice that is written to JSON as lowercase hex.
type hexBytes []byte

func (h hexBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d, err := hex.DecodeString(s)
	*h = d
	return err
}

type vectorFile struct {
	Format       string           `json:"format"`
	RecoveryKeys []recoveryVector `json:"recovery_keys"`
	Vault        vaultVector      `json:"vault"`
	VaultBound   boundVector      `json:"vault_bound"`
	Devices      []deviceVector   `json:"devices"`
	State        []recordVector   `json:"state"`
	Objects      []objectVector   `json:"objects"`
	Inbox        []inboxVector    `json:"inbox"`
	Metadata     []metadataVector `json:"metadata"`
	Negative     []negativeVector `json:"negative"`
}

// vaultVector is the unbound vault.json and every key derived from its VK.
type vaultVector struct {
	File               string   `json:"file"`
	Passphrase         string   `json:"passphrase"`
	PassphraseHex      hexBytes `json:"passphrase_hex"`
	Salt               hexBytes `json:"salt"`
	T                  int      `json:"t"`
	MKiB               int      `json:"m_kib"`
	P                  int      `json:"p"`
	KEK                hexBytes `json:"kek"`
	VK                 hexBytes `json:"vk"`
	WrapNonce          hexBytes `json:"wrap_nonce"`
	ConfigAAD          hexBytes `json:"config_aad"`
	WrappedVK          hexBytes `json:"wrapped_vk"`
	KWrap              hexBytes `json:"k_wrap"`
	KState             hexBytes `json:"k_state"`
	InboxPrivUnclamped hexBytes `json:"inbox_priv_unclamped"`
	InboxPriv          hexBytes `json:"inbox_priv"`
	InboxPub           hexBytes `json:"inbox_pub"`
	RecoveryKey        string   `json:"recovery_key"`
	RecoveryChecksum   hexBytes `json:"recovery_checksum"`
	VaultJSONHex       hexBytes `json:"vault_json_hex"`
	// The same passphrase in NFD and NFC must give the same Argon2id output
	// (with these parameters, cheaper than a vault's: this is a KDF vector,
	// not a vault.json).
	PassphraseNormalization struct {
		NFD  hexBytes `json:"nfd_hex"`
		NFC  hexBytes `json:"nfc_hex"`
		Salt hexBytes `json:"salt"`
		T    int      `json:"t"`
		MKiB int      `json:"m_kib"`
		KEK  hexBytes `json:"kek"`
	} `json:"passphrase_normalization"`
}

// boundVector is a device-bound vault.json (SPEC 4.7) for the same VK.
// ArgonOut is Argon2id(passphrase); KEK is HKDF of it with the device secret
// as salt.
type boundVector struct {
	File         string   `json:"file"`
	Passphrase   string   `json:"passphrase"`
	DeviceSecret hexBytes `json:"device_secret"`
	KID          hexBytes `json:"kid"`
	Salt         hexBytes `json:"salt"`
	T            int      `json:"t"`
	MKiB         int      `json:"m_kib"`
	P            int      `json:"p"`
	ArgonOut     hexBytes `json:"argon2id_out"`
	KEK          hexBytes `json:"kek"`
	VK           hexBytes `json:"vk"`
	WrapNonce    hexBytes `json:"wrap_nonce"`
	ConfigAAD    hexBytes `json:"config_aad"`
	WrappedVK    hexBytes `json:"wrapped_vk"`
	VaultJSONHex hexBytes `json:"vault_json_hex"`
}

// deviceVector is K_auth_d for one device_id (SPEC 3).
type deviceVector struct {
	DeviceID hexBytes `json:"device_id"`
	Label    string   `json:"label"`
	KAuth    hexBytes `json:"k_auth"`
}

// recordVector is one state record (SPEC 4.8). Together the records of
// vectors.json are the vault state that the inbox vectors are ingested with.
type recordVector struct {
	Description string   `json:"description"`
	File        string   `json:"file"`
	Path        string   `json:"path"`
	RecordID    hexBytes `json:"record_id"`
	Nonce       hexBytes `json:"nonce"`
	AAD         hexBytes `json:"aad"`
	Plaintext   hexBytes `json:"plaintext"`
	FileHex     hexBytes `json:"file_hex"`
	Type        string   `json:"type"` // device, revoke, tombstone
	DeviceID    hexBytes `json:"device_id,omitempty"`
	Label       string   `json:"label,omitempty"`
	Created     string   `json:"created,omitempty"` // decimal
	ObjectID    hexBytes `json:"object_id,omitempty"`
}

// metaFields gives metadata values: strings as UTF-8 hex, integers as
// decimal strings (so no JSON parser rounds them through a float).
type metaFields struct {
	Readable string   `json:"readable,omitempty"`
	Name     hexBytes `json:"name_hex"`
	Dir      hexBytes `json:"dir_hex"`
	MTime    string   `json:"mtime"`
	MIME     hexBytes `json:"mime_hex"`
	Rev      string   `json:"rev"`
	Size     string   `json:"size"`
}

func newMetaFields(m Metadata, readable string) metaFields {
	return metaFields{
		Readable: readable,
		Name:     hexBytes(m.Name),
		Dir:      hexBytes(m.Dir),
		MTime:    strconv.FormatInt(m.MTime, 10),
		MIME:     hexBytes(m.MIME),
		Rev:      strconv.FormatInt(m.Rev, 10),
		Size:     strconv.FormatInt(m.Size, 10),
	}
}

func (f metaFields) metadata() (Metadata, error) {
	mt, err := strconv.ParseInt(f.MTime, 10, 64)
	if err != nil {
		return Metadata{}, err
	}
	rev, err := strconv.ParseInt(f.Rev, 10, 64)
	if err != nil {
		return Metadata{}, err
	}
	size, err := strconv.ParseInt(f.Size, 10, 64)
	if err != nil {
		return Metadata{}, err
	}
	return Metadata{Name: string(f.Name), Dir: string(f.Dir), MTime: mt, MIME: string(f.MIME), Rev: rev, Size: size}, nil
}

type chunkVector struct {
	Index        int64    `json:"index"`
	Final        bool     `json:"final"`
	Offset       int64    `json:"offset"`
	PlaintextLen int      `json:"plaintext_len"`
	StoredLen    int      `json:"stored_len"`
	Nonce        hexBytes `json:"nonce"`
	Tag          hexBytes `json:"tag"`
}

// encryptedFile is shared by object and inbox vectors.
type encryptedFile struct {
	Description     string        `json:"description"`
	File            string        `json:"file"`
	Path            string        `json:"path"` // where it lives in a vault
	FileSHA256      hexBytes      `json:"file_sha256"`
	FileHex         hexBytes      `json:"file_hex,omitempty"`
	PlaintextFile   string        `json:"plaintext_file"`
	PlaintextLen    int64         `json:"plaintext_len"`
	PaddedLen       int64         `json:"padded_len"` // stored plaintext length: content plus zero padding
	PlaintextSHA256 hexBytes      `json:"plaintext_sha256"`
	PlaintextHex    hexBytes      `json:"plaintext_hex,omitempty"`
	FileID          hexBytes      `json:"file_id"`
	FK              hexBytes      `json:"fk"`
	KContent        hexBytes      `json:"k_content"`
	KMeta           hexBytes      `json:"k_meta"`
	Meta            metaFields    `json:"meta"`
	MetaPlaintext   hexBytes      `json:"meta_plaintext"`
	MetaNonce       hexBytes      `json:"meta_nonce"`
	MetaAAD         hexBytes      `json:"meta_aad"`
	MetaBlob        hexBytes      `json:"meta_blob"`
	Header          hexBytes      `json:"header"`
	CtTotal         int64         `json:"ct_total"`
	Chunks          []chunkVector `json:"chunks"`
}

type objectVector struct {
	encryptedFile
	// WarnNonNFC: the stored name or dir is not NFC. Readers accept it; tools warn.
	WarnNonNFC bool     `json:"warn_non_nfc,omitempty"`
	WrapNonce  hexBytes `json:"wrap_nonce"`
	WrapAAD    hexBytes `json:"wrap_aad"`
	WrappedFK  hexBytes `json:"wrapped_fk"`
}

type inboxVector struct {
	encryptedFile
	DeviceID hexBytes `json:"device_id"`
	InboxPub hexBytes `json:"inbox_pub"`
	EphPriv  hexBytes `json:"eph_priv"`
	EphPub   hexBytes `json:"eph_pub"`
	DH       hexBytes `json:"dh"`
	KAuth    hexBytes `json:"k_auth"`    // K_auth_d of the sender
	HKDFIKM  hexBytes `json:"hkdf_ikm"`  // DH | K_auth_d
	HKDFSalt hexBytes `json:"hkdf_salt"` // eph_pub | inbox_pub | device_id
	// Ingest is the object ingest writes, with fixed FK and nonces.
	Ingest struct {
		ObjectID      hexBytes   `json:"object_id"`
		Path          string     `json:"path"`
		File          string     `json:"file"`
		FileSHA256    hexBytes   `json:"file_sha256"`
		FK            hexBytes   `json:"fk"`
		WrapNonce     hexBytes   `json:"wrap_nonce"`
		MetaNonce     hexBytes   `json:"meta_nonce"`
		Meta          metaFields `json:"meta"`
		MetaPlaintext hexBytes   `json:"meta_plaintext"`
		Header        hexBytes   `json:"header"`
	} `json:"ingest"`
}

// recoveryVector is a recovery key input: VK if it must decode, otherwise
// the expected error class.
type recoveryVector struct {
	Description string   `json:"description"`
	Input       string   `json:"input"`
	VK          hexBytes `json:"vk,omitempty"`
	Error       string   `json:"error,omitempty"`
}

type metadataVector struct {
	Description string     `json:"description"`
	Input       metaFields `json:"input"`
	Canonical   hexBytes   `json:"canonical_json,omitempty"`
	PaddedLen   int        `json:"padded_len,omitempty"`
	Error       string     `json:"error,omitempty"`
}

type negativeVector struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Kind          string   `json:"kind"` // vault, object, inbox, record
	File          string   `json:"file"`
	Path          string   `json:"path,omitempty"` // object: vault path; inbox: file name; record: vault path
	Passphrase    string   `json:"passphrase,omitempty"`
	DeviceSecret  hexBytes `json:"device_secret,omitempty"` // vault cases: this device's secret, if any
	MetaPlaintext hexBytes `json:"meta_plaintext,omitempty"`
	Expect        string   `json:"expect"`
}

// errorClasses maps the "expect" and "error" strings in vectors.json to the
// package's error classes.
var errorClasses = map[string]error{
	"malformed":        ErrMalformed,
	"unsupported":      ErrUnsupported,
	"auth":             ErrAuth,
	"metadata":         ErrMetadata,
	"wrong_passphrase": ErrWrongPassphrase,
	"unknown_device":   ErrUnknownDevice,
	"revoked_device":   ErrDeviceRevoked,
	"tombstoned":       ErrTombstoned,
	"path":             ErrPathMismatch,
	"recovery_typo":    ErrRecoveryKeyTypo,
	"device_bound":     ErrDeviceBound,
}

func errorClass(err error) string {
	for name, class := range errorClasses {
		if errors.Is(err, class) {
			return name
		}
	}
	return fmt.Sprintf("unclassified(%v)", err)
}

func loadVectors(t *testing.T) *vectorFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectorFile
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return &v
}

func readVectorFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}
