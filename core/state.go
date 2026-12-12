package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
)

// Vault state records (SPEC 4.8): small append-only encrypted files under
// state/, one fact each. A record is never rewritten or deleted by a tool,
// so two devices that sync the vault never conflict over one.
const (
	recordPlainSize = 64
	// RecordFileSize is the exact size of every state record file:
	// prefix(22) | nonce(12) | ct(64) | tag(16).
	RecordFileSize = prefixSize + NonceSize + recordPlainSize + TagSize
	// MaxLabelLen is the longest device label.
	MaxLabelLen = 32
)

// RecordType says what a state record states.
type RecordType byte

const (
	RecordDevice    RecordType = 0x01 // a sender device exists
	RecordRevoke    RecordType = 0x02 // a sender device is revoked
	RecordTombstone RecordType = 0x03 // an object was deleted
)

// Record is the content of one state record.
type Record struct {
	Type    RecordType
	Device  DeviceID // RecordDevice, RecordRevoke
	Label   string   // RecordDevice
	Created int64    // RecordDevice: Unix nanoseconds
	Object  FileID   // RecordTombstone
}

// ValidLabel reports whether s is a device label (SPEC 4.8): 1 to 32 ASCII
// letters, digits, '.', '_' and '-', starting with a letter or digit. It is
// safe as a folder name, which ingest uses it as (SPEC 6.3).
func ValidLabel(s string) bool {
	if len(s) == 0 || len(s) > MaxLabelLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || (c != '.' && c != '_' && c != '-')) {
			return false
		}
	}
	return true
}

// encode returns the 64-byte record plaintext (SPEC 4.8).
func (r *Record) encode() ([]byte, error) {
	b := make([]byte, recordPlainSize)
	b[0] = byte(r.Type)
	switch r.Type {
	case RecordDevice:
		if !ValidLabel(r.Label) {
			return nil, fmt.Errorf("%w: invalid device label", ErrMalformed)
		}
		copy(b[1:17], r.Device[:])
		binary.BigEndian.PutUint64(b[17:25], uint64(r.Created))
		b[25] = byte(len(r.Label))
		copy(b[26:], r.Label)
	case RecordRevoke:
		copy(b[1:17], r.Device[:])
	case RecordTombstone:
		copy(b[1:17], r.Object[:])
	default:
		return nil, fmt.Errorf("%w: unknown record type %d", ErrMalformed, r.Type)
	}
	return b, nil
}

// decodeRecord parses a record plaintext strictly: a known type, valid
// fields, and zero bytes everywhere the type does not use.
func decodeRecord(b []byte) (Record, error) {
	var r Record
	if len(b) != recordPlainSize {
		return r, fmt.Errorf("%w: record length", ErrMalformed)
	}
	r.Type = RecordType(b[0])
	used := 17
	switch r.Type {
	case RecordDevice:
		copy(r.Device[:], b[1:17])
		r.Created = int64(binary.BigEndian.Uint64(b[17:25]))
		n := int(b[25])
		if n == 0 || n > MaxLabelLen {
			return r, fmt.Errorf("%w: device label length", ErrMalformed)
		}
		r.Label = string(b[26 : 26+n])
		if !ValidLabel(r.Label) {
			return r, fmt.Errorf("%w: invalid device label", ErrMalformed)
		}
		used = 26 + n
	case RecordRevoke:
		copy(r.Device[:], b[1:17])
	case RecordTombstone:
		copy(r.Object[:], b[1:17])
	default:
		return r, fmt.Errorf("%w: unknown record type %d", ErrMalformed, b[0])
	}
	if !allZero(b[used:]) {
		return r, fmt.Errorf("%w: record padding is not zero", ErrMalformed)
	}
	return r, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// SealRecord encrypts rec as a new state record under K_state with a random
// record id and nonce, and returns the id (its file is RecordPath(id)) and
// the file bytes.
func SealRecord(keys *VaultKeys, rec Record) (FileID, []byte, error) {
	id := newFileID()
	var nonce [NonceSize]byte
	randomBytes(nonce[:])
	data, err := sealRecord(keys, rec, id, nonce[:])
	return id, data, err
}

// sealRecord builds a record file with the given id and nonce.
func sealRecord(keys *VaultKeys, rec Record, id FileID, nonce []byte) ([]byte, error) {
	plain, err := rec.encode()
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	prefix := headerPrefix(KindRecord, id)
	out := make([]byte, 0, RecordFileSize)
	out = append(out, prefix...)
	out = append(out, nonce...)
	return append(out, seal(&keys.State, nonce, plain, prefix)...), nil
}

// OpenRecord authenticates and parses a state record file (SPEC 4.8).
// expected is the record id from its name.
func OpenRecord(data []byte, expected FileID, keys *VaultKeys) (Record, error) {
	if len(data) != RecordFileSize {
		return Record{}, fmt.Errorf("%w: a state record is %d bytes", ErrMalformed, RecordFileSize)
	}
	id, err := checkPrefix(data, KindRecord)
	if err != nil {
		return Record{}, err
	}
	if err := checkExpected(id, expected); err != nil {
		return Record{}, err
	}
	plain, err := open(&keys.State, data[prefixSize:prefixSize+NonceSize], data[prefixSize+NonceSize:], data[:prefixSize])
	if err != nil {
		return Record{}, fmt.Errorf("%w: state record", ErrAuth)
	}
	defer clear(plain)
	return decodeRecord(plain)
}

// Device is a sender device as the state records describe it.
type Device struct {
	ID       DeviceID
	Label    string
	Created  int64
	Revoked  bool
	recordID FileID
}

// State is what a vault's state records say, merged (SPEC 4.8). The zero
// value is an empty state.
type State struct {
	devices    map[DeviceID]*Device
	revoked    map[DeviceID]bool
	tombstones map[FileID]bool
}

// Add merges one authenticated record. The result does not depend on the
// order records are added in: of several device records for one device_id
// the one with the lowest record id wins; revocations and tombstones are
// sets.
func (s *State) Add(recordID FileID, r Record) {
	switch r.Type {
	case RecordDevice:
		if s.devices == nil {
			s.devices = map[DeviceID]*Device{}
		}
		if old, ok := s.devices[r.Device]; ok && bytes.Compare(old.recordID[:], recordID[:]) <= 0 {
			return
		}
		s.devices[r.Device] = &Device{ID: r.Device, Label: r.Label, Created: r.Created, recordID: recordID}
	case RecordRevoke:
		if s.revoked == nil {
			s.revoked = map[DeviceID]bool{}
		}
		s.revoked[r.Device] = true
	case RecordTombstone:
		if s.tombstones == nil {
			s.tombstones = map[FileID]bool{}
		}
		s.tombstones[r.Object] = true
	}
}

// Sender returns the device an inbox file names, or ErrUnknownDevice if no
// device record names it, or ErrDeviceRevoked if a revoke record does
// (SPEC 6.3).
func (s *State) Sender(device DeviceID) (Device, error) {
	if s != nil && s.revoked[device] {
		return Device{}, fmt.Errorf("%w: %s", ErrDeviceRevoked, device)
	}
	if s == nil || s.devices[device] == nil {
		return Device{}, fmt.Errorf("%w: %s", ErrUnknownDevice, device)
	}
	return *s.devices[device], nil
}

// Tombstoned reports whether a tombstone record names object id.
func (s *State) Tombstoned(object FileID) bool { return s != nil && s.tombstones[object] }

// Devices lists every known device, revoked ones included, by label then id.
func (s *State) Devices() []Device {
	var out []Device
	if s == nil {
		return out
	}
	for id, d := range s.devices {
		dd := *d
		dd.Revoked = s.revoked[id]
		out = append(out, dd)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return bytes.Compare(out[i].ID[:], out[j].ID[:]) < 0
	})
	return out
}

// Tombstones lists the deleted object ids.
func (s *State) Tombstones() []FileID {
	var out []FileID
	if s == nil {
		return out
	}
	for id := range s.tombstones {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}
