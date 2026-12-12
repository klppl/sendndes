package core

import (
	"bytes"
	"errors"
	"testing"
)

func TestRecordRoundTrip(t *testing.T) {
	keys := testKeys(t)
	recs := []Record{
		{Type: RecordDevice, Device: DeviceID{1, 2}, Label: "my-phone_2.x", Created: -5},
		{Type: RecordDevice, Device: DeviceID{3}, Label: "abcdefghijklmnopqrstuvwxyz012345", Created: 1792310400123456789},
		{Type: RecordRevoke, Device: DeviceID{1, 2}},
		{Type: RecordTombstone, Object: FileID{7, 7}},
	}
	for _, r := range recs {
		id, data, err := SealRecord(keys, r)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) != RecordFileSize {
			t.Fatalf("record is %d bytes", len(data))
		}
		got, err := OpenRecord(data, id, keys)
		if err != nil || got != r {
			t.Fatalf("round trip %+v: %+v %v", r, got, err)
		}
		var other FileID
		randomBytes(other[:])
		if _, err := OpenRecord(data, other, keys); !errors.Is(err, ErrPathMismatch) {
			t.Fatalf("wrong id: %v", err)
		}
		if _, err := OpenRecord(data, id, testKeys(t)); !errors.Is(err, ErrAuth) {
			t.Fatalf("another vault's key: %v", err)
		}
		for i := range data {
			bad := bytes.Clone(data)
			bad[i] ^= 0x20
			if _, err := OpenRecord(bad, id, keys); err == nil {
				t.Fatalf("flipped byte %d accepted", i)
			}
		}
		if _, err := OpenRecord(append(bytes.Clone(data), 0), id, keys); !errors.Is(err, ErrMalformed) {
			t.Fatalf("long record: %v", err)
		}
	}
}

func TestRecordStrictPlaintext(t *testing.T) {
	keys := testKeys(t)
	id := FileID{5}
	nonce := make([]byte, NonceSize)
	sealPlain := func(p []byte) []byte {
		prefix := headerPrefix(KindRecord, id)
		return append(append(bytes.Clone(prefix), nonce...), seal(&keys.State, nonce, p, prefix)...)
	}
	good, _ := (&Record{Type: RecordDevice, Device: DeviceID{1}, Label: "ok", Created: 1}).encode()
	if _, err := OpenRecord(sealPlain(good), id, keys); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(b []byte){
		"unknown type":         func(b []byte) { b[0] = 9 },
		"zero type":            func(b []byte) { b[0] = 0 },
		"label length 0":       func(b []byte) { b[25] = 0 },
		"label length 33":      func(b []byte) { b[25] = 33 },
		"label with slash":     func(b []byte) { b[26] = '/' },
		"label dot first":      func(b []byte) { b[26] = '.' },
		"padding not zero":     func(b []byte) { b[63] = 1 },
		"byte after the label": func(b []byte) { b[28] = 'x' },
	}
	for name, mut := range cases {
		b := bytes.Clone(good)
		mut(b)
		if _, err := OpenRecord(sealPlain(b), id, keys); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	tomb, _ := (&Record{Type: RecordTombstone, Object: FileID{1}}).encode()
	tomb[20] = 1
	if _, err := OpenRecord(sealPlain(tomb), id, keys); !errors.Is(err, ErrMalformed) {
		t.Errorf("tombstone padding: %v", err)
	}
}

func TestValidLabel(t *testing.T) {
	for _, ok := range []string{"a", "phone", "Alex-iPhone_15.2", "0", "abcdefghijklmnopqrstuvwxyz012345"} {
		if !ValidLabel(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", ".hidden", "-x", "_x", "a/b", "a b", "a\x00", "åäö", "abcdefghijklmnopqrstuvwxyz0123456"} {
		if ValidLabel(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestStateOrderIndependent: merging records in any order gives one answer.
func TestStateOrderIndependent(t *testing.T) {
	d := DeviceID{1}
	a := Record{Type: RecordDevice, Device: d, Label: "first", Created: 1}
	b := Record{Type: RecordDevice, Device: d, Label: "second", Created: 2}
	low, high := FileID{1}, FileID{2}
	var s1, s2 State
	s1.Add(low, a)
	s1.Add(high, b)
	s2.Add(high, b)
	s2.Add(low, a)
	d1, _ := s1.Sender(d)
	d2, _ := s2.Sender(d)
	if d1.Label != "first" || d2.Label != "first" {
		t.Fatalf("labels %q %q", d1.Label, d2.Label)
	}
	// A revoke before the device record still revokes.
	var s3 State
	s3.Add(FileID{3}, Record{Type: RecordRevoke, Device: d})
	s3.Add(low, a)
	if _, err := s3.Sender(d); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("revoke first: %v", err)
	}
	if ds := s3.Devices(); len(ds) != 1 || !ds[0].Revoked {
		t.Fatalf("Devices: %+v", ds)
	}
}
