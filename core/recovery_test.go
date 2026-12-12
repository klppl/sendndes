package core

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func recordSample(t *testing.T, keys *VaultKeys, r Record) RecordSample {
	t.Helper()
	id, data, err := SealRecord(keys, r)
	if err != nil {
		t.Fatal(err)
	}
	return RecordSample{Data: data, ID: id}
}

func TestRecoverVault(t *testing.T) {
	_, keys, rk, err := CreateVault("old", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	var obj bytes.Buffer
	id, err := EncryptObject(&obj, keys, msz(1), strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	ours := sampleOf(t, obj.Bytes(), id)
	decoyBytes := bytes.Clone(obj.Bytes())
	copy(decoyBytes[34:82], randomContent(wrappedFKSize))
	decoy := sampleOf(t, decoyBytes, id)
	damaged := ours
	damaged.Size = 10 // fails the structural check: not readable

	record := recordSample(t, keys, Record{Type: RecordDevice, Device: DeviceID{1}, Label: "mac", Created: 1})
	planted := RecordSample{Data: randomContent(RecordFileSize), ID: record.ID}
	copy(planted.Data, record.Data[:prefixSize])
	_, _, otherRK, err := CreateVault("other", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name                       string
		key                        string
		s                          RecoverySamples
		want                       Verification
		records, readable, unwraps int
	}{
		{"1: one object unwraps, a decoy does not", rk, RecoverySamples{Objects: []ObjectSample{decoy, ours}}, Verified, 0, 2, 1},
		{"1: a state record, no objects", rk, RecoverySamples{Records: []RecordSample{planted, record}}, Verified, 1, 0, 0},
		{"1: a state record and a decoy", rk, RecoverySamples{Records: []RecordSample{record}, Objects: []ObjectSample{decoy}}, Verified, 1, 1, 0},
		{"2: right key, only a decoy", rk, RecoverySamples{Objects: []ObjectSample{decoy}}, Unverifiable, 0, 1, 0},
		{"2: right key, only a planted record", rk, RecoverySamples{Records: []RecordSample{planted}}, Unverifiable, 0, 0, 0},
		{"2: wrong but valid key from another vault", otherRK, RecoverySamples{Records: []RecordSample{record}, Objects: []ObjectSample{ours}}, Unverifiable, 0, 1, 0},
		{"2: only damaged objects", rk, RecoverySamples{Objects: []ObjectSample{damaged}}, Unverifiable, 0, 0, 0},
		{"3: nothing to check against", rk, RecoverySamples{}, ChecksumOnly, 0, 0, 0},
	}
	for _, c := range cases {
		rc, err := CheckRecoveryKey(c.key, c.s)
		unverifiable := c.want == Unverifiable
		if rc.How != c.want || rc.Records != c.records || rc.Readable != c.readable || rc.Unwrapped != c.unwraps || errors.Is(err, ErrKeyUnverifiable) != unverifiable {
			t.Errorf("%s: got %+v, %v", c.name, rc, err)
		}
		data, _, err := RecoverVault(c.key, "new", testKDF, c.s, false)
		if unverifiable != (err != nil) || (err != nil && data != nil) {
			t.Errorf("%s: RecoverVault without override: %v", c.name, err)
		}
		data, rc2, err := RecoverVault(c.key, "new", testKDF, c.s, true)
		if err != nil || data == nil || rc2.How != c.want {
			t.Errorf("%s: RecoverVault with override: %+v, %v", c.name, rc2, err)
			continue
		}
		cfg, _ := ParseConfig(data)
		if cfg.Bound {
			t.Errorf("%s: recover wrote a bound vault.json", c.name)
		}
		if _, err := Unlock(cfg, "new"); err != nil {
			t.Errorf("%s: recovered vault.json does not unlock: %v", c.name, err)
		}
	}
	// A key with a typo is refused even on an empty vault.
	flat := strings.ReplaceAll(rk, "-", "")
	typo := flat[:5] + map[bool]string{true: "B", false: "A"}[flat[5] == 'A'] + flat[6:]
	if out, _, err := RecoverVault(typo, "new", testKDF, RecoverySamples{}, true); !errors.Is(err, ErrRecoveryKeyTypo) || out != nil {
		t.Fatalf("typo on an empty vault: %v", err)
	}
}

// TestUnlockWithVaultKey: with no inbox_pub in vault.json (M8), a vault key
// is confirmed by the vault's own files, and nothing plantable confirms a
// wrong one.
func TestUnlockWithVaultKey(t *testing.T) {
	_, keys, rk, err := CreateVault("p", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	record := recordSample(t, keys, Record{Type: RecordDevice, Device: DeviceID{1}, Label: "mac", Created: 1})
	var obj bytes.Buffer
	id, _ := EncryptObject(&obj, keys, msz(1), strings.NewReader("x"))
	object := sampleOf(t, obj.Bytes(), id)
	_, _, otherRK, _ := CreateVault("q", testKDF)
	for name, c := range map[string]struct {
		key string
		s   RecoverySamples
		ok  bool
	}{
		"record":                {rk, RecoverySamples{Records: []RecordSample{record}}, true},
		"object only":           {rk, RecoverySamples{Objects: []ObjectSample{object}}, true},
		"empty vault":           {rk, RecoverySamples{}, false},
		"other vault's key":     {otherRK, RecoverySamples{Records: []RecordSample{record}, Objects: []ObjectSample{object}}, false},
		"lower case and spaces": {strings.ToLower(strings.ReplaceAll(rk, "-", " ")), RecoverySamples{Records: []RecordSample{record}}, true},
	} {
		k, err := UnlockWithVaultKey(c.key, c.s)
		if c.ok != (err == nil) || (err == nil && k.VK != keys.VK) {
			t.Errorf("%s: %v", name, err)
		}
		if !c.ok && !errors.Is(err, ErrWrongRecoveryKey) {
			t.Errorf("%s: error class %v", name, err)
		}
	}
}
