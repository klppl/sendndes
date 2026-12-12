package core

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
)

// v4JSON marshals a vault.json with the given cost and dummy key bytes. It
// bypasses the writer's bounds check on purpose.
func v4JSON(p KDFParams) []byte {
	c := Config{KDF: p}
	c.Salt[0], c.WrappedVK[0] = 1, 2
	return c.Marshal()
}

// withProductionFloor restores the release floor for one test: test builds
// accept 64 MiB so the rest of the suite stays fast (SPEC 4.2).
func withProductionFloor(t *testing.T) {
	t.Helper()
	old := kdfFloorMKiB
	kdfFloorMKiB = KDFMinMKiB
	t.Cleanup(func() { kdfFloorMKiB = old })
}

// TestKDFBoundsInclusive: the floor and the ceiling parse; one past them does
// not. Nothing here runs the KDF, so the 4 GiB ceiling allocates nothing.
func TestKDFBoundsInclusive(t *testing.T) {
	withProductionFloor(t)
	for _, p := range []KDFParams{{KDFMinT, KDFMinMKiB}, {KDFMaxT, KDFMaxMKiB}, DefaultKDF()} {
		c, err := ParseConfig(v4JSON(p))
		if err != nil || c.KDF != p {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for _, p := range []KDFParams{{KDFMinT - 1, KDFMinMKiB}, {KDFMaxT + 1, KDFMinMKiB}, {KDFMinT, KDFMinMKiB - 1}, {KDFMinT, KDFMaxMKiB + 1}, {0, 0},
		{KDFMinT, KDFTestMinMKiB}, {KDFMinT, 1 << 19}} {
		if _, err := ParseConfig(v4JSON(p)); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%+v accepted: %v", p, err)
		}
	}
	if DefaultKDF().MKiB != KDFMinMKiB {
		t.Error("the default is not the floor")
	}
}

// TestTestFloorOnlyInTests: this binary is a test build, so the 64 MiB floor
// applies here; release binaries keep 1 GiB (TestReleaseFloor in buildtag_test.go).
func TestTestFloorOnlyInTests(t *testing.T) {
	if kdfFloorMKiB != KDFTestMinMKiB {
		t.Fatalf("test build floor is %d", kdfFloorMKiB)
	}
	if _, err := ParseConfig(v4JSON(KDFParams{T: 3, MKiB: KDFTestMinMKiB})); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfig(v4JSON(KDFParams{T: 3, MKiB: KDFTestMinMKiB - 1})); !errors.Is(err, ErrUnsupported) {
		t.Fatal("below the test floor accepted")
	}
}

// TestKDFBoundsCheckedBeforeKDF: an out-of-bounds cost is refused by Unlock and
// by the writer without allocating its memory (a crafted vault.json cannot
// exhaust RAM).
func TestKDFBoundsCheckedBeforeKDF(t *testing.T) {
	huge := KDFParams{T: 3, MKiB: 1 << 31} // 2 TiB if anyone tried
	keys, err := DeriveVaultKeys([KeySize]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Wipe()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := Unlock(&Config{KDF: huge}, "pass"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Unlock: %v", err)
	}
	if _, err := WrapVaultKey(keys, "pass", huge, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("WrapVaultKey: %v", err)
	}
	if _, _, _, err := CreateVault("pass", KDFParams{T: 2, MKiB: KDFMinMKiB}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("CreateVault: %v", err)
	}
	if _, err := ParseConfig(bytes.Replace(v4JSON(DefaultKDF()), []byte(`"m_kib": 1048576`), []byte(`"m_kib": 4294967296`), 1)); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ParseConfig m_kib 2^32: %v", err)
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 1<<20 {
		t.Errorf("allocated %d bytes", d)
	}
}

// TestKDFMemoryCap is the regression test for R3-18: a vault.json asking for
// more than half of this machine's RAM is refused before the KDF, by readers
// and writers.
func TestKDFMemoryCap(t *testing.T) {
	old := physicalMemory
	t.Cleanup(func() { physicalMemory = old })
	physicalMemory = func() uint64 { return 4 << 30 } // a 4 GiB machine
	keys, _ := DeriveVaultKeys([KeySize]byte{1})
	defer keys.Wipe()
	ceiling := KDFParams{T: KDFMaxT, MKiB: KDFMaxMKiB}
	c, err := ParseConfig(v4JSON(ceiling))
	if err != nil {
		t.Fatal(err) // the format still accepts it
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := Unlock(c, "pass"); !errors.Is(err, ErrKDFMemory) {
		t.Fatalf("Unlock at 4 GiB on a 4 GiB machine: %v", err)
	}
	if _, err := WrapVaultKey(keys, "pass", ceiling, nil); !errors.Is(err, ErrKDFMemory) {
		t.Fatalf("writer: %v", err)
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 1<<20 {
		t.Errorf("allocated %d bytes", d)
	}
	// Exactly half is allowed; unknown RAM is not checked.
	if err := checkKDFMemory(KDFParams{T: 3, MKiB: 2 << 20}); err != nil {
		t.Fatalf("half of RAM: %v", err)
	}
	physicalMemory = func() uint64 { return 0 }
	if err := checkKDFMemory(ceiling); err != nil {
		t.Fatalf("unknown RAM: %v", err)
	}
	if old() == 0 {
		t.Log("physical memory unknown on this platform")
	}
}

// TestParseConfigSizeCap: ParseConfig itself refuses vault.json over
// MaxConfigSize, before decoding.
func TestParseConfigSizeCap(t *testing.T) {
	ok := v4JSON(DefaultKDF())
	if _, err := ParseConfig(ok); err != nil {
		t.Fatalf("valid file: %v", err)
	}
	big := append(bytes.Repeat([]byte(" "), MaxConfigSize+1-len(ok)), ok...)
	if _, err := ParseConfig(big); !errors.Is(err, ErrMalformed) {
		t.Fatalf("oversized: %v", err)
	}
}

// TestOldVersionsUnsupported: there is no reader for vault.json before
// version 4, whatever else the file carries (M8: inbox_pub is gone too).
func TestOldVersionsUnsupported(t *testing.T) {
	for _, v := range []string{"0", "1", "2", "3", "5", "-1", "4294967300"} {
		data := bytes.Replace(v4JSON(DefaultKDF()), []byte(`"v": 4`), []byte(`"v": `+v), 1)
		if _, err := ParseConfig(data); !errors.Is(err, ErrUnsupported) {
			t.Errorf("v %s: %v", v, err)
		}
	}
	withInboxPub := bytes.Replace(v4JSON(DefaultKDF()), []byte("\n}\n"), []byte(",\n  \"inbox_pub\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n}\n"), 1)
	if _, err := ParseConfig(withInboxPub); !errors.Is(err, ErrMalformed) {
		t.Errorf("inbox_pub in a v4 file: %v", err)
	}
}
