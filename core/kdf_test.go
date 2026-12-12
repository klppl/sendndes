package core

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"testing"
)

// v2JSON marshals a v2 vault.json with the given cost and dummy key bytes. It
// bypasses the writer's bounds check on purpose.
func v2JSON(p KDFParams) []byte {
	c := Config{V: 2, KDF: p}
	c.Salt[0], c.WrappedVK[0], c.InboxPub[0] = 1, 2, 3
	return c.Marshal()
}

// TestKDFBoundsInclusive: the floor and the ceiling parse; one past them does
// not. Nothing here runs the KDF, so the 4 GiB ceiling allocates nothing.
func TestKDFBoundsInclusive(t *testing.T) {
	for _, p := range []KDFParams{{KDFMinT, KDFMinMKiB}, {KDFMaxT, KDFMaxMKiB}, DefaultKDF()} {
		c, err := ParseConfig(v2JSON(p))
		if err != nil || c.KDF != p || c.V != 2 {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for _, p := range []KDFParams{{KDFMinT - 1, KDFMinMKiB}, {KDFMaxT + 1, KDFMinMKiB}, {KDFMinT, KDFMinMKiB - 1}, {KDFMinT, KDFMaxMKiB + 1}, {0, 0}} {
		if _, err := ParseConfig(v2JSON(p)); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%+v accepted: %v", p, err)
		}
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
	if _, err := Unlock(&Config{V: 2, KDF: huge}, "pass"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Unlock: %v", err)
	}
	if _, err := Unlock(&Config{V: 1, KDF: KDFParams{T: 3, MKiB: 1 << 20}}, "pass"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Unlock v1 with v2 cost: %v", err)
	}
	if _, err := WrapVaultKey(keys, "pass", huge); !errors.Is(err, ErrUnsupported) {
		t.Errorf("WrapVaultKey: %v", err)
	}
	if _, _, _, err := CreateVault("pass", KDFParams{T: 2, MKiB: KDFMinMKiB}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("CreateVault: %v", err)
	}
	if _, err := ParseConfig(bytes.Replace(v2JSON(DefaultKDF()), []byte(`"m_kib": 1048576`), []byte(`"m_kib": 4294967296`), 1)); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ParseConfig m_kib 2^32: %v", err)
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 1<<20 {
		t.Errorf("allocated %d bytes", d)
	}
}

func TestUpgradeTarget(t *testing.T) {
	def := DefaultKDF()
	for _, c := range []struct {
		v    int
		have KDFParams
		want KDFParams
		need bool
	}{
		{1, v1KDF, def, true},
		{2, v1KDF, def, true},
		{2, def, def, false},
		{2, KDFParams{4, 1 << 19}, KDFParams{4, 1 << 20}, true},  // t is kept, m raised
		{2, KDFParams{3, 1 << 21}, KDFParams{3, 1 << 21}, false}, // never lowered
		{2, KDFParams{10, KDFMaxMKiB}, KDFParams{10, KDFMaxMKiB}, false},
	} {
		got, need := UpgradeTarget(&Config{V: c.v, KDF: c.have}, def)
		if got != c.want || need != c.need {
			t.Errorf("v%d %+v: got %+v %v, want %+v %v", c.v, c.have, got, need, c.want, c.need)
		}
	}
}

// TestUpgradeKeepsVK: re-wrapping a v1 vault at a v2 cost keeps VK and
// inbox_pub, uses a fresh salt and nonce, and the result no longer reads as v1.
func TestUpgradeKeepsVK(t *testing.T) {
	v := loadVectors(t)
	old, err := ParseConfig(readVectorFile(t, v.Vault.File))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := Unlock(old, v.Vault.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Wipe()
	target := KDFParams{T: 3, MKiB: 2 * KDFMinMKiB}
	data, err := WrapVaultKey(keys, v.Vault.Passphrase, target)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if c.V != 2 || c.KDF != target || c.Salt == old.Salt || c.InboxPub != old.InboxPub ||
		bytes.Equal(c.WrappedVK[:NonceSize], old.WrappedVK[:NonceSize]) {
		t.Fatalf("upgraded config: %+v", c)
	}
	k2, err := Unlock(c, v.Vault.Passphrase)
	if err != nil || k2.VK != keys.VK {
		t.Fatalf("upgraded unlock: %v", err)
	}
	if _, need := UpgradeTarget(c, target); need {
		t.Error("upgrade is not idempotent")
	}
}

// TestParseConfigSizeCap: ParseConfig itself refuses vault.json over
// MaxConfigSize, before decoding (review: the cap was only in the CLI reader).
func TestParseConfigSizeCap(t *testing.T) {
	ok, err := os.ReadFile("../testvectors/vault/vault_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConfig(ok); err != nil {
		t.Fatalf("valid file: %v", err)
	}
	big := append(bytes.Repeat([]byte(" "), MaxConfigSize+1-len(ok)), ok...)
	if _, err := ParseConfig(big); !errors.Is(err, ErrMalformed) {
		t.Fatalf("oversized: %v", err)
	}
}
