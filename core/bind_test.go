package core

import (
	"bytes"
	"errors"
	"testing"
)

func mustParse(t *testing.T, data []byte) *Config {
	t.Helper()
	c, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestBindRoundTrip: bind, passwd, upgrade and unbind of a device-bound vault
// (SPEC 4.7) keep VK and the binding as documented.
func TestBindRoundTrip(t *testing.T) {
	data, keys, rk, err := CreateVault("first", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Wipe()
	c := mustParse(t, data)
	secret := NewDeviceSecret()
	other := NewDeviceSecret()

	if _, err := BindVaultKey(keys, "first", c, nil); !errors.Is(err, ErrDeviceBound) {
		t.Fatalf("bind without a secret: %v", err)
	}
	bound, err := BindVaultKey(keys, "first", c, secret)
	if err != nil {
		t.Fatal(err)
	}
	b := mustParse(t, bound)
	if b.V != 3 || !b.Bound() || b.KDF != c.KDF || b.KID != secret.KID() || b.Salt == c.Salt {
		t.Fatalf("bound file: v%d bound=%v kdf=%+v", b.V, b.Bound(), b.KDF)
	}
	if !bytes.Contains(bound, []byte(`"bind": { "kid": "`)) {
		t.Fatalf("no bind line:\n%s", bound)
	}
	for name, s := range map[string]*DeviceSecret{"none": nil, "other": other} {
		if _, err := UnlockBound(b, "first", s); !errors.Is(err, ErrDeviceBound) {
			t.Fatalf("%s secret: %v", name, err)
		}
	}
	if _, err := UnlockBound(b, "wrong", secret); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	k, err := UnlockBound(b, "first", secret)
	if err != nil || k.VK != keys.VK {
		t.Fatalf("bound unlock: %v", err)
	}
	k.Wipe()
	// The recovery key needs no secret.
	if k, err := UnlockWithRecoveryKey(b, rk, nil); err != nil || k.VK != keys.VK {
		t.Fatalf("recovery key: %v", err)
	}
	// An unbound vault ignores a secret.
	if k, err := UnlockBound(c, "first", other); err != nil || k.VK != keys.VK {
		t.Fatalf("unbound with a secret: %v", err)
	}

	// passwd keeps the binding, and needs the secret for it.
	if _, err := RewrapKeepingCost(keys, "second", b, nil); !errors.Is(err, ErrDeviceBound) {
		t.Fatalf("passwd without the secret: %v", err)
	}
	if _, err := RewrapKeepingCost(keys, "second", b, other); !errors.Is(err, ErrDeviceBound) {
		t.Fatalf("passwd with another secret: %v", err)
	}
	pw, err := RewrapKeepingCost(keys, "second", b, secret)
	if err != nil {
		t.Fatal(err)
	}
	p := mustParse(t, pw)
	if !p.Bound() || p.KID != b.KID || p.KDF != b.KDF {
		t.Fatal("passwd dropped the binding or changed the cost")
	}
	if k, err := UnlockBound(p, "second", secret); err != nil || k.VK != keys.VK {
		t.Fatalf("after passwd: %v", err)
	}

	// upgrade-kdf keeps the binding.
	if want, need := UpgradeTarget(p, KDFParams{T: 3, MKiB: KDFMinMKiB}); need || want != p.KDF {
		t.Fatal("a v3 file at the target cost needs an upgrade")
	}
	higher := KDFParams{T: 4, MKiB: KDFMinMKiB}
	target, need := UpgradeTarget(p, higher)
	if !need || target != higher {
		t.Fatal("no upgrade offered")
	}
	up, err := UpgradeVaultKey(keys, "second", p, target, secret)
	if err != nil {
		t.Fatal(err)
	}
	u := mustParse(t, up)
	if !u.Bound() || u.KID != b.KID || u.KDF != higher {
		t.Fatalf("upgrade: v%d %+v", u.V, u.KDF)
	}
	if _, err := UpgradeVaultKey(keys, "second", p, target, nil); !errors.Is(err, ErrDeviceBound) {
		t.Fatalf("upgrade without the secret: %v", err)
	}

	// unbind writes version 2 at the same cost.
	un, err := UnbindVaultKey(keys, "second", u)
	if err != nil {
		t.Fatal(err)
	}
	n := mustParse(t, un)
	if n.V != 2 || n.Bound() || n.KDF != u.KDF {
		t.Fatalf("unbind: v%d %+v", n.V, n.KDF)
	}
	if k, err := Unlock(n, "second"); err != nil || k.VK != keys.VK {
		t.Fatalf("after unbind: %v", err)
	}
}

// TestBindKeepsV1Cost: binding a version 1 vault keeps its 64 MiB cost.
func TestBindKeepsV1Cost(t *testing.T) {
	keys, err := DeriveVaultKeys([KeySize]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Wipe()
	data, err := wrapAs(1, v1KDF, keys, "pass", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := mustParse(t, data)
	bound, err := BindVaultKey(keys, "pass", c, NewDeviceSecret())
	if err != nil {
		t.Fatal(err)
	}
	if b := mustParse(t, bound); b.V != 3 || b.KDF != v1KDF {
		t.Fatalf("v%d %+v", b.V, b.KDF)
	}
}

func TestDeviceSecretKID(t *testing.T) {
	a, b := NewDeviceSecret(), NewDeviceSecret()
	if *a == *b || a.KID() == b.KID() || a.KID() != a.KID() {
		t.Fatal("kid is not a function of the secret")
	}
	// kid is a prefix of HKDF output, not of the secret.
	kid := a.KID()
	if bytes.Equal(kid[:], a[:BindKIDSize]) {
		t.Fatal("kid reveals the secret")
	}
}
