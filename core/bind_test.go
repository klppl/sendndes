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

// TestBindRoundTrip: bind, passwd and unbind of a device-bound vault (SPEC
// 4.7) keep VK and the binding as documented.
func TestBindRoundTrip(t *testing.T) {
	data, keys, _, err := CreateVault("first", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Wipe()
	c := mustParse(t, data)
	if c.Bound {
		t.Fatal("new vault is bound")
	}
	secret := NewDeviceSecret()
	other := NewDeviceSecret()

	bound, err := WrapVaultKey(keys, "first", c.KDF, secret)
	if err != nil {
		t.Fatal(err)
	}
	b := mustParse(t, bound)
	if !b.Bound || b.KDF != c.KDF || b.KID != secret.KID() || b.Salt == c.Salt || !b.SecretMatches(secret) || b.SecretMatches(other) {
		t.Fatalf("bound file: %+v", b)
	}
	if !bytes.Contains(bound, []byte("\n  \"bind\": { \"kid\": \"")) {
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
	if !p.Bound || p.KID != b.KID || p.KDF != b.KDF {
		t.Fatal("passwd dropped the binding or changed the cost")
	}
	if k, err := UnlockBound(p, "second", secret); err != nil || k.VK != keys.VK {
		t.Fatalf("after passwd: %v", err)
	}

	// Unbinding writes an unbound file at the same cost.
	un, err := WrapVaultKey(keys, "second", p.KDF, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := mustParse(t, un)
	if n.Bound || n.KDF != p.KDF {
		t.Fatalf("unbind: %+v", n)
	}
	if k, err := Unlock(n, "second"); err != nil || k.VK != keys.VK {
		t.Fatalf("after unbind: %v", err)
	}
}

// TestBindStrippedOrAdded: removing bind, or adding one, changes config_aad
// and the KEK, so the file no longer unwraps; a tampered kid is caught
// before the KDF.
func TestBindStrippedOrAdded(t *testing.T) {
	_, keys, _, err := CreateVault("pw", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	secret := NewDeviceSecret()
	data, err := WrapVaultKey(keys, "pw", testKDF, secret)
	if err != nil {
		t.Fatal(err)
	}
	b := mustParse(t, data)
	stripped := *b
	stripped.Bound = false
	s := mustParse(t, stripped.Marshal())
	if _, err := Unlock(s, "pw"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("bind stripped: %v", err)
	}
	tampered := *b
	tampered.KID[0] ^= 1
	if _, err := UnlockBound(mustParse(t, tampered.Marshal()), "pw", secret); !errors.Is(err, ErrDeviceBound) {
		t.Fatalf("tampered kid: %v", err)
	}
	// An unbound file with a bind added for the attacker's own secret.
	plain, _ := WrapVaultKey(keys, "pw", testKDF, nil)
	added := *mustParse(t, plain)
	added.Bound, added.KID = true, secret.KID()
	if _, err := UnlockBound(mustParse(t, added.Marshal()), "pw", secret); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("bind added: %v", err)
	}
}

func TestDeviceSecretKID(t *testing.T) {
	a, b := NewDeviceSecret(), NewDeviceSecret()
	if a.KID() == b.KID() || a.KID() != a.KID() {
		t.Fatal("kid is not a function of the secret")
	}
	var zero DeviceSecret
	if zero.KID() == ([BindKIDSize]byte{}) {
		t.Fatal("kid of a zero secret is zero")
	}
}
