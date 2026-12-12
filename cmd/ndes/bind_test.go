package main

import (
	"bytes"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klppl/sendndes/core"
)

// SPEC 4.7: binding vault.json to a device secret (bind, unbind, passwd
// --unbind, --device-secret-stdin).

func secretLine(s *core.DeviceSecret) string {
	return base64.StdEncoding.EncodeToString(s[:]) + "\n"
}

func (v *testVault) bind(secret *core.DeviceSecret, rk string, flags ...string) result {
	v.t.Helper()
	return ndes(v.t, secretLine(secret)+pw+rk+"\n",
		append([]string{"bind", "--vault", v.dir, "--device-secret-stdin"}, flags...)...)
}

func (v *testVault) config() []byte {
	return mustRead(v.t, filepath.Join(v.dir, "vault.json"))
}

func boundVault(t *testing.T) (*testVault, *core.DeviceSecret) {
	t.Helper()
	v := newVault(t)
	s := core.NewDeviceSecret()
	ok(t, v.bind(s, v.recoveryKey))
	c := parseVault(t, v.dir)
	if !c.Bound || c.KID != s.KID() || c.KDF != testKDF {
		t.Fatalf("bind wrote %+v", c.KDF)
	}
	noTemps(t, v.dir)
	return v, s
}

func TestBindNeedsTheRecoveryKey(t *testing.T) {
	v := newVault(t)
	before := v.config()
	other := newVault(t)
	s := core.NewDeviceSecret()

	r := fails(t, v.bind(s, other.recoveryKey, "--json"))
	if !strings.Contains(r.stdout, `"code":"wrong-recovery-key"`) {
		t.Fatalf("another vault's key: %s", r.stdout)
	}
	typo := []byte(v.recoveryKey)
	// Swap the first character for another one of the base32 alphabet (a XOR could leave it, e.g. 'C' -> '@').
	if typo[0] == 'A' {
		typo[0] = 'B'
	} else {
		typo[0] = 'A'
	}
	r = fails(t, v.bind(s, string(typo), "--json"))
	if !strings.Contains(r.stdout, `"code":"recovery-typo"`) {
		t.Fatalf("typo: %s", r.stdout)
	}
	r = fails(t, ndes(t, secretLine(s)+"wrong passphrase\n"+v.recoveryKey+"\n", "bind", "--vault", v.dir, "--device-secret-stdin", "--json"))
	if !strings.Contains(r.stdout, `"code":"wrong-passphrase"`) {
		t.Fatalf("wrong passphrase: %s", r.stdout)
	}
	fails(t, ndes(t, pw+v.recoveryKey+"\n", "bind", "--vault", v.dir, "--passphrase-stdin"))
	fails(t, ndes(t, "notbase64\n"+pw+v.recoveryKey+"\n", "bind", "--vault", v.dir, "--device-secret-stdin"))
	if !bytes.Equal(before, v.config()) {
		t.Fatal("a refused bind changed vault.json")
	}
	noTemps(t, v.dir)
}

func TestBoundVaultUnlock(t *testing.T) {
	v, s := boundVault(t)
	before := v.config()
	other := core.NewDeviceSecret()

	// The passphrase alone: refused before any prompt or KDF, with a hint.
	r := fails(t, v.run("ls"))
	if !strings.Contains(r.stderr, "bound to a Mac") || !strings.Contains(r.stderr, "recovery key") {
		t.Fatalf("message: %s", r.stderr)
	}
	r = fails(t, ndes(t, pw, "recovery-key", "--json", "--vault", v.dir, "--passphrase-stdin"))
	if !strings.Contains(r.stdout, `"code":"device-bound"`) {
		t.Fatalf("json code: %s", r.stdout)
	}
	r = fails(t, ndes(t, secretLine(other)+pw, "recovery-key", "--json", "--vault", v.dir, "--device-secret-stdin"))
	if !strings.Contains(r.stdout, `"code":"device-bound"`) {
		t.Fatalf("other secret: %s", r.stdout)
	}
	r = fails(t, ndes(t, secretLine(s)+"wrong passphrase\n", "recovery-key", "--json", "--vault", v.dir, "--device-secret-stdin"))
	if !strings.Contains(r.stdout, `"code":"wrong-passphrase"`) {
		t.Fatalf("wrong passphrase: %s", r.stdout)
	}
	// Passphrase and device secret: the session unlock.
	r = ok(t, ndes(t, secretLine(s)+pw, "recovery-key", "--json", "--vault", v.dir, "--device-secret-stdin"))
	if !strings.Contains(r.stdout, v.recoveryKey) {
		t.Fatalf("session unlock: %s", r.stdout)
	}
	// The recovery key (= the session key) needs no device secret.
	ok(t, ndes(t, v.recoveryKey+"\n", "ls", "--vault", v.dir, "--vault-key-stdin"))
	// An unbound vault ignores a device secret.
	u := newVault(t)
	ok(t, ndes(t, secretLine(s)+pw, "ls", "--vault", u.dir, "--device-secret-stdin"))
	if !bytes.Equal(before, v.config()) {
		t.Fatal("unlocking rewrote vault.json")
	}
}

func TestBoundPasswdKeepsTheBinding(t *testing.T) {
	v, s := boundVault(t)
	vk := mustVK(t, v)
	const next = "snowplow-canary-ivory-pancreas"
	ok(t, ndes(t, secretLine(s)+pw+next+"\n", "passwd", "--vault", v.dir, "--device-secret-stdin"))
	c := parseVault(t, v.dir)
	if !c.Bound || c.KID != s.KID() || c.KDF != testKDF {
		t.Fatal("passwd dropped the binding")
	}
	boundUnlocksTo(t, v.dir, next, s, vk)
	noTemps(t, v.dir)
}

// R3-02: passwd after a vault-key unlock (the Mac app's session) keeps the
// binding when the device secret is supplied; --unbind is refused then.
func TestR302SessionPasswdKeepsTheBinding(t *testing.T) {
	v, s := boundVault(t)
	vk := mustVK(t, v)
	const next = "snowplow-canary-ivory-pancreas"
	pin := "--expect-config-sha256=" + configSHA256(v.config())
	before := v.config()
	r := fails(t, ndes(t, secretLine(s)+v.recoveryKey+"\n"+next+"\n", "passwd", "--vault", v.dir, "--device-secret-stdin", "--vault-key-stdin", pin, "--unbind"))
	if !strings.Contains(r.stderr, "unbind") || !bytes.Equal(before, v.config()) {
		t.Fatalf("--unbind with the device secret: %s", r.stderr)
	}
	r = ok(t, ndes(t, secretLine(s)+v.recoveryKey+"\n"+next+"\n", "passwd", "--vault", v.dir, "--device-secret-stdin", "--vault-key-stdin", pin, "--json"))
	c := parseVault(t, v.dir)
	if !c.Bound || c.KID != s.KID() {
		t.Fatal("session passwd dropped the binding")
	}
	if !strings.Contains(r.stdout, `"bound":true`) || !strings.Contains(r.stdout, `"config_sha256":"`+configSHA256(v.config())+`"`) {
		t.Fatalf("json: %s", r.stdout)
	}
	boundUnlocksTo(t, v.dir, next, s, vk)
	noTemps(t, v.dir)
}

// TestRecoveryOnAnotherMac: without the device secret, the recovery key opens
// the vault and passwd --unbind sets a passphrase that works alone.
func TestRecoveryOnAnotherMac(t *testing.T) {
	v, _ := boundVault(t)
	vk := mustVK(t, v)
	before := v.config()
	const next = "snowplow-canary-ivory-pancreas"
	pin := "--expect-config-sha256=" + configSHA256(before)
	r := fails(t, ndes(t, v.recoveryKey+"\n"+next+"\n", "passwd", "--vault", v.dir, "--vault-key-stdin", pin))
	if !strings.Contains(r.stderr, "--unbind") {
		t.Fatalf("hint: %s", r.stderr)
	}
	// Another Mac's secret is no better than none.
	r = fails(t, ndes(t, secretLine(core.NewDeviceSecret())+v.recoveryKey+"\n"+next+"\n", "passwd", "--vault", v.dir, "--device-secret-stdin", "--vault-key-stdin", pin))
	if !strings.Contains(r.stderr, "--unbind") {
		t.Fatalf("hint: %s", r.stderr)
	}
	if !bytes.Equal(before, v.config()) {
		t.Fatal("refused passwd changed vault.json")
	}
	ok(t, ndes(t, v.recoveryKey+"\n"+next+"\n", "passwd", "--vault", v.dir, "--vault-key-stdin", pin, "--unbind"))
	c := parseVault(t, v.dir)
	if c.Bound || c.KDF != testKDF {
		t.Fatalf("passwd --unbind wrote %+v", c.KDF)
	}
	unlocksTo(t, v.dir, next, vk)
	// Binding again on "this" Mac, with a new secret.
	v.pass = next + "\n"
	s2 := core.NewDeviceSecret()
	ok(t, ndes(t, secretLine(s2)+next+"\n"+v.recoveryKey+"\n", "bind", "--vault", v.dir, "--device-secret-stdin"))
	if c := parseVault(t, v.dir); c.KID != s2.KID() {
		t.Fatal("not bound to the new secret")
	}
}

// A recovery rebind replaces the old wrapper with a wrapper that needs the
// new device secret. A stale (or missing) pin must leave the original intact.
func TestRecoveryPasswdBindNew(t *testing.T) {
	v, old := boundVault(t)
	before := v.config()
	vk := mustVK(t, v)
	secret := core.NewDeviceSecret()
	const next = "snowplow-canary-ivory-pancreas"
	in := secretLine(secret) + v.recoveryKey + "\n" + next + "\n"
	args := []string{"passwd", "--vault", v.dir, "--vault-key-stdin", "--device-secret-stdin", "--bind-new", "--json"}
	fails(t, ndes(t, in, args...))
	stale := fails(t, ndes(t, in, append(args, "--expect-config-sha256="+strings.Repeat("0", 64))...))
	if !strings.Contains(stale.stdout, `"code":"config_changed"`) || !bytes.Equal(before, v.config()) {
		t.Fatalf("refused rebind changed config: %s", stale.stdout)
	}
	pin := "--expect-config-sha256=" + configSHA256(before)
	fails(t, ndes(t, in, append(args, pin, "--unbind")...))
	r := ok(t, ndes(t, in, append(args, pin)...))
	cfg := parseVault(t, v.dir)
	if !cfg.Bound || cfg.KID != secret.KID() || cfg.KDF != testKDF ||
		strings.Count(r.stdout, `"type":"passwd"`) != 1 || !strings.Contains(r.stdout, `"bound":true`) {
		t.Fatalf("unexpected recovery rebind result: %s", r.stdout)
	}
	boundUnlocksTo(t, v.dir, next, secret, vk)
	fails(t, ndes(t, next+"\n", "recovery-key", "--vault", v.dir, "--passphrase-stdin"))
	fails(t, ndes(t, secretLine(old)+next+"\n", "recovery-key", "--vault", v.dir, "--device-secret-stdin", "--passphrase-stdin"))
	noTemps(t, v.dir)
}

func TestUnbindAndRebind(t *testing.T) {
	v, s := boundVault(t)
	vk := mustVK(t, v)
	other := core.NewDeviceSecret()

	// Binding again: same secret is a no-op, another one is refused.
	before := v.config()
	r := ok(t, v.bind(s, v.recoveryKey, "--json"))
	if !strings.Contains(r.stdout, `"changed":false`) || !bytes.Equal(before, v.config()) {
		t.Fatalf("rebind to the same secret: %s", r.stdout)
	}
	r = fails(t, v.bind(other, v.recoveryKey, "--json"))
	if !strings.Contains(r.stdout, `"code":"bound-elsewhere"`) || !bytes.Equal(before, v.config()) {
		t.Fatalf("bind to another secret: %s", r.stdout)
	}

	// unbind needs the right secret and passphrase.
	r = fails(t, ndes(t, secretLine(other)+pw, "unbind", "--vault", v.dir, "--device-secret-stdin", "--json"))
	if !strings.Contains(r.stdout, `"code":"device-bound"`) {
		t.Fatalf("unbind with another secret: %s", r.stdout)
	}
	fails(t, ndes(t, secretLine(s)+"wrong passphrase\n", "unbind", "--vault", v.dir, "--device-secret-stdin"))
	fails(t, ndes(t, v.recoveryKey+"\n", "unbind", "--vault", v.dir, "--vault-key-stdin"))
	if !bytes.Equal(before, v.config()) {
		t.Fatal("refused unbind changed vault.json")
	}
	r = ok(t, ndes(t, secretLine(s)+pw, "unbind", "--vault", v.dir, "--device-secret-stdin", "--json"))
	c := parseVault(t, v.dir)
	if !strings.Contains(r.stdout, `"bound":false`) || c.Bound || c.KDF != testKDF {
		t.Fatalf("unbind: %s", r.stdout)
	}
	unlocksTo(t, v.dir, strings.TrimSuffix(pw, "\n"), vk)
	ok(t, v.run("ls"))
	// Unbinding an unbound vault changes nothing.
	before = v.config()
	r = ok(t, ndes(t, secretLine(s)+pw, "unbind", "--vault", v.dir, "--device-secret-stdin", "--json"))
	if !strings.Contains(r.stdout, `"changed":false`) || !bytes.Equal(before, v.config()) {
		t.Fatalf("second unbind: %s", r.stdout)
	}
	noTemps(t, v.dir)
}

func mustVK(t *testing.T, v *testVault) [core.KeySize]byte {
	t.Helper()
	vk, err := core.DecodeRecoveryKey(v.recoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	return vk
}

func boundUnlocksTo(t *testing.T, dir, pass string, s *core.DeviceSecret, vk [core.KeySize]byte) {
	t.Helper()
	k, err := core.UnlockBound(parseVault(t, dir), pass, s)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	defer k.Wipe()
	if k.VK != vk {
		t.Fatal("vault.json unlocks to another VK")
	}
}

// Review follow-ups: an interactive command on a bound vault without the
// device key refuses before prompting; a malformed recovery key in bind is
// reported as wrong-recovery-key.
func TestBoundReviewFollowUps(t *testing.T) {
	v, s := boundVault(t)
	term := &fakeTerminal{answers: []string{strings.TrimSuffix(pw, "\n")}}
	var out, errb bytes.Buffer
	a := &app{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, term: term}
	if code := a.run([]string{"passwd", "--vault", v.dir}); code == 0 {
		t.Fatal("passwd without the device key succeeded")
	}
	if len(term.answers) != 1 {
		t.Fatal("passwd asked for the passphrase before refusing")
	}
	if !strings.Contains(errb.String(), "bound to a Mac") {
		t.Fatalf("message: %s", errb.String())
	}
	r := fails(t, v.bind(s, "NOT-A-RECOVERY-KEY", "--json"))
	if !strings.Contains(r.stdout, `"code":"wrong-recovery-key"`) {
		t.Fatalf("malformed key: %s", r.stdout)
	}
}
