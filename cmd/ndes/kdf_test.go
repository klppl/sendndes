package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/klppl/sendndes/core"
)

// SPEC 4.2, 4.6: v2 vault.json, the KDF upgrade after a passphrase unlock,
// and --vault-key-stdin.

const vectorPass = "correct horse battery staple"

// v1Vault makes a vault from the v1 test-vector vault.json (VK of the
// vectors) with empty objects/ and inbox/.
func v1Vault(t *testing.T) (dir string, original []byte) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "vault")
	for _, d := range []string{"objects", "inbox"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	original = mustRead(t, "../../testvectors/vault/vault.json")
	if !bytes.Contains(original, []byte(`"v": 1,`)) {
		t.Fatal("vector vault.json is not v1")
	}
	if err := os.WriteFile(filepath.Join(dir, "vault.json"), original, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, original
}

func parseVault(t *testing.T, dir string) *core.Config {
	t.Helper()
	c, err := core.ParseConfig(mustRead(t, filepath.Join(dir, "vault.json")))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func vectorVK(t *testing.T) [core.KeySize]byte {
	t.Helper()
	c, err := core.ParseConfig(mustRead(t, "../../testvectors/vault/vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := core.Unlock(c, vectorPass)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	return k.VK
}

// unlocksTo checks that vault.json in dir opens with the passphrase to vk.
func unlocksTo(t *testing.T, dir, pass string, vk [core.KeySize]byte) {
	t.Helper()
	k, err := core.Unlock(parseVault(t, dir), pass)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	defer k.Wipe()
	if k.VK != vk {
		t.Fatal("vault.json unlocks to another VK")
	}
}

func lsIn(t *testing.T, dir string, extra []runOpt, flags ...string) result {
	t.Helper()
	return ndesIn(t, vectorPass+"\n", extra, append([]string{"ls", "--vault", dir, "--passphrase-stdin"}, flags...)...)
}

func TestNewVaultIsV2(t *testing.T) {
	v := newVault(t)
	c := parseVault(t, v.dir)
	if c.V != 2 || c.KDF != testKDF {
		t.Fatalf("init wrote v%d %+v", c.V, c.KDF)
	}
	// Already at the target: unlocking does not rewrite it.
	before := mustRead(t, filepath.Join(v.dir, "vault.json"))
	ok(t, v.run("ls"))
	if !bytes.Equal(before, mustRead(t, filepath.Join(v.dir, "vault.json"))) {
		t.Fatal("ls rewrote a vault.json that was already at the target cost")
	}
}

// TestUpgradeOnceAndIdempotent: the first passphrase unlock of a v1 vault
// rewrites it as v2 (same VK and inbox_pub, fresh salt and nonce); the next
// unlocks leave it alone; a higher target raises it once more.
func TestUpgradeOnceAndIdempotent(t *testing.T) {
	dir, original := v1Vault(t)
	vk := vectorVK(t)
	old := parseVault(t, dir)

	r := ok(t, lsIn(t, dir, nil))
	if r.stderr != "" {
		t.Fatalf("stderr: %s", r.stderr)
	}
	c := parseVault(t, dir)
	if c.V != 2 || c.KDF != testKDF || c.InboxPub != old.InboxPub || c.Salt == old.Salt ||
		bytes.Equal(c.WrappedVK[:core.NonceSize], old.WrappedVK[:core.NonceSize]) {
		t.Fatalf("after upgrade: %+v", c)
	}
	unlocksTo(t, dir, vectorPass, vk)
	noTemps(t, dir)
	upgraded := mustRead(t, filepath.Join(dir, "vault.json"))
	if bytes.Equal(upgraded, original) {
		t.Fatal("not rewritten")
	}

	ok(t, lsIn(t, dir, nil))
	if !bytes.Equal(upgraded, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("upgraded twice")
	}

	// A raised default raises the file once more; t stays, m_kib goes up.
	raise := []runOpt{withEnv("NDES_TEST_KDF_MKIB=98304")}
	ok(t, lsIn(t, dir, raise))
	c = parseVault(t, dir)
	if c.V != 2 || c.KDF != (core.KDFParams{T: 3, MKiB: 98304}) {
		t.Fatalf("raised: %+v", c.KDF)
	}
	raised := mustRead(t, filepath.Join(dir, "vault.json"))
	ok(t, lsIn(t, dir, raise))
	ok(t, lsIn(t, dir, nil)) // a lower default never lowers it
	if !bytes.Equal(raised, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("rewritten although already at or above the target")
	}
	unlocksTo(t, dir, vectorPass, vk)
	noTemps(t, dir)
}

func TestNoUpgradeFlag(t *testing.T) {
	dir, original := v1Vault(t)
	ok(t, lsIn(t, dir, nil, "--no-upgrade"))
	if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("--no-upgrade rewrote vault.json")
	}
	// A wrong passphrase never upgrades.
	fails(t, ndes(t, "wrong passphrase\n", "ls", "--vault", dir, "--passphrase-stdin"))
	if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("a failed unlock rewrote vault.json")
	}
}

// TestUpgradeReadOnlyVaultSkipsSilently: read-only use keeps working, with no
// message and no KDF spent on the upgrade.
func TestUpgradeReadOnlyVaultSkipsSilently(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir, original := v1Vault(t)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	r := ok(t, lsIn(t, dir, nil))
	if r.stderr != "" {
		t.Fatalf("stderr: %q", r.stderr)
	}
	if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("read-only vault.json changed")
	}
}

// TestUpgradeInterrupted: SIGKILL or SIGTERM just before the rename leaves the
// old vault.json in place and valid; the next unlock upgrades it.
func TestUpgradeInterrupted(t *testing.T) {
	vk := vectorVK(t)
	for _, sig := range []string{"KILL", "TERM"} {
		t.Run(sig, func(t *testing.T) {
			dir, original := v1Vault(t)
			r := lsIn(t, dir, []runOpt{withEnv("NDES_TEST_UPGRADE_SIGNAL=" + sig)})
			if r.code == 0 {
				t.Fatalf("not interrupted: %+v", r)
			}
			if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
				t.Fatal("vault.json changed by an interrupted upgrade")
			}
			unlocksTo(t, dir, vectorPass, vk)
			parts, _ := filepath.Glob(filepath.Join(dir, ".ndes-*.part"))
			if sig == "TERM" && len(parts) != 0 {
				t.Fatalf("SIGTERM left %v", parts)
			}
			if sig == "KILL" && len(parts) != 1 {
				t.Fatalf("SIGKILL should leave one temp file, got %v", parts)
			}
			// Readers skip the leftover; the next unlock upgrades.
			ok(t, lsIn(t, dir, nil))
			if c := parseVault(t, dir); c.V != 2 {
				t.Fatal("not upgraded after the interruption")
			}
			unlocksTo(t, dir, vectorPass, vk)
			for _, p := range parts {
				os.Remove(p)
			}
			noTemps(t, dir)
		})
	}
}

// TestConcurrentUpgrades: several processes unlocking a v1 vault at once all
// succeed, and exactly one valid v2 vault.json results, with no temp files.
func TestConcurrentUpgrades(t *testing.T) {
	dir, _ := v1Vault(t)
	vk := vectorVK(t)
	var wg sync.WaitGroup
	res := make([]result, 6)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = lsIn(t, dir, nil)
		}()
	}
	wg.Wait()
	for i, r := range res {
		if r.code != 0 || r.stderr != "" {
			t.Errorf("process %d: %+v", i, r)
		}
	}
	if c := parseVault(t, dir); c.V != 2 {
		t.Fatal("not upgraded")
	}
	unlocksTo(t, dir, vectorPass, vk)
	noTemps(t, dir)
}

// TestUpgradeYieldsToAConcurrentWriter: if vault.json changes between the
// unlock and the rename (another passwd), the upgrade gives way and never
// undoes that change.
func TestUpgradeYieldsToAConcurrentWriter(t *testing.T) {
	dir, _ := v1Vault(t)
	other := mustRead(t, "../../testvectors/vault/vault_v2.json") // a valid vault.json written "meanwhile"
	upgradeTestHook = func() error {
		return os.WriteFile(filepath.Join(dir, "vault.json"), other, 0o600)
	}
	defer func() { upgradeTestHook = nil }()
	var out, errb bytes.Buffer
	a := &app{stdin: strings.NewReader(vectorPass + "\n"), stdout: &out, stderr: &errb}
	if code := a.run([]string{"ls", "--vault", dir, "--passphrase-stdin"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if errb.Len() != 0 {
		t.Fatalf("stderr: %s", errb.String())
	}
	if !bytes.Equal(other, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("the upgrade overwrote a concurrent change")
	}
	noTemps(t, dir)
}

// TestUpgradeFailureIsANote: any other failure keeps the command working and
// the old file in place.
func TestUpgradeFailureIsANote(t *testing.T) {
	dir, original := v1Vault(t)
	upgradeTestHook = func() error { return errors.New("injected") }
	defer func() { upgradeTestHook = nil }()
	var out, errb bytes.Buffer
	a := &app{stdin: strings.NewReader(vectorPass + "\n"), stdout: &out, stderr: &errb}
	if code := a.run([]string{"ls", "--vault", dir, "--passphrase-stdin"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "note: vault.json was not upgraded") || !strings.Contains(errb.String(), "injected") {
		t.Fatalf("stderr: %q", errb.String())
	}
	if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("vault.json changed")
	}
	noTemps(t, dir)
}

// TestVaultKeyStdin: the Mac app's session path. No KDF, no upgrade; a key
// that does not match inbox_pub is refused.
func TestVaultKeyStdin(t *testing.T) {
	dir, original := v1Vault(t)
	rk := core.EncodeRecoveryKey(vectorVK(t))

	r := ok(t, ndes(t, rk+"\n", "ls", "--json", "--vault", dir, "--vault-key-stdin"))
	if !strings.Contains(r.stdout, `{"type":"end"`) {
		t.Fatalf("stdout: %s", r.stdout)
	}
	if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("--vault-key-stdin upgraded vault.json (it has no passphrase to do it with)")
	}

	var other [core.KeySize]byte
	other[0] = 1
	r = ndes(t, core.EncodeRecoveryKey(other)+"\n", "ls", "--json", "--vault", dir, "--vault-key-stdin")
	if r.code == 0 || !strings.Contains(r.stdout, `{"type":"error","code":"vault-unreadable"}`) {
		t.Fatalf("wrong key: %+v", r)
	}
	fails(t, ndes(t, vectorPass+"\n", "ls", "--vault", dir, "--vault-key-stdin")) // a passphrase is not a key

	// recovery-key --json: what the app runs once per unlock. It upgrades.
	r = ok(t, ndes(t, vectorPass+"\n", "recovery-key", "--json", "--vault", dir, "--passphrase-stdin"))
	if r.stdout != `{"type":"recovery-key","key":"`+rk+`"}`+"\n"+`{"type":"end"}`+"\n" {
		t.Fatalf("stdout: %q", r.stdout)
	}
	if c := parseVault(t, dir); c.V != 2 {
		t.Fatal("recovery-key did not upgrade")
	}
	r = ndes(t, "wrong passphrase\n", "recovery-key", "--json", "--vault", dir, "--passphrase-stdin")
	if r.code == 0 || r.stdout != `{"type":"error","code":"wrong-passphrase"}`+"\n" {
		t.Fatalf("wrong passphrase: %+v", r)
	}

	// passwd from the session key: the current passphrase is not needed again.
	ok(t, ndes(t, rk+"\nvagabond-unshackle-emporium-acrobat\n", "passwd", "--vault", dir, "--vault-key-stdin"))
	unlocksTo(t, dir, "vagabond-unshackle-emporium-acrobat", vectorVK(t))
}

// TestPasswdRaisesTheCost: passwd on a v1 vault writes v2 at the target.
func TestPasswdRaisesTheCost(t *testing.T) {
	dir, _ := v1Vault(t)
	ok(t, ndes(t, vectorPass+"\nvagabond-unshackle-emporium-acrobat\n", "passwd", "--vault", dir, "--passphrase-stdin"))
	if c := parseVault(t, dir); c.V != 2 || c.KDF != testKDF {
		t.Fatalf("passwd wrote v%d %+v", c.V, c.KDF)
	}
	unlocksTo(t, dir, "vagabond-unshackle-emporium-acrobat", vectorVK(t))
	noTemps(t, dir)
}
