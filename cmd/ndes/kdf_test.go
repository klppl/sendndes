package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klppl/sendndes/core"
)

// SPEC 4.2, 4.6: v2 vault.json, the confirmed KDF upgrade (upgrade-kdf),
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

func upgradeIn(t *testing.T, dir string, extra []runOpt, flags ...string) result {
	t.Helper()
	return ndesIn(t, vectorPass+"\n", extra, append([]string{"upgrade-kdf", "--vault", dir, "--passphrase-stdin"}, flags...)...)
}

// TestNoUpgradeWithoutTheCommand: no passphrase unlock rewrites vault.json by
// itself (SPEC 4.6); only upgrade-kdf does.
func TestNoUpgradeWithoutTheCommand(t *testing.T) {
	dir, original := v1Vault(t)
	same := func(what string) {
		t.Helper()
		if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
			t.Fatalf("%s rewrote vault.json", what)
		}
	}
	r := ok(t, lsIn(t, dir, nil))
	if r.stderr != "" {
		t.Fatalf("non-interactive ls printed: %q", r.stderr)
	}
	same("ls")
	ok(t, ndes(t, vectorPass+"\n", "verify", "--vault", dir, "--passphrase-stdin"))
	same("verify")
	ok(t, ndes(t, vectorPass+"\n", "recovery-key", "--json", "--vault", dir, "--passphrase-stdin"))
	same("recovery-key")
	fails(t, ndes(t, "wrong passphrase\n", "upgrade-kdf", "--vault", dir, "--passphrase-stdin"))
	same("upgrade-kdf with a wrong passphrase")
	fails(t, ndes(t, "x\n", "ls", "--vault", dir, "--passphrase-stdin", "--no-upgrade"))

	// An interactive unlock prints a one-line hint and still changes nothing.
	var out, errb bytes.Buffer
	a := &app{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, term: &fakeTerminal{answers: []string{vectorPass}}}
	if code := a.run([]string{"ls", "--vault", dir}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if errb.String() != upgradeHint+"\n" || !strings.Contains(upgradeHint, "ndes upgrade-kdf") {
		t.Fatalf("hint: %q", errb.String())
	}
	same("interactive ls")

	// No hint once the vault is at the target.
	ok(t, upgradeIn(t, dir, nil))
	errb.Reset()
	a = &app{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, term: &fakeTerminal{answers: []string{vectorPass}}}
	if code := a.run([]string{"ls", "--vault", dir}); code != 0 || errb.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

// TestUpgradeKDFOnceAndIdempotent: upgrade-kdf rewrites a v1 vault as v2
// (same VK and inbox_pub, fresh salt and nonce); running it again changes
// nothing; a higher target raises it once more and a lower one never lowers it.
func TestUpgradeKDFOnceAndIdempotent(t *testing.T) {
	dir, original := v1Vault(t)
	vk := vectorVK(t)
	old := parseVault(t, dir)

	r := ok(t, upgradeIn(t, dir, nil))
	if !strings.Contains(r.stdout, "upgraded") || r.stderr != "" {
		t.Fatalf("%+v", r)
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

	r = ok(t, upgradeIn(t, dir, nil))
	if !strings.Contains(r.stdout, "nothing changed") {
		t.Fatalf("second run: %q", r.stdout)
	}
	if !bytes.Equal(upgraded, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("upgraded twice")
	}

	raise := []runOpt{withEnv("NDES_TEST_KDF_MKIB=98304")}
	ok(t, upgradeIn(t, dir, raise))
	c = parseVault(t, dir)
	if c.V != 2 || c.KDF != (core.KDFParams{T: 3, MKiB: 98304}) {
		t.Fatalf("raised: %+v", c.KDF)
	}
	raised := mustRead(t, filepath.Join(dir, "vault.json"))
	ok(t, upgradeIn(t, dir, raise))
	ok(t, upgradeIn(t, dir, nil)) // a lower default never lowers it
	if !bytes.Equal(raised, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("rewritten although already at or above the target")
	}
	unlocksTo(t, dir, vectorPass, vk)
	noTemps(t, dir)
}

// TestUpgradeKDFJSON: the app's form, and kdf_upgrade_available in
// recovery-key --json before and after.
func TestUpgradeKDFJSON(t *testing.T) {
	dir, _ := v1Vault(t)
	rk := core.EncodeRecoveryKey(vectorVK(t))
	recKey := func(avail bool) {
		t.Helper()
		r := ok(t, ndes(t, vectorPass+"\n", "recovery-key", "--json", "--vault", dir, "--passphrase-stdin"))
		want := fmt.Sprintf(`{"type":"recovery-key","key":"%s","kdf_upgrade_available":%v}`+"\n"+`{"type":"end"}`+"\n", rk, avail)
		if r.stdout != want {
			t.Fatalf("stdout %q, want %q", r.stdout, want)
		}
	}
	recKey(true)
	r := ok(t, upgradeIn(t, dir, nil, "--json"))
	want := fmt.Sprintf(`{"type":"kdf","upgraded":true,"t":%d,"m_kib":%d}`+"\n"+`{"type":"end"}`+"\n", testKDF.T, testKDF.MKiB)
	if r.stdout != want {
		t.Fatalf("stdout %q", r.stdout)
	}
	recKey(false)
	r = ok(t, upgradeIn(t, dir, nil, "--json"))
	if !strings.HasPrefix(r.stdout, `{"type":"kdf","upgraded":false,`) {
		t.Fatalf("stdout %q", r.stdout)
	}
	r = ndes(t, "wrong passphrase\n", "upgrade-kdf", "--json", "--vault", dir, "--passphrase-stdin")
	if r.code == 0 || r.stdout != `{"type":"error","code":"wrong-passphrase"}`+"\n" {
		t.Fatalf("wrong passphrase: %+v", r)
	}
	r = ndes(t, rk+"\n", "upgrade-kdf", "--json", "--vault", dir, "--vault-key-stdin")
	if r.code == 0 {
		t.Fatalf("upgrade-kdf accepted the vault key: %+v", r)
	}
}

// TestUpgradeKDFReadOnlyVault: nothing written and a clear error.
func TestUpgradeKDFReadOnlyVault(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir, original := v1Vault(t)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	r := upgradeIn(t, dir, nil, "--json")
	if r.code == 0 || r.stdout != `{"type":"error","code":"read-only"}`+"\n" {
		t.Fatalf("%+v", r)
	}
	if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("read-only vault.json changed")
	}
}

// TestUpgradeInterrupted: SIGKILL or SIGTERM just before the rename leaves the
// old vault.json in place and valid; running upgrade-kdf again upgrades it.
func TestUpgradeInterrupted(t *testing.T) {
	vk := vectorVK(t)
	for _, sig := range []string{"KILL", "TERM"} {
		t.Run(sig, func(t *testing.T) {
			dir, original := v1Vault(t)
			r := upgradeIn(t, dir, []runOpt{withEnv("NDES_TEST_UPGRADE_SIGNAL=" + sig)})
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
			ok(t, lsIn(t, dir, nil)) // readers skip the leftover
			ok(t, upgradeIn(t, dir, nil))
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

// TestConcurrentUpgrades: several upgrade-kdf processes at once all succeed
// (they take turns on the vault lock; later ones find nothing to do), and
// exactly one valid v2 vault.json results, with no temp files.
func TestConcurrentUpgrades(t *testing.T) {
	dir, _ := v1Vault(t)
	vk := vectorVK(t)
	var wg sync.WaitGroup
	res := make([]result, 6)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i] = upgradeIn(t, dir, nil)
		}()
	}
	wg.Wait()
	for i, r := range res {
		if r.code != 0 {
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
// unlock and the rename (another passwd), the upgrade gives way, never undoes
// that change, and says so.
func TestUpgradeYieldsToAConcurrentWriter(t *testing.T) {
	dir, _ := v1Vault(t)
	other := mustRead(t, "../../testvectors/vault/vault_v2.json") // a valid vault.json written "meanwhile"
	upgradeTestHook = func() error {
		return os.WriteFile(filepath.Join(dir, "vault.json"), other, 0o600)
	}
	defer func() { upgradeTestHook = nil }()
	var out, errb bytes.Buffer
	a := &app{stdin: strings.NewReader(vectorPass + "\n"), stdout: &out, stderr: &errb}
	if code := a.run([]string{"upgrade-kdf", "--vault", dir, "--passphrase-stdin"}); code == 0 {
		t.Fatal("succeeded although vault.json changed")
	}
	if !strings.Contains(errb.String(), "run upgrade-kdf again") {
		t.Fatalf("stderr: %s", errb.String())
	}
	if !bytes.Equal(other, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("the upgrade overwrote a concurrent change")
	}
	noTemps(t, dir)
}

// TestUpgradeFailureKeepsTheOldFile: any failure before the rename leaves
// vault.json as it was.
func TestUpgradeFailureKeepsTheOldFile(t *testing.T) {
	dir, original := v1Vault(t)
	upgradeTestHook = func() error { return errors.New("injected") }
	defer func() { upgradeTestHook = nil }()
	var out, errb bytes.Buffer
	a := &app{stdin: strings.NewReader(vectorPass + "\n"), stdout: &out, stderr: &errb}
	if code := a.run([]string{"upgrade-kdf", "--vault", dir, "--passphrase-stdin"}); code == 0 {
		t.Fatal("succeeded")
	}
	if !strings.Contains(errb.String(), "injected") || !strings.Contains(errb.String(), "unchanged") {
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

	// recovery-key --json: what the app runs once per unlock. It never
	// upgrades; it says whether upgrade-kdf would.
	r = ok(t, ndes(t, vectorPass+"\n", "recovery-key", "--json", "--vault", dir, "--passphrase-stdin"))
	if r.stdout != `{"type":"recovery-key","key":"`+rk+`","kdf_upgrade_available":true}`+"\n"+`{"type":"end"}`+"\n" {
		t.Fatalf("stdout: %q", r.stdout)
	}
	if !bytes.Equal(original, mustRead(t, filepath.Join(dir, "vault.json"))) {
		t.Fatal("recovery-key upgraded vault.json")
	}
	r = ndes(t, "wrong passphrase\n", "recovery-key", "--json", "--vault", dir, "--passphrase-stdin")
	if r.code == 0 || r.stdout != `{"type":"error","code":"wrong-passphrase"}`+"\n" {
		t.Fatalf("wrong passphrase: %+v", r)
	}

	// passwd from the session key: the current passphrase is not needed again.
	ok(t, ndes(t, rk+"\nvagabond-unshackle-emporium-acrobat\n", "passwd", "--vault", dir, "--vault-key-stdin"))
	unlocksTo(t, dir, "vagabond-unshackle-emporium-acrobat", vectorVK(t))
}

// TestPasswdKeepsTheCost: passwd keeps the file's version and cost (a v1
// vault stays v1, readable by older builds); raising it is upgrade-kdf's job.
func TestPasswdKeepsTheCost(t *testing.T) {
	dir, _ := v1Vault(t)
	ok(t, ndes(t, vectorPass+"\nvagabond-unshackle-emporium-acrobat\n", "passwd", "--vault", dir, "--passphrase-stdin"))
	if c := parseVault(t, dir); c.V != 1 || c.KDF != (core.KDFParams{T: 3, MKiB: 65536}) {
		t.Fatalf("passwd wrote v%d %+v", c.V, c.KDF)
	}
	unlocksTo(t, dir, "vagabond-unshackle-emporium-acrobat", vectorVK(t))
	noTemps(t, dir)

	// And a v2 file keeps its (higher) cost.
	ok(t, ndesIn(t, "vagabond-unshackle-emporium-acrobat\n", []runOpt{withEnv("NDES_TEST_KDF_MKIB=98304")}, "upgrade-kdf", "--vault", dir, "--passphrase-stdin"))
	ok(t, ndes(t, "vagabond-unshackle-emporium-acrobat\nsnowplow-canary-ivory-pancreas\n", "passwd", "--vault", dir, "--passphrase-stdin"))
	if c := parseVault(t, dir); c.V != 2 || c.KDF != (core.KDFParams{T: 3, MKiB: 98304}) {
		t.Fatalf("passwd wrote v%d %+v", c.V, c.KDF)
	}
	unlocksTo(t, dir, "snowplow-canary-ivory-pancreas", vectorVK(t))
}

// TestUpgradeSweepsStaleTemps: an old, unlocked .ndes-*.part in the vault root
// (a killed earlier write) is removed by upgrade-kdf; a fresh one is kept.
func TestUpgradeSweepsStaleTemps(t *testing.T) {
	dir, _ := v1Vault(t)
	old := filepath.Join(dir, ".ndes-00112233445566aa.part")
	fresh := filepath.Join(dir, ".ndes-00112233445566bb.part")
	// Old, but not names createTempAt makes: never touched.
	foreign := []string{".ndes-backup.part", ".ndes-00112233445566CC.part", ".ndes-00112233445566a.part", ".ndes-00112233445566aaa.part"}
	past := time.Now().Add(-20 * time.Minute)
	for _, p := range append([]string{old, fresh}, foreign...) {
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		if err := os.WriteFile(p, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		if p != fresh {
			if err := os.Chtimes(p, past, past); err != nil {
				t.Fatal(err)
			}
		}
	}
	ok(t, upgradeIn(t, dir, nil))
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("stale temp file kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh temp file removed")
	}
	for _, n := range foreign {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("%s removed: only createTempAt's own names are swept", n)
		}
		os.Remove(filepath.Join(dir, n))
	}
	os.Remove(fresh)
	noTemps(t, dir)
}
