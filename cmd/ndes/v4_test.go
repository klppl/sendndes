package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klppl/sendndes/core"
)

// Format v4 at the command line: vault.json without inbox_pub, state
// records, per-device senders, re-encrypting ingest, rm and tombstones,
// the --expect-config-sha256 pin (R3-01) and pull --token-stdin (L2).

func parseVault(t *testing.T, dir string) *core.Config {
	t.Helper()
	c, err := core.ParseConfig(mustRead(t, filepath.Join(dir, "vault.json")))
	if err != nil {
		t.Fatal(err)
	}
	return c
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

func stateFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Join(dir, core.StateDir))
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestNewVaultIsV4(t *testing.T) {
	v := newVault(t)
	data := v.config()
	if !bytes.HasPrefix(data, []byte("{\n  \"v\": 4,")) || bytes.Contains(data, []byte("inbox_pub")) {
		t.Fatalf("vault.json:\n%s", data)
	}
	if c := parseVault(t, v.dir); c.KDF != testKDF || c.Bound {
		t.Fatalf("%+v", c)
	}
	// init's device record: the anchor a vault key is checked against.
	if recs := stateFiles(t, v.dir); len(recs) != 1 {
		t.Fatalf("state/: %v", recs)
	}
	r := ok(t, v.run("device", "list"))
	if !strings.Contains(r.stdout, "active") || !strings.HasSuffix(strings.TrimSpace(r.stdout), "mac") {
		t.Fatalf("device list: %s", r.stdout)
	}
	if _, err := os.Stat(filepath.Join(v.dir, "inbox")); !os.IsNotExist(err) {
		t.Fatal("init made an inbox/")
	}
}

// --vault-key-stdin: the key is checked against the vault's own files, not
// vault.json (which no longer has inbox_pub).
func TestVaultKeyStdin(t *testing.T) {
	v := newVault(t)
	original := v.config()
	r := ok(t, ndes(t, v.recoveryKey+"\n", "ls", "--json", "--vault", v.dir, "--vault-key-stdin"))
	if !strings.Contains(r.stdout, `{"type":"end"`) {
		t.Fatalf("stdout: %s", r.stdout)
	}
	other := newVault(t)
	r = ndes(t, other.recoveryKey+"\n", "ls", "--json", "--vault", v.dir, "--vault-key-stdin")
	if r.code == 0 || !strings.Contains(r.stdout, `{"type":"error","code":"vault-unreadable"}`) {
		t.Fatalf("another vault's key: %+v", r)
	}
	fails(t, ndes(t, pw, "ls", "--vault", v.dir, "--vault-key-stdin")) // a passphrase is not a key

	// Without any state record or object nothing confirms a key.
	os.RemoveAll(filepath.Join(v.dir, core.StateDir))
	fails(t, ndes(t, v.recoveryKey+"\n", "ls", "--vault", v.dir, "--vault-key-stdin"))
	// An object confirms it too.
	ok(t, ndes(t, pw, "init", "--passphrase-stdin", filepath.Join(v.tmp, "v2")))
	os.RemoveAll(filepath.Join(v.dir, core.StateDir))
	if !bytes.Equal(original, v.config()) {
		t.Fatal("vault.json changed")
	}

	// recovery-key --json: the key and the pin of the vault.json it unlocked.
	r = ok(t, ndes(t, pw, "recovery-key", "--json", "--vault", other.dir, "--passphrase-stdin"))
	want := `{"type":"recovery-key","key":"` + other.recoveryKey + `","config_sha256":"` + configSHA256(other.config()) + `"}` + "\n" + `{"type":"end"}` + "\n"
	if r.stdout != want {
		t.Fatalf("stdout: %q", r.stdout)
	}
}

// R3-01: every command that writes vault.json after a vault-key unlock
// needs the pin of the vault.json the passphrase unlocked, and refuses with
// config_changed, writing nothing, when the file is another.
func TestR301ConfigPin(t *testing.T) {
	v := newVault(t)
	vk := mustVK(t, v)
	const next = "snowplow-canary-ivory-pancreas"
	s := core.NewDeviceSecret()
	good := "--expect-config-sha256=" + configSHA256(v.config())
	stale := "--expect-config-sha256=" + strings.Repeat("ab", 32)
	before := v.config()
	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"passwd", v.recoveryKey + "\n" + next + "\n", []string{"passwd"}},
		{"bind", secretLine(s) + v.recoveryKey + "\n" + pw, []string{"bind", "--device-secret-stdin"}},
		{"unbind", secretLine(s) + v.recoveryKey + "\n" + pw, []string{"unbind", "--device-secret-stdin"}},
	}
	for _, c := range cases {
		args := append(c.args, "--vault", v.dir, "--vault-key-stdin", "--json")
		r := fails(t, ndes(t, c.stdin, args...))
		if !strings.Contains(r.stderr, "--expect-config-sha256") {
			t.Fatalf("%s without the pin: %s", c.name, r.stderr)
		}
		r = fails(t, ndes(t, c.stdin, append(args, stale)...))
		if !strings.Contains(r.stdout, `{"type":"error","code":"config_changed"}`) {
			t.Fatalf("%s with a stale pin: %s", c.name, r.stdout)
		}
		fails(t, ndes(t, c.stdin, append(args, "--expect-config-sha256=XYZ")...))
		if !bytes.Equal(before, v.config()) {
			t.Fatalf("%s changed vault.json", c.name)
		}
	}
	// With the right pin: bind, then unbind, then passwd, each giving the
	// next pin.
	r := ok(t, ndes(t, cases[1].stdin, append(cases[1].args, "--vault", v.dir, "--vault-key-stdin", "--json", good)...))
	if c := parseVault(t, v.dir); !c.Bound || !strings.Contains(r.stdout, configSHA256(v.config())) {
		t.Fatalf("bind: %s", r.stdout)
	}
	// The pin of the old file no longer works.
	r = fails(t, ndes(t, cases[2].stdin, append(cases[2].args, "--vault", v.dir, "--vault-key-stdin", "--json", good)...))
	if !strings.Contains(r.stdout, "config_changed") {
		t.Fatalf("old pin: %s", r.stdout)
	}
	good = "--expect-config-sha256=" + configSHA256(v.config())
	ok(t, ndes(t, cases[2].stdin, append(cases[2].args, "--vault", v.dir, "--vault-key-stdin", good)...))
	if parseVault(t, v.dir).Bound {
		t.Fatal("unbind")
	}
	good = "--expect-config-sha256=" + configSHA256(v.config())
	ok(t, ndes(t, cases[0].stdin, append(cases[0].args, "--vault", v.dir, "--vault-key-stdin", good)...))
	unlocksTo(t, v.dir, next, vk)
	// A passphrase unlock checks the pin too when one is given.
	v.pass = next + "\n"
	fails(t, v.run("ls", stale))
	noTemps(t, v.dir)
}

// L15c: add refuses a symlink instead of following it.
func TestL15cAddRefusesSymlink(t *testing.T) {
	v := newVault(t)
	target := filepath.Join(v.work, "secret.txt")
	os.WriteFile(target, []byte("x"), 0o600)
	link := filepath.Join(v.work, "link.txt")
	os.Symlink(target, link)
	r := fails(t, v.run("add", link))
	if !strings.Contains(r.stderr, "symlink") {
		t.Fatalf("stderr: %s", r.stderr)
	}
	if entries, _ := os.ReadDir(filepath.Join(v.dir, "objects")); len(entries) != 0 {
		t.Fatal("something was added")
	}
}

// M1: each sender has its own key; ingest refuses an unknown or revoked
// device and a file sealed with another device's key.
func TestM1PerDeviceSenders(t *testing.T) {
	v := newVault(t)
	phone := v.pair("phone")
	tablet := v.pair("tablet")
	if phone.device == tablet.device || phone.kAuth == tablet.kAuth || phone.inboxPub != tablet.inboxPub {
		t.Fatal("devices share a key")
	}
	fails(t, v.run("device", "add", "--label", "phone", "--server", "https://inbox.example.com"))

	pid, _ := v.sealFrom(phone.device, phone.inboxPub, phone.kAuth, core.Metadata{Name: "a.txt", MTime: 1}, []byte("from phone"))
	ok(t, v.run("ingest"))
	r := ok(t, v.run("ls"))
	if !strings.Contains(r.stdout, pid.String()) || !strings.Contains(r.stdout, "Inbox/phone/a.txt") {
		t.Fatalf("ls: %s", r.stdout)
	}

	// The phone's key under the tablet's device_id.
	_, p := v.sealFrom(tablet.device, phone.inboxPub, phone.kAuth, core.Metadata{Name: "b.txt", MTime: 1}, []byte("x"))
	r = fails(t, v.run("ingest"))
	if !strings.Contains(r.stderr, "not authentic") {
		t.Fatalf("stderr: %s", r.stderr)
	}
	os.Remove(p)
	// A device the vault never paired (its key derived by someone holding VK).
	stranger := core.NewDeviceID()
	k := v.keys().SenderKey(stranger)
	_, p = v.sealFrom(stranger, phone.inboxPub, k, core.Metadata{Name: "c.txt", MTime: 1}, []byte("x"))
	r = fails(t, v.run("ingest"))
	if !strings.Contains(r.stderr, "does not know") {
		t.Fatalf("stderr: %s", r.stderr)
	}
	os.Remove(p)

	// Revoked: by label; its files are refused from then on and kept.
	r = ok(t, v.run("device", "revoke", "tablet"))
	if !strings.Contains(r.stdout, "Revoked") {
		t.Fatalf("revoke: %s", r.stdout)
	}
	r = ok(t, v.run("device", "revoke", tablet.device.String()))
	if !strings.Contains(r.stdout, "already") {
		t.Fatalf("second revoke: %s", r.stdout)
	}
	_, p = v.sealFrom(tablet.device, tablet.inboxPub, tablet.kAuth, core.Metadata{Name: "d.txt", MTime: 1}, []byte("x"))
	r = fails(t, v.run("ingest"))
	if !strings.Contains(r.stderr, "revoked") {
		t.Fatalf("stderr: %s", r.stderr)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("refused inbox file was deleted")
	}
	r = ok(t, v.run("device", "list", "--json"))
	if !strings.Contains(r.stdout, `"label":"tablet","created":`) || !strings.Contains(r.stdout, `"revoked":true`) {
		t.Fatalf("device list: %s", r.stdout)
	}
	fails(t, v.run("device", "revoke", "nosuch"))
	// A label is a folder name.
	for _, bad := range []string{"", "a/b", "..", ".x", "with space", strings.Repeat("a", 33)} {
		fails(t, v.run("device", "add", "--label", bad, "--server", "https://inbox.example.com"))
	}
	fails(t, v.run("device", "add", "--label", "ok", "--server", "http://inbox.example.com"))
}

// M2: ingest re-encrypts: the object has another id and other bytes than
// the inbox file, so a host cannot link the two by content.
func TestM2IngestReencrypts(t *testing.T) {
	v := newVault(t)
	_, kAuth := v.serverConfig()
	data := randBytes(core.ChunkSize + 9)
	oid, p := v.seal(kAuth, core.Metadata{Name: "scan.pdf", MTime: 1}, data)
	sealed := mustRead(t, p)
	inID, _ := core.ParseInboxName(filepath.Base(p))
	ok(t, v.run("ingest"))
	if oid == inID {
		t.Fatal("object id is the inbox id")
	}
	obj := mustRead(t, v.objectPath(oid.String()))
	if bytes.Contains(obj, sealed[len(sealed)-64:]) || bytes.Contains(obj, sealed[100:164]) {
		t.Fatal("object shares bytes with the inbox file")
	}
	out := filepath.Join(v.work, "out")
	ok(t, v.run("get", oid.String(), "-o", out))
	if !bytes.Equal(mustRead(t, out), data) {
		t.Fatal("content")
	}
	// pull never stages inbox files in the vault; there is no inbox/ at all.
	if _, err := os.Stat(filepath.Join(v.dir, "inbox")); !os.IsNotExist(err) {
		t.Fatal("vault has an inbox/")
	}
}

// M3: rm writes a tombstone; a replay of the inbox file is then refused
// (and removed), and the object never comes back.
func TestM3RmAndReplay(t *testing.T) {
	v := newVault(t)
	_, kAuth := v.serverConfig()
	oid, p := v.seal(kAuth, core.Metadata{Name: "x.txt", MTime: 1}, []byte("delete me"))
	sealed := mustRead(t, p)
	ok(t, v.run("ingest"))
	fails(t, v.run("rm", "Inbox/phone/x.txt"))
	var other core.FileID
	other[0] = 1
	fails(t, v.run("rm", other.String()))
	r := ok(t, v.run("rm", "--json", oid.String()))
	if !strings.Contains(r.stderr, "trash") || !strings.Contains(r.stdout, `"tombstone_written":true`) {
		t.Fatalf("rm: %s %s", r.stdout, r.stderr)
	}
	notExist(t, v.objectPath(oid.String()))
	r = fails(t, v.run("get", oid.String(), "-o", filepath.Join(v.work, "o")))

	// The replay.
	os.WriteFile(p, sealed, 0o600)
	r = ok(t, v.run("ingest"))
	if !strings.Contains(r.stdout, "replays removed 1") {
		t.Fatalf("replay: %s %s", r.stdout, r.stderr)
	}
	notExist(t, p, v.objectPath(oid.String()))

	// A sync that brings the object file back: ls skips it, rm finishes.
	ok(t, v.run("verify"))
	_, p2 := v.seal(kAuth, core.Metadata{Name: "y.txt", MTime: 1}, []byte("y"))
	_ = p2
	ok(t, v.run("ingest"))
	r = ok(t, v.run("ls"))
	if strings.Contains(r.stdout, "x.txt") {
		t.Fatal("deleted file listed")
	}
	noTemps(t, v.tmp)
}

// A tombstoned object whose file is still there is skipped by ls and
// removed by a second rm.
func TestRmFinishesInterruptedDelete(t *testing.T) {
	v := newVault(t)
	id := v.add("a.txt", []byte("a"))
	obj := v.objectPath(id)
	saved := mustRead(t, obj)
	ok(t, v.run("rm", id))
	os.MkdirAll(filepath.Dir(obj), 0o700)
	os.WriteFile(obj, saved, 0o600)
	r := ok(t, v.run("ls"))
	if strings.Contains(r.stdout, id) || !strings.Contains(r.stderr, "ndes rm "+id) {
		t.Fatalf("ls: %s %s", r.stdout, r.stderr)
	}
	r = ok(t, v.run("rm", "--json", id))
	if !strings.Contains(r.stdout, `"tombstone_written":false,"object_removed":true`) {
		t.Fatalf("rm: %s", r.stdout)
	}
	notExist(t, obj)
	if n := len(stateFiles(t, v.dir)); n != 2 {
		t.Fatalf("%d state records, want 2 (device, tombstone)", n)
	}
}

// Recover writes a device record when none opens with the key, so the
// vault key can be checked afterwards.
func TestRecoverWritesAnchor(t *testing.T) {
	v := newVault(t)
	os.RemoveAll(filepath.Join(v.dir, core.StateDir))
	os.Remove(filepath.Join(v.dir, "vault.json"))
	r := ok(t, ndes(t, v.recoveryKey+"\n"+pw, "recover", "--passphrase-stdin", v.dir))
	if !strings.Contains(r.stderr, "checksum") {
		t.Fatalf("stderr: %s", r.stderr)
	}
	if len(stateFiles(t, v.dir)) != 1 {
		t.Fatal("no anchor record")
	}
	ok(t, ndes(t, v.recoveryKey+"\n", "ls", "--vault", v.dir, "--vault-key-stdin"))
	// A second recover finds the record and writes none.
	ok(t, ndes(t, v.recoveryKey+"\n"+pw, "recover", "--force", "--passphrase-stdin", v.dir))
	if len(stateFiles(t, v.dir)) != 1 {
		t.Fatal("second anchor record")
	}
}

// The state records the vault holds are verified.
func TestVerifyChecksStateRecords(t *testing.T) {
	v := newVault(t)
	ok(t, v.run("verify"))
	recs := stateFiles(t, v.dir)
	p := filepath.Join(v.dir, core.StateDir, recs[0])
	data := mustRead(t, p)
	data[40] ^= 1
	os.WriteFile(p, data, 0o600)
	r := fails(t, v.run("verify"))
	if !strings.Contains(r.stdout, recs[0]) {
		t.Fatalf("verify: %s", r.stdout)
	}
}

// Session-key proof uses the first authenticating record without opening any
// object. This avoids hydrating placeholder files from the sync service.
func TestSessionUnlockDoesNotOpenObjectsWhenARecordAuthenticates(t *testing.T) {
	v := newVault(t)
	src := filepath.Join(v.work, "example.txt")
	if err := os.WriteFile(src, []byte("test data"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok(t, v.run("add", src))
	d, err := openVaultDir(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s, err := scanVault(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.objects) != 1 || len(s.records) == 0 {
		t.Fatal("expected an object and at least one state record")
	}
	// A second reference to the valid record would still be a redundant open.
	s.records = append(s.records[:1], s.records[0])
	opens := 0
	records, objects := vaultSamples(func(rel string) (*os.File, int64, error) {
		opens++
		if opens != 1 || rel != s.records[0].rel {
			t.Fatalf("unexpected open: %s", rel)
		}
		return d.openFileRel(rel)
	}, s)
	keys, err := core.UnlockWithVaultKeySamples(v.recoveryKey, records, objects)
	if err != nil {
		t.Fatal(err)
	}
	keys.Wipe()
	if opens != 1 {
		t.Fatalf("expected one open, got %d", opens)
	}
}
