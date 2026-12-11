package main

import (
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartsAtBoot(t *testing.T) {
	for _, c := range []struct {
		name       string
		st         adminState
		configured bool
		want       bool
	}{
		{"fresh install", adminState{}, false, false},
		{"opened before, no keys", adminState{Opened: true}, false, true},
		{"setup finished, no keys", adminState{SetupDone: true}, false, true},
		{"vault keys pasted", adminState{}, true, true},
		{"closed by the owner", adminState{Opened: true, SetupDone: true, Stopped: true}, true, false},
	} {
		if got := startsAtBoot(c.st, c.configured); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A keyless server (the recommended setup) opens its inbox again by itself after a restart, unless the
// owner closed it.
func TestManagedReopensInboxAfterRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	listen := freeAddr(t)
	boot := func() *manager {
		t.Helper()
		m, err := newManager(dir, listen, false, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.shutdown(); m.dir.Close() })
		if _, err := m.startAtBoot(); err != nil {
			t.Fatal(err)
		}
		return m
	}
	stopAndClose := func(m *manager) { m.shutdown(); m.dir.Close() }

	m := boot()
	if m.status().Running {
		t.Fatal("a fresh install must not open the inbox before it is claimed")
	}
	if err := m.start(); err != nil {
		t.Fatal(err)
	}
	if m.configured() {
		t.Fatal("test wants a keyless server")
	}
	stopAndClose(m)

	m = boot()
	st := m.status()
	if !st.Running {
		t.Fatalf("inbox did not reopen after a restart: %+v", st)
	}
	c, err := net.Dial("tcp", st.Addr)
	if err != nil {
		t.Fatalf("sync port not reachable after restart: %v", err)
	}
	c.Close()

	if err := m.stop(); err != nil {
		t.Fatal(err)
	}
	stopAndClose(m)
	if m = boot(); m.status().Running {
		t.Fatal("an inbox the owner closed must stay closed after a restart")
	}
}

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

func TestAdminOpenURLAndBanner(t *testing.T) {
	for _, c := range []struct{ listen, open, ssh string }{
		{"0.0.0.0:8080", "http://127.0.0.1:8080", "ssh -L 8080:127.0.0.1:8080 <user>@<this-machine>"},
		{"[::]:9000", "http://127.0.0.1:9000", "ssh -L 9000:127.0.0.1:9000 <user>@<this-machine>"},
		{"127.0.0.1:8080", "http://127.0.0.1:8080", "ssh -L 8080:127.0.0.1:8080 <user>@<this-machine>"},
		{"[::1]:8080", "http://[::1]:8080", "ssh -L 8080:[::1]:8080 <user>@<this-machine>"},
		{"100.101.102.103:8080", "http://100.101.102.103:8080", ""},
	} {
		open, ssh := adminOpenURL(fakeAddr(c.listen))
		if open != c.open || ssh != c.ssh {
			t.Errorf("%s: got %q %q, want %q %q", c.listen, open, ssh, c.open, c.ssh)
		}
	}
	b := setupBanner("ABCDE-FGHJK", "http://127.0.0.1:8485/admin/", "ssh -L 8485:127.0.0.1:8485 <user>@<this-machine>", "/data/setup-code")
	for _, want := range []string{"ABCDE-FGHJK", "http://127.0.0.1:8485/admin/?code=ABCDE-FGHJK", "ssh -L 8485:127.0.0.1:8485", "/data/setup-code"} {
		if !strings.Contains(b, want) {
			t.Errorf("banner lacks %q:\n%s", want, b)
		}
	}
	if b2 := setupBanner("ABCDE-FGHJK", "http://100.101.102.103:8080/", "", "/d/setup-code"); strings.Contains(b2, "ssh") {
		t.Errorf("no ssh hint for a GUI on a specific address:\n%s", b2)
	}
}
