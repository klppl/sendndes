package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// onePortEnv is the default layout: devices and the web GUI on one listener, the GUI under /admin.
type onePortEnv struct {
	t     *testing.T
	m     *manager
	adm   *adminServer
	front *frontHandler
	ck    *http.Cookie
}

func newOnePortEnv(t *testing.T) *onePortEnv {
	t.Helper()
	m, err := newManager(filepath.Join(t.TempDir(), "data"), "127.0.0.1:8485", false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.shutdown(); m.dir.Close() })
	m.useSharedListener("127.0.0.1:8485")
	adm := newAdminServer(m, false)
	adm.onePort = true
	adm.cookiePath = adminPrefix + "/"
	return &onePortEnv{t: t, m: m, adm: adm, front: &frontHandler{m: m, admin: adm}}
}

func (e *onePortEnv) do(method, path, remote string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if e.ck != nil {
		r.AddCookie(e.ck)
	}
	w := httptest.NewRecorder()
	e.front.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge >= 0 {
			e.ck = c
		}
	}
	return w
}

func TestOnePortRouting(t *testing.T) {
	e := newOnePortEnv(t)
	const local = "127.0.0.1:5000"
	html := map[string]string{"Accept": "text/html,application/xhtml+xml"}

	for path, want := range map[string]string{"/admin": "/admin/", "/admin?x=1": "/admin/?x=1"} {
		w := e.do("GET", path, local, nil, "")
		if w.Code != http.StatusFound || w.Header().Get("Location") != want {
			t.Errorf("GET %s: %d %q, want redirect to %s", path, w.Code, w.Header().Get("Location"), want)
		}
	}
	w := e.do("GET", "/admin/", local, nil, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `src="app.js"`) {
		t.Fatalf("GET /admin/: %d %.200s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/admin/app.js", local, nil, ""); w.Code != 200 {
		t.Fatalf("GET /admin/app.js: %d", w.Code)
	}
	if w := e.do("GET", "/admin/api/state", local, nil, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "setup_needed") {
		t.Fatalf("GET /admin/api/state: %d %s", w.Code, w.Body.String())
	}
	// A browser opening the server's address gets the GUI.
	if w := e.do("GET", "/?x=1", local, html, ""); w.Code != http.StatusFound || w.Header().Get("Location") != "/admin/?x=1" {
		t.Fatalf("browser GET /: %d %q", w.Code, w.Header().Get("Location"))
	}
	// ...but not a browser the GUI refuses, and never a device.
	if w := e.do("GET", "/", "8.8.8.8:1", html, ""); w.Code == http.StatusFound {
		t.Fatal("a public browser was sent to the GUI")
	}
	// Closed inbox: devices get 503, not the GUI or a 404.
	for _, p := range []string{"/", "/v1/ping", "/inbox", "/v1/inbox/wait"} {
		if w := e.do("GET", p, local, nil, ""); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "inbox is closed") {
			t.Errorf("closed GET %s: %d %s", p, w.Code, w.Body.String())
		}
	}
	if err := e.m.start(); err != nil {
		t.Fatal(err)
	}
	st := e.m.status()
	if !st.Running || !st.OnePort || st.Addr != "127.0.0.1:8485" || st.Settings.Listen != "127.0.0.1:8485" {
		t.Fatalf("status: %+v", st)
	}
	if w := e.do("GET", "/v1/ping", local, nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("open, no token: %d", w.Code)
	}
	if w := e.do("GET", "/v1/inbox/wait", local, nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("open, no token, long poll: %d", w.Code)
	}
	// Pairing reaches the inbox handler (window closed: 403), not the GUI.
	if w := e.do("POST", "/v1/pair/request", local, nil, `{"label":"mac","role":"both","secret_hash":"`+secretHash("s")+`"}`); w.Code != http.StatusForbidden {
		t.Fatalf("pair request: %d %s", w.Code, w.Body.String())
	}
	if err := e.m.stop(); err != nil {
		t.Fatal(err)
	}
	if w := e.do("GET", "/v1/ping", local, nil, ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed again: %d", w.Code)
	}
}

func TestOnePortAdminAccess(t *testing.T) {
	e := newOnePortEnv(t)
	cases := []struct {
		name   string
		remote string
		hdr    map[string]string
		want   int
	}{
		{"loopback", "127.0.0.1:1", nil, 200},
		{"lan", "192.168.1.5:1", nil, 200},
		{"tailscale", "100.101.102.103:1", nil, 200},
		{"public peer", "8.8.8.8:1", nil, 403},
		{"public v6 peer", "[2001:4860::1]:1", nil, 403},
		{"public peer claiming tailnet", "8.8.8.8:1", map[string]string{"X-Forwarded-For": "100.100.1.2"}, 403},
		{"tailscale serve", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "100.100.1.2", "X-Forwarded-Host": "box.tail.ts.net", "X-Forwarded-Proto": "https"}, 200},
		{"tailscale serve v6", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "fd7a:115c:a1e0::1"}, 200},
		{"public through proxy", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "8.8.8.8"}, 403},
		{"forged left entry", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "100.100.1.2, 8.8.8.8"}, 403},
		{"forged left entry, private proxy hop", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "8.8.8.8, 100.100.1.2"}, 200},
		{"cloudflare", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "8.8.8.8", "Cf-Connecting-Ip": "8.8.8.8"}, 403},
		{"cloudflare, forged xff", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "100.100.1.2", "Cf-Connecting-Ip": "8.8.8.8"}, 403},
		{"x-real-ip public", "127.0.0.1:1", map[string]string{"X-Real-IP": "8.8.8.8"}, 403},
		{"x-real-ip lan", "127.0.0.1:1", map[string]string{"X-Real-IP": "10.0.0.7"}, 200},
		{"forwarded tailnet", "127.0.0.1:1", map[string]string{"Forwarded": `for=100.100.1.2;proto=https`}, 200},
		{"forwarded public v6", "127.0.0.1:1", map[string]string{"Forwarded": `for="[2001:db8::1]:4711"`}, 403},
		{"forwarded obfuscated", "127.0.0.1:1", map[string]string{"Forwarded": `for=_hidden`}, 403},
		{"forwarded-host only", "127.0.0.1:1", map[string]string{"X-Forwarded-Host": "x.example"}, 403},
		{"garbage xff", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "not-an-ip"}, 403},
	}
	for _, c := range cases {
		if w := e.do("GET", "/admin/api/state", c.remote, c.hdr, ""); w.Code != c.want {
			t.Errorf("%s: got %d, want %d (%s)", c.name, w.Code, c.want, strings.TrimSpace(w.Body.String()))
		}
	}
	w := e.do("GET", "/admin/api/state", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "8.8.8.8"}, "")
	if !strings.Contains(w.Body.String(), "NDESD_ADMIN_BEHIND_PROXY") {
		t.Errorf("refusal should say how to get in: %s", w.Body.String())
	}

	// The owner's opt-in: public clients through a proxy on this machine; a public peer still not.
	e.adm.behindProxy = true
	if w := e.do("GET", "/admin/api/state", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "8.8.8.8", "Cf-Connecting-Ip": "8.8.8.8"}, ""); w.Code != 200 {
		t.Errorf("behind proxy: %d", w.Code)
	}
	if w := e.do("GET", "/admin/api/state", "8.8.8.8:1", map[string]string{"X-Forwarded-For": "8.8.8.8"}, ""); w.Code != 403 {
		t.Errorf("behind proxy, public peer: %d", w.Code)
	}
	e.adm.behindProxy = false
	e.adm.allowPublic = true
	if w := e.do("GET", "/admin/api/state", "8.8.8.8:1", nil, ""); w.Code != 200 {
		t.Errorf("allow public: %d", w.Code)
	}
}

// L6: the admin rate limits count the TCP peer. A forwarding header counts only from a configured trusted proxy
// (NDESD_TRUSTED_PROXIES or the GUI's setting), so no LAN or tailnet peer picks a fresh bucket per attempt.
func TestOnePortRateLimitKey(t *testing.T) {
	e := newOnePortEnv(t)
	r := httptest.NewRequest("GET", "/api/state", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "8.8.8.8, 100.100.1.2")
	if k := e.adm.clientKey(r); k != "127.0.0.1" {
		t.Errorf("a header from an untrusted peer picked the key: %q", k)
	}
	r.RemoteAddr = "192.168.1.9:1"
	for i := 0; i < 3; i++ {
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("10.0.0.%d", i))
		if k := e.adm.clientKey(r); k != "192.168.1.9" {
			t.Errorf("a LAN peer rotated its key: %q", k)
		}
	}
	// With the proxy trusted, its report counts (read from the right).
	e.m.mu.Lock()
	e.m.state.Sync.TrustedProxies = "127.0.0.1"
	e.m.mu.Unlock()
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "8.8.8.8, 100.100.1.2")
	if k := e.adm.clientKey(r); k != "100.100.1.2" {
		t.Errorf("forwarded key: %q", k)
	}
	r.Header.Del("X-Forwarded-For")
	if k := e.adm.clientKey(r); k != "127.0.0.1" {
		t.Errorf("direct key: %q", k)
	}
	r.RemoteAddr = "8.8.8.8:1"
	r.Header.Set("X-Forwarded-For", "100.100.1.2")
	if k := e.adm.clientKey(r); k != "8.8.8.8" {
		t.Errorf("a public peer's header must not pick the key: %q", k)
	}
	// The environment overrides the setting.
	e.m.envTrustedSet, e.m.envTrusted = true, nil
	r.RemoteAddr = "127.0.0.1:1"
	if k := e.adm.clientKey(r); k != "127.0.0.1" {
		t.Errorf("an empty NDESD_TRUSTED_PROXIES must trust nobody: %q", k)
	}
}

// L6: setup and login also share a global limit, so many addresses do not buy more guesses.
func TestAdminGlobalAuthLimit(t *testing.T) {
	e := newOnePortEnv(t)
	if _, err := e.m.ensureSetupCode(); err != nil {
		t.Fatal(err)
	}
	limited := false
	for i := 0; i < globalAuthBurst+5; i++ {
		peer := fmt.Sprintf("10.%d.%d.1:1", i/250, i%250) // a fresh address every time
		w := e.do("POST", "/admin/api/setup", peer, map[string]string{"X-Ndes-Admin": "1"}, `{"code":"WRONG-WRONG","password":"correct horse battery"}`)
		if w.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("attempt %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	if !limited {
		t.Fatal("rotating addresses escaped every limit")
	}
}

func TestOnePortSessionAndCSRF(t *testing.T) {
	e := newOnePortEnv(t)
	code, err := e.m.ensureSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	body := `{"code":"` + code + `","password":"correct horse battery"}`
	if w := e.do("POST", "/admin/api/setup", "127.0.0.1:1", nil, body); w.Code != 403 {
		t.Fatalf("POST without X-Ndes-Admin: %d", w.Code)
	}
	if w := e.do("POST", "/admin/api/setup", "127.0.0.1:1", map[string]string{"X-Ndes-Admin": "1", "Origin": "http://evil.example"}, body); w.Code != 403 {
		t.Fatalf("cross-origin POST: %d", w.Code)
	}
	w := e.do("POST", "/admin/api/setup", "127.0.0.1:1", map[string]string{"X-Ndes-Admin": "1", "Origin": "http://example.com"}, body)
	if w.Code != 200 || e.ck == nil || e.ck.Path != "/admin/" {
		t.Fatalf("setup: %d cookie %+v", w.Code, e.ck)
	}
	if w := e.do("GET", "/admin/api/status", "127.0.0.1:1", nil, ""); w.Code != 200 {
		t.Fatalf("status with the session: %d", w.Code)
	}
	// Through tailscale serve the cookie is marked Secure.
	e.ck = nil
	w = e.do("POST", "/admin/api/login", "127.0.0.1:1", map[string]string{"X-Ndes-Admin": "1", "X-Forwarded-For": "100.100.1.2", "X-Forwarded-Proto": "https"}, `{"password":"correct horse battery"}`)
	if w.Code != 200 || e.ck == nil || !e.ck.Secure {
		t.Fatalf("login through tailscale serve: %d %+v", w.Code, e.ck)
	}

	// Listen and HTTPS can't be changed on the shared port; the limits can.
	w = e.do("POST", "/admin/api/settings", "127.0.0.1:1", map[string]string{"X-Ndes-Admin": "1"},
		`{"listen":"8.8.8.8:1","tls_cert":"/nope","tls_key":"/nope","max_upload_bytes":10485760,"max_inbox_files":7,"max_concurrent_uploads":2}`)
	if w.Code != 200 {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	var st syncStatus
	json.Unmarshal(w.Body.Bytes(), &st)
	if st.Settings.Listen != "127.0.0.1:8485" || st.Settings.TLSCert != "" || st.Settings.MaxInboxFiles != 7 {
		t.Fatalf("settings applied: %+v", st.Settings)
	}
	if e.m.state.Sync.Listen != "127.0.0.1:8485" || e.m.state.Sync.TLSCert != "" {
		t.Fatalf("saved settings: %+v", e.m.state.Sync)
	}
}

// With a separate admin listener the sync port has no /admin.
func TestDedicatedSyncPortHasNoAdmin(t *testing.T) {
	e := newAdminEnv(t)
	f := &frontHandler{m: e.m}
	for _, p := range []string{"/admin", "/admin/", "/admin/api/state"} {
		r := httptest.NewRequest("GET", p, nil)
		r.RemoteAddr = "127.0.0.1:1"
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

func TestInboxGateWaitsForRequests(t *testing.T) {
	var g inboxGate
	h := &inboxServer{}
	g.set(h)
	if g.acquire() != h {
		t.Fatal("acquire")
	}
	wait := g.take()
	if g.acquire() != nil {
		t.Fatal("a taken handler was handed out")
	}
	done := make(chan struct{})
	go func() { wait(5 * time.Second); close(done) }()
	select {
	case <-done:
		t.Fatal("take did not wait for the request in flight")
	case <-time.After(50 * time.Millisecond):
	}
	g.release()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("take kept waiting after the request ended")
	}
}
