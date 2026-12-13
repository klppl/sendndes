package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type adminEnv struct {
	t   *testing.T
	m   *manager
	srv *adminServer
	dir string
	ck  *http.Cookie
}

func newAdminEnv(t *testing.T) *adminEnv {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	m, err := newManager(dir, "127.0.0.1:8485", false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.shutdown(); m.dir.Close() })
	return &adminEnv{t: t, m: m, srv: newAdminServer(m, false), dir: dir}
}

func (e *adminEnv) do(method, path, remote string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = remote
	if method != http.MethodGet {
		r.Header.Set("X-Ndes-Admin", "1")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if e.ck != nil {
		r.AddCookie(e.ck)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge >= 0 {
			e.ck = c
		}
	}
	return w
}

func (e *adminEnv) ok(method, path string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	w := e.do(method, path, "127.0.0.1:5555", body, nil)
	if w.Code != 200 {
		e.t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
	}
	return w
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestAdminRefusesPublicAndProxied(t *testing.T) {
	e := newAdminEnv(t)
	for _, remote := range []string{"8.8.8.8:1234", "[2001:4860::1]:1"} {
		if w := e.do("GET", "/api/state", remote, nil, nil); w.Code != 403 {
			t.Errorf("%s: want 403, got %d", remote, w.Code)
		}
		if w := e.do("GET", "/", remote, nil, nil); w.Code != 403 {
			t.Errorf("static from %s: want 403, got %d", remote, w.Code)
		}
	}
	for _, remote := range []string{"127.0.0.1:1", "10.1.2.3:1", "192.168.1.5:1", "100.101.102.103:1", "172.17.0.1:1", "[::1]:1", "[fd7a:115c:a1e0::1]:1"} {
		if w := e.do("GET", "/api/state", remote, nil, nil); w.Code != 200 {
			t.Errorf("%s: want 200, got %d", remote, w.Code)
		}
	}
	if w := e.do("GET", "/api/state", "127.0.0.1:1", nil, map[string]string{"X-Forwarded-For": "8.8.8.8"}); w.Code != 403 {
		t.Errorf("proxied request must be refused, got %d", w.Code)
	}
}

func TestAdminSetupLoginFlow(t *testing.T) {
	e := newAdminEnv(t)
	code, err := e.m.ensureSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	if w := e.do("POST", "/api/setup", "127.0.0.1:1", map[string]string{"code": "WRONG-CODE0", "password": "correct horse battery"}, nil); w.Code != 403 {
		t.Fatalf("wrong code: %d", w.Code)
	}
	if w := e.do("POST", "/api/setup", "127.0.0.1:1", map[string]string{"code": code, "password": "short"}, nil); w.Code != 400 {
		t.Fatalf("short password: %d", w.Code)
	}
	e.ok("POST", "/api/setup", map[string]string{"code": strings.ToLower(code), "password": "correct horse battery"})
	if _, err := os.Stat(e.m.path(setupCodeFile)); err == nil {
		t.Fatal("setup code should be removed after use")
	}
	if w := e.do("POST", "/api/setup", "127.0.0.1:1", map[string]string{"code": code, "password": "another long password"}, nil); w.Code != 409 {
		t.Fatalf("second setup must be refused: %d", w.Code)
	}
	e.ok("GET", "/api/status", nil) // setup logged us in

	// fresh browser: unauthenticated until login
	e.ck = nil
	if w := e.do("GET", "/api/status", "127.0.0.1:1", nil, nil); w.Code != 401 {
		t.Fatalf("unauthenticated status: %d", w.Code)
	}
	if w := e.do("POST", "/api/login", "127.0.0.1:1", map[string]string{"password": "nope nope nope"}, nil); w.Code != 401 {
		t.Fatalf("wrong password: %d", w.Code)
	}
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	e.ok("GET", "/api/status", nil)
	e.ok("POST", "/api/logout", map[string]string{})
}

func TestAdminCSRFGuards(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"password":"correct horse battery"}`))
	r.RemoteAddr = "127.0.0.1:1"
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("POST without X-Ndes-Admin must be refused, got %d", w.Code)
	}
	w = e.do("POST", "/api/login", "127.0.0.1:1", map[string]string{"password": "correct horse battery"}, map[string]string{"Origin": "http://evil.example"})
	if w.Code != 403 {
		t.Fatalf("cross-origin POST must be refused, got %d", w.Code)
	}
}

// pairMac pairs a device of role both through the manager (as the Mac app and the admin page would) and
// returns its token.
func (e *adminEnv) pairMac(label string) string {
	e.t.Helper()
	e.m.pair.open(time.Hour, roleBoth)
	id, _, err := e.m.pair.request(label, "both", secretHash("s-"+label), "c")
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.m.pair.approve(id); err != nil {
		e.t.Fatal(err)
	}
	st, err := e.m.pair.status(id, "s-"+label, true)
	if err != nil || st.Token == "" {
		e.t.Fatalf("collect: %+v %v", st, err)
	}
	return st.Token
}

func TestAdminConfigureAndRun(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})

	// L4, H1: there is no vault-keys box and no shared token any more.
	for _, c := range [][2]string{{"POST", "/api/keys"}, {"GET", "/api/token"}, {"POST", "/api/token/regenerate"}} {
		if w := e.do(c[0], c[1], "127.0.0.1:1", map[string]string{"text": "inbox_pub: x"}, nil); w.Code != 404 {
			t.Fatalf("%s %s: %d, want 404", c[0], c[1], w.Code)
		}
	}

	settings := map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2, "max_inbox_age_days": 7}
	e.ok("POST", "/api/settings", settings)
	w := e.ok("POST", "/api/server/start", nil)
	var st syncStatus
	json.Unmarshal(w.Body.Bytes(), &st)
	if !st.Running {
		t.Fatalf("expected running, got %+v", st)
	}
	if _, err := os.Stat(e.m.path(confFileName)); err == nil {
		t.Fatal("server.conf was written")
	}
	if h := e.m.handler.Load(); h == nil || h.opts.maxInboxAge != 7*24*time.Hour || h.opts.minFreeBytes != defaultMinFreeBytes {
		t.Fatalf("settings not applied (L5, L10): %+v", h.opts)
	}

	// A paired device's token works on the sync server; others are refused; a revoked one stops working.
	tok := e.pairMac("mac")
	url := "http://" + st.Addr + "/inbox"
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("sync GET /inbox: %v %v", resp, err)
	}
	resp.Body.Close()
	req.Header.Set("Authorization", "Bearer wrong")
	if resp, _ = http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("wrong token must be 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	e.ok("DELETE", "/api/devices/mac", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if resp, _ = http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("revoked token must be rejected, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Stop persists; start again.
	e.ok("POST", "/api/server/stop", map[string]string{})
	if e.m.status().Running || !e.m.status().Stopped {
		t.Fatal("expected stopped")
	}
	e.ok("POST", "/api/server/start", map[string]string{})
	if !e.m.status().Running {
		t.Fatal("expected running")
	}

	// Inbox listing and delete.
	id := "4f8a9c1e2b3d4e5f60718293a4b5c6d7"
	os.WriteFile(filepath.Join(e.dir, inboxDirName, id+".inb"), []byte("sealed"), 0o600)
	var status struct {
		Files     []inboxFile `json:"files"`
		FileCount int         `json:"file_count"`
	}
	json.Unmarshal(e.ok("GET", "/api/status", nil).Body.Bytes(), &status)
	if status.FileCount != 1 || status.Files[0].ID != id {
		t.Fatalf("listing: %+v", status)
	}
	e.ok("DELETE", "/api/inbox/"+id, nil)
	if w := e.do("DELETE", "/api/inbox/../../etc/passwd", "127.0.0.1:1", nil, nil); w.Code == 200 {
		t.Fatal("path traversal id accepted")
	}
}

func TestSettingsValidation(t *testing.T) {
	good := defaultSyncSettings("127.0.0.1:8485")
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*syncSettings){
		"plain http public": func(s *syncSettings) { s.Listen = "0.0.0.0:8485" },
		"bad port":          func(s *syncSettings) { s.Listen = "127.0.0.1:99999" },
		"hostname":          func(s *syncSettings) { s.Listen = "example.com:8485" },
		"half tls":          func(s *syncSettings) { s.TLSCert = "/x" },
		"tiny upload":       func(s *syncSettings) { s.MaxUploadBytes = 10 },
		"zero files":        func(s *syncSettings) { s.MaxInboxFiles = 0 },
		"no inbox age":      func(s *syncSettings) { s.MaxInboxAgeDays = 0 },
		"huge inbox age":    func(s *syncSettings) { s.MaxInboxAgeDays = 3651 },
		"bad proxy":         func(s *syncSettings) { s.TrustedProxies = "banana" },
		"trust everyone":    func(s *syncSettings) { s.TrustedProxies = "0.0.0.0/0" },
	}
	for name, mut := range cases {
		s := good
		mut(&s)
		if s.validate() == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	s := good
	s.Listen, s.AckPlainHTTP = "100.64.1.2:8485", true
	if err := s.validate(); err != nil {
		t.Errorf("acknowledged plain http should pass: %v", err)
	}
}

func TestRunManagedRefusesPublicBind(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"--data", t.TempDir(), "--admin-listen", "8.8.8.8:8080"}, &out, &errb)
	if code == 0 || !strings.Contains(errb.String(), "public address") {
		t.Fatalf("expected refusal, got %d %q", code, errb.String())
	}
}

func TestAdminBehindProxy(t *testing.T) {
	e := newAdminEnv(t)
	e.srv.behindProxy = true
	h := map[string]string{"X-Forwarded-For": "8.8.8.8", "Cf-Connecting-Ip": "8.8.8.8"}
	if w := e.do("GET", "/api/state", "127.0.0.1:1", nil, h); w.Code != 200 {
		t.Fatalf("tunnel from localhost must work, got %d", w.Code)
	}
	if w := e.do("GET", "/api/state", "8.8.8.8:1", nil, h); w.Code != 403 {
		t.Fatalf("direct public peer must still be refused, got %d", w.Code)
	}
}

func TestAdminSetupDone(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	if w := e.do("POST", "/api/setup/finish", "127.0.0.1:1", map[string]string{}, nil); w.Code != 401 {
		t.Fatalf("finish without a session: %d", w.Code)
	}
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	var st struct {
		Sync struct {
			SetupDone bool `json:"setup_done"`
		} `json:"sync"`
	}
	json.Unmarshal(e.ok("GET", "/api/status", nil).Body.Bytes(), &st)
	if st.Sync.SetupDone {
		t.Fatal("a fresh install must not start as set up")
	}
	e.ok("POST", "/api/setup/finish", map[string]string{})
	json.Unmarshal(e.ok("GET", "/api/status", nil).Body.Bytes(), &st)
	if !st.Sync.SetupDone {
		t.Fatal("setup_done not reported after finish")
	}

	// A restart in the middle of the guided setup keeps it unfinished.
	e.m.mu.Lock()
	e.m.state.SetupDone = false
	e.m.saveStateLocked()
	e.m.mu.Unlock()
	mid, err := newManager(e.dir, "127.0.0.1:8485", false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if mid.status().SetupDone {
		t.Fatal("restart mid-setup must not count as finished")
	}
	mid.dir.Close()
}

// H1, L4: a server.conf from an older version (vault keys, a plaintext shared token) stops managed mode from
// starting, so the owner deletes it knowingly; nothing reads it.
func TestManagedRefusesAnOldServerConf(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, confFileName), []byte("k_auth: AAAA\ntoken: secret-shared-token-0123456789abcdef\n"), 0o600)
	if _, err := newManager(dir, "127.0.0.1:8485", false, io.Discard); err == nil || !strings.Contains(err.Error(), "k_auth") {
		t.Fatalf("an old server.conf was accepted: %v", err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"--data", dir, "--sync-listen", "127.0.0.1:0"}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "server.conf") {
		t.Fatalf("run: %d %q", code, errb.String())
	}
	if strings.Contains(errb.String(), "secret-shared-token") {
		t.Fatal("the error repeats the file's content")
	}
}

// A server with no vault keys at all: devices pair by approval and upload sealed files; nothing is pasted or copied.
func TestAdminKeylessServerPairsADevice(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	e.ok("POST", "/api/settings", map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2})
	w := e.ok("POST", "/api/server/start", nil)
	var st syncStatus
	json.Unmarshal(w.Body.Bytes(), &st)
	if !st.Running {
		t.Fatalf("the server must run: %+v", st)
	}
	if _, err := os.Stat(e.m.path(confFileName)); err == nil {
		t.Fatal("a keyless server wrote server.conf")
	}
	base := "http://" + st.Addr
	post := func(path, hdrSecret string, body any) (int, []byte) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", base+path, strings.NewReader(string(b)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, data
	}
	// Window closed: refused.
	if c, _ := post("/v1/pair/request", "", map[string]string{"label": "mac", "role": "both", "secret_hash": secretHash("s")}); c != 403 {
		t.Fatalf("closed window: %d", c)
	}
	// L7: a window opened for phones (the default) refuses a request for full access.
	e.ok("POST", "/api/pairing/open", map[string]int{"minutes": 5})
	if c, _ := post("/v1/pair/request", "", map[string]string{"label": "mac", "role": "both", "secret_hash": secretHash("s")}); c != 403 {
		t.Fatalf("role both through an upload window: %d", c)
	}
	if w := e.do("POST", "/api/pairing/open", "127.0.0.1:1", map[string]any{"minutes": 5, "role": "pull"}, nil); w.Code != 400 {
		t.Fatalf("a pull window: %d", w.Code)
	}
	e.ok("POST", "/api/pairing/open", map[string]any{"minutes": 5, "role": "both"})
	c, data := post("/v1/pair/request", "", map[string]string{"label": "mac", "role": "both", "secret_hash": secretHash("s")})
	var rr reqResp
	json.Unmarshal(data, &rr)
	if c != 201 {
		t.Fatalf("request: %d %s", c, data)
	}
	// The admin page lists it with the same code the device was told.
	var view struct {
		Role     string        `json:"role"`
		Requests []pendingInfo `json:"requests"`
	}
	json.Unmarshal(e.ok("GET", "/api/pairing", nil).Body.Bytes(), &view)
	if len(view.Requests) != 1 || view.Requests[0].Code != rr.Code || view.Requests[0].Role != "both" || view.Role != "both" {
		t.Fatalf("admin view: %+v (device code %s)", view, rr.Code)
	}
	e.ok("POST", "/api/pairing/"+rr.ID+"/approve", nil)
	req, _ := http.NewRequest("GET", base+"/v1/pair/status/"+rr.ID, nil)
	req.Header.Set("X-Pair-Secret", "s")
	resp, _ := http.DefaultClient.Do(req)
	var ps pairStatus
	json.NewDecoder(resp.Body).Decode(&ps)
	resp.Body.Close()
	if ps.State != pairApproved || len(ps.Token) != 43 {
		t.Fatalf("status: %+v", ps)
	}
	// R4-X-03: a second "mac" is refused at approval on the admin page, not renamed.
	_, data = post("/v1/pair/request", "", map[string]string{"label": "mac", "role": "both", "secret_hash": secretHash("s2")})
	var rr2 reqResp
	json.Unmarshal(data, &rr2)
	if w := e.do("POST", "/api/pairing/"+rr2.ID+"/approve", "127.0.0.1:1", nil, nil); w.Code != 409 || !strings.Contains(w.Body.String(), "label in use") {
		t.Fatalf("approve of a label in use: %d %s", w.Code, w.Body)
	}
	ping := func(tok string) int {
		rq, _ := http.NewRequest("GET", base+"/v1/ping", nil)
		rq.Header.Set("Authorization", "Bearer "+tok)
		rp, err := http.DefaultClient.Do(rq)
		if err != nil {
			t.Fatal(err)
		}
		rp.Body.Close()
		return rp.StatusCode
	}
	if ping(ps.Token) != 204 {
		t.Fatal("the new token does not work on the running server")
	}
	// The approved token survives a restart of the sync server (it is in the tokens file).
	e.ok("POST", "/api/server/restart", nil)
	if ping(ps.Token) != 204 {
		t.Fatal("the token did not survive a restart")
	}
	// Revoke from the page.
	e.ok("DELETE", "/api/devices/mac", nil)
	if ping(ps.Token) != 401 {
		t.Fatal("a revoked device still works")
	}
}

func TestAdminStartOverRemovesWhatWasPicked(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	e.ok("POST", "/api/settings", map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2, "max_inbox_age_days": 30})
	e.ok("POST", "/api/setup/finish", nil)
	// A device.
	e.pairMac("mac")
	if len(e.m.tokens.devices()) != 1 {
		t.Fatal("no device")
	}
	// Nothing ticked: only the guided setup comes back; the device stays.
	e.ok("POST", "/api/reset", map[string]bool{})
	var st syncStatus
	json.Unmarshal(e.ok("GET", "/api/status", nil).Body.Bytes(), &struct {
		Sync *syncStatus `json:"sync"`
	}{&st})
	if st.SetupDone || len(e.m.tokens.devices()) != 1 {
		t.Fatalf("reset with nothing ticked: %+v devices=%d", st, len(e.m.tokens.devices()))
	}
	// There is no "keys" choice any more.
	if w := e.do("POST", "/api/reset", "127.0.0.1:1", map[string]bool{"keys": true}, nil); w.Code != 400 {
		t.Fatalf("reset keys: %d", w.Code)
	}
	// Devices and settings ticked.
	e.ok("POST", "/api/reset", map[string]bool{"devices": true, "settings": true})
	if len(e.m.tokens.devices()) != 0 || e.m.pair.secondsOpen() != 0 {
		t.Fatal("devices or the pairing window survived")
	}
	if _, err := os.Stat(e.m.path(tokensFileName)); err == nil {
		t.Fatal("the tokens file survived")
	}
	// The admin password and the session are untouched.
	e.ok("GET", "/api/status", nil)
	if !e.m.checkPassword("correct horse battery") {
		t.Fatal("the admin password was reset")
	}
}

// NDESD_ADMIN_PASSWORD is the admin password: no claiming step, it wins over a saved password, and the page
// cannot change it.
func TestAdminPasswordFromEnv(t *testing.T) {
	e := newAdminEnv(t)
	if err := e.m.setPassword("the old saved password"); err != nil {
		t.Fatal(err)
	}
	if err := e.m.usePasswordFromEnv("short"); err == nil {
		t.Fatal("a short password from the environment must be refused")
	}
	if err := e.m.usePasswordFromEnv("password from the env"); err != nil {
		t.Fatal(err)
	}
	if w := e.do("GET", "/api/state", "127.0.0.1:1", nil, nil); !strings.Contains(w.Body.String(), `"setup_needed":false`) {
		t.Fatalf("no claiming step with an env password: %s", w.Body.String())
	}
	if w := e.do("POST", "/api/setup", "127.0.0.1:1", map[string]string{"code": "X", "password": "another long password"}, nil); w.Code != 409 {
		t.Fatalf("setup must be refused: %d", w.Code)
	}
	if w := e.do("POST", "/api/login", "127.0.0.1:1", map[string]string{"password": "the old saved password"}, nil); w.Code != 401 {
		t.Fatalf("the saved password must no longer work: %d", w.Code)
	}
	e.ok("POST", "/api/login", map[string]string{"password": "password from the env"})
	if w := e.ok("GET", "/api/status", nil); !strings.Contains(w.Body.String(), `"password_from_env":true`) {
		t.Fatalf("status must say the password is from the environment: %s", w.Body.String())
	}
	if w := e.do("POST", "/api/password", "127.0.0.1:1", map[string]string{"current": "password from the env", "new": "a brand new password"}, nil); w.Code != 409 {
		t.Fatalf("changing an env password must be refused: %d %s", w.Code, w.Body.String())
	}
}

func TestRunManagedRefusesShortEnvPassword(t *testing.T) {
	t.Setenv(adminPasswordEnv, "short")
	var out, errb bytes.Buffer
	code := run([]string{"--data", t.TempDir()}, &out, &errb)
	if code == 0 || !strings.Contains(errb.String(), adminPasswordEnv) || !strings.Contains(errb.String(), "10 characters") {
		t.Fatalf("expected refusal, got %d %q", code, errb.String())
	}
}

// Storage mode from the web GUI: vault turns on /v1/vault on the sync port, a phone can be allowed to read,
// the copy can be deleted, and NDESD_STORAGE locks the setting.
func TestAdminStorageMode(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	e.ok("POST", "/api/settings", map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2})
	var st syncStatus
	json.Unmarshal(e.ok("POST", "/api/server/start", nil).Body.Bytes(), &st)
	mac := e.pairMac("mac")
	get := func(path, tok string) int {
		req, _ := http.NewRequest("GET", "http://"+st.Addr+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get("/v1/vault/files", mac); c != 404 {
		t.Fatalf("inbox mode: vault route %d, want 404", c)
	}
	if w := e.do("POST", "/api/storage", "127.0.0.1:1", map[string]string{"mode": "everything"}, nil); w.Code != 409 {
		t.Fatalf("bad mode: %d", w.Code)
	}
	json.Unmarshal(e.ok("POST", "/api/storage", map[string]string{"mode": "vault"}).Body.Bytes(), &st)
	if st.Storage != "vault" || !st.Running {
		t.Fatalf("after switch: %+v", st)
	}
	if c := get("/v1/vault/files", mac); c != 200 {
		t.Fatalf("vault mode: %d", c)
	}

	// A phone, then read access for it.
	e.m.pair.open(time.Hour, roleUpload)
	id, _, err := e.m.pair.request("phone", "upload", secretHash("s-phone"), "c")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.m.pair.approve(id); err != nil {
		t.Fatal(err)
	}
	ps, _ := e.m.pair.status(id, "s-phone", true)
	if c := get("/v1/vault/files", ps.Token); c != 403 {
		t.Fatalf("phone before read: %d", c)
	}
	w := e.ok("POST", "/api/devices/phone/read", map[string]bool{"allow": true})
	if !strings.Contains(w.Body.String(), `"read":true`) {
		t.Fatalf("device list: %s", w.Body.String())
	}
	if c := get("/v1/vault/files", ps.Token); c != 200 {
		t.Fatalf("phone after read: %d", c)
	}
	if w := e.do("POST", "/api/devices/mac/read", "127.0.0.1:1", map[string]bool{"allow": false}, nil); w.Code == 200 {
		t.Fatal("the owner's Mac must keep reading")
	}

	// Something in the copy, then delete it.
	if err := os.WriteFile(filepath.Join(e.dir, vaultDirName, "vault.json"), []byte(`{"v":4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(e.ok("GET", "/api/status", nil).Body.Bytes(), &struct{ Sync *syncStatus }{&st})
	if st.VaultFiles != 1 {
		t.Fatalf("usage: %+v", st)
	}
	json.Unmarshal(e.ok("POST", "/api/vault/delete", nil).Body.Bytes(), &st)
	if st.VaultFiles != 0 {
		t.Fatalf("after delete: %+v", st)
	}

	// Back to inbox: the vault routes go away.
	e.ok("POST", "/api/storage", map[string]string{"mode": "inbox"})
	if c := get("/v1/vault/files", mac); c != 404 {
		t.Fatalf("inbox again: %d", c)
	}

	// Set by the environment: the GUI can't change it.
	e.m.mu.Lock()
	e.m.envStorage = storageVault
	e.m.mu.Unlock()
	if w := e.do("POST", "/api/storage", "127.0.0.1:1", map[string]string{"mode": "inbox"}, nil); w.Code != 409 {
		t.Fatalf("env-locked: %d", w.Code)
	}
}
