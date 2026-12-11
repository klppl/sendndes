package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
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

func randKeyText(t *testing.T) string {
	var a, b [32]byte
	rand.Read(a[:])
	rand.Read(b[:])
	e := base64.StdEncoding
	return "inbox_pub: " + e.EncodeToString(a[:]) + "\nk_auth: " + e.EncodeToString(b[:]) + "\n"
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

func TestAdminLinkConfigureAndRun(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})

	if w := e.do("POST", "/api/keys", "127.0.0.1:1", map[string]string{"text": "inbox_pub: nope"}, nil); w.Code != 400 {
		t.Fatalf("bad keys: %d", w.Code)
	}
	e.ok("POST", "/api/keys", map[string]string{"text": randKeyText(t)})

	fi, err := os.Stat(e.m.path(confFileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("server.conf mode: %v %v", fi, err)
	}
	var tok struct{ Token string }
	json.Unmarshal(e.ok("GET", "/api/token", nil).Body.Bytes(), &tok)
	if len(tok.Token) < minTokenLen {
		t.Fatalf("token too short: %q", tok.Token)
	}

	settings := map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2}
	w := e.ok("POST", "/api/settings", settings)
	var st syncStatus
	json.Unmarshal(w.Body.Bytes(), &st)
	if !st.Running || !st.Linked {
		t.Fatalf("expected running+linked, got %+v", st)
	}

	// The sync server answers with the token it generated, and rejects others.
	url := "http://" + st.Addr + "/inbox"
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+tok.Token)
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

	// New token invalidates the old one on the running server.
	var nt struct{ Token string }
	json.Unmarshal(e.ok("POST", "/api/token/regenerate", map[string]string{}).Body.Bytes(), &nt)
	st = e.m.status()
	req, _ = http.NewRequest("GET", "http://"+st.Addr+"/inbox", nil)
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	if resp, _ = http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Fatalf("old token must be rejected, got %d", resp.StatusCode)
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
	e.ok("POST", "/api/keys", map[string]string{"text": randKeyText(t)})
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

	// An install linked before the guided setup existed counts as set up.
	e.m.shutdown()
	data, _ := os.ReadFile(e.m.path(stateFileName))
	var raw map[string]any
	json.Unmarshal(data, &raw)
	delete(raw, "setup_done")
	data, _ = json.Marshal(raw)
	os.WriteFile(e.m.path(stateFileName), data, 0o600)
	e.m.dir.Close()
	m2, err := newManager(e.dir, "127.0.0.1:8485", false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.dir.Close()
	if !m2.status().SetupDone {
		t.Fatal("linked install without the field should load as set up")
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
	if !st.Running || st.Linked {
		t.Fatalf("a keyless server must run and not be 'linked': %+v", st)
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
	e.ok("POST", "/api/pairing/open", map[string]int{"minutes": 5})
	c, data := post("/v1/pair/request", "", map[string]string{"label": "mac", "role": "both", "secret_hash": secretHash("s")})
	var rr reqResp
	json.Unmarshal(data, &rr)
	if c != 201 {
		t.Fatalf("request: %d %s", c, data)
	}
	// The admin page lists it with the same code the device was told.
	var view struct {
		Requests []pendingInfo `json:"requests"`
	}
	json.Unmarshal(e.ok("GET", "/api/pairing", nil).Body.Bytes(), &view)
	if len(view.Requests) != 1 || view.Requests[0].Code != rr.Code {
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
	// Server-side sealing is not on without keys.
	rq, _ := http.NewRequest("PUT", base+"/inbox", strings.NewReader("x"))
	rq.Header.Set("Authorization", "Bearer "+ps.Token)
	if rp, _ := http.DefaultClient.Do(rq); rp != nil {
		rp.Body.Close()
	}
}

func TestAdminStartOverRemovesWhatWasPicked(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	e.ok("POST", "/api/keys", map[string]string{"text": randKeyText(t)})
	e.ok("POST", "/api/settings", map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2})
	e.ok("POST", "/api/setup/finish", nil)
	// A device and a waiting file.
	e.m.pair.open(time.Hour)
	_, rr, _ := func() (int, reqResp, string) {
		id, code, err := e.m.pair.request("phone", "upload", secretHash("s"), "c")
		if err != nil {
			t.Fatal(err)
		}
		return 0, reqResp{ID: id, Code: code}, ""
	}()
	if err := e.m.pair.approve(rr.ID); err != nil {
		t.Fatal(err)
	}
	if len(e.m.tokens.devices()) != 1 {
		t.Fatal("no device")
	}
	// Nothing ticked: only the guided setup comes back; the device and the keys stay.
	e.ok("POST", "/api/reset", map[string]bool{})
	var st syncStatus
	json.Unmarshal(e.ok("GET", "/api/status", nil).Body.Bytes(), &struct {
		Sync *syncStatus `json:"sync"`
	}{&st})
	if st.SetupDone || len(e.m.tokens.devices()) != 1 || !e.m.configured() {
		t.Fatalf("reset with nothing ticked: %+v devices=%d", st, len(e.m.tokens.devices()))
	}
	// Devices and keys ticked.
	e.ok("POST", "/api/reset", map[string]bool{"devices": true, "keys": true, "settings": true})
	if len(e.m.tokens.devices()) != 0 || e.m.configured() || e.m.pair.secondsOpen() != 0 {
		t.Fatal("devices, keys or the pairing window survived")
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
