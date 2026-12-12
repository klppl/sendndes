package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klppl/sendndes/core"
)

// M4: the owner endpoints are refused when the request came through a public proxy or tunnel, unless the operator
// opted in with NDESD_OWNER_VIA_PROXY=1. Upload and the phone's half of pairing stay reachable.
func TestOwnerEndpointsRefusedThroughAPublicProxy(t *testing.T) {
	cloudflare := map[string]string{"Cf-Connecting-Ip": "8.8.8.8", "X-Forwarded-For": "8.8.8.8"}
	public := map[string]string{"X-Forwarded-For": "8.8.8.8"}
	tailnet := map[string]string{"X-Forwarded-For": "100.100.1.2"}
	forged := map[string]string{"X-Forwarded-For": "100.100.1.2", "Cf-Connecting-Ip": "8.8.8.8"}
	owner := []struct{ method, path string }{
		{"GET", "/inbox"},
		{"GET", "/inbox/4f8a9c1e2b3d4e5f60718293a4b5c6d7"},
		{"DELETE", "/inbox/4f8a9c1e2b3d4e5f60718293a4b5c6d7"},
		{"GET", "/v1/inbox/wait"},
		{"GET", "/v1/devices"},
		{"DELETE", "/v1/devices/phone"},
		{"GET", "/v1/pair/pending"},
		{"POST", "/v1/pair/open"},
		{"POST", "/v1/pair/close"},
		{"POST", "/v1/pair/0123456789abcdef0123456789abcdef/approve"},
		{"POST", "/v1/pair/0123456789abcdef0123456789abcdef/deny"},
	}
	r := newPairRig(t)
	r.env.srv.opts.waitTimeout = 50 * time.Millisecond
	for _, c := range owner {
		for name, h := range map[string]map[string]string{"cloudflare": cloudflare, "public xff": public, "forged xff": forged} {
			if code, body := r.env.call(c.method, c.path, testBearerToken, []byte(`{}`), h); code != 403 || !strings.Contains(body, "NDESD_OWNER_VIA_PROXY") {
				t.Errorf("%s %s via %s: %d %s", c.method, c.path, name, code, body)
			}
		}
		if code, _ := r.env.call(c.method, c.path, testBearerToken, []byte(`{"minutes":1}`), tailnet); code == 403 {
			t.Errorf("%s %s via tailscale serve: refused", c.method, c.path)
		}
	}
	// What a phone does through the tunnel still works.
	if code, _ := r.env.call("GET", "/v1/ping", testBearerToken, nil, cloudflare); code != 204 {
		t.Errorf("ping via cloudflare: %d", code)
	}
	r.pair.open(time.Hour, roleUpload)
	code, rr, _ := r.request("phone", "upload", "s")
	if code != 201 {
		t.Fatalf("pair request: %d", code)
	}
	if code, _ := r.env.call("GET", "/v1/pair/status/"+rr.ID, "", nil, map[string]string{"X-Pair-Secret": "s", "Cf-Connecting-Ip": "8.8.8.8"}); code != 200 {
		t.Errorf("pair status via cloudflare: %d", code)
	}
	env := sealedEnv(t, nil)
	id, data := env.sealedFile(10)
	if code, body := env.call("PUT", "/inbox/"+id.String(), uploadToken, data, cloudflare); code != 201 {
		t.Errorf("upload via cloudflare: %d %s", code, body)
	}
	// The refusal comes before authentication: a guessed token learns nothing either way.
	if code, _ := env.call("GET", "/inbox", "wrong", nil, cloudflare); code != 403 {
		t.Errorf("unauthenticated owner call via cloudflare: %d", code)
	}

	// Opted in: allowed.
	in := sealedEnv(t, func(o *serverOpts) { o.ownerViaProxy = true })
	if code, _ := in.call("GET", "/inbox", pullToken, nil, cloudflare); code != 200 {
		t.Errorf("owner via proxy when allowed: %d", code)
	}
}

func TestOwnerViaProxyFlag(t *testing.T) {
	t.Setenv("NDESD_OWNER_VIA_PROXY", "yes")
	var out, errb strings.Builder
	dir := t.TempDir()
	tok := filepath.Join(dir, "tokens")
	os.WriteFile(tok, []byte("both owner "+hashHex(testBearerToken)+"\n"), 0o600)
	if code := run([]string{"--tokens-file", tok, "--inbox", dir, "--listen", "127.0.0.1:0"}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "NDESD_OWNER_VIA_PROXY") {
		t.Fatalf("a vague NDESD_OWNER_VIA_PROXY must be refused: %d %q", code, errb.String())
	}
	t.Setenv("NDESD_OWNER_VIA_PROXY", "")
	t.Setenv("NDESD_OWNER_PUBLIC", "true")
	errb.Reset()
	if code := run([]string{"--tokens-file", tok, "--inbox", dir, "--listen", "127.0.0.1:0"}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "NDESD_OWNER_PUBLIC") {
		t.Fatalf("a vague NDESD_OWNER_PUBLIC must be refused: %d %q", code, errb.String())
	}
}

// L10: a sealed file nobody pulled is deleted once it is older than the maximum age; younger files, files of
// other names and unfinished uploads stay.
func TestInboxFilesExpire(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.maxInboxAge = 24 * time.Hour })
	oldID, oldData := env.sealedFile(10)
	newID, newData := env.sealedFile(10)
	for _, f := range []struct {
		id   string
		data []byte
	}{{oldID.String(), oldData}, {newID.String(), newData}} {
		if code, _ := env.call("PUT", "/inbox/"+f.id, uploadToken, f.data, nil); code != 201 {
			t.Fatal("upload")
		}
	}
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(filepath.Join(env.inboxDir, oldID.String()+".inb"), old, old)
	os.WriteFile(filepath.Join(env.inboxDir, "notes.txt"), []byte("x"), 0o600)
	os.Chtimes(filepath.Join(env.inboxDir, "notes.txt"), old, old)

	if n := env.srv.expireOld(time.Now()); n != 1 {
		t.Fatalf("expired %d files, want 1", n)
	}
	if _, err := os.Stat(filepath.Join(env.inboxDir, oldID.String()+".inb")); !os.IsNotExist(err) {
		t.Fatal("the old file is still there")
	}
	for _, keep := range []string{newID.String() + ".inb", "notes.txt"} {
		if _, err := os.Stat(filepath.Join(env.inboxDir, keep)); err != nil {
			t.Fatalf("%s was removed: %v", keep, err)
		}
	}
	// The quota counts the freed space at once.
	if code, _ := env.call("GET", "/inbox/"+oldID.String(), pullToken, nil, nil); code != 404 {
		t.Fatalf("an expired file is still served: %d", code)
	}

	// Off: nothing goes.
	off := sealedEnv(t, func(o *serverOpts) { o.maxInboxAge = -1 })
	id, data := off.sealedFile(10)
	off.call("PUT", "/inbox/"+id.String(), uploadToken, data, nil)
	os.Chtimes(filepath.Join(off.inboxDir, id.String()+".inb"), old, old)
	if n := off.srv.expireOld(time.Now()); n != 0 {
		t.Fatal("expiry ran while switched off")
	}
}

// The age limit reaches managed mode: the environment wins over the GUI's setting only when it is set.
func TestExplicitAge(t *testing.T) {
	t.Setenv("NDESD_MAX_INBOX_AGE_DAYS", "")
	if d := explicitAge(-1, defaultMaxInboxAge); d != 0 {
		t.Fatalf("unset must leave the GUI's setting: %v", d)
	}
	if d := explicitAge(5, 5*24*time.Hour); d != 5*24*time.Hour {
		t.Fatalf("flag: %v", d)
	}
	t.Setenv("NDESD_MAX_INBOX_AGE_DAYS", "9")
	if d := explicitAge(-1, 9*24*time.Hour); d != 9*24*time.Hour {
		t.Fatalf("env: %v", d)
	}
}

// L5: bytes admitted to uploads still in flight are not on disk yet, so they come off the free space as well as
// off the byte quota. An upload that fits the free-space margin alone is refused while others hold the room.
func TestFreeSpaceCountsUploadsInFlight(t *testing.T) {
	env := startTestServer(t, defaultServerOpts())
	free, err := env.dirH.freeBytes()
	if err != nil {
		t.Fatal(err)
	}
	const inFlight = 1 << 30
	if free < 2*inFlight {
		t.Skip("needs 2 GiB free")
	}
	// Margin leaves half of inFlight free; uploads in flight already hold all of inFlight.
	bq := &byteQuota{max: 1 << 62, minFree: free - inFlight/2, reserved: inFlight}
	var mu sync.Mutex
	_, err = writeInboxAt(env.dirH, env.reg, &mu, 0, bq, 1024, func(w io.Writer, budget int64) (core.FileID, int64, error) {
		t.Fatal("admitted an upload that does not fit next to the ones in flight")
		return core.FileID{}, 0, nil
	})
	if !errors.Is(err, errNoSpace) {
		t.Fatalf("want errNoSpace, got %v", err)
	}
	if bq.reserved != inFlight {
		t.Fatalf("a refused upload changed the reservation: %d", bq.reserved)
	}
}

// L5: managed mode keeps the same free-space margin as classic mode.
func TestManagedKeepsAFreeSpaceMargin(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	e.ok("POST", "/api/settings", map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2})
	e.ok("POST", "/api/server/start", nil)
	if h := e.m.handler.Load(); h == nil || h.opts.minFreeBytes != defaultMinFreeBytes || h.bytes.minFree != defaultMinFreeBytes {
		t.Fatalf("managed mode free-space margin: %+v", h)
	}
}

// ownerDirect serves one request straight to the handler with the given TCP peer, so the decision rests on the
// peer address alone (no forwarding header is set unless hdr says so).
func ownerDirect(env *testServerEnv, method, path, token, peer string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = peer
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	env.srv.ServeHTTP(w, r)
	return w
}

// R4-X-01: the owner routes fail closed. Without any forwarding header, a direct connection from a public
// address (a public bind) is refused, and so is a peer address that cannot be read; loopback, private,
// link-local and Tailscale peers are served. NDESD_OWNER_PUBLIC=1 opens them to every address.
func TestOwnerRoutesNeedAPeerOnTheOwnersNetworks(t *testing.T) {
	env := sealedEnv(t, nil)
	served := []string{"127.0.0.1:1", "[::1]:1", "192.168.1.9:1", "10.0.0.2:1", "172.16.5.5:1", "100.101.102.103:1",
		"[fd7a:115c:a1e0::1]:1", "[fe80::1]:1", "[::ffff:192.168.1.9]:1"}
	refused := []string{"8.8.8.8:1", "[2001:4860:4860::8888]:1", "100.128.0.1:1", "[::ffff:8.8.8.8]:1", "pipe", "", "8.8.8.8"}
	for _, peer := range served {
		if w := ownerDirect(env, "GET", "/inbox", pullToken, peer, nil, ""); w.Code != 200 {
			t.Errorf("owner call from %q: %d %s", peer, w.Code, w.Body)
		}
	}
	for _, peer := range refused {
		w := ownerDirect(env, "GET", "/inbox", pullToken, peer, nil, "")
		if w.Code != 403 || !strings.Contains(w.Body.String(), "NDESD_OWNER_PUBLIC") {
			t.Errorf("owner call from %q: %d %s", peer, w.Code, w.Body)
		}
		// A device upload and ping stay public.
		if w := ownerDirect(env, "GET", "/v1/ping", uploadToken, peer, nil, ""); peer != "" && w.Code != 204 {
			t.Errorf("ping from %q: %d", peer, w.Code)
		}
	}
	id, data := env.sealedFile(10)
	r := httptest.NewRequest("PUT", "/inbox/"+id.String(), strings.NewReader(string(data)))
	r.RemoteAddr = "8.8.8.8:1"
	r.Header.Set("Authorization", "Bearer "+uploadToken)
	w := httptest.NewRecorder()
	env.srv.ServeHTTP(w, r)
	if w.Code != 201 {
		t.Errorf("upload from a public peer: %d %s", w.Code, w.Body)
	}

	// --owner-via-proxy alone does not open a direct public bind.
	via := sealedEnv(t, func(o *serverOpts) { o.ownerViaProxy = true })
	if w := ownerDirect(via, "GET", "/inbox", pullToken, "8.8.8.8:1", nil, ""); w.Code != 403 {
		t.Errorf("direct public peer with owner-via-proxy: %d", w.Code)
	}
	if w := ownerDirect(via, "GET", "/inbox", pullToken, "127.0.0.1:1", map[string]string{"Cf-Connecting-Ip": "8.8.8.8"}, ""); w.Code != 200 {
		t.Errorf("cloudflared with owner-via-proxy: %d", w.Code)
	}
	// --owner-public opens everything.
	pub := sealedEnv(t, func(o *serverOpts) { o.ownerPublic = true })
	if w := ownerDirect(pub, "GET", "/inbox", pullToken, "8.8.8.8:1", nil, ""); w.Code != 200 {
		t.Errorf("public peer with owner-public: %d", w.Code)
	}
}

// R4-X-01: behind a --trusted-proxies peer, the client it names must be on the owner's networks; the same
// header from an untrusted public peer counts for nothing, and cloudflared on loopback stays refused.
func TestOwnerRoutesJudgeTheClientATrustedProxyNames(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.trustedProxies, _ = parseProxySet("203.0.113.0/24, 127.0.0.1") })
	cases := []struct {
		peer, xff string
		want      int
	}{
		{"203.0.113.5:1", "192.168.1.20", 200},  // a trusted proxy (public address) for a LAN client
		{"203.0.113.5:1", "8.8.8.8", 403},       // the same proxy for an internet client
		{"203.0.113.5:1", "", 403},              // the proxy itself, naming nobody: its address is public
		{"198.51.100.7:1", "192.168.1.20", 403}, // an untrusted public peer cannot name a LAN client
		{"127.0.0.1:1", "100.100.1.2", 200},     // tailscale serve on loopback
	}
	for _, c := range cases {
		var hdr map[string]string
		if c.xff != "" {
			hdr = map[string]string{"X-Forwarded-For": c.xff}
		}
		if w := ownerDirect(env, "GET", "/inbox", pullToken, c.peer, hdr, ""); w.Code != c.want {
			t.Errorf("peer %s xff %q: %d, want %d", c.peer, c.xff, w.Code, c.want)
		}
	}
	if w := ownerDirect(env, "GET", "/inbox", pullToken, "127.0.0.1:1", map[string]string{"Cf-Connecting-Ip": "192.168.1.20"}, ""); w.Code != 403 {
		t.Errorf("cloudflared on loopback: %d", w.Code)
	}
}

// R4-X-02: pairing an owner device (role both) is an owner path: neither the request nor the status that carries
// the token is served through a public proxy or to a public peer. Upload pairing stays public.
func TestBothRolePairingNeedsOwnerIngress(t *testing.T) {
	r := newPairRig(t)
	r.pair.open(time.Hour, roleBoth)
	cloudflare := map[string]string{"Cf-Connecting-Ip": "8.8.8.8"}
	body := func(label, secret string) string {
		return `{"label":"` + label + `","role":"both","secret_hash":"` + secretHash(secret) + `"}`
	}
	if w := ownerDirect(r.env, "POST", "/v1/pair/request", "", "127.0.0.1:1", cloudflare, body("mac", "s")); w.Code != 403 {
		t.Fatalf("both request through cloudflare: %d %s", w.Code, w.Body)
	}
	if w := ownerDirect(r.env, "POST", "/v1/pair/request", "", "8.8.8.8:1", nil, body("mac", "s")); w.Code != 403 {
		t.Fatalf("both request from a public peer: %d %s", w.Code, w.Body)
	}
	// Asked from the LAN and approved; then the status is fetched through the tunnel: no token.
	_, rr, _ := r.request("mac", "both", "s")
	if err := r.pair.approve(rr.ID); err != nil {
		t.Fatal(err)
	}
	for _, via := range []struct {
		peer string
		hdr  map[string]string
	}{{"127.0.0.1:1", cloudflare}, {"127.0.0.1:1", map[string]string{"X-Forwarded-For": "8.8.8.8"}}, {"8.8.8.8:1", nil}} {
		hdr := map[string]string{"X-Pair-Secret": "s"}
		for k, v := range via.hdr {
			hdr[k] = v
		}
		w := ownerDirect(r.env, "GET", "/v1/pair/status/"+rr.ID, "", via.peer, hdr, "")
		if w.Code != 403 || strings.Contains(w.Body.String(), "token") {
			t.Fatalf("both status via %s %v: %d %s", via.peer, via.hdr, w.Code, w.Body)
		}
	}
	// The refusal did not use up the approval: the owner's own network still collects it.
	if c, st := r.status(rr.ID, "s"); c != 200 || st.Token == "" {
		t.Fatalf("collect on the LAN: %d %+v", c, st)
	}

	// Upload pairing through the tunnel works end to end.
	r.pair.open(time.Hour, roleUpload)
	w := ownerDirect(r.env, "POST", "/v1/pair/request", "", "127.0.0.1:1", cloudflare,
		`{"label":"phone","role":"upload","secret_hash":"`+secretHash("p")+`"}`)
	if w.Code != 201 {
		t.Fatalf("upload request through cloudflare: %d %s", w.Code, w.Body)
	}
	var up reqResp
	json.Unmarshal(w.Body.Bytes(), &up)
	if err := r.pair.approve(up.ID); err != nil {
		t.Fatal(err)
	}
	w = ownerDirect(r.env, "GET", "/v1/pair/status/"+up.ID, "", "127.0.0.1:1", map[string]string{"X-Pair-Secret": "p", "Cf-Connecting-Ip": "8.8.8.8"}, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"token"`) {
		t.Fatalf("upload status through cloudflare: %d %s", w.Code, w.Body)
	}
}
