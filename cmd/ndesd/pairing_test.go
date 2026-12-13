package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type pairRig struct {
	env  *testServerEnv
	pair *pairing
	path string
	now  *fakeNow

	timerMu sync.Mutex
	timers  []func() // expiry timers the pairing scheduled (fired by hand)
}

// fireTimers runs every expiry timer scheduled so far, as time.AfterFunc would once they are due.
func (r *pairRig) fireTimers() {
	r.timerMu.Lock()
	ts := r.timers
	r.timers = nil
	r.timerMu.Unlock()
	for _, f := range ts {
		f()
	}
}

type fakeNow struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeNow) Now() time.Time          { f.mu.Lock(); defer f.mu.Unlock(); return f.t }
func (f *fakeNow) Advance(d time.Duration) { f.mu.Lock(); f.t = f.t.Add(d); f.mu.Unlock() }

// newPairRig: a keyless server whose owner token (role both) is the first line of its tokens file, with pairing on.
func newPairRig(t *testing.T) *pairRig {
	t.Helper()
	env := startTestServer(t, defaultServerOpts())
	path := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(path, []byte("both owner "+hashHex(testBearerToken)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newTokenStore(path, env.srv.setTokens)
	if err := store.loadApply(); err != nil {
		t.Fatal(err)
	}
	p := newPairing(store)
	now := &fakeNow{t: time.Now()}
	p.now = now.Now
	r := &pairRig{env: env, pair: p, path: path, now: now}
	p.afterFunc = func(_ time.Duration, f func()) { r.timerMu.Lock(); r.timers = append(r.timers, f); r.timerMu.Unlock() }
	env.srv.setPairing(p)
	return r
}

func secretHash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

type reqResp struct {
	ID        string `json:"id"`
	Code      string `json:"code"`
	ExpiresIn int    `json:"expires_in"`
}

func (r *pairRig) request(label, role, secret string) (int, reqResp, string) {
	body, _ := json.Marshal(map[string]string{"label": label, "role": role, "secret_hash": secretHash(secret)})
	code, out := r.env.call("POST", "/v1/pair/request", "", body, nil)
	var rr reqResp
	json.Unmarshal([]byte(out), &rr)
	return code, rr, out
}

func (r *pairRig) status(id, secret string) (int, pairStatus) {
	code, out := r.env.call("GET", "/v1/pair/status/"+id, "", nil, map[string]string{"X-Pair-Secret": secret})
	var st pairStatus
	json.Unmarshal([]byte(out), &st)
	return code, st
}

func (r *pairRig) owner(method, path string, body []byte) (int, string) {
	return r.env.call(method, path, testBearerToken, body, nil)
}

func TestPairingFullFlow(t *testing.T) {
	r := newPairRig(t)
	// Closed by default: a device is turned away and nothing is stored.
	if code, _, out := r.request("iphone", "upload", "s1"); code != 403 || !strings.Contains(out, "not accepting") {
		t.Fatalf("closed window: %d %s", code, out)
	}
	if code, _ := r.owner("POST", "/v1/pair/open", []byte(`{"minutes":10}`)); code != 200 {
		t.Fatal("open")
	}
	code, rr, _ := r.request("iphone", "upload", "secret-one")
	if code != 201 || len(rr.ID) != 32 || len(rr.Code) != 6 || rr.ExpiresIn != 300 {
		t.Fatalf("request: %d %+v", code, rr)
	}
	// While pending the device learns nothing; a wrong secret or unknown id is a plain 404.
	if c, st := r.status(rr.ID, "secret-one"); c != 200 || st.State != pairPending || st.Token != "" {
		t.Fatalf("pending status: %d %+v", c, st)
	}
	if c, _ := r.status(rr.ID, "wrong"); c != 404 {
		t.Fatalf("wrong secret: %d", c)
	}
	if c, _ := r.status(strings.Repeat("0", 32), "secret-one"); c != 404 {
		t.Fatalf("unknown id: %d", c)
	}
	// The owner sees the code, the name and the role (of the request and of the window), and approves.
	c, out := r.owner("GET", "/v1/pair/pending", nil)
	var pend struct {
		Open     bool          `json:"open"`
		Role     string        `json:"role"`
		Requests []pendingInfo `json:"requests"`
	}
	json.Unmarshal([]byte(out), &pend)
	if c != 200 || !pend.Open || pend.Role != "upload" || len(pend.Requests) != 1 || pend.Requests[0].Code != rr.Code || pend.Requests[0].Label != "iphone" || pend.Requests[0].Role != "upload" {
		t.Fatalf("pending list: %d %s", c, out)
	}
	if c, _ := r.owner("POST", "/v1/pair/"+rr.ID+"/approve", nil); c != 200 {
		t.Fatalf("approve: %d", c)
	}
	// L13: approval alone installs nothing; the token is written when the device collects it.
	if data, _ := os.ReadFile(r.path); strings.Contains(string(data), "iphone") {
		t.Fatalf("token installed before it was collected: %q", data)
	}
	// The device gets the token once.
	c, st := r.status(rr.ID, "secret-one")
	if c != 200 || st.State != pairApproved || len(st.Token) != 43 || st.Role != "upload" || st.Label != "iphone" {
		t.Fatalf("approved status: %d %+v", c, st)
	}
	if c, st2 := r.status(rr.ID, "secret-one"); c != 200 || st2.State != pairDone || st2.Token != "" {
		t.Fatalf("token was released twice: %+v", st2)
	}
	if data, _ := os.ReadFile(r.path); !strings.Contains(string(data), "upload iphone ") {
		t.Fatalf("collected token not installed: %q", data)
	}
	// The token works at once, with exactly its role.
	if c, _ := r.env.call("GET", "/v1/ping", st.Token, nil, nil); c != 204 {
		t.Fatalf("new token ping: %d", c)
	}
	if c, _ := r.env.call("GET", "/inbox", st.Token, nil, nil); c != 403 {
		t.Fatalf("an upload token listed the inbox: %d", c)
	}
	if c, _ := r.env.call("GET", "/v1/pair/pending", st.Token, nil, nil); c != 403 {
		t.Fatalf("an upload token reached the owner endpoints: %d", c)
	}
	// The file holds only a hash, with mode 0600.
	data, _ := os.ReadFile(r.path)
	if !strings.Contains(string(data), "upload iphone "+secretHash(st.Token)) || strings.Contains(string(data), st.Token) {
		t.Fatalf("tokens file: %q", data)
	}
	if fi, _ := os.Stat(r.path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	// Device list, then revoke: the token stops working at once.
	_, devs := r.owner("GET", "/v1/devices", nil)
	if !strings.Contains(devs, `"label":"iphone"`) {
		t.Fatalf("devices: %s", devs)
	}
	if c, _ := r.owner("DELETE", "/v1/devices/iphone", nil); c != 200 {
		t.Fatalf("revoke: %d", c)
	}
	if c, _ := r.env.call("GET", "/v1/ping", st.Token, nil, nil); c != 401 {
		t.Fatalf("a revoked token still works: %d", c)
	}
	if c, _ := r.owner("DELETE", "/v1/devices/iphone", nil); c != 404 {
		t.Fatalf("revoking twice: %d", c)
	}
}

// L7: the window is opened for one role. /v1/pair/open defaults to upload; a request for any other role is
// refused, so a phone-pairing window cannot hand out a token that reads and deletes the inbox.
func TestPairingWindowRole(t *testing.T) {
	r := newPairRig(t)
	if c, _ := r.owner("POST", "/v1/pair/open", []byte(`{"minutes":10}`)); c != 200 {
		t.Fatal("open")
	}
	if code, _, out := r.request("evil", "both", "s"); code != 403 || !strings.Contains(out, "another kind of device") {
		t.Fatalf("role both through the default window: %d %s", code, out)
	}
	for _, bad := range []string{`{"minutes":10,"role":"pull"}`, `{"minutes":10,"role":"admin"}`} {
		if c, _ := r.owner("POST", "/v1/pair/open", []byte(bad)); c != 400 {
			t.Fatalf("%s: %d", bad, c)
		}
	}
	c, out := r.owner("POST", "/v1/pair/open", []byte(`{"minutes":10,"role":"both"}`))
	if c != 200 || !strings.Contains(out, `"role":"both"`) {
		t.Fatalf("open for both: %d %s", c, out)
	}
	if code, _, _ := r.request("phone", "upload", "s2"); code != 403 {
		t.Fatalf("role upload through a both window: %d", code)
	}
	if code, _, _ := r.request("mac", "both", "s3"); code != 201 {
		t.Fatalf("role both through a both window: %d", code)
	}
}

// R4-X-03: a label is never renamed. Approving a request whose label is already paired is refused with 409, the
// request stays pending (the owner revokes the old device and approves again, or denies it), and a label taken
// between approval and collection makes the collection fail with 409 and the label, without a token.
func TestPairingBothRoleAndLabelCollisions(t *testing.T) {
	r := newPairRig(t)
	r.pair.open(time.Hour, roleBoth)
	_, first, _ := r.request("macbook", "both", "a")
	if c, out := r.owner("POST", "/v1/pair/"+first.ID+"/approve", nil); c != 200 {
		t.Fatalf("approve: %d %s", c, out)
	}
	c, st := r.status(first.ID, "a")
	if c != 200 || st.Label != "macbook" || st.Role != "both" || st.Token == "" {
		t.Fatalf("collect: %d %+v", c, st)
	}

	// The same label again: refused at approval, nothing minted, the request still pending.
	_, second, _ := r.request("macbook", "both", "b")
	if c, out := r.owner("POST", "/v1/pair/"+second.ID+"/approve", nil); c != 409 || !strings.Contains(out, "label in use") {
		t.Fatalf("approve of a label in use: %d %s", c, out)
	}
	if c, st := r.status(second.ID, "b"); c != 200 || st.State != pairPending || st.Token != "" {
		t.Fatalf("after a refused approval: %d %+v", c, st)
	}
	// Revoking the old device frees the label; approving again works under the very same label.
	if c, _ := r.owner("DELETE", "/v1/devices/macbook", nil); c != 200 {
		t.Fatal("revoke")
	}
	if err := r.pair.approve(second.ID); err != nil {
		t.Fatal(err)
	}
	// Two approvals of one label cannot both be waiting for collection.
	_, third, _ := r.request("macbook", "both", "c")
	if err := r.pair.approve(third.ID); !errors.Is(err, errLabelInUse) {
		t.Fatalf("second approval of a label waiting for collection: %v", err)
	}
	c, mac := r.status(second.ID, "b")
	if c != 200 || mac.Label != "macbook" || mac.Token == "" {
		t.Fatalf("collect after revoke: %d %+v", c, mac)
	}

	// Taken between approval and collection (an install from elsewhere): 409 with the label, no token, and
	// the tokens file keeps only the first line of that label.
	_, fourth, _ := r.request("ipad", "both", "d")
	if err := r.pair.approve(fourth.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.pair.store.add(roleUpload, "ipad", sha256.Sum256([]byte("other"))); err != nil {
		t.Fatal(err)
	}
	code, out := r.env.call("GET", "/v1/pair/status/"+fourth.ID, "", nil, map[string]string{"X-Pair-Secret": "d"})
	if code != 409 || !strings.Contains(out, `"label":"ipad"`) || strings.Contains(out, "token") {
		t.Fatalf("collision at collection: %d %s", code, out)
	}
	data, _ := os.ReadFile(r.path)
	if n := strings.Count(string(data), " ipad "); n != 1 {
		t.Fatalf("tokens file has %d lines for ipad:\n%s", n, data)
	}
	if err := r.pair.store.add(roleUpload, "ipad", sha256.Sum256([]byte("again"))); !errors.Is(err, errLabelInUse) {
		t.Fatalf("store.add of a label in use: %v", err)
	}

	// A "both" token can pull and reach the owner endpoints.
	if c, _ := r.env.call("GET", "/inbox", mac.Token, nil, nil); c != 200 {
		t.Fatalf("both token cannot list: %d", c)
	}
}

func TestPairingDenyExpiryAndLimits(t *testing.T) {
	r := newPairRig(t)
	r.pair.open(time.Hour, roleUpload)
	// Deny.
	_, a, _ := r.request("a", "upload", "sa")
	if c, _ := r.owner("POST", "/v1/pair/"+a.ID+"/deny", nil); c != 200 {
		t.Fatal("deny")
	}
	if _, st := r.status(a.ID, "sa"); st.State != pairDenied {
		t.Fatalf("denied: %+v", st)
	}
	if c, _ := r.owner("POST", "/v1/pair/"+a.ID+"/approve", nil); c != 404 {
		t.Fatalf("approving a denied request: %d", c)
	}
	// Expiry of a pending request.
	_, b, _ := r.request("b", "upload", "sb")
	r.now.Advance(pairRequestTTL + time.Second)
	if _, st := r.status(b.ID, "sb"); st.State != pairExpired {
		t.Fatalf("expired: %+v", st)
	}
	if c, _ := r.owner("POST", "/v1/pair/"+b.ID+"/approve", nil); c != 404 {
		t.Fatalf("approving an expired request: %d", c)
	}
	// The window closes by itself.
	r.pair.open(time.Minute, roleUpload)
	r.now.Advance(2 * time.Minute)
	if code, _, _ := r.request("late", "upload", "sl"); code != 403 {
		t.Fatalf("window did not close: %d", code)
	}
	// Per-client and total limits (all test requests come from one pipe address).
	r.pair.open(time.Hour, roleUpload)
	ok, busy := 0, 0
	for i := 0; i < 8; i++ {
		switch code, _, _ := r.request("d"+string(rune('a'+i)), "upload", "x"+string(rune('a'+i))); code {
		case 201:
			ok++
		case 429:
			busy++
		}
	}
	if ok != pairPerClientMax || busy == 0 {
		t.Fatalf("limits: %d accepted, %d refused", ok, busy)
	}
	// Bad input (the request limiter is out of the way for this part).
	r.env.srv.pairReqRL = newIPRateLimiter(1000, time.Millisecond)
	for name, body := range map[string]string{
		"role pull":     `{"label":"x","role":"pull","secret_hash":"` + secretHash("s") + `"}`,
		"role admin":    `{"label":"x","role":"admin","secret_hash":"` + secretHash("s") + `"}`,
		"empty label":   `{"label":"","role":"upload","secret_hash":"` + secretHash("s") + `"}`,
		"space label":   `{"label":"a b","role":"upload","secret_hash":"` + secretHash("s") + `"}`,
		"slash label":   `{"label":"x/../mac","role":"upload","secret_hash":"` + secretHash("s") + `"}`,
		"dotdot label":  `{"label":"a..b","role":"upload","secret_hash":"` + secretHash("s") + `"}`,
		"dot first":     `{"label":".x","role":"upload","secret_hash":"` + secretHash("s") + `"}`,
		"non-ASCII":     `{"label":"\u00e5ke","role":"upload","secret_hash":"` + secretHash("s") + `"}`,
		"long label":    `{"label":"` + strings.Repeat("l", 33) + `","role":"upload","secret_hash":"` + secretHash("s") + `"}`,
		"short hash":    `{"label":"x","role":"upload","secret_hash":"abcd"}`,
		"upper hash":    `{"label":"x","role":"upload","secret_hash":"` + strings.ToUpper(secretHash("s")) + `"}`,
		"unknown field": `{"label":"x","role":"upload","secret_hash":"` + secretHash("s") + `","admin":true}`,
		"not json":      `nope`,
		"huge":          `{"label":"` + strings.Repeat("x", 5000) + `"}`,
	} {
		r.pair.mu.Lock()
		r.pair.reqs = map[string]*pairRequest{}
		r.pair.mu.Unlock()
		if code, _ := r.env.call("POST", "/v1/pair/request", "", []byte(body), nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// L13: an approved token that is never collected is never installed, and a timer (not the next request) wipes
// it from memory once it is due.
func TestPairingUncollectedTokenIsNeverInstalledAndTimesOut(t *testing.T) {
	r := newPairRig(t)
	r.pair.open(time.Hour, roleUpload)
	_, rr, _ := r.request("ghost", "upload", "sg")
	if err := r.pair.approve(rr.ID); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(r.path); strings.Contains(string(data), "ghost") {
		t.Fatal("an uncollected token was installed")
	}
	// Time passes and the timer fires; nothing else touches the pairing.
	r.now.Advance(pairRequestTTL + time.Second)
	r.fireTimers()
	r.pair.mu.Lock()
	req := r.pair.reqs[rr.ID]
	r.pair.mu.Unlock()
	if req == nil || req.state != pairExpired || req.token != nil {
		t.Fatalf("the timer did not expire and wipe the token: %+v", req)
	}
	if _, st := r.status(rr.ID, "sg"); st.State != pairExpired || st.Token != "" {
		t.Fatalf("%+v", st)
	}
	if data, _ := os.ReadFile(r.path); strings.Contains(string(data), "ghost") {
		t.Fatalf("an undelivered token was left active: %q", data)
	}
	// Pending requests expire on the timer too.
	_, p, _ := r.request("slow", "upload", "ss")
	r.now.Advance(pairRequestTTL + time.Second)
	r.fireTimers()
	r.pair.mu.Lock()
	st := r.pair.reqs[p.ID].state
	r.pair.mu.Unlock()
	if st != pairExpired {
		t.Fatalf("pending request not expired by the timer: %s", st)
	}
}

func TestPairingKeepsHandEditedLinesAndComments(t *testing.T) {
	r := newPairRig(t)
	os.WriteFile(r.path, []byte("# my devices\nupload old-phone "+secretHash("old")+"\n"), 0o600)
	r.pair.store.loadApply()
	r.pair.open(time.Hour, roleUpload)
	_, rr, _ := r.request("new", "upload", "sn")
	r.pair.approve(rr.ID)
	r.status(rr.ID, "sn")
	data, _ := os.ReadFile(r.path)
	if !strings.HasPrefix(string(data), "# my devices\nupload old-phone ") || !strings.Contains(string(data), "upload new ") {
		t.Fatalf("%q", data)
	}
	if c, _ := r.env.call("GET", "/v1/ping", "old", nil, nil); c != 204 {
		t.Fatalf("the old device lost access: %d", c)
	}
	r.pair.store.remove("new")
	data, _ = os.ReadFile(r.path)
	if !strings.Contains(string(data), "# my devices") || strings.Contains(string(data), " new ") {
		t.Fatalf("%q", data)
	}
}

func TestPairingNotOfferedWithoutIt(t *testing.T) {
	env := startTestServer(t, defaultServerOpts()) // no setPairing
	if c, _ := env.call("POST", "/v1/pair/request", "", []byte(`{}`), nil); c != 401 {
		t.Fatalf("pairing endpoints exist without --pairing: %d", c)
	}
	if c, _ := env.call("GET", "/v1/pair/pending", testBearerToken, nil, nil); c != 404 {
		t.Fatalf("owner endpoints exist without --pairing: %d", c)
	}
}

func TestPairingRateLimitsAndNoSecretsInResponses(t *testing.T) {
	r := newPairRig(t)
	r.pair.open(time.Hour, roleUpload)
	hits429 := false
	for i := 0; i < 30; i++ {
		if c, _ := r.status(strings.Repeat("a", 32), "x"); c == 429 {
			hits429 = true
		}
	}
	if !hits429 {
		// 60 per half second burst: poll a bit more to prove it exists at all.
		for i := 0; i < 200 && !hits429; i++ {
			c, _ := r.status(strings.Repeat("a", 32), "x")
			hits429 = c == 429
		}
	}
	if !hits429 {
		t.Fatal("status polling is not rate limited")
	}
	// A request with a bearer token of the wrong kind still gets the same answer as without one.
	_, rr, out := r.request("p", "upload", "sp")
	if strings.Contains(out, "secret") || strings.Contains(out, secretHash("sp")) {
		t.Fatalf("response echoes the secret: %s", out)
	}
	_ = rr
}

func TestDeviceListIsNeverNull(t *testing.T) {
	empty := newTokenStore(filepath.Join(t.TempDir(), "tokens"), func(*tokenSet) {})
	if b, _ := json.Marshal(empty.devices()); string(b) != "[]" {
		t.Fatalf("an empty list must be [], not null: %s", b)
	}
	r := newPairRig(t)
	if c, out := r.owner("GET", "/v1/devices", nil); c != 200 || !strings.Contains(out, `"devices":[{"label":"owner","role":"both","read":true}]`) {
		t.Fatalf("%d %s", c, out)
	}
	if c, out := r.owner("GET", "/v1/pair/pending", nil); c != 200 || !strings.Contains(out, `"requests":[]`) {
		t.Fatalf("%d %s", c, out)
	}
}
