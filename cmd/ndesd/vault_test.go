package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klppl/sendndes/core"
)

const readerToken = "reader-phone-token-0123456789abcdefghij"

// vaultEnv is a server in storage mode vault: the owner (both), a phone that may read (upload+read), one that
// may not (upload), and a pull-only token.
func vaultEnv(t *testing.T) (*testServerEnv, *vaultStore) {
	t.Helper()
	env := sealedEnv(t, nil)
	v, err := openVaultStore(filepath.Join(t.TempDir(), "vault"), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	env.srv.vault = v
	env.srv.setTokens(mustTokens(t,
		"upload phone "+hashHex(uploadToken),
		"upload+read reader "+hashHex(readerToken),
		"pull mac "+hashHex(pullToken),
		"both owner "+hashHex(testBearerToken)))
	return env, v
}

func (e *testServerEnv) object(n int, name string) (core.FileID, []byte) {
	e.t.Helper()
	data := make([]byte, n)
	rand.Read(data)
	var buf bytes.Buffer
	id, err := core.EncryptObject(&buf, e.keys, core.Metadata{Name: name, MTime: 1, Rev: 1, Size: int64(n)}, bytes.NewReader(data))
	if err != nil {
		e.t.Fatal(err)
	}
	return id, buf.Bytes()
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestVaultCopyRolesAndRoundTrip(t *testing.T) {
	env, _ := vaultEnv(t)
	id, obj := env.object(100_000, "photo.jpg")
	rel := core.ObjectPath(id)
	put := "/v1/vault/file/" + rel

	// Only the owner writes.
	for _, tok := range []string{uploadToken, readerToken, pullToken} {
		if code, _ := env.call("PUT", put, tok, obj, nil); code != 403 {
			t.Fatalf("PUT with a non-owner token: %d", code)
		}
	}
	if code, body := env.call("PUT", put, testBearerToken, obj, map[string]string{"X-Ndes-Sha256": sum(obj)}); code != 201 || !strings.Contains(body, sum(obj)) {
		t.Fatalf("owner PUT: %d %s", code, body)
	}
	// Same again: replaced (200), same hash.
	if code, _ := env.call("PUT", put, testBearerToken, obj, nil); code != 200 {
		t.Fatalf("second PUT: %d", code)
	}

	// Who may read: the owner and the reader, not the sender-only phone or the pull token.
	for tok, want := range map[string]int{testBearerToken: 200, readerToken: 200, uploadToken: 403, pullToken: 403} {
		if code, _ := env.call("GET", "/v1/vault/files", tok, nil, nil); code != want {
			t.Fatalf("list with %q: %d, want %d", tok[:6], code, want)
		}
		if code, body := env.call("GET", put, tok, nil, nil); code != want || (want == 200 && body != string(obj)) {
			t.Fatalf("GET with %q: %d, want %d", tok[:6], code, want)
		}
	}
	code, body := env.call("GET", "/v1/vault/files", readerToken, nil, nil)
	var list struct {
		Files []vaultEntry `json:"files"`
		Bytes int64        `json:"bytes"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Files) != 1 ||
		list.Files[0] != (vaultEntry{Path: rel, Size: int64(len(obj)), SHA256: sum(obj)}) || list.Bytes != int64(len(obj)) {
		t.Fatalf("list: %d %s", code, body)
	}

	// Range requests: a reader streams one chunk at a time.
	resp, got := env.doReq("GET", put, map[string][]string{"Authorization": {"Bearer " + readerToken}, "Range": {"bytes=10-19"}}, nil, -1)
	if resp.StatusCode != 206 || !bytes.Equal(got, obj[10:20]) {
		t.Fatalf("range: %d %d bytes", resp.StatusCode, len(got))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("vault files must not be cached by a proxy")
	}

	// The index carries the header, enough to decrypt the name, and the reader can open the object with VK.
	code, body = env.call("GET", "/v1/vault/index", readerToken, nil, nil)
	var idx vaultIndex
	if code != 200 || json.Unmarshal([]byte(body), &idx) != nil || len(idx.Objects) != 1 {
		t.Fatalf("index: %d %s", code, body)
	}
	header, _ := base64.StdEncoding.DecodeString(idx.Objects[0].Header)
	if !bytes.HasPrefix(obj, header) || len(header) < core.ObjectFixedHeaderSize+540 {
		t.Fatalf("index header is not the object's header (%d bytes)", len(header))
	}
	info, err := core.ReadObjectInfo(bytes.NewReader(obj), int64(len(obj)), id, env.keys)
	if err != nil || info.Meta.Name != "photo.jpg" {
		t.Fatalf("object does not open with VK: %v", err)
	}

	// Delete: owner only.
	if code, _ := env.call("DELETE", put, readerToken, nil, nil); code != 403 {
		t.Fatalf("reader DELETE: %d", code)
	}
	if code, _ := env.call("DELETE", put, testBearerToken, nil, nil); code != 204 {
		t.Fatalf("owner DELETE: %d", code)
	}
	if code, _ := env.call("DELETE", put, testBearerToken, nil, nil); code != 404 {
		t.Fatalf("second DELETE: %d", code)
	}
}

func TestVaultCopyRefusesBadFiles(t *testing.T) {
	env, v := vaultEnv(t)
	id, obj := env.object(5000, "a.txt")
	rel := core.ObjectPath(id)
	other, _ := env.object(10, "b")

	cases := []struct {
		name, path string
		body       []byte
		hdr        map[string]string
		want       int
	}{
		{"object under another id", "/v1/vault/file/" + core.ObjectPath(other), obj, nil, 400},
		{"truncated object", "/v1/vault/file/" + rel, obj[:len(obj)-5], nil, 400},
		{"trailing bytes", "/v1/vault/file/" + rel, append(append([]byte{}, obj...), 0), nil, 400},
		{"wrong digest", "/v1/vault/file/" + rel, obj, map[string]string{"X-Ndes-Sha256": strings.Repeat("0", 64)}, 400},
		{"bad digest header", "/v1/vault/file/" + rel, obj, map[string]string{"X-Ndes-Sha256": "xyz"}, 400},
		{"not a vault path", "/v1/vault/file/objects/zz/" + id.String() + ".obj", obj, nil, 400},
		{"traversal", "/v1/vault/file/../tokens", obj, nil, 400},
		{"junk name", "/v1/vault/file/.DS_Store", obj, nil, 400},
		{"record of wrong size", "/v1/vault/file/" + core.RecordPath(id), obj[:100], nil, 413},
		{"config that is not one", "/v1/vault/file/vault.json", []byte(`["v",4]`), nil, 400},
		{"config that is not JSON", "/v1/vault/file/vault.json", []byte(`v=4`), nil, 400},
	}
	for _, c := range cases {
		if code, body := env.call("PUT", c.path, testBearerToken, c.body, c.hdr); code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, code, body, c.want)
		}
	}
	if files, _, _ := v.list(); len(files) != 0 {
		t.Fatalf("refused uploads left files: %v", files)
	}
	assertNoVaultTemps(t, v)

	// A real vault.json and a record are accepted; a different record under the same id is refused.
	cfg, err := os.ReadFile("../../testvectors/vault/vault.json")
	if err != nil {
		t.Fatal(err)
	}
	if code, body := env.call("PUT", "/v1/vault/file/vault.json", testBearerToken, cfg, nil); code != 201 {
		t.Fatalf("vault.json: %d %s", code, body)
	}
	rid, rec, err := core.SealRecord(env.keys, core.Record{Type: core.RecordTombstone, Object: id})
	if err != nil {
		t.Fatal(err)
	}
	rpath := "/v1/vault/file/" + core.RecordPath(rid)
	if code, _ := env.call("PUT", rpath, testBearerToken, rec, nil); code != 201 {
		t.Fatalf("record: %d", code)
	}
	if code, _ := env.call("PUT", rpath, testBearerToken, rec, nil); code != 200 {
		t.Fatalf("same record again: %d", code)
	}
	changed := append([]byte{}, rec...)
	changed[len(changed)-1] ^= 1
	if code, _ := env.call("PUT", rpath, testBearerToken, changed, nil); code != 409 {
		t.Fatalf("different record under the same id: %d", code)
	}
	code, body := env.call("GET", "/v1/vault/index", readerToken, nil, nil)
	var idx vaultIndex
	if code != 200 || json.Unmarshal([]byte(body), &idx) != nil || idx.Config == "" || len(idx.Records) != 1 {
		t.Fatalf("index: %d %s", code, body)
	}
	assertNoVaultTemps(t, v)
}

func assertNoVaultTemps(t *testing.T, v *vaultStore) {
	t.Helper()
	_ = filepath.Walk(v.dirPath, func(p string, fi os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, core.PartSuffix) {
			t.Errorf("temp file left: %s", p)
		}
		return nil
	})
}

func TestVaultCopyOffMeansNotFound(t *testing.T) {
	env := sealedEnv(t, nil)
	if code, body := env.call("GET", "/v1/vault/files", testBearerToken, nil, nil); code != 404 || !strings.Contains(body, "storage mode inbox") {
		t.Fatalf("vault routes with storage inbox: %d %s", code, body)
	}
}

func TestVaultCopyIsAnOwnerRoute(t *testing.T) {
	for _, p := range []string{"/v1/vault/files", "/v1/vault/index", "/v1/vault/file/vault.json", "/v1/vault/handover", "/v1/vault/handover/00"} {
		for _, m := range []string{"GET", "PUT", "DELETE", "POST"} {
			if !ownerPath(p, m) {
				t.Errorf("%s %s must be served only on the owner's networks", m, p)
			}
		}
	}
	env, _ := vaultEnv(t)
	req := httptestRequest("GET", "/v1/vault/files", readerToken)
	req.RemoteAddr = "203.0.113.9:4444"
	w := httptest.NewRecorder()
	env.srv.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("a reader on the internet: %d", w.Code)
	}
}

func TestVaultHandover(t *testing.T) {
	env, v := vaultEnv(t)
	var clock = time.Now()
	v.now = func() time.Time { return clock }
	id := strings.Repeat("ab", 16)
	blob := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 60))
	body := func(label string) []byte {
		b, _ := json.Marshal(map[string]string{"id": id, "label": label, "blob": blob})
		return b
	}
	// Only the owner leaves one, and only for a device that may read.
	if code, _ := env.call("POST", "/v1/vault/handover", readerToken, body("reader"), nil); code != 403 {
		t.Fatalf("reader POST: %d", code)
	}
	if code, _ := env.call("POST", "/v1/vault/handover", testBearerToken, body("phone"), nil); code != 409 {
		t.Fatalf("handover for a device without read: %d", code)
	}
	if code, b := env.call("POST", "/v1/vault/handover", testBearerToken, body("reader"), nil); code != 201 || !strings.Contains(b, `"expires_in":120`) {
		t.Fatalf("owner POST: %d %s", code, b)
	}
	// Another device's token gets nothing; the reader gets it once.
	if code, _ := env.call("GET", "/v1/vault/handover/"+id, uploadToken, nil, nil); code != 403 {
		t.Fatalf("sender-only token: %d", code)
	}
	if code, _ := env.call("GET", "/v1/vault/handover/"+id, testBearerToken, nil, nil); code != 403 {
		t.Fatalf("owner fetching a handover: %d", code)
	}
	if code, b := env.call("GET", "/v1/vault/handover/"+id, readerToken, nil, nil); code != 200 || !strings.Contains(b, blob) {
		t.Fatalf("reader GET: %d %s", code, b)
	}
	if code, _ := env.call("GET", "/v1/vault/handover/"+id, readerToken, nil, nil); code != 404 {
		t.Fatalf("second GET: %d", code)
	}
	// Expiry: two minutes.
	env.call("POST", "/v1/vault/handover", testBearerToken, body("reader"), nil)
	clock = clock.Add(handoverTTL)
	if code, _ := env.call("GET", "/v1/vault/handover/"+id, readerToken, nil, nil); code != 404 {
		t.Fatalf("expired handover: %d", code)
	}
}

func TestSetReadRewritesRole(t *testing.T) {
	dir := t.TempDir()
	var applied *tokenSet
	store := newTokenStore(filepath.Join(dir, "tokens"), func(ts *tokenSet) { applied = ts })
	var h [32]byte
	for i, l := range []string{"phone", "owner", "mac"} {
		h[0] = byte(i + 1)
		role := map[string]tokenRole{"phone": roleUpload, "owner": roleBoth, "mac": rolePull}[l]
		if err := store.add(role, l, h); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := store.setRead("phone", true); err != nil || r != roleUpload|roleRead {
		t.Fatalf("grant: %v %v", r, err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "tokens"))
	if !strings.Contains(string(data), "upload+read phone ") {
		t.Fatalf("tokens file: %s", data)
	}
	if role, _, _ := applied.lookup3hash("phone"); !role.canReadVault() || !role.canUpload() || role.canPull() {
		t.Fatalf("applied role: %v", role)
	}
	if r, err := store.setRead("phone", false); err != nil || r != roleUpload {
		t.Fatalf("withdraw: %v %v", r, err)
	}
	if _, err := store.setRead("owner", false); err != errOwnerReads {
		t.Fatalf("owner: %v", err)
	}
	if _, err := store.setRead("mac", true); err != errPullCannotRead {
		t.Fatalf("pull: %v", err)
	}
	if _, err := store.setRead("nobody", true); err != errPairUnknown {
		t.Fatalf("unknown: %v", err)
	}
	devs := store.devices()
	for _, d := range devs {
		if d.Label == "owner" && !d.Read || d.Label == "phone" && d.Read {
			t.Fatalf("devices: %+v", devs)
		}
	}
}

// A pairing request can only ask for upload or both: read is granted afterwards, by the owner.
func TestPairingCannotAskForRead(t *testing.T) {
	p := newPairing(newTokenStore(filepath.Join(t.TempDir(), "tokens"), func(*tokenSet) {}))
	p.open(time.Minute, roleUpload)
	hash := strings.Repeat("a", 64)
	for _, role := range []string{"read", "upload+read", "pull"} {
		if _, _, err := p.request("x", role, hash, "c"); err != errPairBad {
			t.Fatalf("request for %s: %v", role, err)
		}
	}
}

func (t *tokenSet) lookup3hash(label string) (tokenRole, string, bool) {
	for _, e := range t.entries {
		if e.label == label {
			return e.role, e.label, true
		}
	}
	return 0, "", false
}

func httptestRequest(method, path, token string) *http.Request {
	r, _ := http.NewRequest(method, "http://127.0.0.1:8485"+path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

// In storage mode vault a reader may list and fetch inbox files (it holds the vault key, so it can show files
// still waiting for the Mac), but never delete them; the sender-only phone may do neither.
func TestReaderSeesTheInbox(t *testing.T) {
	env, _ := vaultEnv(t)
	id, file := env.sealedFile(50_000)
	if code, _ := env.call("PUT", "/inbox/"+id.String(), uploadToken, file, nil); code != 201 {
		t.Fatalf("upload: %d", code)
	}
	for tok, want := range map[string]int{readerToken: 200, pullToken: 200, testBearerToken: 200, uploadToken: 403} {
		if code, body := env.call("GET", "/inbox", tok, nil, nil); code != want || (want == 200 && !strings.Contains(body, id.String())) {
			t.Fatalf("list with %s: %d %s", tok[:6], code, body)
		}
		if code, body := env.call("GET", "/inbox/"+id.String(), tok, nil, nil); code != want || (want == 200 && body != string(file)) {
			t.Fatalf("get with %s: %d", tok[:6], code)
		}
	}
	if code, _ := env.call("DELETE", "/inbox/"+id.String(), readerToken, nil, nil); code != 403 {
		t.Fatalf("a reader deleted an inbox file: %d", code)
	}
	// The index carries the waiting file's header, so a reader can list it without downloading it.
	code, body := env.call("GET", "/v1/vault/index", readerToken, nil, nil)
	var idx vaultIndex
	if code != 200 || json.Unmarshal([]byte(body), &idx) != nil || len(idx.Inbox) != 1 {
		t.Fatalf("index: %d %s", code, body)
	}
	h, _ := base64.StdEncoding.DecodeString(idx.Inbox[0].Header)
	n, err := core.InboxHeaderSize(file)
	if err != nil || idx.Inbox[0].Path != id.String()+".inb" || idx.Inbox[0].Size != int64(len(file)) || !bytes.Equal(h, file[:n]) {
		t.Fatalf("inbox entry: %+v (header %d bytes, want %d: %v)", idx.Inbox[0], len(h), n, err)
	}
}

// Without the vault copy, read access means nothing for the inbox either.
func TestReaderSeesNoInboxInInboxMode(t *testing.T) {
	env := sealedEnv(t, nil)
	env.srv.setTokens(mustTokens(t, "upload+read reader "+hashHex(readerToken)))
	if code, _ := env.call("GET", "/inbox", readerToken, nil, nil); code != 403 {
		t.Fatalf("inbox mode reader list: %d", code)
	}
}
