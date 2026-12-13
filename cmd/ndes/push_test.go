package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// mockVaultServer is the vault part of ndesd in storage mode vault, as far as push needs it.
type mockVaultServer struct {
	mu      sync.Mutex
	token   string
	files   map[string][]byte
	puts    int
	deletes int
	off     bool
}

func (m *mockVaultServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+m.token {
		w.WriteHeader(401)
		return
	}
	if m.off {
		w.WriteHeader(404)
		return
	}
	switch {
	case r.URL.Path == "/v1/vault/files" && r.Method == "GET":
		type entry struct {
			Path   string `json:"path"`
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		}
		out := []entry{}
		for p, b := range m.files {
			s := sha256.Sum256(b)
			out = append(out, entry{p, int64(len(b)), hex.EncodeToString(s[:])})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
		json.NewEncoder(w).Encode(map[string]any{"files": out})
	case strings.HasPrefix(r.URL.Path, "/v1/vault/file/") && r.Method == "PUT":
		b, _ := io.ReadAll(r.Body)
		s := sha256.Sum256(b)
		if int64(len(b)) != r.ContentLength || r.Header.Get("X-Ndes-Sha256") != hex.EncodeToString(s[:]) {
			w.WriteHeader(400)
			return
		}
		m.files[strings.TrimPrefix(r.URL.Path, "/v1/vault/file/")] = b
		m.puts++
		w.WriteHeader(201)
	case strings.HasPrefix(r.URL.Path, "/v1/vault/file/") && r.Method == "DELETE":
		p := strings.TrimPrefix(r.URL.Path, "/v1/vault/file/")
		if _, ok := m.files[p]; !ok {
			w.WriteHeader(404)
			return
		}
		delete(m.files, p)
		m.deletes++
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
	}
}

func withPushHandler(t *testing.T, h http.Handler) string {
	t.Helper()
	prev := pushTestTransport
	pushTestTransport = handlerRoundTripper{h: h}
	t.Cleanup(func() { pushTestTransport = prev })
	return "http://127.0.0.1:8485"
}

// vaultFiles reads every vault file (vault.json, objects, records) of dir.
func vaultFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == "vault.json" || strings.HasSuffix(rel, ".obj") || strings.HasSuffix(rel, ".rec") {
			b, _ := os.ReadFile(p)
			out[filepath.ToSlash(rel)] = b
		}
		return nil
	})
	return out
}

func sameFiles(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if string(b[k]) != string(v) {
			return false
		}
	}
	return true
}

func TestPushMirrorsTheVault(t *testing.T) {
	pass := "push-test-passphrase-long"
	vaultDir, _, _, token := setupPullVault(t, pass)
	src := filepath.Join(t.TempDir(), "a.txt")
	os.WriteFile(src, []byte("hello"), 0o600)
	if code, _, e := runInProcess([]string{"add", src, "--vault", vaultDir, "--passphrase-stdin"}, pass+"\n"); code != 0 {
		t.Fatal(e)
	}
	srv := &mockVaultServer{token: token, files: map[string][]byte{}}
	url := withPushHandler(t, srv)
	cache := filepath.Join(t.TempDir(), "push.cache")
	push := func(extra ...string) (int, string, string) {
		return runInProcess(append([]string{"push", "--vault", vaultDir, "--server", url, "--token-stdin", "--cache", cache, "--json"}, extra...), token+"\n")
	}

	code, out, e := push()
	if code != 0 || !strings.Contains(out, `"type":"end"`) {
		t.Fatalf("first push: %d %s %s", code, out, e)
	}
	if !sameFiles(srv.files, vaultFiles(t, vaultDir)) {
		t.Fatalf("server copy differs after the first push: %v", keys(srv.files))
	}
	if fi, err := os.Stat(cache); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("cache file: %v", err)
	}

	// Nothing changed: nothing is sent.
	before := srv.puts
	if code, out, _ := push(); code != 0 || srv.puts != before || !strings.Contains(out, `"upload":0`) {
		t.Fatalf("second push sent %d files: %s", srv.puts-before, out)
	}

	// Delete the file: its object goes from the server, its tombstone record arrives.
	code, out, e = runInProcess([]string{"ls", "--vault", vaultDir, "--passphrase-stdin", "--json"}, pass+"\n")
	var id string
	for _, line := range strings.Split(out, "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["type"] == "file" {
			id, _ = rec["id"].(string)
		}
	}
	if code != 0 || id == "" {
		t.Fatalf("ls: %s %s", out, e)
	}
	if code, _, e := runInProcess([]string{"rm", id, "--vault", vaultDir, "--passphrase-stdin"}, pass+"\n"); code != 0 {
		t.Fatal(e)
	}
	if code, out, e := push(); code != 0 || !strings.Contains(out, `"type":"deleted"`) {
		t.Fatalf("push after rm: %s %s", out, e)
	}
	if !sameFiles(srv.files, vaultFiles(t, vaultDir)) {
		t.Fatal("server copy differs after rm")
	}

	// Dry run changes nothing.
	srv.files["objects/ab/abababababababababababababababab.obj"] = []byte("stale")
	n := len(srv.files)
	if code, out, _ := push("--dry-run"); code != 0 || len(srv.files) != n || !strings.Contains(out, `"delete":1`) {
		t.Fatalf("dry run: %s", out)
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestPushRefusesMassDeleteAndReportsModeInbox(t *testing.T) {
	pass := "push-test-passphrase-long"
	vaultDir, _, _, token := setupPullVault(t, pass)
	srv := &mockVaultServer{token: token, files: map[string][]byte{}}
	for i := 0; i < 30; i++ {
		srv.files["objects/"+strings.Repeat(hex.EncodeToString([]byte{byte(i)}), 1)+"/"+strings.Repeat(hex.EncodeToString([]byte{byte(i)}), 16)+".obj"] = []byte{byte(i)}
	}
	url := withPushHandler(t, srv)
	args := []string{"push", "--vault", vaultDir, "--server", url, "--token-stdin", "--json"}
	code, out, _ := runInProcess(args, token+"\n")
	if code == 0 || !strings.Contains(out, `"code":"mass-delete"`) || srv.deletes != 0 || srv.puts != 0 {
		t.Fatalf("mass delete not refused: %d %s (deleted %d)", code, out, srv.deletes)
	}
	if code, _, e := runInProcess(append(args, "--allow-mass-delete"), token+"\n"); code != 0 || srv.deletes != 30 {
		t.Fatalf("--allow-mass-delete: %s", e)
	}

	srv.off = true
	if code, out, _ := runInProcess(args, token+"\n"); code == 0 || !strings.Contains(out, `"code":"not-offered"`) {
		t.Fatalf("storage mode inbox: %s", out)
	}
	srv.off = false
	if code, out, _ := runInProcess(args, "wrong-token\n"); code == 0 || !strings.Contains(out, `"code":"unauthorized"`) {
		t.Fatalf("wrong token: %s", out)
	}
	// No key is ever read.
	if code, _, _ := runInProcess(append(args, "--passphrase-stdin"), "x\n"+token+"\n"); code == 0 {
		t.Fatal("push accepted a passphrase")
	}
}
