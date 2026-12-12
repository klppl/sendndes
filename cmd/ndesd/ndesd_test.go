package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/klppl/sendndes/core"
)

const testBearerToken = "0123456789abcdef0123456789abcdef-secret-token"

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8485}
}

func (l *pipeListener) dial() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	c1, c2 := net.Pipe()
	select {
	case l.ch <- loopbackConn{c1}:
		return c2, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}

// loopbackConn makes a pipe look like a connection from 127.0.0.1, so the server sees the peer a local client
// would have (the owner's routes are served only to peers on the owner's networks, R4-X-01).
type loopbackConn struct{ net.Conn }

func (loopbackConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}
}

type testServerEnv struct {
	t        *testing.T
	keys     *core.VaultKeys
	inboxDir string
	dirH     *dirHandle
	reg      *tempRegistry
	srv      *inboxServer
	httpSrv  *http.Server
	ln       *pipeListener
	client   *http.Client
	baseURL  string
	cancel   context.CancelFunc
}

func startTestServer(t *testing.T, opts serverOpts) *testServerEnv {
	t.Helper()
	var vk [core.KeySize]byte
	if _, err := rand.Read(vk[:]); err != nil {
		t.Fatal(err)
	}
	keys, err := core.DeriveVaultKeys(vk)
	if err != nil {
		t.Fatal(err)
	}

	inboxDir := filepath.Join(t.TempDir(), "inbox")
	if err := os.Mkdir(inboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirH, err := openInboxDir(inboxDir, io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	// The server holds no key: env.keys only seal the test files, as a device would.
	ctx, cancel := context.WithCancel(context.Background())
	reg := newTempRegistry()
	srv := newInboxServer(ctx, dirH, reg, opts)
	srv.setTokens(mustTokens(t, "both owner "+hashHex(testBearerToken)))

	ln := newPipeListener()
	httpSrv := newHTTPServer(srv)
	go httpSrv.Serve(ln)

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return ln.dial()
			},
		},
	}

	env := &testServerEnv{
		t:        t,
		keys:     keys,
		inboxDir: inboxDir,
		dirH:     dirH,
		reg:      reg,
		srv:      srv,
		httpSrv:  httpSrv,
		ln:       ln,
		client:   client,
		baseURL:  "http://127.0.0.1:8485",
		cancel:   cancel,
	}
	t.Cleanup(func() {
		cancel()
		srv.waitExpiry()
		_ = httpSrv.Close()
		_ = ln.Close()
		reg.cleanupAll()
		keys.Wipe()
		_ = dirH.Close()
	})
	return env
}

func (e *testServerEnv) doReq(method, path string, headers map[string][]string, body io.Reader, contentLen int64) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.baseURL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testBearerToken)
	for k, vals := range headers {
		req.Header.Del(k)
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if contentLen >= 0 {
		req.ContentLength = contentLen
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp, data
}

// uploadTokens adds n upload tokens with labels of their own (each token may run maxUploadsPerToken uploads
// at once) and returns them.
func (e *testServerEnv) uploadTokens(n int) []string {
	e.t.Helper()
	lines := []string{"both owner " + hashHex(testBearerToken)}
	var toks []string
	for i := 0; i < n; i++ {
		tok := fmt.Sprintf("upload-token-%02d-0123456789abcdefghijklmnop", i)
		toks = append(toks, tok)
		lines = append(lines, fmt.Sprintf("upload phone%d %s", i, hashHex(tok)))
	}
	e.srv.setTokens(mustTokens(e.t, lines...))
	return toks
}

func bearer(tok string) map[string][]string {
	return map[string][]string{"Authorization": {"Bearer " + tok}}
}

func assertNoPartFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".ndes-") || strings.HasSuffix(e.Name(), ".part") {
			t.Fatalf("leftover temp file in inbox directory: %s", e.Name())
		}
	}
}

// H1: the server never seals anything. PUT /inbox (the old server-side sealing with X-Ndes-* metadata headers)
// is gone: it is refused before any byte of the body is read, and nothing is stored.
func TestNoServerSideSealing(t *testing.T) {
	env := startTestServer(t, defaultServerOpts())
	resp, body := env.doReq(http.MethodPut, "/inbox", map[string][]string{
		"X-Ndes-Name": {"secret.pdf"}, "X-Ndes-Dir": {"Private"}, "X-Ndes-Mtime": {"1"},
	}, strings.NewReader("plaintext"), 9)
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET" {
		t.Fatalf("PUT /inbox: %d Allow=%q %s", resp.StatusCode, resp.Header.Get("Allow"), body)
	}
	if ids, _, _ := env.dirH.listInboxIDs(); len(ids) != 0 {
		t.Fatalf("PUT /inbox stored something: %v", ids)
	}
	assertNoPartFiles(t, env.inboxDir)
	// The handler has no place for a key: newInboxServer takes none, and the struct has no key field.
	for _, f := range []string{"inboxPub", "kAuth"} {
		if _, ok := reflect.TypeOf(inboxServer{}).FieldByName(f); ok {
			t.Fatalf("inboxServer has a %s field again", f)
		}
	}
}

// TestHostileAuthAndRateLimit tests invalid bearer tokens, tokens > 512 bytes
// (D-R2 #2), duplicate Authorization headers, and per-IP rate limiting.
func TestHostileAuthAndRateLimit(t *testing.T) {
	env := startTestServer(t, defaultServerOpts())

	badAuths := [][]string{
		nil,
		{""},
		{"Basic dXNlcjpwYXNz"},
		{"Bearer "},
		{"Bearer wrong-token-0123456789abcdef0123456789abcdef"},
		{"Bearer " + testBearerToken[:len(testBearerToken)-1] + "X"},
		{"Bearer " + testBearerToken + "extra"},
		{"Bearer " + strings.Repeat("a", 513)},                     // D-R2 #2: > 512 bytes rejected before SHA-256
		{"Bearer " + testBearerToken, "Bearer " + testBearerToken}, // duplicate Authorization header
	}

	for i, authVals := range badAuths {
		// Reset rate limiter before each individual case so we test 401 first.
		env.srv.authRL = newIPRateLimiter(100, time.Second)
		req, _ := http.NewRequest(http.MethodGet, env.baseURL+"/inbox", nil)
		for _, v := range authVals {
			req.Header.Add("Authorization", v)
		}
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("case %d (%v): got %d, want 401", i, authVals, resp.StatusCode)
		}
	}

	// Now test rate limiting: with burst 5, the 6th failed attempt from the same IP gets 429.
	env.srv.authRL = newIPRateLimiter(authRateBurst, time.Hour)
	for i := 1; i <= authRateBurst+2; i++ {
		req, _ := http.NewRequest(http.MethodGet, env.baseURL+"/inbox", nil)
		req.Header.Set("Authorization", "Bearer wrong")
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := http.StatusUnauthorized
		if i > authRateBurst {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("attempt %d: got %d, want %d", i, resp.StatusCode, want)
		}
	}
}

// TestHostileStreams covers truncated uploads, oversized uploads (> maxSealedBytes),
// slow uploads stalling past ioTimeout, and concurrency limits.
func TestHostileStreams(t *testing.T) {
	opts := defaultServerOpts()
	opts.maxSealedBytes = 100 * 1024 // 100 KiB
	opts.ioTimeout = 150 * time.Millisecond
	opts.maxConcurrentPUTs = 1
	opts.slotWaitTimeout = 100 * time.Millisecond
	env := startTestServer(t, opts)

	// 1. Oversized upload with known Content-Length.
	bigID, big := env.sealedFile(150 * 1024)
	resp, _ := env.doReq(http.MethodPut, "/inbox/"+bigID.String(), nil, bytes.NewReader(big), int64(len(big)))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("known oversized PUT: got %d, want 413", resp.StatusCode)
	}

	// 2. Chunked upload (ContentLength == -1): refused, the size must be declared up front.
	resp, _ = env.doReq(http.MethodPut, "/inbox/"+bigID.String(), nil, io.LimitReader(bytes.NewReader(big), 50*1024), -1)
	if resp.StatusCode != http.StatusLengthRequired {
		t.Fatalf("chunked PUT: got %d, want 411", resp.StatusCode)
	}
	assertNoPartFiles(t, env.inboxDir)

	// 3. Aborted upload mid-stream (declares the whole length, sends 1000 bytes then closes the connection).
	abID, ab := env.sealedFile(40 * 1024)
	conn, err := env.ln.dial()
	if err != nil {
		t.Fatal(err)
	}
	rawReq := fmt.Sprintf("PUT /inbox/%s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", abID, testBearerToken, len(ab))
	_, _ = conn.Write([]byte(rawReq))
	_, _ = conn.Write(ab[:1000])
	_ = conn.Close() // abort before sending the rest

	// Wait briefly for server handler to finish cleanup.
	time.Sleep(50 * time.Millisecond)
	assertNoPartFiles(t, env.inboxDir)
	if ids, _, _ := env.dirH.listInboxIDs(); len(ids) != 0 {
		t.Fatalf("aborted upload left a sealed file: %v", ids)
	}

	// 4. Slow upload stalling past ioTimeout (150ms) and concurrent upload rejection.
	slowID, slow := env.sealedFile(1000)
	pr, pw := io.Pipe()
	var wg sync.WaitGroup
	wg.Add(1)
	var slowStatus int
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+slowID.String(), pr)
		req.ContentLength = int64(len(slow)) // declared, but the pipe stalls
		req.Header.Set("Authorization", "Bearer "+testBearerToken)
		res, err := env.client.Do(req)
		if err == nil {
			slowStatus = res.StatusCode
			res.Body.Close()
		}
	}()

	// Wait until the slow upload is in-flight and holding the single upload slot.
	time.Sleep(30 * time.Millisecond)

	// A second concurrent PUT must fail with 429 Too Many Requests after slotWaitTimeout (100ms).
	id2, second := env.sealedFile(2)
	resp2, _ := env.doReq(http.MethodPut, "/inbox/"+id2.String(), nil, bytes.NewReader(second), int64(len(second)))
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrent PUT while slot held: got %d, want 429", resp2.StatusCode)
	}

	// Let the first upload stall past ioTimeout (150ms).
	time.Sleep(250 * time.Millisecond)
	_ = pw.Close()
	wg.Wait()
	if slowStatus != 0 && slowStatus != http.StatusRequestTimeout && slowStatus != http.StatusBadRequest {
		t.Fatalf("slow upload status = %d, want 408 or 400 (or connection closed)", slowStatus)
	}
	assertNoPartFiles(t, env.inboxDir)
	if ids, _, _ := env.dirH.listInboxIDs(); len(ids) != 0 {
		t.Fatalf("slow upload left a file: %v", ids)
	}
}

// TestHostilePathsAndFilesystem tests path traversal, query strings, wrong HTTP
// methods, symlinks/FIFOs in the inbox directory, and startup .part cleanup.
func TestHostilePathsAndFilesystem(t *testing.T) {
	env := startTestServer(t, defaultServerOpts())

	badPaths := []string{
		"/inbox/../../etc/passwd",
		"/inbox/.ndes-0123456789abcdef.part",
		"/inbox/0123456789ABCDEF0123456789ABCDEF",  // uppercase hex
		"/inbox/0123456789abcdef0123456789abcde",   // 31 chars
		"/inbox/0123456789abcdef0123456789abcdef0", // 33 chars
		"/inbox/0123456789abcdef0123456789abcdef/extra",
		"/inbox?foo=bar",
	}
	for _, p := range badPaths {
		for _, m := range []string{http.MethodGet, http.MethodDelete} {
			resp, _ := env.doReq(m, p, nil, nil, -1)
			if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s: got %d, want 400 or 404", m, p, resp.StatusCode)
			}
		}
	}

	// Unsupported methods.
	resp, _ := env.doReq(http.MethodPost, "/inbox", nil, nil, -1)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /inbox: got %d, want 405", resp.StatusCode)
	}

	// Plant a symlink and a directory with a valid <32 hex>.inb name inside inboxDir.
	symID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dirID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(victim, []byte("secret"), 0o600)
	_ = os.Symlink(victim, filepath.Join(env.inboxDir, symID+".inb"))
	_ = os.Mkdir(filepath.Join(env.inboxDir, dirID+".inb"), 0o700)

	// Neither should appear in GET /inbox.
	listResp, listBody := env.doReq(http.MethodGet, "/inbox", nil, nil, -1)
	if listResp.StatusCode != http.StatusOK || string(listBody) != `{"ids":[]}`+"\n" {
		t.Fatalf("GET /inbox with symlink/dir: %d %s", listResp.StatusCode, listBody)
	}
	// Neither should be served by GET /inbox/{id} or unlinked by DELETE /inbox/{id}.
	for _, id := range []string{symID, dirID} {
		gResp, _ := env.doReq(http.MethodGet, "/inbox/"+id, nil, nil, -1)
		if gResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET planted %s: got %d, want 400", id, gResp.StatusCode)
		}
		dResp, _ := env.doReq(http.MethodDelete, "/inbox/"+id, nil, nil, -1)
		if dResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("DELETE planted %s: got %d, want 400", id, dResp.StatusCode)
		}
	}
	if _, err := os.Lstat(filepath.Join(env.inboxDir, symID+".inb")); err != nil {
		t.Fatal("DELETE unlinked planted symlink")
	}

	// Startup cleanup of leftover .ndes-<16 hex>.part files.
	stalePart := filepath.Join(env.inboxDir, ".ndes-0123456789abcdef.part")
	_ = os.WriteFile(stalePart, []byte("incomplete"), 0o600)
	d2, err := openInboxDir(env.inboxDir, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_ = d2.Close()
	if _, err := os.Lstat(stalePart); !os.IsNotExist(err) {
		t.Fatal("openInboxDir did not remove stale .part file on startup")
	}
}

// TestConfigPermissionsAndListenGuards verifies tokens file mode checks (0600),
// vault-root refusal, non-loopback plain HTTP refusal, and signal cleanup.
func TestConfigPermissionsAndListenGuards(t *testing.T) {
	tmp := t.TempDir()
	inboxDir := filepath.Join(tmp, "inbox")
	_ = os.Mkdir(inboxDir, 0o700)
	tokens := "both mac " + hashHex(testBearerToken) + "\n"

	// 1. A tokens file with 0644 permissions must be refused.
	openTok := filepath.Join(tmp, "open.tokens")
	_ = os.WriteFile(openTok, []byte(tokens), 0o644)
	var out, errb bytes.Buffer
	if code := run([]string{"--tokens-file", openTok, "--inbox", inboxDir}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "permissions") {
		t.Fatalf("0644 tokens file accepted: code=%d stderr=%s", code, errb.String())
	}

	// 2. A symlinked tokens file must be refused.
	goodTok := filepath.Join(tmp, "good.tokens")
	_ = os.WriteFile(goodTok, []byte(tokens), 0o600)
	symTok := filepath.Join(tmp, "sym.tokens")
	_ = os.Symlink(goodTok, symTok)
	errb.Reset()
	if code := run([]string{"--tokens-file", symTok, "--inbox", inboxDir}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "symlink") {
		t.Fatalf("symlink tokens file accepted: code=%d stderr=%s", code, errb.String())
	}

	// 3. Non-loopback address without TLS or --allow-insecure-http must be refused.
	errb.Reset()
	if code := run([]string{"--tokens-file", goodTok, "--inbox", inboxDir, "--listen", "0.0.0.0:0"}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "non-loopback") {
		t.Fatalf("non-loopback plain HTTP accepted without flag: code=%d stderr=%s", code, errb.String())
	}

	// 4. Pointing --inbox at a vault root (containing vault.json) must be refused.
	vaultRoot := filepath.Join(tmp, "vault")
	_ = os.Mkdir(vaultRoot, 0o700)
	_ = os.WriteFile(filepath.Join(vaultRoot, "vault.json"), []byte("{}"), 0o600)
	errb.Reset()
	if code := run([]string{"--tokens-file", goodTok, "--inbox", vaultRoot}, &out, &errb); code == 0 || !strings.Contains(errb.String(), "vault.json") {
		t.Fatalf("vault root accepted as Mode B inbox: code=%d stderr=%s", code, errb.String())
	}

	// 5. Signal cleanup removes active temp files and exits 130 on SIGINT.
	reg := newTempRegistry()
	d, err := openInboxDir(inboxDir, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tmpName, f, err := createTempAt(d)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	reg.register(tmpName, func() { _ = d.unlink(tmpName) })
	exited := make(chan int, 1)
	stop := installSignalCleanup(reg, func(code int) { exited <- code }, false)
	defer stop()
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	select {
	case code := <-exited:
		if code != 130 {
			t.Fatalf("exit code %d, want 130", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("signal not handled")
	}
	assertNoPartFiles(t, inboxDir)
}

// TestConcurrentUploadQuotaEnforcement verifies REV2-03: when maxInboxFiles
// is 2 and 1 .inb file already exists, 4 concurrent uploads launched at the same
// time must result in at most 1 allowed upload (201 Created) and 3 rejected
// uploads (507 Insufficient Storage), never overshooting maxInboxFiles.
func TestConcurrentUploadQuotaEnforcement(t *testing.T) {
	opts := defaultServerOpts()
	opts.maxInboxFiles = 2
	opts.maxConcurrentPUTs = 4
	env := startTestServer(t, opts)

	// 1. Seed 1 existing .inb file so only 1 quota slot remains (maxInboxFiles - 1).
	seedID, seed := env.sealedFile(8)
	resp, _ := env.doReq(http.MethodPut, "/inbox/"+seedID.String(), nil, bytes.NewReader(seed), int64(len(seed)))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT failed: %d", resp.StatusCode)
	}

	// 2. Launch 4 concurrent slow uploads simultaneously.
	const concurrentUploads = 4
	type pipePair struct {
		pr *io.PipeReader
		pw *io.PipeWriter
	}
	pipes := make([]pipePair, concurrentUploads)
	ids := make([]core.FileID, concurrentUploads)
	bodies := make([][]byte, concurrentUploads)
	toks := env.uploadTokens(concurrentUploads)
	for i := range pipes {
		pr, pw := io.Pipe()
		pipes[i] = pipePair{pr: pr, pw: pw}
		ids[i], bodies[i] = env.sealedFile(7)
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		statuses []int
	)
	startGate := make(chan struct{})
	for i := 0; i < concurrentUploads; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			req, err := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+ids[idx].String(), pipes[idx].pr)
			if err != nil {
				t.Errorf("NewRequest: %v", err)
				return
			}
			req.ContentLength = int64(len(bodies[idx]))
			req.Header.Set("Authorization", "Bearer "+toks[idx])
			res, err := env.client.Do(req)
			if err != nil {
				t.Errorf("Do(%d): %v", idx, err)
				return
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			mu.Lock()
			statuses = append(statuses, res.StatusCode)
			mu.Unlock()
		}(i)
	}

	// Release all 4 concurrent PUT requests at once.
	close(startGate)

	// Give all 4 handlers time to reach writeInboxAt while the 1 allowed upload is still open.
	time.Sleep(60 * time.Millisecond)

	// Finish writing to any open pipe and close all pipes.
	for i, p := range pipes {
		_, _ = p.pw.Write(bodies[i])
		_ = p.pw.Close()
	}
	wg.Wait()

	var createdCount, quotaRejectedCount int
	for _, st := range statuses {
		switch st {
		case http.StatusCreated:
			createdCount++
		case http.StatusInsufficientStorage:
			quotaRejectedCount++
		default:
			t.Fatalf("unexpected status code in concurrent quota test: %d (all: %v)", st, statuses)
		}
	}
	if createdCount != 1 || quotaRejectedCount != 3 {
		t.Fatalf("expected 1x 201 Created and 3x 507 Insufficient Storage, got created=%d rejected=%d (statuses=%v)",
			createdCount, quotaRejectedCount, statuses)
	}

	assertNoPartFiles(t, env.inboxDir)
	onDisk, activeFiles, err := env.dirH.listInboxIDs()
	if err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != 2 || activeFiles != 2 {
		t.Fatalf("expected exactly 2 inbox files on disk, got ids=%d activeFiles=%d", len(onDisk), activeFiles)
	}
}

// L2: byte quota, free-space margin and ENOSPC mapping.
func TestInboxByteQuotaAndSpace(t *testing.T) {
	opts := defaultServerOpts()
	opts.maxInboxBytes = 350 << 10
	opts.minFreeBytes = 0
	opts.maxSealedBytes = 1 << 20
	env := startTestServer(t, opts)
	put := func(n int) (*http.Response, string) {
		id, body := env.sealedFile(n)
		resp, out := env.doReq(http.MethodPut, "/inbox/"+id.String(), nil, bytes.NewReader(body), int64(len(body)))
		return resp, string(out)
	}
	// A 100 KiB file fits.
	if resp, body := put(100 << 10); resp.StatusCode != http.StatusCreated {
		t.Fatalf("first upload: %d %s", resp.StatusCode, body)
	}
	// A declared length that cannot fit is refused at once, with the byte-limit body.
	resp, body := put(400 << 10)
	if resp.StatusCode != http.StatusInsufficientStorage || !strings.Contains(body, "inbox byte limit reached") {
		t.Fatalf("oversized declared length: %d %q", resp.StatusCode, body)
	}
	assertNoPartFiles(t, env.inboxDir)
}

func TestByteQuotaIsAtomicUnderConcurrency(t *testing.T) {
	opts := defaultServerOpts()
	opts.minFreeBytes = 0
	opts.maxConcurrentPUTs = 16
	env := startTestServer(t, opts)
	ids := make([]core.FileID, 12)
	bodies := make([][]byte, 12)
	for i := range ids {
		ids[i], bodies[i] = env.sealedFile(64 << 10)
	}
	env.srv.bytes.max = 3 * int64(len(bodies[0])) // room for exactly three of them
	toks := env.uploadTokens(12)
	var wg sync.WaitGroup
	var mu sync.Mutex
	counts := map[int]int{}
	gate := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-gate
			resp, _ := env.doReq(http.MethodPut, "/inbox/"+ids[i].String(), bearer(toks[i]), bytes.NewReader(bodies[i]), int64(len(bodies[i])))
			mu.Lock()
			counts[resp.StatusCode]++
			mu.Unlock()
		}(i)
	}
	close(gate)
	wg.Wait()
	if counts[http.StatusCreated] > 3 || counts[http.StatusCreated] == 0 || counts[http.StatusCreated]+counts[http.StatusInsufficientStorage] != 12 {
		t.Fatalf("quota overshoot or odd statuses: %v", counts)
	}
	total, _ := env.dirH.storedInboxBytes()
	if total > env.srv.bytes.max {
		t.Fatalf("stored %d bytes > quota %d", total, env.srv.bytes.max)
	}
	assertNoPartFiles(t, env.inboxDir)
}

// Every upload declares its length (the byte budget and the overall deadline need it): an upload without
// Content-Length is refused.
func TestChunkedUploadRefused(t *testing.T) {
	env := startTestServer(t, defaultServerOpts())
	id := core.FileID{1}
	resp, body := env.doReq(http.MethodPut, "/inbox/"+id.String(), nil, io.LimitReader(zeroReader{}, 1<<20), -1)
	if resp.StatusCode != http.StatusLengthRequired {
		t.Fatalf("chunked client-sealed: %d %q", resp.StatusCode, body)
	}
	assertNoPartFiles(t, env.inboxDir)
	if ids, _, _ := env.dirH.listInboxIDs(); len(ids) != 0 {
		t.Fatalf("partial upload kept: %v", ids)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestFreeSpaceMarginRefusesWithOutOfSpaceBody(t *testing.T) {
	opts := defaultServerOpts()
	opts.minFreeBytes = 1 << 60 // more than any disk has
	env := startTestServer(t, opts)
	id, file := env.sealedFile(5)
	resp, body := env.doReq(http.MethodPut, "/inbox/"+id.String(), nil, bytes.NewReader(file), int64(len(file)))
	if resp.StatusCode != http.StatusInsufficientStorage || !strings.Contains(string(body), "server out of space") {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func TestPutErrorMapping(t *testing.T) {
	enospc := &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}
	cases := []struct {
		err    error
		status int
		msg    string
	}{
		{fmt.Errorf("seal: %w", enospc), 507, "server out of space"},
		{fmt.Errorf("%w", &os.PathError{Op: "write", Err: syscall.EDQUOT}), 507, "server out of space"},
		{errNoSpace, 507, "server out of space"},
		{errBytesQuota, 507, "inbox byte limit reached"},
		{errQuotaExceeded, 507, "inbox file limit reached"},
		{errUploadTooSlow, 408, "upload too slow"},
		{errors.New("other"), 400, "upload failed"},
	}
	for _, c := range cases {
		if st, msg := putErrorResponse(c.err); st != c.status || msg != c.msg {
			t.Errorf("%v: got %d %q, want %d %q", c.err, st, msg, c.status, c.msg)
		}
	}
}

// L3: the whole upload has a deadline, so a slow drip loses its slot.
func TestSlowDripUploadLosesItsSlot(t *testing.T) {
	opts := defaultServerOpts()
	opts.maxConcurrentPUTs = 1
	opts.slotWaitTimeout = 100 * time.Millisecond
	opts.ioTimeout = 30 * time.Second // each read is fine; only the overall deadline can stop this
	opts.uploadBase = 500 * time.Millisecond
	opts.minUploadRate = 1 << 20
	opts.minFreeBytes = 0
	env := startTestServer(t, opts)

	dripID, drip := env.sealedFile(1000)
	pr, pw := io.Pipe()
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+dripID.String(), pr)
		req.ContentLength = int64(len(drip))
		req.Header.Set("Authorization", "Bearer "+testBearerToken)
		res, err := env.client.Do(req)
		if err != nil {
			done <- 0
			return
		}
		res.Body.Close()
		done <- res.StatusCode
	}()
	go func() { // one byte every 100 ms: never idle for long, never finishing
		for i := 0; i < 100; i++ {
			if _, err := pw.Write(drip[i : i+1]); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		pw.Close()
	}()
	start := time.Now()
	select {
	case st := <-done:
		if st != 0 && st != http.StatusRequestTimeout {
			t.Fatalf("drip upload ended with %d, want 408 (or a closed connection)", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("slow drip kept its slot past the overall deadline")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	// The slot is free again.
	afterID, after := env.sealedFile(2)
	if resp, body := env.doReq(http.MethodPut, "/inbox/"+afterID.String(), nil, bytes.NewReader(after), int64(len(after))); resp.StatusCode != http.StatusCreated {
		t.Fatalf("slot not released: %d %s", resp.StatusCode, body)
	}
	assertNoPartFiles(t, env.inboxDir)
}

func TestUploadDeadlineFormula(t *testing.T) {
	s := &inboxServer{opts: serverOpts{uploadBase: 10 * time.Second, minUploadRate: 1000}}
	now := time.Unix(0, 0)
	if got := s.uploadDeadline(5000, now); got != now.Add(15*time.Second) {
		t.Fatalf("deadline: %v", got)
	}
}

// L9: the inbox directory must not be writable by group or others.
func TestInboxDirectoryPermissions(t *testing.T) {
	mk := func(mode os.FileMode) string {
		d := filepath.Join(t.TempDir(), "inbox")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, m := range []os.FileMode{0o777, 0o770, 0o702, 0o722} {
		if _, err := openInboxDir(mk(m), io.Discard); err == nil || !strings.Contains(err.Error(), "write") {
			t.Errorf("mode %04o accepted: %v", m, err)
		}
	}
	var warn bytes.Buffer
	d, err := openInboxDir(mk(0o755), &warn)
	if err != nil {
		t.Fatalf("0755 refused: %v", err)
	}
	d.Close()
	if !strings.Contains(warn.String(), "readable by group or others") {
		t.Errorf("no warning for 0755: %q", warn.String())
	}
	warn.Reset()
	d, err = openInboxDir(mk(0o700), &warn)
	if err != nil || warn.Len() != 0 {
		t.Fatalf("0700: %v %q", err, warn.String())
	}
	d.Close()
}

func TestClientSealedUpload(t *testing.T) {
	env := startTestServer(t, defaultServerOpts())

	// 1. Create a client-sealed inbox file locally.
	meta := core.Metadata{Name: "client_secret.txt", Dir: "docs", MTime: 1234567890, MIME: "text/plain", Rev: 1}
	plain := []byte("this is a client-sealed secret plaintext that the server never sees in the clear")
	meta.Size = int64(len(plain))
	var inbBuf bytes.Buffer
	id, err := core.SealInbox(&inbBuf, env.keys.InboxPub, core.DeviceID{}, testSenderKey(env.keys), meta, bytes.NewReader(plain))
	if err != nil {
		t.Fatalf("SealInbox: %v", err)
	}
	sealedBytes := inbBuf.Bytes()

	// 2. Reject if metadata headers are supplied on client-sealed upload.
	reqBadHdr, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+id.String(), bytes.NewReader(sealedBytes))
	reqBadHdr.Header.Set("Authorization", "Bearer "+testBearerToken)
	reqBadHdr.Header.Set("X-Ndes-Name", "leak.txt")
	respBadHdr, err := env.client.Do(reqBadHdr)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	respBadHdr.Body.Close()
	if respBadHdr.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT with X-Ndes-* headers: got %d, want 400", respBadHdr.StatusCode)
	}

	// 3. Reject wrong auth token.
	reqBadAuth, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+id.String(), bytes.NewReader(sealedBytes))
	reqBadAuth.Header.Set("Authorization", "Bearer wrong-token")
	respBadAuth, err := env.client.Do(reqBadAuth)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	respBadAuth.Body.Close()
	if respBadAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("PUT with wrong auth: got %d, want 401", respBadAuth.StatusCode)
	}

	// 4. Reject file_id mismatch between URL and header.
	wrongID := core.FileID{}
	rand.Read(wrongID[:])
	reqWrongID, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+wrongID.String(), bytes.NewReader(sealedBytes))
	reqWrongID.Header.Set("Authorization", "Bearer "+testBearerToken)
	respWrongID, err := env.client.Do(reqWrongID)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	respWrongID.Body.Close()
	if respWrongID.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT with mismatched ID: got %d, want 400", respWrongID.StatusCode)
	}

	// 5. Valid client-sealed upload -> 201 Created.
	req, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+id.String(), bytes.NewReader(sealedBytes))
	req.Header.Set("Authorization", "Bearer "+testBearerToken)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = int64(len(sealedBytes))
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT client-sealed: got %d, want 201: %s", resp.StatusCode, body)
	}
	var res struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.ID != id.String() {
		t.Fatalf("PUT client-sealed response mismatch: %s", body)
	}

	// Verify the stored file on server by downloading and ingesting it.
	getReq, _ := http.NewRequest(http.MethodGet, env.baseURL+"/inbox/"+id.String(), nil)
	getReq.Header.Set("Authorization", "Bearer "+testBearerToken)
	getResp, err := env.client.Do(getReq)
	if err != nil {
		t.Fatalf("GET /inbox/{id}: %v", err)
	}
	gotBytes, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if !bytes.Equal(gotBytes, sealedBytes) {
		t.Fatal("downloaded bytes differ from uploaded client-sealed bytes")
	}

	var objBuf bytes.Buffer
	info, err := core.IngestInbox(bytes.NewReader(gotBytes), int64(len(gotBytes)), id, env.keys, testState(), &objBuf)
	if err != nil {
		t.Fatalf("IngestInbox: %v", err)
	}
	ingestMeta := info.Meta
	if ingestMeta.Name != meta.Name || ingestMeta.Dir != meta.Dir {
		t.Fatalf("metadata mismatch: got %+v, want %+v", ingestMeta, meta)
	}
	var plainBuf bytes.Buffer
	if _, err := core.DecryptObject(bytes.NewReader(objBuf.Bytes()), int64(objBuf.Len()), env.keys.IngestID(id), env.keys, &plainBuf); err != nil {
		t.Fatalf("DecryptObject: %v", err)
	}
	if !bytes.Equal(plainBuf.Bytes(), plain) {
		t.Fatalf("decrypted plaintext differs: got %q, want %q", plainBuf.String(), string(plain))
	}

	// 6. L11 Idempotency: Uploading identical bytes for the existing file_id succeeds as a no-op (200 OK).
	retryReq, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+id.String(), bytes.NewReader(sealedBytes))
	retryReq.Header.Set("Authorization", "Bearer "+testBearerToken)
	retryReq.Header.Set("Content-Type", "application/octet-stream")
	retryReq.ContentLength = int64(len(sealedBytes))
	retryResp, err := env.client.Do(retryReq)
	if err != nil {
		t.Fatalf("Do retry: %v", err)
	}
	retryBody, _ := io.ReadAll(retryResp.Body)
	retryResp.Body.Close()
	if retryResp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent PUT retry: got %d, want 200: %s", retryResp.StatusCode, retryBody)
	}

	// 7. Uploading DIFFERENT bytes for an existing file_id -> 409 Conflict.
	diffBytes := make([]byte, len(sealedBytes))
	copy(diffBytes, sealedBytes)
	diffBytes[len(diffBytes)-1] ^= 0x01 // flip last byte
	confReq, _ := http.NewRequest(http.MethodPut, env.baseURL+"/inbox/"+id.String(), bytes.NewReader(diffBytes))
	confReq.Header.Set("Authorization", "Bearer "+testBearerToken)
	confReq.Header.Set("Content-Type", "application/octet-stream")
	confReq.ContentLength = int64(len(diffBytes))
	confResp, err := env.client.Do(confReq)
	if err != nil {
		t.Fatalf("Do conflict: %v", err)
	}
	confResp.Body.Close()
	if confResp.StatusCode != http.StatusConflict {
		t.Fatalf("conflicting PUT: got %d, want 409", confResp.StatusCode)
	}
}
