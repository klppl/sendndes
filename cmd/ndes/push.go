package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

// ndes push mirrors the vault to a ndesd server in storage mode vault (SPEC 8.1). It needs no key: every file
// it sends is already encrypted. The vault on this Mac is the master copy; the server's copy is made equal to
// it (missing or changed files uploaded, files the vault no longer has deleted).

const (
	maxPushListBytes = 64 << 20
	pushCacheVersion = 1
	maxPushCache     = 64 << 20
	// A push that would delete more than this share of the server's objects (and more than massDeleteMin of
	// them) stops unless --allow-mass-delete is given: an empty or half-synced vault folder must not wipe the
	// copy.
	massDeleteMin = 20
)

var pushTestTransport http.RoundTripper // set only by in-process tests

type pushCache struct {
	V     int                       `json:"v"`
	Files map[string]pushCacheEntry `json:"files"`
}

type pushCacheEntry struct {
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
	Ino   uint64 `json:"ino"`
	Dev   uint64 `json:"dev"`
	Sum   string `json:"sha256"`
}

type pushLocal struct {
	rel  string
	size int64
	sum  string
}

type remoteVaultFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func (a *app) cmdPush(args []string) error {
	fs := a.flags("push", true, false)
	serverFlag := fs.String("server", "", "ndesd server base URL (or $NDES_SERVER)")
	tokenFileFlag := fs.String("token-file", "", "file containing the owner's bearer token")
	tokenStdin := fs.Bool("token-stdin", false, "read the bearer token from stdin")
	allowInsecure := fs.Bool("allow-insecure-http", false, "allow plain HTTP to a non-loopback, non-Tailscale host")
	ioTimeout := fs.Duration("io-timeout", defaultPullIOTimeout, "per-read I/O timeout for server requests")
	tsIfaces := fs.String("tailscale-interfaces", "", "extra interface names accepted as Tailscale (comma separated)")
	cacheFlag := fs.String("cache", "", "file that remembers the SHA-256 of each vault file between pushes (outside the vault)")
	dryRun := fs.Bool("dry-run", false, "say what would be uploaded and deleted, change nothing")
	allowMassDelete := fs.Bool("allow-mass-delete", false, "delete even when most of the server's copy would go")
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	fail := func(code string, err error) error {
		if *jsonFlag {
			if code == "" {
				code = jsonErrCode(err)
			}
			js.rec("error", "code", code)
		}
		return err
	}
	if _, err := parse(fs, args, 0, 0); err != nil {
		return fail("", err)
	}
	if a.vaultKeyStdin || a.deviceSecretStdin || a.passStdin {
		return fail("", errors.New("push: needs no key; give only --token-stdin or --token-file"))
	}
	if *ioTimeout <= 0 {
		return fail("", errors.New("push: --io-timeout must be positive"))
	}
	serverURL := *serverFlag
	if serverURL == "" {
		serverURL = os.Getenv("NDES_SERVER")
	}
	if serverURL == "" {
		return fail("server-url", errors.New("push: --server (or $NDES_SERVER) is required"))
	}
	baseURL, err := validatePullServerURL(serverURL, *allowInsecure)
	if err != nil {
		return fail("server-url", fmt.Errorf("push: %w", err))
	}
	extraIfaces := splitList(*tsIfaces)
	if err := checkTailscaleRoute(baseURL, extraIfaces); err != nil {
		return fail("route", fmt.Errorf("push: %w", err))
	}
	var token string
	switch {
	case (*tokenFileFlag == "") == !*tokenStdin:
		return fail("token-file", errors.New("push: needs exactly one of --token-file and --token-stdin"))
	case *tokenStdin:
		a.passStdin = true
		line, err := a.readSecret("")
		if err == nil {
			token, err = checkPullToken(line)
		}
		if err != nil {
			return fail("token-file", fmt.Errorf("push: --token-stdin: %w", err))
		}
	default:
		if token, err = readPullTokenFile(*tokenFileFlag); err != nil {
			return fail("token-file", fmt.Errorf("push: %w", err))
		}
	}
	defer func() { token = "" }()

	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return fail("", err)
	}
	defer v.Close()
	if _, err := v.lstat(core.ConfigFile); err != nil {
		return fail("not-a-vault", fmt.Errorf("push: %s: no %s here", display(a.vaultDir()), core.ConfigFile))
	}
	s, err := scanVault(v)
	if err != nil {
		return fail("", err)
	}
	for _, u := range s.unexpected {
		fmt.Fprintf(a.stderr, "warning: %s (not pushed)\n", u)
	}
	if *jsonFlag {
		js.rec("started")
	}

	cache := loadPushCache(*cacheFlag)
	vid, _ := v.identity()
	var local []pushLocal
	rels := []string{}
	for _, f := range s.objects {
		rels = append(rels, f.rel)
	}
	for _, f := range s.records {
		rels = append(rels, f.rel)
	}
	rels = append(rels, core.ConfigFile) // last: a reader sees new objects and records before a new vault.json
	seen := map[string]bool{}
	for _, rel := range rels {
		size, sum, err := localHash(v, rel, cache, vid)
		if err != nil {
			return fail("vault-unreadable", fmt.Errorf("push: %s: %w", display(rel), err))
		}
		local = append(local, pushLocal{rel, size, sum})
		seen[rel] = true
	}
	for rel := range cache.Files {
		if !seen[rel] {
			delete(cache.Files, rel)
		}
	}
	savePushCache(*cacheFlag, cache)

	var rt http.RoundTripper = newPullTransport(*ioTimeout)
	if pushTestTransport != nil {
		rt = pushTestTransport
	}
	client := &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	remote, err := fetchRemoteVault(client, baseURL, token, *ioTimeout)
	if err != nil {
		var hs *httpStatusError
		if errors.As(err, &hs) && hs.status == http.StatusNotFound {
			return fail("not-offered", fmt.Errorf("push: the server keeps no vault copy (its storage mode is inbox)"))
		}
		return fail("", fmt.Errorf("push: %w", err))
	}
	remoteBy := map[string]remoteVaultFile{}
	remoteObjects := 0
	for _, f := range remote {
		remoteBy[f.Path] = f
		if strings.HasPrefix(f.Path, core.ObjectsDir+"/") {
			remoteObjects++
		}
	}
	var uploads []pushLocal
	var upBytes int64
	unchanged := 0
	for _, l := range local {
		if r, ok := remoteBy[l.rel]; ok && r.SHA256 == l.sum && r.Size == l.size {
			unchanged++
			continue
		}
		uploads = append(uploads, l)
		upBytes += l.size
	}
	var deletes []string
	deleteObjects := 0
	for _, f := range remote {
		if !seen[f.Path] {
			deletes = append(deletes, f.Path)
			if strings.HasPrefix(f.Path, core.ObjectsDir+"/") {
				deleteObjects++
			}
		}
	}
	sort.Strings(deletes)
	if *jsonFlag {
		js.rec("plan", "upload", len(uploads), "upload_bytes", upBytes, "delete", len(deletes), "unchanged", unchanged)
	} else {
		fmt.Fprintf(a.stdout, "to upload %d (%d bytes), to delete %d, unchanged %d\n", len(uploads), upBytes, len(deletes), unchanged)
	}
	if deleteObjects > massDeleteMin && deleteObjects*2 > remoteObjects && !*allowMassDelete {
		return fail("mass-delete", fmt.Errorf("push: this would delete %d of the server's %d files; if the vault on this Mac is complete, run again with --allow-mass-delete", deleteObjects, remoteObjects))
	}
	if *dryRun {
		for _, u := range uploads {
			fmt.Fprintf(a.stdout, "upload %s\n", u.rel)
		}
		for _, d := range deletes {
			fmt.Fprintf(a.stdout, "delete %s\n", d)
		}
		if *jsonFlag {
			js.rec("end", "uploaded", 0, "deleted", 0, "failed", 0, "unchanged", unchanged, "bytes", 0)
		}
		return nil
	}

	var uploaded, deleted, failed int
	var sent int64
	report := func(rel, code string, err error) {
		failed++
		fmt.Fprintf(a.stderr, "error: %s: %v\n", display(rel), err)
		if *jsonFlag {
			js.rec("error", "path", rel, "code", code)
		}
	}
	for _, u := range uploads {
		if err := checkTailscaleRoute(baseURL, extraIfaces); err != nil {
			return fail("route", fmt.Errorf("push: %w", err))
		}
		err := uploadVaultFile(client, baseURL, token, v, u, *ioTimeout)
		var hs *httpStatusError
		switch {
		case errors.Is(err, errSourceChanged):
			// Changed while it was read (the app wrote it meanwhile): the next push sends the new one.
			delete(cache.Files, u.rel)
			report(u.rel, "file-changed", err)
		case errors.As(err, &hs) && (hs.status == 401 || hs.status == 403):
			return fail("unauthorized", fmt.Errorf("push: %w", err))
		case errors.As(err, &hs) && hs.status == http.StatusInsufficientStorage:
			report(u.rel, "server-full", err)
			return fail("server-full", fmt.Errorf("push: the server is out of space"))
		case err != nil:
			report(u.rel, jsonErrCode(err), err)
		default:
			uploaded++
			sent += u.size
			if *jsonFlag {
				js.rec("uploaded", "path", u.rel, "size", u.size)
			}
		}
	}
	for _, d := range deletes {
		err := deleteRemoteVaultFile(client, baseURL, token, d, *ioTimeout)
		var hs *httpStatusError
		switch {
		case errors.As(err, &hs) && (hs.status == 401 || hs.status == 403):
			return fail("unauthorized", fmt.Errorf("push: %w", err))
		case err != nil:
			report(d, jsonErrCode(err), err)
		default:
			deleted++
			if *jsonFlag {
				js.rec("deleted", "path", d)
			}
		}
	}
	savePushCache(*cacheFlag, cache)
	if *jsonFlag {
		js.rec("end", "uploaded", uploaded, "deleted", deleted, "failed", failed, "unchanged", unchanged, "bytes", sent)
	} else {
		fmt.Fprintf(a.stdout, "uploaded %d (%d bytes), deleted %d, unchanged %d, failed %d\n", uploaded, sent, deleted, unchanged, failed)
	}
	if failed > 0 {
		return fmt.Errorf("%d file(s) could not be pushed", failed)
	}
	return nil
}

// localHash returns a vault file's size and SHA-256, from the cache while size, mtime and inode match.
func localHash(v *dirHandle, rel string, cache *pushCache, vid devIno) (int64, string, error) {
	f, _, err := v.openFileRel(rel)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, "", err
	}
	mtime := st.Mtim.Nano()
	if c, ok := cache.Files[rel]; ok && c.Size == st.Size && c.MTime == mtime && c.Ino == uint64(st.Ino) && c.Dev == vid.dev {
		return st.Size, c.Sum, nil
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	if n != st.Size {
		return 0, "", errSourceChanged
	}
	sum := hex.EncodeToString(h.Sum(nil))
	cache.Files[rel] = pushCacheEntry{Size: st.Size, MTime: mtime, Ino: uint64(st.Ino), Dev: vid.dev, Sum: sum}
	return st.Size, sum, nil
}

func loadPushCache(p string) *pushCache {
	empty := &pushCache{V: pushCacheVersion, Files: map[string]pushCacheEntry{}}
	if p == "" {
		return empty
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return empty
	}
	defer f.Close()
	var c pushCache
	if json.NewDecoder(io.LimitReader(f, maxPushCache)).Decode(&c) != nil || c.V != pushCacheVersion || c.Files == nil {
		return empty
	}
	return &c
}

// savePushCache writes the cache next to its final name and moves it into place (mode 0600). A failure only
// costs hashing again next time.
func savePushCache(p string, c *pushCache) {
	if p == "" {
		return
	}
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".ndes-push-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil || tmp.Chmod(0o600) != nil || tmp.Close() != nil {
		tmp.Close()
		return
	}
	_ = os.Rename(tmp.Name(), p)
}

func fetchRemoteVault(client *http.Client, baseURL, token string, timeout time.Duration) ([]remoteVaultFile, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/vault/files", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{resp.StatusCode, fmt.Sprintf("GET /v1/vault/files: HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPushListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPushListBytes {
		return nil, errors.New("GET /v1/vault/files: response too large")
	}
	var parsed struct {
		Files []remoteVaultFile `json:"files"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Files == nil {
		return nil, errors.New("GET /v1/vault/files: invalid JSON")
	}
	for _, f := range parsed.Files {
		if f.Path == "" || strings.Contains(f.Path, "..") || len(f.SHA256) != 64 {
			return nil, errors.New("GET /v1/vault/files: invalid entry")
		}
	}
	return parsed.Files, nil
}

// uploadVaultFile streams one vault file to the server with its length and SHA-256; the server stores it only
// if both match, so a file that changes while it is read is never half-stored.
func uploadVaultFile(client *http.Client, baseURL, token string, v *dirHandle, l pushLocal, timeout time.Duration) error {
	f, size, err := v.openFileRel(l.rel)
	if err != nil {
		return err
	}
	defer f.Close()
	if size != l.size {
		return errSourceChanged
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	pr := &pushProgressReader{r: f, timeout: timeout, cancel: cancel}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/v1/vault/file/"+l.rel, pr)
	if err != nil {
		return err
	}
	req.ContentLength = l.size
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Ndes-Sha256", l.sum)
	resp, err := client.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
			return cause
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		return nil
	case http.StatusBadRequest:
		// Most likely the file changed between hashing and sending (digest mismatch).
		return fmt.Errorf("%w (the server refused it: HTTP 400)", errSourceChanged)
	}
	return &httpStatusError{resp.StatusCode, fmt.Sprintf("PUT %s: HTTP %d", l.rel, resp.StatusCode)}
}

// pushProgressReader cancels an upload whose file read stalls (a cloud placeholder that never downloads).
type pushProgressReader struct {
	r       io.Reader
	timeout time.Duration
	cancel  context.CancelCauseFunc
}

func (p *pushProgressReader) Read(buf []byte) (int, error) {
	t := time.AfterFunc(p.timeout, func() { p.cancel(fmt.Errorf("reading the vault file timed out after %v", p.timeout)) })
	defer t.Stop()
	return p.r.Read(buf)
}

func deleteRemoteVaultFile(client *http.Client, baseURL, token, rel string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, baseURL+"/v1/vault/file/"+rel, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return &httpStatusError{resp.StatusCode, fmt.Sprintf("DELETE %s: HTTP %d", rel, resp.StatusCode)}
	}
	return nil
}
