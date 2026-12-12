package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/klppl/sendndes/core"
)

const (
	maxPullListBytes            = 1 << 20        // 1 MiB
	maxPullTokenFileSize        = 4096           // 4 KiB
	defaultMaxPullDownloadBytes = int64(4) << 30 // 4 GiB
	defaultPullIOTimeout        = 30 * time.Second
	defaultMaxPullTotalBytes    = int64(16) << 30 // 16 GiB per pull run
)

type pullOpts struct {
	maxDownloadBytes int64
	maxTotalBytes    int64
	ioTimeout        time.Duration
}

var pullTestTransport http.RoundTripper // set only by in-process tests

func (a *app) cmdPull(args []string) error {
	fs := a.flags("pull", true, false)
	serverFlag := fs.String("server", "", "ndesd server base URL (or $NDES_SERVER)")
	tokenFileFlag := fs.String("token-file", "", "file containing the bearer token")
	tokenStdin := fs.Bool("token-stdin", false, "read the bearer token from stdin, after the passphrase or key lines")
	allowInsecure := fs.Bool("allow-insecure-http", false, "allow plain HTTP to a non-loopback, non-Tailscale host")
	maxDownloadBytes := fs.Int64("max-download-bytes", defaultMaxPullDownloadBytes, "maximum size in bytes per downloaded inbox file")
	maxTotalBytes := fs.Int64("max-total-bytes", defaultMaxPullTotalBytes, "maximum total bytes downloaded in one pull")
	ioTimeout := fs.Duration("io-timeout", defaultPullIOTimeout, "per-read I/O timeout for server requests")
	tsIfaces := fs.String("tailscale-interfaces", "", "extra interface names accepted as Tailscale for plain http to 100.64.0.0/10 (comma separated; utun* and tailscale* always are)")
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	// fail prints the final "error" record in --json mode (fixed code, no text).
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
	if *maxDownloadBytes <= 0 {
		return fail("", errors.New("pull: --max-download-bytes must be positive"))
	}
	if *maxTotalBytes <= 0 {
		return fail("", errors.New("pull: --max-total-bytes must be positive"))
	}
	if *ioTimeout <= 0 {
		return fail("", errors.New("pull: --io-timeout must be positive"))
	}
	opts := pullOpts{
		maxDownloadBytes: *maxDownloadBytes,
		maxTotalBytes:    *maxTotalBytes,
		ioTimeout:        *ioTimeout,
	}

	serverURL := *serverFlag
	if serverURL == "" {
		serverURL = os.Getenv("NDES_SERVER")
	}
	if serverURL == "" {
		return fail("server-url", errors.New("pull: --server (or $NDES_SERVER) is required"))
	}
	baseURL, err := validatePullServerURL(serverURL, *allowInsecure)
	if err != nil {
		return fail("server-url", fmt.Errorf("pull: %w", err))
	}
	extraIfaces := splitList(*tsIfaces)
	if err := checkTailscaleRoute(baseURL, extraIfaces); err != nil {
		return fail("route", fmt.Errorf("pull: %w", err))
	}
	var token string
	switch {
	case (*tokenFileFlag == "") == !*tokenStdin:
		return fail("token-file", errors.New("pull: needs exactly one of --token-file and --token-stdin"))
	case *tokenStdin:
		// L2: the token is the last stdin line, so every secret before it
		// (device key, passphrase or vault key) comes from stdin too.
		a.passStdin = true
	default:
		if token, err = readPullTokenFile(*tokenFileFlag); err != nil {
			return fail("token-file", fmt.Errorf("pull: %w", err))
		}
	}
	defer func() { token = "" }()

	// Open the vault directory once before any passphrase prompt (SPEC 8).
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return fail("", err)
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return fail("", err)
	}
	defer keys.Wipe()
	if *tokenStdin {
		line, err := a.readSecret("")
		if err == nil {
			token, err = checkPullToken(line)
		}
		if err != nil {
			return fail("token-file", fmt.Errorf("pull: --token-stdin: %w", err))
		}
	}
	if *jsonFlag {
		// The token has been read; no network request yet.
		js.rec("started")
	}
	_, st, err := a.vaultState(v, keys)
	if err != nil {
		return fail("vault-unreadable", err)
	}

	var rt http.RoundTripper = newPullTransport(opts.ioTimeout)
	if pullTestTransport != nil {
		rt = pullTestTransport
	}
	client := &http.Client{
		Timeout:   0, // streaming downloads can be large; per-read progress is guarded by pullProgressReader
		Transport: rt,
		// Never follow redirects so the Bearer token cannot be leaked to another host.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	ids, err := fetchInboxIDs(client, baseURL, token, opts)
	if err != nil {
		return fail("", fmt.Errorf("pull: %w", err))
	}

	// Downloads go to a private temp directory outside the vault and are
	// ingested from there straight into objects/: nothing unauthenticated,
	// and no inbox file, ever enters the synced vault (SPEC 6.3).
	scratch, err := os.MkdirTemp("", "ndes-pull-") // 0700, unpredictable name, local temp (not the vault)
	if err != nil {
		return fail("", fmt.Errorf("pull: %w", err))
	}
	removeHook := addCleanupHook(func() { os.RemoveAll(scratch) })
	defer func() { removeHook(); os.RemoveAll(scratch) }()
	totalLeft := opts.maxTotalBytes

	var ingested, already, replays, failed, deleteFailed int
	// report counts a failed file; typ/id/code feed the --json record (id ""
	// when the server's id was not valid).
	report := func(msg, typ, id, code string) {
		failed++
		fmt.Fprintf(a.stderr, "error: %s\n", msg)
		if !*jsonFlag {
			return
		}
		if typ == "error" {
			if id == "" {
				js.rec("error", "code", code, "item", true)
			} else {
				js.rec("error", "id", id, "code", code)
			}
		} else {
			js.rec(typ, "id", id)
		}
	}

	for _, idStr := range ids {
		id, err := core.ParseFileID(idStr)
		if err != nil {
			report(fmt.Sprintf("server returned invalid file_id %s: %v", display(idStr), err), "error", "", "invalid-id")
			continue
		}
		rel := core.InboxName(id)
		// H1: the route can change after sleep; check again before each file and never
		// fall back to another route.
		if err := checkTailscaleRoute(baseURL, extraIfaces); err != nil {
			return fail("route", fmt.Errorf("pull: %w (this and the remaining files stay on the server)", err))
		}
		if totalLeft <= 0 {
			report(fmt.Sprintf("%s: --max-total-bytes (%d) reached; remaining files stay on the server", display(rel), opts.maxTotalBytes), "error", id.String(), "too-large")
			break
		}
		f, n, err := fetchToScratch(client, baseURL, token, id, scratch, opts, totalLeft)
		totalLeft -= n
		if err != nil {
			report(fmt.Sprintf("%s: download failed: %v", display(rel), err), "error", id.String(), "download")
			continue
		}
		// Authenticate the whole download before anything is written in the
		// vault, so a rogue server leaves no trace there (not even a prefix
		// directory).
		_, err = core.VerifyInbox(bufio.NewReaderSize(f, core.StoredChunkSize), n, id, keys, st)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		var result ingestResult
		if err == nil {
			result, err = ingestOne(v, f, n, id, keys, st)
		}
		f.Close()
		switch {
		case errors.Is(err, core.ErrAuth), errors.Is(err, core.ErrMalformed), errors.Is(err, core.ErrUnsupported), errors.Is(err, core.ErrPathMismatch):
			report(fmtProblem(rel, fmt.Errorf("not authentic (not sealed with a paired device's key, or damaged): %w", err))+" (left on the server, nothing stored in the vault)", "not-authentic", id.String(), "")
			continue
		case errors.Is(err, core.ErrUnknownDevice):
			report(ingestProblem(rel, err)+" (left on the server)", "error", id.String(), "unknown-device")
			continue
		case errors.Is(err, core.ErrDeviceRevoked):
			report(ingestProblem(rel, err)+" (left on the server)", "error", id.String(), "revoked-device")
			continue
		case errors.Is(err, core.ErrConflict):
			report(fmtProblem(rel, err)+" (left on the server)", "conflict", id.String(), "")
			continue
		case err != nil:
			report(fmtProblem(rel, err)+" (left on the server)", "error", id.String(), "ingest")
			continue
		case result == ingestReplay:
			replays++
			fmt.Fprintf(a.stderr, "warning: %s: a replay of a deleted file (its object has a tombstone); deleting it from the server\n", id)
			if *jsonFlag {
				js.rec("replay", "id", id.String())
			}
		case result == ingestAlready:
			already++
			if *jsonFlag {
				js.rec("already-ingested", "id", id.String())
			}
		default:
			ingested++
			if *jsonFlag {
				js.rec("ingested", "id", id.String())
			}
		}

		// CRITICAL GATE (SPEC 6.3, 8): DELETE /inbox/{id} on the server is called
		// ONLY after ingestOne has succeeded with nil error (a verified read-back
		// of the new object, a verified CheckAlreadyIngested, or an authentic
		// file whose ingest id has a tombstone).
		if err := deleteRemoteInboxFile(client, baseURL, token, id, opts); err != nil {
			deleteFailed++
			fmt.Fprintf(a.stderr, "warning: %s ingested locally, but server delete failed (%v); next pull will absorb it via idempotency\n", id, err)
		}
	}

	if *jsonFlag {
		js.rec("end", "ingested", ingested, "already", already, "replays", replays, "failed", failed, "delete_failed", deleteFailed)
	} else {
		fmt.Fprintf(a.stdout, "ingested %d, already ingested %d, replays removed %d, failed %d\n", ingested, already, replays, failed)
	}
	if failed > 0 {
		return fmt.Errorf("%d inbox file(s) could not be pulled", failed)
	}
	return nil
}

// newPullTransport never uses HTTP_PROXY/HTTPS_PROXY/ALL_PROXY (L4): the bearer token and the
// sealed files go straight to the configured server, never through a proxy that the
// environment names. (This also means a proxy cannot be used on purpose; the Mac app already
// behaves the same way.)
func newPullTransport(ioTimeout time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: ioTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

var (
	tailscaleIPv4Prefix = netip.MustParsePrefix("100.64.0.0/10")
	tailscaleIPv6Prefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func readPullTokenFile(p string) (string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return "", fmt.Errorf("%s: refusing to follow symlink", display(p))
		}
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", display(p))
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: permissions %04o are too open (chmod 0600)", display(p), st.Mode().Perm())
	}
	if st.Size() > maxPullTokenFileSize {
		return "", fmt.Errorf("%s: larger than %d bytes", display(p), maxPullTokenFileSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPullTokenFileSize+1))
	if err != nil {
		return "", err
	}
	defer clear(data)
	if len(data) > maxPullTokenFileSize {
		return "", fmt.Errorf("%s: larger than %d bytes", display(p), maxPullTokenFileSize)
	}
	tok, err := checkPullToken(strings.TrimRight(string(data), "\r\n"))
	if err != nil {
		return "", fmt.Errorf("%s: %w", display(p), err)
	}
	return tok, nil
}

// checkPullToken checks a bearer token: 1 to 512 printable ASCII
// characters without spaces.
func checkPullToken(tok string) (string, error) {
	if tok == "" || len(tok) > 512 {
		return "", errors.New("invalid token length")
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= 0x20 || tok[i] >= 0x7f {
			return "", errors.New("token contains invalid characters")
		}
	}
	return tok, nil
}

func fetchInboxIDs(client *http.Client, baseURL, token string, opts pullOpts) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opts.ioTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/inbox", nil)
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
		return nil, &httpStatusError{resp.StatusCode, fmt.Sprintf("GET /inbox: HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPullListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPullListBytes {
		return nil, errors.New("GET /inbox response exceeds 1 MiB")
	}
	var parsed struct {
		IDs []string `json:"ids"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("GET /inbox: invalid JSON: %w", err)
	}
	if parsed.IDs == nil {
		return nil, errors.New("GET /inbox: missing ids field")
	}
	return parsed.IDs, nil
}

// pullProgressReader wraps a download response body with a per-Read watchdog
// timer so a stalling server cancels the request context and closes the body
// after opts.ioTimeout of inactivity (REV2-02).
type pullProgressReader struct {
	r       io.ReadCloser
	timeout time.Duration
	ctx     context.Context
	cancel  context.CancelCauseFunc
}

func (p *pullProgressReader) Read(buf []byte) (int, error) {
	timer := time.AfterFunc(p.timeout, func() {
		p.cancel(fmt.Errorf("download read timed out after %v", p.timeout))
		_ = p.r.Close()
	})
	n, err := p.r.Read(buf)
	timer.Stop()
	if err != nil {
		if cause := context.Cause(p.ctx); cause != nil && !errors.Is(cause, context.Canceled) {
			return n, cause
		}
	}
	return n, err
}

// fetchToScratch downloads inbox file id into a new file in scratch
// (outside the vault) and returns it open, rewound, with its length. The
// file's name is removed at once; only the open handle keeps it.
func fetchToScratch(client *http.Client, baseURL, token string, id core.FileID, scratch string, opts pullOpts, totalLeft int64) (*os.File, int64, error) {
	var nameBytes [8]byte
	if _, err := rand.Read(nameBytes[:]); err != nil {
		return nil, 0, err
	}
	tmp := filepath.Join(scratch, hex.EncodeToString(nameBytes[:])+".dl")
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, 0, err
	}
	os.Remove(tmp)
	limit := min(opts.maxDownloadBytes, totalLeft)
	n, err := downloadInboxFile(client, baseURL, token, id, f, limit, opts)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, n, err
	}
	return f, n, nil
}

// downloadInboxFile streams GET /inbox/{id} into dst, at most limit bytes.
func downloadInboxFile(client *http.Client, baseURL, token string, id core.FileID, dst io.Writer, limit int64, opts pullOpts) (int64, error) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/inbox/"+id.String(), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	hdrTimer := time.AfterFunc(opts.ioTimeout, func() {
		cancel(fmt.Errorf("download timed out after %v", opts.ioTimeout))
	})
	resp, err := client.Do(req)
	hdrTimer.Stop()
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
			return 0, cause
		}
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("GET /inbox/%s: HTTP %d", id, resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return 0, fmt.Errorf("remote inbox file size (%d bytes) exceeds maximum download size (%d bytes)", resp.ContentLength, limit)
	}
	pr := &pullProgressReader{r: resp.Body, timeout: opts.ioTimeout, ctx: ctx, cancel: cancel}
	bw := bufio.NewWriterSize(dst, core.StoredChunkSize)
	n, err := io.Copy(bw, io.LimitReader(pr, limit+1))
	if err != nil {
		return n, err
	}
	if n > limit {
		return n, fmt.Errorf("remote inbox file exceeds maximum download size (%d bytes)", limit)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return n, io.ErrUnexpectedEOF
	}
	return n, bw.Flush()
}

func deleteRemoteInboxFile(client *http.Client, baseURL, token string, id core.FileID, opts pullOpts) error {
	ctx, cancel := context.WithTimeout(context.Background(), opts.ioTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, baseURL+"/inbox/"+id.String(), nil)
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
		return fmt.Errorf("DELETE /inbox/%s: HTTP %d", id, resp.StatusCode)
	}
	return nil
}
