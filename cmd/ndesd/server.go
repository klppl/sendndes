package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

const (
	defaultMaxUploadBytes = 4 << 30 // 4 GiB
	// maxPlaintextBytes is the per-file limit the phone app enforces (90 MiB); a sealed upload is that plus
	// padding, tags and the header, so the server's limit for it is one MiB more.
	maxPlaintextBytes        = 90 << 20
	defaultMaxSealedBytes    = maxPlaintextBytes + 1<<20
	defaultIOTimeout         = 30 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	defaultReadHeaderTimeout = 10 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	defaultMaxHeaderBytes    = 65536
	defaultMaxConcurrentPUTs = 4
	defaultMaxConcurrentReqs = 32
	defaultMaxInboxFiles     = 10000
	defaultSlotWaitTimeout   = 5 * time.Second
	defaultWaitTimeout       = 50 * time.Second // GET /v1/inbox/wait answers after this at the latest
	defaultMaxWaiters        = 8                // concurrent GET /v1/inbox/wait requests; more get 429
	maxWaitsPerToken         = 2                // of those, per token (C08)
	defaultMaxInboxAge       = 30 * 24 * time.Hour
	inboxExpiryInterval      = 10 * time.Minute // how often files past the maximum age are deleted
	defaultMaxInboxBytes     = int64(2) << 30   // 2 GiB of stored inbox files
	defaultMinFreeBytes      = int64(256) << 20 // free space left alone on the file system
	defaultMinUploadRate     = int64(64) << 10  // bytes per second, for the overall upload deadline
	uploadBaseTimeout        = 60 * time.Second // fixed part of the overall upload deadline
	authRateBurst            = 5
	authRateRefillInterval   = time.Second
	maxRateLimiterTrackedIPs = 4096
)

type serverOpts struct {
	maxUploadBytes    int64
	ioTimeout         time.Duration
	writeTimeout      time.Duration
	maxConcurrentPUTs int
	maxConcurrentReqs int
	maxInboxFiles     int
	slotWaitTimeout   time.Duration
	maxInboxBytes     int64         // sum of stored .inb bytes (L2)
	minFreeBytes      int64         // 0 = no margin
	minUploadRate     int64         // bytes/s: deadline = uploadBase + length/rate (L3)
	uploadBase        time.Duration // fixed part of that deadline (default uploadBaseTimeout)
	waitTimeout       time.Duration // longest GET /v1/inbox/wait hold (default defaultWaitTimeout)
	maxWaiters        int           // concurrent GET /v1/inbox/wait requests (default defaultMaxWaiters)

	maxSealedBytes int64 // largest PUT /inbox/{id} body (default defaultMaxSealedBytes)
	// maxInboxAge: an inbox file older than this is deleted by a timer (L10). Zero means the default; a
	// negative value turns expiry off (tests only).
	maxInboxAge time.Duration
	// trustedProxies: peers whose forwarding headers name the client, for the rate limiters (L6, L8).
	trustedProxies proxySet
	// ownerViaProxy lets the owner's calls through a proxy that reports a public client (M4). Off by default.
	ownerViaProxy bool
	// ownerPublic lets the owner's calls in from any address, a public TCP peer included (R4-X-01). Off by
	// default: with it, the bearer token is the only guard on those routes.
	ownerPublic bool
}

func defaultServerOpts() serverOpts {
	return serverOpts{
		maxUploadBytes:    defaultMaxUploadBytes,
		ioTimeout:         defaultIOTimeout,
		writeTimeout:      defaultWriteTimeout,
		maxConcurrentPUTs: defaultMaxConcurrentPUTs,
		maxConcurrentReqs: defaultMaxConcurrentReqs,
		maxInboxFiles:     defaultMaxInboxFiles,
		slotWaitTimeout:   defaultSlotWaitTimeout,
		maxInboxBytes:     defaultMaxInboxBytes,
		minFreeBytes:      defaultMinFreeBytes,
		minUploadRate:     defaultMinUploadRate,
		maxSealedBytes:    defaultMaxSealedBytes,
		maxInboxAge:       defaultMaxInboxAge,
	}
}

// inboxServer implements the SPEC 8 Mode B HTTP API.
// It stores files the devices sealed themselves and holds only the SHA-256 of each accepted token: never a
// vault key, never plaintext (H1). It never logs filenames, metadata, sizes, contents, or tokens (SPEC 10 rule 4).
type inboxServer struct {
	dir     *dirHandle
	reg     *tempRegistry
	tokens  atomic.Pointer[tokenSet]
	opts    serverOpts
	putSem  chan struct{}
	reqSem  chan struct{}
	quotaMu sync.Mutex
	bytes   byteQuota // guarded by quotaMu
	authRL  *ipRateLimiter
	baseCtx context.Context

	expiryDone chan struct{} // closed when expireLoop has returned; nil when it never ran
	slotMu     sync.Mutex
	slots      map[string]int // uploads in progress per token label

	// GET /v1/inbox/wait: arrived is closed (and replaced) each time an upload completes; waitSem caps the
	// waiters, which do not hold a reqSem slot while they wait.
	arriveMu sync.Mutex
	arrived  chan struct{}
	waitSem  chan struct{}
	waitMu   sync.Mutex
	waits    map[string]int // waiters per token label (C08)

	pair       *pairing    // nil: device pairing is not offered
	vault      *vaultStore // nil: storage mode inbox, the server keeps no copy of the vault
	pairReqRL  *ipRateLimiter
	pairStatRL *ipRateLimiter
}

// setPairing turns on device pairing (see pairing.go).
func (s *inboxServer) setPairing(p *pairing) {
	s.pair = p
	s.pairReqRL = newIPRateLimiter(5, 20*time.Second)
	s.pairStatRL = newIPRateLimiter(60, 500*time.Millisecond)
}

// newInboxServer builds the handler. It accepts no token until setTokens is called. Unless opts.maxInboxAge
// is negative, a timer deletes inbox files past that age until baseCtx ends.
func newInboxServer(baseCtx context.Context, dir *dirHandle, reg *tempRegistry, opts serverOpts) *inboxServer {
	if opts.maxSealedBytes <= 0 {
		opts.maxSealedBytes = defaultMaxSealedBytes
	}
	if opts.maxUploadBytes <= 0 {
		opts.maxUploadBytes = defaultMaxUploadBytes
	}
	if opts.ioTimeout <= 0 {
		opts.ioTimeout = defaultIOTimeout
	}
	if opts.writeTimeout <= 0 {
		opts.writeTimeout = defaultWriteTimeout
	}
	if opts.maxConcurrentPUTs <= 0 {
		opts.maxConcurrentPUTs = defaultMaxConcurrentPUTs
	}
	if opts.maxConcurrentReqs <= 0 {
		opts.maxConcurrentReqs = defaultMaxConcurrentReqs
	}
	if opts.maxInboxFiles <= 0 {
		opts.maxInboxFiles = defaultMaxInboxFiles
	}
	if opts.slotWaitTimeout <= 0 {
		opts.slotWaitTimeout = defaultSlotWaitTimeout
	}
	if opts.maxInboxBytes <= 0 {
		opts.maxInboxBytes = defaultMaxInboxBytes
	}
	if opts.minFreeBytes < 0 {
		opts.minFreeBytes = defaultMinFreeBytes
	}
	if opts.minUploadRate <= 0 {
		opts.minUploadRate = defaultMinUploadRate
	}
	if opts.uploadBase <= 0 {
		opts.uploadBase = uploadBaseTimeout
	}
	if opts.waitTimeout <= 0 {
		opts.waitTimeout = defaultWaitTimeout
	}
	if opts.maxWaiters <= 0 {
		opts.maxWaiters = defaultMaxWaiters
	}
	if opts.maxInboxAge == 0 {
		opts.maxInboxAge = defaultMaxInboxAge
	}
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s := &inboxServer{
		bytes:   byteQuota{max: opts.maxInboxBytes, minFree: opts.minFreeBytes},
		dir:     dir,
		reg:     reg,
		opts:    opts,
		putSem:  make(chan struct{}, opts.maxConcurrentPUTs),
		reqSem:  make(chan struct{}, opts.maxConcurrentReqs),
		waitSem: make(chan struct{}, opts.maxWaiters),
		arrived: make(chan struct{}),
		authRL:  newIPRateLimiter(authRateBurst, authRateRefillInterval),
		baseCtx: baseCtx,
	}
	s.tokens.Store(&tokenSet{})
	if opts.maxInboxAge > 0 && dir != nil {
		s.expiryDone = make(chan struct{})
		go s.expireLoop(inboxExpiryInterval)
	}
	return s
}

// waitExpiry blocks until the expiry loop has returned. Call it after cancelling baseCtx and before closing
// the inbox directory, so no deletion runs on a closed handle.
func (s *inboxServer) waitExpiry() {
	if s.expiryDone != nil {
		<-s.expiryDone
	}
}

// setTokens swaps the accepted tokens atomically (startup, SIGHUP reload).
func (s *inboxServer) setTokens(t *tokenSet) { s.tokens.Store(t) }

func (s *inboxServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Global concurrency limit. A long poll gives its slot back while it waits (releaseSlot).
	select {
	case s.reqSem <- struct{}{}:
		var once sync.Once
		releaseSlot := func() { once.Do(func() { <-s.reqSem }) }
		defer releaseSlot()
		s.serve(w, r, releaseSlot)
	default:
		httpError(w, http.StatusTooManyRequests, "too many concurrent requests")
	}
}

// canReadInbox: list and fetch inbox files. A pulling token may; in storage mode vault so may a reader device
// (SPEC 8.1), which holds the vault key and so can open the files still waiting for the Mac, and show them
// before they reach the vault copy. Only a pulling token may delete them.
func (s *inboxServer) canReadInbox(role tokenRole) bool {
	return role.canPull() || (s.vault != nil && role.canReadVault())
}

func (s *inboxServer) serve(w http.ResponseWriter, r *http.Request, releaseSlot func()) {
	// Nothing here may be cached by a proxy (an authenticated GET must never be served to someone else).
	w.Header().Set("Cache-Control", "no-store")
	key := s.clientKey(r)
	if s.pair != nil && s.servePairPublic(w, r, key) {
		return
	}
	// M4, R4-X-01: what only the owner's Mac calls (pairing approval, devices, listing, fetching, deleting and
	// waiting) is served only to a client on the owner's networks, unless the owner said otherwise. Checked
	// before the token is looked at, so a token seen at the edge or on the internet gets nothing there.
	if ownerPath(r.URL.Path, r.Method) && !s.ownerIngress(r) {
		ownerRefused(w)
		return
	}
	role, label, ok := s.authenticate(r)
	if !ok {
		// A wrong or missing token costs the caller a point in its bucket; a valid token is never
		// looked at by the limiter (S4), so a flood of bad guesses cannot lock out the real client.
		if !s.authRL.allow(key, time.Now()) {
			httpError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		httpError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Reject any query string on all endpoints.
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		httpError(w, http.StatusBadRequest, "unexpected query parameters")
		return
	}

	path := r.URL.Path
	if s.pair != nil && (strings.HasPrefix(path, "/v1/pair/") || strings.HasPrefix(path, "/v1/devices")) {
		if role != roleBoth {
			forbidden(w)
			return
		}
		s.servePairOwner(w, r)
		return
	}
	if strings.HasPrefix(path, "/v1/vault/") {
		s.serveVault(w, r, role, label)
		return
	}
	switch {
	case path == "/v1/ping":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case path == "/v1/inbox/wait":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !role.canPull() {
			forbidden(w)
			return
		}
		s.handleWaitInbox(w, r, label, releaseSlot)
	case path == "/inbox":
		// There is no PUT /inbox: this server never seals anything itself (H1). Devices upload sealed files
		// to PUT /inbox/{id}.
		switch r.Method {
		case http.MethodGet:
			if !s.canReadInbox(role) {
				forbidden(w)
				return
			}
			s.handleListInbox(w, r)
		default:
			w.Header().Set("Allow", "GET")
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case strings.HasPrefix(path, "/inbox/"):
		idStr := strings.TrimPrefix(path, "/inbox/")
		if idStr == "" || strings.ContainsRune(idStr, '/') {
			httpError(w, http.StatusBadRequest, "invalid file_id")
			return
		}
		switch r.Method {
		case http.MethodGet:
			if !s.canReadInbox(role) {
				forbidden(w)
				return
			}
			s.handleGetInboxFile(w, r, idStr)
		case http.MethodDelete:
			if !role.canPull() {
				forbidden(w)
				return
			}
			s.handleDeleteInboxFile(w, r, idStr)
		case http.MethodPut:
			if !role.canUpload() {
				forbidden(w)
				return
			}
			release, ok := s.acquireTokenSlot(label)
			if !ok {
				httpError(w, http.StatusTooManyRequests, "too many uploads in progress for this token")
				return
			}
			defer release()
			s.handlePutClientSealedInbox(w, r, idStr)
		default:
			w.Header().Set("Allow", "GET, DELETE, PUT")
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		httpError(w, http.StatusNotFound, "not found")
	}
}

func forbidden(w http.ResponseWriter) {
	httpError(w, http.StatusForbidden, "this token may not do that")
}

// clientKey names the caller for the rate limiters: the TCP peer, or, when the peer is one of the trusted
// proxies (--trusted-proxies, NDESD_TRUSTED_PROXIES), the client that proxy reports (see realClient). So
// behind a tunnel every client has its own bucket (L8), and nobody else can pick their bucket by sending a
// header (L6).
func (s *inboxServer) clientKey(r *http.Request) string {
	return clientKeyFor(r, s.opts.trustedProxies)
}

func clientKeyFor(r *http.Request, trusted proxySet) string {
	if a := realClient(r, trusted); a.IsValid() {
		return limiterKey(a.String())
	}
	return limiterKey(clientIP(r.RemoteAddr))
}

// ownerIngress reports whether r may reach an owner route (R4-X-01). It fails closed: the client must be on the
// owner's networks, that is the TCP peer (or, when the peer is one of --trusted-proxies, the client it names)
// is a loopback, private, link-local or Tailscale address (100.64.0.0/10, fd7a:115c:a1e0::/48), and the
// request must not come through a public proxy (viaPublicProxy: Cf-Connecting-Ip from cloudflared on loopback
// is refused). A peer address that cannot be read is refused.
//
// --owner-via-proxy (NDESD_OWNER_VIA_PROXY=1) lets through a request a proxy forwards for a public client,
// as long as the TCP peer itself is on the owner's networks or a trusted proxy. --owner-public
// (NDESD_OWNER_PUBLIC=1) lets everything through, a direct public peer included.
func (s *inboxServer) ownerIngress(r *http.Request) bool {
	if s.opts.ownerPublic {
		return true
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	peer := ap.Addr().Unmap()
	if !privateAddr(peer) && !s.opts.trustedProxies.contains(peer) {
		return false // a direct connection from the internet
	}
	if s.opts.ownerViaProxy {
		return true
	}
	if !privateAddr(realClient(r, s.opts.trustedProxies)) {
		return false
	}
	return !viaPublicProxy(r)
}

func ownerRefused(w http.ResponseWriter) {
	httpError(w, http.StatusForbidden, "the owner's calls are accepted only from the local network or Tailscale, "+
		"not through a public proxy or tunnel or from the internet (set NDESD_OWNER_VIA_PROXY=1 behind an access "+
		"policy, or NDESD_OWNER_PUBLIC=1 for a public bind)")
}

// ownerPath reports whether a request is one only the owner's Mac (a token of role both or pull) makes:
// pairing administration, the device list, and listing, fetching, deleting and waiting on the inbox. Device
// uploads (PUT /inbox/{id}), ping and the pairing request and status are not; servePairPublic applies the
// owner rule to a pairing request or status of role both itself (R4-X-02).
func ownerPath(path, method string) bool {
	switch {
	case path == "/v1/pair/request" || strings.HasPrefix(path, "/v1/pair/status/"):
		return false
	case strings.HasPrefix(path, "/v1/pair/") || path == "/v1/devices" || strings.HasPrefix(path, "/v1/devices/"):
		return true
	case path == "/v1/inbox/wait" || path == "/inbox":
		return true
	case strings.HasPrefix(path, "/v1/vault/"):
		// The vault copy: the owner's writes and every read of it, by the owner or an allowed reader.
		return true
	case strings.HasPrefix(path, "/inbox/"):
		return method != http.MethodPut
	}
	return false
}

// viaPublicProxy reports whether a request came through a proxy or tunnel on behalf of a client outside the
// owner's networks: it carries Cf-Connecting-Ip (Cloudflare's edge sets it on every request), or a forwarding
// header (X-Forwarded-For, X-Real-IP, Forwarded) that does not name a loopback, private or Tailscale address,
// or cannot be read. tailscale serve reports the tailnet address of the caller, so it passes.
func viaPublicProxy(r *http.Request) bool {
	if len(r.Header.Values("Cf-Connecting-Ip")) > 0 {
		return true
	}
	if !proxied(r) {
		return false
	}
	ips, ok := forwardedClients(r)
	if !ok {
		return true
	}
	for _, ip := range ips {
		if !privateAddr(ip) {
			return true
		}
	}
	return false
}

// limiterKey is the address the failed-attempt limiter counts: an IPv6 client is counted per /64 (one
// customer's whole prefix), so rotating through addresses of one prefix does not give a fresh bucket.
func limiterKey(addr string) string {
	ip := net.ParseIP(addr)
	if ip == nil {
		return addr
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// authenticate checks the Authorization: Bearer <token> header against the accepted tokens in
// constant time and returns the token's role. len(token) <= 512 is enforced before hashing (D-R2).
func (s *inboxServer) authenticate(r *http.Request) (tokenRole, string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return 0, "", false
	}
	auth := vals[0]
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return 0, "", false
	}
	got := auth[len(prefix):]
	if len(got) == 0 || len(got) > maxTokenLen {
		return 0, "", false
	}
	return s.tokens.Load().lookup(got)
}

// maxUploadsPerToken keeps one token (a phone, or someone holding its token) from taking every upload slot.
const maxUploadsPerToken = 2

func (s *inboxServer) acquireTokenSlot(label string) (func(), bool) {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	if s.slots == nil {
		s.slots = map[string]int{}
	}
	if s.slots[label] >= maxUploadsPerToken {
		return nil, false
	}
	s.slots[label]++
	return func() {
		s.slotMu.Lock()
		defer s.slotMu.Unlock()
		if s.slots[label]--; s.slots[label] <= 0 {
			delete(s.slots, label)
		}
	}, true
}

// putErrorResponse maps a failed upload to its HTTP status and (fixed) message. 507 has three
// distinct bodies so clients can tell them apart: file limit, byte limit, out of space (L2).
func putErrorResponse(err error) (int, string) {
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.Is(err, errQuotaExceeded):
		return http.StatusInsufficientStorage, "inbox file limit reached"
	case errors.Is(err, errBytesQuota):
		return http.StatusInsufficientStorage, "inbox byte limit reached"
	case errors.Is(err, errNoSpace) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT):
		return http.StatusInsufficientStorage, "server out of space"
	case errors.Is(err, errStorage):
		return http.StatusInternalServerError, "storage error"
	case errors.As(err, &maxBytesErr):
		return http.StatusRequestEntityTooLarge, "upload exceeds maximum size"
	case errors.Is(err, errUploadTooSlow):
		return http.StatusRequestTimeout, "upload too slow"
	case errors.Is(err, errStreamTruncated) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, core.ErrContentSize):
		return http.StatusBadRequest, "incomplete upload stream"
	case isTimeoutError(err):
		return http.StatusRequestTimeout, "upload timed out"
	case errors.Is(err, core.ErrMalformed) || errors.Is(err, core.ErrUnsupported) || errors.Is(err, core.ErrPathMismatch):
		return http.StatusBadRequest, "malformed inbox file"
	default:
		return http.StatusBadRequest, "upload failed"
	}
}

func (s *inboxServer) handlePutClientSealedInbox(w http.ResponseWriter, r *http.Request, idStr string) {
	id, err := core.ParseFileID(idStr)
	if err != nil {
		httpError(w, http.StatusBadRequest, "invalid file_id")
		return
	}

	// Reject any metadata headers: client-sealed uploads contain sealed metadata inside meta_blob.
	for k := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "X-Ndes-") {
			httpError(w, http.StatusBadRequest, "metadata headers not allowed on client-sealed upload")
			return
		}
	}

	// Every upload declares its length (budget admission and the overall deadline need it).
	if r.ContentLength < 0 {
		httpError(w, http.StatusLengthRequired, "Content-Length required")
		return
	}

	// Reject known Content-Length exceeding the sealed-upload limit immediately.
	if r.ContentLength > s.opts.maxSealedBytes {
		httpError(w, http.StatusRequestEntityTooLarge, "upload exceeds maximum size")
		return
	}

	// Concurrency semaphore for uploads.
	timer := time.NewTimer(s.opts.slotWaitTimeout)
	defer timer.Stop()
	select {
	case s.putSem <- struct{}{}:
		defer func() { <-s.putSem }()
	case <-timer.C:
		httpError(w, http.StatusTooManyRequests, "upload concurrency limit reached")
		return
	case <-r.Context().Done():
		return
	}

	rc := http.NewResponseController(w)
	limitedBody := http.MaxBytesReader(w, r.Body, s.opts.maxSealedBytes)
	defer limitedBody.Close()

	bodyReader := &streamBodyReader{
		r:             limitedBody,
		rc:            rc,
		ioTimeout:     s.opts.ioTimeout,
		contentLength: r.ContentLength,
		reqCtx:        r.Context(),
		srvCtx:        s.baseCtx,
		deadline:      s.uploadDeadline(r.ContentLength, time.Now()),
	}

	// L11: Idempotency check. If the file already exists, check whether the incoming
	// stream is identical. If identical, return 200 OK (no-op). If different, return 409 Conflict.
	name := core.InboxName(id)
	existingFile, existingSize, openErr := s.dir.openFile(name)
	if openErr == nil {
		defer existingFile.Close()
		same, compErr := compareStreams(existingFile, existingSize, bodyReader)
		if compErr != nil {
			status, msg := putErrorResponse(compErr)
			httpError(w, status, msg)
			return
		}
		if err := bodyReader.verifyComplete(); err != nil {
			status, msg := putErrorResponse(err)
			httpError(w, status, msg)
			return
		}
		if !same {
			httpError(w, http.StatusConflict, "file_id already exists with different content")
			return
		}
		_ = rc.SetWriteDeadline(time.Now().Add(s.opts.writeTimeout))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"`+id.String()+`"}`+"\n")
		return
	}

	need := r.ContentLength

	writtenID, err := writeInboxAt(s.dir, s.reg, &s.quotaMu, s.opts.maxInboxFiles, &s.bytes, need, func(fileWriter io.Writer, budget int64) (core.FileID, int64, error) {
		cw := &countingWriter{w: &budgetWriter{w: fileWriter, left: budget, limited: budget > 0}}
		bw := bufio.NewWriterSize(cw, core.StoredChunkSize)
		n, valErr := core.ValidateAndCopyInbox(bw, bodyReader, id)
		if valErr != nil {
			return core.FileID{}, 0, valErr
		}
		if err := bodyReader.verifyComplete(); err != nil {
			return core.FileID{}, 0, err
		}
		if err := bw.Flush(); err != nil {
			return core.FileID{}, 0, err
		}
		return id, n, nil
	})
	if err != nil {
		// Two uploads of one id raced and this one lost: identical bytes are a successful retry.
		if errors.Is(err, errExists) {
			if errors.Is(err, errExistsIdentical) {
				_ = rc.SetWriteDeadline(time.Now().Add(s.opts.writeTimeout))
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"id":"`+id.String()+`"}`+"\n")
				return
			}
			httpError(w, http.StatusConflict, "file_id already exists with different content")
			return
		}
		status, msg := putErrorResponse(err)
		httpError(w, status, msg)
		return
	}
	s.notifyArrival()

	_ = rc.SetWriteDeadline(time.Now().Add(s.opts.writeTimeout))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, `{"id":"`+writtenID.String()+`"}`+"\n")
}

// compareStreams compares an existing file stream with an incoming reader byte-for-byte.
func compareStreams(existing io.Reader, existingSize int64, incoming io.Reader) (bool, error) {
	buf1 := make([]byte, core.StoredChunkSize)
	buf2 := make([]byte, core.StoredChunkSize)
	var totalRead int64
	for {
		n1, err1 := io.ReadFull(existing, buf1)
		if err1 != nil && !errors.Is(err1, io.EOF) && !errors.Is(err1, io.ErrUnexpectedEOF) {
			return false, err1
		}
		n2, err2 := io.ReadFull(incoming, buf2)
		if err2 != nil && !errors.Is(err2, io.EOF) && !errors.Is(err2, io.ErrUnexpectedEOF) {
			return false, err2
		}
		if n1 != n2 || !bytes.Equal(buf1[:n1], buf2[:n2]) {
			return false, nil
		}
		totalRead += int64(n1)
		if errors.Is(err1, io.EOF) || errors.Is(err1, io.ErrUnexpectedEOF) {
			if !errors.Is(err2, io.EOF) && !errors.Is(err2, io.ErrUnexpectedEOF) {
				var extra [1]byte
				ne, _ := incoming.Read(extra[:])
				if ne > 0 {
					return false, nil
				}
			}
			break
		}
	}
	if existingSize >= 0 && totalRead != existingSize {
		return false, nil
	}
	return true, nil
}

// notifyArrival wakes every GET /v1/inbox/wait waiting now (a new file is complete in the inbox).
func (s *inboxServer) notifyArrival() {
	s.arriveMu.Lock()
	close(s.arrived)
	s.arrived = make(chan struct{})
	s.arriveMu.Unlock()
}

func (s *inboxServer) arrivalChan() <-chan struct{} {
	s.arriveMu.Lock()
	defer s.arriveMu.Unlock()
	return s.arrived
}

// handleWaitInbox is a long poll for the Mac app: it answers like GET /inbox as soon as an upload completes
// after the request came in (X-Ndes-Arrived: 1), or after opts.waitTimeout (X-Ndes-Arrived: 0). An upload
// that completed just before the request is not waited for: the client compares the listed ids with what it
// saw before. At most opts.maxWaiters wait at once, and at most maxWaitsPerToken for one token (C08); one
// more gets 429. Waiters give back their reqSem slot, so they never crowd out other requests. Closing the
// inbox (baseCtx) answers them at once with 503. The token is checked again before the answer, so a device
// revoked while it waited learns nothing more (AGY-13).
func (s *inboxServer) handleWaitInbox(w http.ResponseWriter, r *http.Request, label string, releaseSlot func()) {
	ch := s.arrivalChan() // before anything else: an upload completing from here on wakes this request
	select {
	case s.waitSem <- struct{}{}:
		defer func() { <-s.waitSem }()
	default:
		httpError(w, http.StatusTooManyRequests, "too many waiting requests")
		return
	}
	release, ok := s.acquireWait(label)
	if !ok {
		httpError(w, http.StatusTooManyRequests, "too many waiting requests for this token")
		return
	}
	defer release()
	releaseSlot()
	// The server sets no WriteTimeout; clear any deadline so nothing cuts the held response, and set one
	// again before writing.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	timer := time.NewTimer(s.opts.waitTimeout)
	defer timer.Stop()
	arrived := "0"
	select {
	case <-ch:
		arrived = "1"
	case <-timer.C:
	case <-r.Context().Done():
		return
	case <-s.baseCtx.Done():
		httpError(w, http.StatusServiceUnavailable, "the inbox is closed")
		return
	}
	if role, _, ok := s.authenticate(r); !ok || !role.canPull() {
		w.Header().Set("WWW-Authenticate", "Bearer")
		httpError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	w.Header().Set("X-Ndes-Arrived", arrived)
	s.handleListInbox(w, r)
}

// acquireWait counts one more waiter for a token label, unless it already has maxWaitsPerToken.
func (s *inboxServer) acquireWait(label string) (func(), bool) {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	if s.waits == nil {
		s.waits = map[string]int{}
	}
	if s.waits[label] >= maxWaitsPerToken {
		return nil, false
	}
	s.waits[label]++
	return func() {
		s.waitMu.Lock()
		defer s.waitMu.Unlock()
		if s.waits[label]--; s.waits[label] <= 0 {
			delete(s.waits, label)
		}
	}, true
}

func (s *inboxServer) handleListInbox(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.opts.writeTimeout))
	ids, _, err := s.dir.listInboxIDs()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "storage error")
		return
	}
	resp := struct {
		IDs []string `json:"ids"`
	}{IDs: ids}
	data, err := json.Marshal(resp)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "encoding error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}

func (s *inboxServer) handleGetInboxFile(w http.ResponseWriter, r *http.Request, idStr string) {
	id, err := core.ParseFileID(idStr)
	if err != nil {
		httpError(w, http.StatusBadRequest, "invalid file_id")
		return
	}
	name := core.InboxName(id)
	f, size, err := s.dir.openFile(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			httpError(w, http.StatusNotFound, "not found")
			return
		}
		httpError(w, http.StatusBadRequest, "cannot open inbox file")
		return
	}
	defer f.Close()

	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	dw := &deadlineWriter{w: w, rc: rc, ioTimeout: s.opts.ioTimeout}
	buf := make([]byte, core.StoredChunkSize)
	_, _ = io.CopyBuffer(dw, io.LimitReader(f, size), buf)
}

func (s *inboxServer) handleDeleteInboxFile(w http.ResponseWriter, r *http.Request, idStr string) {
	id, err := core.ParseFileID(idStr)
	if err != nil {
		httpError(w, http.StatusBadRequest, "invalid file_id")
		return
	}
	name := core.InboxName(id)
	st, err := s.dir.lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			httpError(w, http.StatusNotFound, "not found")
			return
		}
		httpError(w, http.StatusBadRequest, "cannot stat inbox file")
		return
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		// Never unlink directories, symlinks, FIFOs, or devices.
		httpError(w, http.StatusBadRequest, "not a regular file")
		return
	}
	if err := s.dir.unlink(name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			httpError(w, http.StatusNotFound, "not found")
			return
		}
		httpError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(s.opts.writeTimeout))
	w.WriteHeader(http.StatusNoContent)
}

var errStreamTruncated = errors.New("stream ended before Content-Length")
var errUploadTooSlow = errors.New("upload exceeded its overall deadline")

// uploadDeadline (L3) bounds the whole upload, not just each read: a fixed base plus the declared
// length at the minimum rate. A client that drips one byte per read timeout still loses its slot.
func (s *inboxServer) uploadDeadline(contentLength int64, now time.Time) time.Time {
	secs := contentLength / s.opts.minUploadRate
	if secs > 1<<31 {
		secs = 1 << 31
	}
	return now.Add(s.opts.uploadBase + time.Duration(secs)*time.Second)
}

// budgetWriter fails once more than `left` bytes would be written (the admitted byte budget).
type budgetWriter struct {
	w       io.Writer
	left    int64
	limited bool
}

func (b *budgetWriter) Write(p []byte) (int, error) {
	if b.limited && int64(len(p)) > b.left {
		return 0, errBytesQuota
	}
	b.left -= int64(len(p))
	return b.w.Write(p)
}

// streamBodyReader refreshes the per-read deadline via ResponseController and
// enforces exact Content-Length matching so truncated uploads are rejected.
type streamBodyReader struct {
	r             io.Reader
	rc            *http.ResponseController
	ioTimeout     time.Duration
	contentLength int64
	readBytes     int64
	reqCtx        context.Context
	srvCtx        context.Context
	deadline      time.Time // overall deadline of the upload (zero = none)
}

func (b *streamBodyReader) Read(p []byte) (int, error) {
	if err := b.reqCtx.Err(); err != nil {
		return 0, err
	}
	if b.srvCtx != nil {
		if err := b.srvCtx.Err(); err != nil {
			return 0, err
		}
	}
	now := time.Now()
	rd := now.Add(b.ioTimeout)
	if !b.deadline.IsZero() {
		if !now.Before(b.deadline) {
			return 0, errUploadTooSlow
		}
		if b.deadline.Before(rd) {
			rd = b.deadline
		}
	}
	_ = b.rc.SetReadDeadline(rd)
	n, err := b.r.Read(p)
	if err != nil && !b.deadline.IsZero() && !time.Now().Before(b.deadline) && errors.Is(err, os.ErrDeadlineExceeded) {
		err = errUploadTooSlow
	}
	b.readBytes += int64(n)
	if b.readBytes > b.contentLength {
		return n, errStreamTruncated
	}
	if err == io.EOF && b.readBytes < b.contentLength {
		return n, errStreamTruncated
	}
	return n, err
}

func (b *streamBodyReader) verifyComplete() error {
	if err := b.reqCtx.Err(); err != nil {
		return err
	}
	if b.srvCtx != nil {
		if err := b.srvCtx.Err(); err != nil {
			return err
		}
	}
	if b.readBytes != b.contentLength {
		return errStreamTruncated
	}
	return nil
}

type deadlineWriter struct {
	w         io.Writer
	rc        *http.ResponseController
	ioTimeout time.Duration
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	_ = d.rc.SetWriteDeadline(time.Now().Add(d.ioTimeout))
	return d.w.Write(p)
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func isTimeoutError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func httpError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

type rateBucket struct {
	tokens   float64
	lastTime time.Time
}

// ipRateLimiter is a bounded per-IP token bucket for failed auth attempts.
type ipRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
	burst   float64
	refill  time.Duration
}

func newIPRateLimiter(burst int, refill time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		buckets: make(map[string]*rateBucket),
		burst:   float64(burst),
		refill:  refill,
	}
}

func (l *ipRateLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= maxRateLimiterTrackedIPs {
			// Evict expired entries; if still full, drop the least recently seen one (never everyone's).
			for k, v := range l.buckets {
				if now.Sub(v.lastTime) > time.Duration(l.burst)*l.refill {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= maxRateLimiterTrackedIPs {
				oldest, first := "", true
				var oldestT time.Time
				for k, v := range l.buckets {
					if first || v.lastTime.Before(oldestT) {
						oldest, oldestT, first = k, v.lastTime, false
					}
				}
				delete(l.buckets, oldest)
			}
		}
		l.buckets[ip] = &rateBucket{tokens: l.burst - 1, lastTime: now}
		return true
	}
	elapsed := now.Sub(b.lastTime)
	if elapsed > 0 {
		b.tokens = min(l.burst, b.tokens+float64(elapsed)/float64(l.refill))
		b.lastTime = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

// ---- device pairing endpoints ----

// servePairPublic answers the two calls a device makes before it has a token. It reports whether it handled r.
func (s *inboxServer) servePairPublic(w http.ResponseWriter, r *http.Request, key string) bool {
	switch {
	case r.URL.Path == "/v1/pair/request":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if !s.pairReqRL.allow(key, time.Now()) {
			httpError(w, http.StatusTooManyRequests, "too many requests")
			return true
		}
		var req struct {
			Label      string `json:"label"`
			Role       string `json:"role"`
			SecretHash string `json:"secret_hash"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		if !readJSON(w, r, &req) {
			return true
		}
		// R4-X-02: enrolling an owner device (role both) is an owner path; only upload pairing is public.
		if req.Role == "both" && !s.ownerIngress(r) {
			ownerRefused(w)
			return true
		}
		id, code, err := s.pair.request(req.Label, req.Role, req.SecretHash, key)
		switch {
		case errors.Is(err, errPairClosed):
			apiErr(w, http.StatusForbidden, "this server is not accepting new devices right now; open the pairing window first")
		case errors.Is(err, errPairRole):
			apiErr(w, http.StatusForbidden, "the pairing window is open for another kind of device; open it for this one")
		case errors.Is(err, errPairBusy):
			apiErr(w, http.StatusTooManyRequests, "too many pairing requests are waiting")
		case err != nil:
			apiErr(w, http.StatusBadRequest, "invalid pairing request")
		default:
			writeJSON(w, http.StatusCreated, map[string]any{"id": id, "code": code, "expires_in": int(pairRequestTTL.Seconds())})
		}
		return true
	case strings.HasPrefix(r.URL.Path, "/v1/pair/status/"):
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if !s.pairStatRL.allow(key, time.Now()) {
			httpError(w, http.StatusTooManyRequests, "too many requests")
			return true
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/pair/status/")
		if len(id) != 32 || r.URL.RawQuery != "" {
			httpError(w, http.StatusNotFound, "not found")
			return true
		}
		st, err := s.pair.status(id, r.Header.Get("X-Pair-Secret"), s.ownerIngress(r))
		if errors.Is(err, errPairIngress) {
			ownerRefused(w)
			return true
		}
		if errors.Is(err, errLabelInUse) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": labelInUseMsg, "state": string(st.State), "label": st.Label})
			return true
		}
		if errors.Is(err, errPairSave) {
			apiErr(w, http.StatusInternalServerError, "the server could not save the new device; ask again")
			return true
		}
		if err != nil {
			httpError(w, http.StatusNotFound, "not found")
			return true
		}
		writeJSON(w, http.StatusOK, st)
		return true
	}
	return false
}

// servePairOwner is for tokens with the role both (the owner's Mac).
func (s *inboxServer) servePairOwner(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	switch {
	case p == "/v1/pair/pending" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"open": s.pair.secondsOpen() > 0, "seconds_left": s.pair.secondsOpen(),
			"role": s.pair.windowRole(), "requests": s.pair.pending()})
	case p == "/v1/pair/open" && r.Method == http.MethodPost:
		var req struct {
			Minutes int    `json:"minutes"`
			Role    string `json:"role"` // upload (default) or both: the only role a request may ask for
		}
		if !readJSON(w, r, &req) {
			return
		}
		if req.Minutes < 1 || req.Minutes > int(pairMaxWindow.Minutes()) {
			apiErr(w, http.StatusBadRequest, "minutes must be between 1 and 60")
			return
		}
		role, ok := parseWindowRole(req.Role)
		if !ok {
			apiErr(w, http.StatusBadRequest, "role must be upload or both")
			return
		}
		s.pair.open(time.Duration(req.Minutes)*time.Minute, role)
		writeJSON(w, http.StatusOK, map[string]any{"open": true, "seconds_left": s.pair.secondsOpen(), "role": s.pair.windowRole()})
	case p == "/v1/pair/close" && r.Method == http.MethodPost:
		s.pair.close()
		writeJSON(w, http.StatusOK, map[string]any{"open": false})
	case strings.HasPrefix(p, "/v1/pair/") && r.Method == http.MethodPost && (strings.HasSuffix(p, "/approve") || strings.HasSuffix(p, "/deny")):
		parts := strings.Split(strings.TrimPrefix(p, "/v1/pair/"), "/")
		if len(parts) != 2 || len(parts[0]) != 32 {
			apiErr(w, http.StatusNotFound, "not found")
			return
		}
		var err error
		if parts[1] == "approve" {
			err = s.pair.approve(parts[0])
		} else {
			err = s.pair.deny(parts[0])
		}
		switch {
		case errors.Is(err, errPairUnknown):
			apiErr(w, http.StatusNotFound, "that request is gone (it may have expired)")
		case errors.Is(err, errLabelInUse):
			apiErr(w, http.StatusConflict, labelInUseMsg)
		case err != nil:
			apiErr(w, http.StatusInternalServerError, "could not save the new device")
		default:
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		}
	case p == "/v1/devices" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"devices": s.pair.store.devices()})
	case strings.HasPrefix(p, "/v1/devices/") && strings.HasSuffix(p, "/read") && r.Method == http.MethodPost:
		label := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/devices/"), "/read")
		var req struct {
			Allow *bool `json:"allow"`
		}
		if validTokenLabel(label) != nil {
			apiErr(w, http.StatusBadRequest, "invalid label")
			return
		}
		if !readJSON(w, r, &req) {
			return
		}
		if req.Allow == nil {
			apiErr(w, http.StatusBadRequest, "allow must be true or false")
			return
		}
		role, err := setDeviceRead(s.pair.store, s.vault, label, *req.Allow)
		if err != nil {
			apiErrForRead(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"label": label, "role": roleString(role), "read": role.canReadVault()})
	case strings.HasPrefix(p, "/v1/devices/") && r.Method == http.MethodDelete:
		label := strings.TrimPrefix(p, "/v1/devices/")
		if validTokenLabel(label) != nil {
			apiErr(w, http.StatusBadRequest, "invalid label")
			return
		}
		if err := s.pair.store.remove(label); err != nil {
			apiErr(w, http.StatusNotFound, "no such device")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		apiErr(w, http.StatusNotFound, "not found")
	}
}

// ---- inbox expiry (L10) ----

// expireLoop deletes inbox files past opts.maxInboxAge now and then every interval, until the inbox closes.
// A file nobody fetched does not wait on this server (and in its backups) forever.
func (s *inboxServer) expireLoop(every time.Duration) {
	defer close(s.expiryDone)
	s.expireOld(time.Now())
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.baseCtx.Done():
			return
		case now := <-t.C:
			s.expireOld(now)
		}
	}
}

// expireOld deletes every complete inbox file last written more than opts.maxInboxAge before now, and
// returns how many it deleted. Deletion is an unlink: copies in file system snapshots or host backups stay
// until those expire (DEPLOY.md).
func (s *inboxServer) expireOld(now time.Time) int {
	if s.opts.maxInboxAge <= 0 || s.baseCtx.Err() != nil {
		return 0
	}
	entries, err := s.dir.list()
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.Type().IsRegular() || isJunk(e) || isPartFile(e) {
			continue
		}
		if _, err := core.ParseInboxName(e.Name()); err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) <= s.opts.maxInboxAge {
			continue
		}
		if s.dir.unlink(e.Name()) == nil {
			n++
		}
	}
	return n
}
