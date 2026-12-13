package main

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

//go:embed web
var webFS embed.FS

const (
	sessionCookie  = "ndesd_session"
	sessionTTL     = 12 * time.Hour
	maxAdminBody   = 64 << 10
	maxListedFiles = 200
	// The global cap on setup and login attempts: 20 at once, then one every 3 seconds, for all callers.
	globalAuthBurst  = 20
	globalAuthRefill = 3 * time.Second
)

func hashPassword(pw string, salt []byte) []byte {
	return argon2.IDKey([]byte(pw), salt, 3, 64*1024, 2, 32)
}

func constantTimeEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

func tlsConfig13() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13} }

// cgnat is the Tailscale address range 100.64.0.0/10.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// privateAddr reports whether ip is something the public internet cannot be:
// loopback, link-local, RFC 1918 / ULA (which includes Tailscale's fd7a: range),
// or the Tailscale CGNAT range.
func privateAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip)
}

// adminServer is the owner-only web GUI. It is never reachable from the public
// internet by default: requests from public addresses (or carrying proxy
// headers) are refused before anything else happens, on top of the password.
type adminServer struct {
	m           *manager
	allowPublic bool
	behindProxy bool // trust a reverse proxy / tunnel on this host or private network
	// onePort: the GUI shares the sync port under /admin (see allowed). False: a dedicated admin listener
	// with the older, stricter rule (no proxy headers at all unless behindProxy).
	onePort    bool
	cookiePath string
	loginRL    *ipRateLimiter
	setupRL    *ipRateLimiter
	// globalRL caps setup and login attempts from everyone together, so no number of addresses (or a
	// proxy's forwarded ones) buys more guesses (L6).
	globalRL *ipRateLimiter
	static   http.Handler

	mu       sync.Mutex
	sessions map[string]time.Time
}

func newAdminServer(m *manager, allowPublic bool) *adminServer {
	sub, _ := fs.Sub(webFS, "web")
	return &adminServer{
		m:           m,
		allowPublic: allowPublic,
		loginRL:     newIPRateLimiter(5, 10*time.Second),
		setupRL:     newIPRateLimiter(5, 10*time.Second),
		globalRL:    newIPRateLimiter(globalAuthBurst, globalAuthRefill),
		static:      http.FileServerFS(sub),
		sessions:    map[string]time.Time{},
		cookiePath:  "/",
	}
}

// proxyHeaders announce a request that came through a reverse proxy or tunnel.
var proxyHeaders = []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Forwarded", "Cf-Connecting-Ip"}

func proxied(r *http.Request) bool {
	for _, h := range proxyHeaders {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	return false
}

// forwardedClients are the client addresses the nearest proxy reports: the last X-Forwarded-For entry
// (the one the proxy in front of us appended), X-Real-IP, Cf-Connecting-Ip and the last Forwarded for=.
// ok is false if a header is there but does not hold a single IP address.
func forwardedClients(r *http.Request) (ips []netip.Addr, ok bool) {
	last := func(vals []string, sep string) (string, bool) {
		if len(vals) == 0 {
			return "", false
		}
		parts := strings.Split(vals[len(vals)-1], sep)
		return strings.TrimSpace(parts[len(parts)-1]), true
	}
	add := func(v string) bool {
		v = strings.Trim(v, `"`)
		if strings.HasPrefix(v, "[") {
			if i := strings.Index(v, "]"); i > 0 {
				v = v[1:i]
			}
		} else if ap, err := netip.ParseAddrPort(v); err == nil {
			v = ap.Addr().String()
		}
		ip, err := netip.ParseAddr(v)
		if err != nil {
			return false
		}
		ips = append(ips, ip.Unmap())
		return true
	}
	ok = true
	if v, has := last(r.Header.Values("X-Forwarded-For"), ","); has {
		ok = add(v) && ok
	}
	for _, h := range []string{"X-Real-IP", "Cf-Connecting-Ip"} {
		if vals := r.Header.Values(h); len(vals) > 0 {
			ok = len(vals) == 1 && add(strings.TrimSpace(vals[0])) && ok
		}
	}
	if v, has := last(r.Header.Values("Forwarded"), ","); has {
		found := false
		for _, kv := range strings.Split(v, ";") {
			k, val, _ := strings.Cut(strings.TrimSpace(kv), "=")
			if strings.EqualFold(k, "for") {
				found = true
				ok = add(val) && ok
			}
		}
		ok = found && ok
	}
	return ips, ok && len(ips) > 0
}

// allowed decides who may use the GUI. The TCP peer must be this machine, a private network or Tailscale.
// On the shared port a request through a proxy on such a peer (tailscale serve, Caddy, a tunnel) is let in
// only if every client address the proxy reports is private or Tailscale too; behindProxy (the owner's
// opt-in, with an access policy in front) also lets in public clients that come through the proxy.
// A dedicated admin listener keeps the stricter rule: no proxy headers at all unless behindProxy.
func (a *adminServer) allowed(r *http.Request) bool {
	if a.allowPublic {
		return true
	}
	if a.onePort {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !privateAddr(ap.Addr()) {
			return false
		}
		if !proxied(r) || a.behindProxy {
			return true
		}
		ips, ok := forwardedClients(r)
		if !ok {
			return false
		}
		for _, ip := range ips {
			if !privateAddr(ip) {
				return false
			}
		}
		return true
	}
	// A reverse proxy in front of the admin GUI would make every request look
	// local; refuse anything that announces itself as proxied, unless the
	// owner said the GUI sits behind one (then access control is the proxy's,
	// for example Cloudflare Access, plus the password).
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Forwarded"} {
		if r.Header.Get(h) != "" && !a.behindProxy {
			return false
		}
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	return privateAddr(ap.Addr())
}

// clientKey identifies the caller for rate limiting: the TCP peer, or behind one of the configured trusted
// proxies the client it reports (L6). A forwarding header from any other peer is ignored, so a LAN or tailnet
// peer cannot pick a fresh bucket per attempt. IPv6 clients count per /64.
func (a *adminServer) clientKey(r *http.Request) string {
	return clientKeyFor(r, a.m.trusted())
}

// allowAuthAttempt charges one setup or login attempt to the caller's bucket and to the global one.
func (a *adminServer) allowAuthAttempt(rl *ipRateLimiter, r *http.Request) bool {
	now := time.Now()
	return rl.allow(a.clientKey(r), now) && a.globalRL.allow("*", now)
}

func (a *adminServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	if !a.allowed(r) {
		msg := "this page is only reachable from the server itself, your local network or Tailscale"
		if a.onePort {
			msg += ": open it on the server, over your LAN or tailnet, or through an SSH tunnel. " +
				"Behind a public proxy or tunnel, set NDESD_ADMIN_BEHIND_PROXY=1 and protect /admin with an access policy (for example Cloudflare Access)"
		}
		httpError(w, http.StatusForbidden, msg)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		a.static.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodGet {
		// Browsers cannot send a custom header cross-origin without a
		// preflight we never grant, so this blocks cross-site request forgery.
		if r.Header.Get("X-Ndes-Admin") != "1" {
			httpError(w, http.StatusForbidden, "missing X-Ndes-Admin header")
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !strings.HasSuffix(o, "://"+r.Host) {
			httpError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminBody)
	a.route(w, r)
}

func (a *adminServer) route(w http.ResponseWriter, r *http.Request) {
	p, method := r.URL.Path, r.Method
	switch {
	case p == "/api/state" && method == http.MethodGet:
		a.handleState(w, r)
	case p == "/api/setup" && method == http.MethodPost:
		a.handleSetup(w, r)
	case p == "/api/login" && method == http.MethodPost:
		a.handleLogin(w, r)
	case p == "/api/logout" && method == http.MethodPost:
		a.handleLogout(w, r)
	default:
		if !a.authed(r) {
			apiErr(w, http.StatusUnauthorized, "please sign in")
			return
		}
		a.routeAuthed(w, r, p, method)
	}
}

func (a *adminServer) routeAuthed(w http.ResponseWriter, r *http.Request, p, method string) {
	switch {
	case p == "/api/status" && method == http.MethodGet:
		a.handleStatus(w, r)
	case p == "/api/interfaces" && method == http.MethodGet:
		writeJSON(w, http.StatusOK, listInterfaces())
	case p == "/api/pairing" && method == http.MethodGet:
		writeJSON(w, http.StatusOK, a.m.pairingView())
	case p == "/api/pairing/open" && method == http.MethodPost:
		var req struct {
			Minutes int
			Role    string // upload (a phone, the default) or both (the owner's Mac)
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
		a.m.pair.open(time.Duration(req.Minutes)*time.Minute, role)
		writeJSON(w, http.StatusOK, a.m.pairingView())
	case p == "/api/pairing/close" && method == http.MethodPost:
		a.m.pair.close()
		writeJSON(w, http.StatusOK, a.m.pairingView())
	case strings.HasPrefix(p, "/api/pairing/") && method == http.MethodPost && (strings.HasSuffix(p, "/approve") || strings.HasSuffix(p, "/deny")):
		parts := strings.Split(strings.TrimPrefix(p, "/api/pairing/"), "/")
		if len(parts) != 2 || len(parts[0]) != 32 {
			apiErr(w, http.StatusNotFound, "not found")
			return
		}
		var err error
		if parts[1] == "approve" {
			err = a.m.pair.approve(parts[0])
		} else {
			err = a.m.pair.deny(parts[0])
		}
		if errors.Is(err, errPairUnknown) {
			apiErr(w, http.StatusNotFound, "that request is gone (it may have expired)")
			return
		} else if errors.Is(err, errLabelInUse) {
			apiErr(w, http.StatusConflict, labelInUseMsg)
			return
		} else if err != nil {
			apiErr(w, http.StatusInternalServerError, "could not save the new device")
			return
		}
		writeJSON(w, http.StatusOK, a.m.pairingView())
	case strings.HasPrefix(p, "/api/devices/") && strings.HasSuffix(p, "/read") && method == http.MethodPost:
		label := strings.TrimSuffix(strings.TrimPrefix(p, "/api/devices/"), "/read")
		var req struct{ Allow bool }
		if validTokenLabel(label) != nil {
			apiErr(w, http.StatusNotFound, "no such device")
			return
		}
		if !readJSON(w, r, &req) {
			return
		}
		var v *vaultStore
		if h := a.m.handler.Load(); h != nil {
			v = h.vault
		}
		if _, err := setDeviceRead(a.m.pair.store, v, label, req.Allow); err != nil {
			apiErrForRead(w, err)
			return
		}
		writeJSON(w, http.StatusOK, a.m.pairingView())
	case p == "/api/storage" && method == http.MethodPost:
		var req struct{ Mode string }
		if !readJSON(w, r, &req) {
			return
		}
		if err := a.m.setStorage(req.Mode); err != nil {
			apiErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, a.m.status())
	case p == "/api/vault/delete" && method == http.MethodPost:
		if _, err := a.m.deleteVaultCopy(); err != nil {
			apiErr(w, http.StatusInternalServerError, "could not delete the vault copy: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, a.m.status())
	case strings.HasPrefix(p, "/api/devices/") && method == http.MethodDelete:
		label := strings.TrimPrefix(p, "/api/devices/")
		if validTokenLabel(label) != nil || a.m.pair.store.remove(label) != nil {
			apiErr(w, http.StatusNotFound, "no such device")
			return
		}
		writeJSON(w, http.StatusOK, a.m.pairingView())
	case p == "/api/reset" && method == http.MethodPost:
		var req resetOptions
		if !readJSON(w, r, &req) {
			return
		}
		if err := a.m.reset(req); err != nil {
			apiErr(w, http.StatusInternalServerError, "could not reset: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, a.m.status())
	case p == "/api/settings" && method == http.MethodPost:
		a.handleSettings(w, r)
	case p == "/api/server/start" && method == http.MethodPost:
		a.serverAction(w, a.m.start)
	case p == "/api/server/stop" && method == http.MethodPost:
		a.serverAction(w, a.m.stop)
	case p == "/api/server/restart" && method == http.MethodPost:
		a.serverAction(w, a.m.restart)
	case p == "/api/setup/finish" && method == http.MethodPost:
		if err := a.m.finishSetup(); err != nil {
			apiErr(w, http.StatusInternalServerError, "could not save")
			return
		}
		writeJSON(w, http.StatusOK, a.m.status())
	case p == "/api/password" && method == http.MethodPost:
		a.handlePassword(w, r)
	case strings.HasPrefix(p, "/api/inbox/") && method == http.MethodDelete:
		if err := a.m.deleteFile(strings.TrimPrefix(p, "/api/inbox/")); err != nil {
			apiErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		apiErr(w, http.StatusNotFound, "not found")
	}
}

func (a *adminServer) serverAction(w http.ResponseWriter, fn func() error) {
	if err := fn(); err != nil {
		apiErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.m.status())
}

// ---- sessions ----

func (a *adminServer) authed(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(a.sessions, c.Value)
		return false
	}
	return true
}

func (a *adminServer) startSession(w http.ResponseWriter, r *http.Request) error {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	now := time.Now()
	a.mu.Lock()
	for k, exp := range a.sessions {
		if now.After(exp) {
			delete(a.sessions, k)
		}
	}
	a.sessions[tok] = now.Add(sessionTTL)
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: a.cookiePath, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || ((a.behindProxy || (a.onePort && proxied(r))) && r.Header.Get("X-Forwarded-Proto") == "https"),
		MaxAge: int(sessionTTL.Seconds()),
	})
	return nil
}

func (a *adminServer) endSessions(keep string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k := range a.sessions {
		if k != keep {
			delete(a.sessions, k)
		}
	}
}

// ---- handlers ----

func (a *adminServer) handleState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"setup_needed": !a.m.hasPassword(),
		"authed":       a.authed(r),
	})
}

func (a *adminServer) handleSetup(w http.ResponseWriter, r *http.Request) {
	if a.m.hasPassword() {
		apiErr(w, http.StatusConflict, "already set up")
		return
	}
	if !a.allowAuthAttempt(a.setupRL, r) {
		apiErr(w, http.StatusTooManyRequests, "too many attempts, wait a minute")
		return
	}
	var req struct{ Code, Password string }
	if !readJSON(w, r, &req) {
		return
	}
	want := a.m.readSetupCode()
	got := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(req.Code), " ", ""))
	if want == "" || !constantTimeEqual([]byte(got), []byte(want)) {
		apiErr(w, http.StatusForbidden, "that setup code is not right")
		return
	}
	if err := a.m.setPassword(req.Password); err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.m.clearSetupCode()
	if err := a.startSession(w, r); err != nil {
		apiErr(w, http.StatusInternalServerError, "could not start a session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *adminServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !a.m.hasPassword() {
		apiErr(w, http.StatusConflict, "set a password first")
		return
	}
	if !a.allowAuthAttempt(a.loginRL, r) {
		apiErr(w, http.StatusTooManyRequests, "too many attempts, wait a minute")
		return
	}
	var req struct{ Password string }
	if !readJSON(w, r, &req) {
		return
	}
	if !a.m.checkPassword(req.Password) {
		apiErr(w, http.StatusUnauthorized, "wrong password")
		return
	}
	if err := a.startSession(w, r); err != nil {
		apiErr(w, http.StatusInternalServerError, "could not start a session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *adminServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: a.cookiePath, MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *adminServer) handlePassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Current, New string }
	if !readJSON(w, r, &req) {
		return
	}
	if !a.allowAuthAttempt(a.loginRL, r) {
		apiErr(w, http.StatusTooManyRequests, "too many attempts, wait a minute")
		return
	}
	if a.m.passwordFromEnv() {
		apiErr(w, http.StatusConflict, errPasswordFromEnv.Error())
		return
	}
	if !a.m.checkPassword(req.Current) {
		apiErr(w, http.StatusForbidden, "current password is wrong")
		return
	}
	if err := a.m.setPassword(req.New); err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cur := ""
	if c, err := r.Cookie(sessionCookie); err == nil {
		cur = c.Value
	}
	a.endSessions(cur)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *adminServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	var s syncSettings
	if !readJSON(w, r, &s) {
		return
	}
	s, err := a.m.prepareSettings(s)
	if err != nil {
		apiErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.TLSCert != "" && !a.onePort {
		if _, err := tls.LoadX509KeyPair(s.TLSCert, s.TLSKey); err != nil {
			apiErr(w, http.StatusBadRequest, "TLS certificate or key could not be loaded: "+err.Error())
			return
		}
		if _, err := readProtectedFile(s.TLSKey); err != nil {
			apiErr(w, http.StatusBadRequest, "TLS key: "+err.Error())
			return
		}
	}
	if err := a.m.setSettings(s); err != nil {
		apiErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.m.status())
}

func (a *adminServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	files, err := a.m.listFiles()
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "could not read the inbox")
		return
	}
	var total int64
	for _, f := range files {
		total += f.Size
	}
	count := len(files)
	if len(files) > maxListedFiles {
		files = files[:maxListedFiles]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sync":              a.m.status(),
		"pairing":           a.m.pairingView(),
		"files":             files,
		"file_count":        count,
		"file_bytes":        total,
		"free_bytes":        a.m.freeBytes(),
		"container":         inContainer(),
		"password_from_env": a.m.passwordFromEnv(),
	})
}

// ---- helpers ----

type ifaceInfo struct {
	Addr  string `json:"addr"`
	Label string `json:"label"`
	Kind  string `json:"kind"` // loopback | tailscale | lan | public | all
}

func listInterfaces() []ifaceInfo {
	out := []ifaceInfo{{Addr: "127.0.0.1", Label: "This machine only", Kind: "loopback"}}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok || !ip.Unmap().Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		ip = ip.Unmap()
		switch {
		case cgnat.Contains(ip):
			out = append(out, ifaceInfo{ip.String(), "Tailscale", "tailscale"})
		case ip.IsPrivate():
			out = append(out, ifaceInfo{ip.String(), "Local network", "lan"})
		default:
			out = append(out, ifaceInfo{ip.String(), "Public address", "public"})
		}
	}
	out = append(out, ifaceInfo{"0.0.0.0", "Every network interface", "all"})
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) || errors.Is(err, io.ErrUnexpectedEOF) {
			apiErr(w, http.StatusBadRequest, "request too large or incomplete")
		} else {
			apiErr(w, http.StatusBadRequest, "invalid request")
		}
		return false
	}
	return true
}
