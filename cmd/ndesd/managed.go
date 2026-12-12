package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

// Managed mode: ndesd keeps everything under one data directory and is set up
// from the admin web GUI instead of flags.
//
//	<data>/tokens        one "<role> <label> <sha256-hex>" per line (mode 0600): the devices approved in the
//	                     web GUI, plus any added by hand; reloaded on SIGHUP.
//	<data>/admin.json    admin password hash and sync settings (mode 0600)
//	<data>/setup-code    the one-time code that claims a fresh server (mode 0600; removed once used)
//	<data>/inbox/        the sealed .inb files
//
// The server holds no vault key and no plaintext token: devices pair by approval and upload files they sealed
// themselves. A <data>/server.conf left by an older version (vault keys, shared token) stops it from starting.
const (
	confFileName   = "server.conf"
	stateFileName  = "admin.json"
	inboxDirName   = "inbox"
	setupCodeFile  = "setup-code"
	tokensFileName = "tokens"
)

// syncSettings are the owner-editable settings of the sync (Mode B) server.
type syncSettings struct {
	Listen       string `json:"listen"`
	TLSCert      string `json:"tls_cert,omitempty"`
	TLSKey       string `json:"tls_key,omitempty"`
	AckPlainHTTP bool   `json:"ack_plain_http,omitempty"`
	// PublicURL is only shown to the owner as the address devices should type
	// (for a proxy or tunnel name). The server never uses it.
	PublicURL            string `json:"public_url,omitempty"`
	MaxUploadBytes       int64  `json:"max_upload_bytes"` // largest sealed upload (PUT /inbox/{id} body)
	MaxInboxFiles        int    `json:"max_inbox_files"`
	MaxConcurrentUploads int    `json:"max_concurrent_uploads"`
	// MaxInboxAgeDays: a file nobody fetched is deleted after this many days (L10).
	MaxInboxAgeDays int `json:"max_inbox_age_days"`
	// TrustedProxies: the reverse proxies or tunnels in front of the server (CIDRs, comma-separated). Only
	// their forwarding headers name the client for the rate limits (L6, L8). NDESD_TRUSTED_PROXIES overrides it.
	TrustedProxies string `json:"trusted_proxies,omitempty"`
}

func defaultSyncSettings(listen string) syncSettings {
	return syncSettings{
		Listen:               listen,
		MaxUploadBytes:       defaultMaxSealedBytes,
		MaxInboxFiles:        100,
		MaxConcurrentUploads: defaultMaxConcurrentPUTs,
		MaxInboxAgeDays:      int(defaultMaxInboxAge / (24 * time.Hour)),
	}
}

func (s syncSettings) validate() error {
	if err := s.validateListen(); err != nil {
		return err
	}
	return s.validateLimits()
}

// validateListen checks the address, port and HTTPS settings of a sync server with its own listener.
func (s syncSettings) validateListen() error {
	host, port, err := net.SplitHostPort(s.Listen)
	if err != nil {
		return errors.New("listen address must look like host:port, for example 127.0.0.1:8485")
	}
	if host != "" && net.ParseIP(host) == nil && !strings.EqualFold(host, "localhost") {
		return errors.New("listen address must be an IP address")
	}
	n, err := net.LookupPort("tcp", port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("sync port must be between 1 and 65535")
	}
	if (s.TLSCert == "") != (s.TLSKey == "") {
		return errors.New("TLS certificate and key must be given together")
	}
	if s.TLSCert == "" && !isLoopbackListen(s.Listen) && !s.AckPlainHTTP {
		return errors.New("plain HTTP on a non-loopback address needs the confirmation box ticked (or a TLS certificate)")
	}
	return nil
}

// validateLimits checks what the owner sets in either mode: the address devices use and the limits.
func (s syncSettings) validateLimits() error {
	if s.PublicURL != "" {
		u, err := url.Parse(s.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
			return errors.New("the public address must look like https://vault.example.com")
		}
	}
	if s.MaxUploadBytes < 1<<20 {
		return errors.New("max upload size must be at least 1 MiB")
	}
	if s.MaxInboxFiles < 1 || s.MaxInboxFiles > 1_000_000 {
		return errors.New("max files waiting must be between 1 and 1000000")
	}
	if s.MaxConcurrentUploads < 1 || s.MaxConcurrentUploads > 64 {
		return errors.New("concurrent uploads must be between 1 and 64")
	}
	if s.MaxInboxAgeDays < 1 || s.MaxInboxAgeDays > 3650 {
		return errors.New("days a file may wait must be between 1 and 3650")
	}
	if _, err := parseProxySet(s.TrustedProxies); err != nil {
		return err
	}
	return nil
}

// adminState is the persistent admin.json.
type adminState struct {
	PassSalt string `json:"pass_salt,omitempty"`
	PassHash string `json:"pass_hash,omitempty"`
	Stopped  bool   `json:"stopped,omitempty"` // owner stopped the sync server on purpose
	// Opened: the sync server has run before, so it starts again by itself when ndesd restarts.
	Opened bool `json:"opened,omitempty"`
	// SetupDone: the owner finished the guided setup in the web GUI (only steers which screen it shows).
	SetupDone bool         `json:"setup_done"`
	Sync      syncSettings `json:"sync"`
	// Storage: what the server does with files (SPEC 8.1). "inbox" (or empty): sealed uploads wait until the
	// owner's Mac pulls them and are then deleted. "vault": the server also keeps an encrypted copy of the whole
	// vault, which the Mac uploads and devices the owner allows can read. NDESD_STORAGE overrides it.
	Storage string `json:"storage,omitempty"`
}

const (
	storageInbox = "inbox"
	storageVault = "vault"
)

func validStorage(s string) bool { return s == storageInbox || s == storageVault }

type manager struct {
	dataDir string
	dir     *dirHandle
	reg     *tempRegistry
	stderr  io.Writer

	mu      sync.Mutex
	state   adminState
	run     *runningSync
	lastErr string

	defaultListen string
	ackDefault    bool

	tokens  *tokenStore // <data>/tokens: hashes of every device that was approved
	pair    *pairing
	handler atomic.Pointer[inboxServer]
	gate    inboxGate // what the sync port's requests reach; empty while the inbox is closed

	// sharedAddr is set when the inbox shares one permanent listener with the web GUI (the default). Opening
	// and closing the inbox then only swaps the handler; the saved listen address and TLS files are unused.
	// Empty: the inbox gets a listener of its own, opened and closed from the GUI (with a separate admin port).
	sharedAddr string

	// envPass is set when NDESD_ADMIN_PASSWORD gives the admin password: a salted hash, never the password
	// itself. It overrides a password saved in admin.json, and the page cannot change it.
	envPass *envPassword

	// Set from flags or the environment; they override the GUI's settings.
	envTrusted    proxySet      // NDESD_TRUSTED_PROXIES (used when envTrustedSet)
	envTrustedSet bool          //
	envMaxAge     time.Duration // NDESD_MAX_INBOX_AGE_DAYS (0: the GUI's setting)
	ownerViaProxy bool          // NDESD_OWNER_VIA_PROXY=1
	ownerPublic   bool          // NDESD_OWNER_PUBLIC=1
	envStorage    string        // NDESD_STORAGE / --storage: inbox or vault ("": the GUI's setting)

	vault *vaultStore // <data>/vault, opened the first time storage mode vault runs
}

type envPassword struct{ salt, hash []byte }

// inboxGate hands the running inbox handler to requests and lets the manager wait for those in flight
// before it wipes a handler it took away.
type inboxGate struct {
	mu      sync.Mutex
	h       *inboxServer
	n       int
	drained chan struct{}
}

func (g *inboxGate) acquire() *inboxServer {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.h != nil {
		g.n++
	}
	return g.h
}

func (g *inboxGate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n--
	if g.n == 0 && g.drained != nil {
		close(g.drained)
		g.drained = nil
	}
}

func (g *inboxGate) set(h *inboxServer) {
	g.mu.Lock()
	g.h = h
	g.mu.Unlock()
}

// take removes the handler; new requests no longer reach it. The returned wait blocks until the requests
// already in it are done, or until the timeout.
func (g *inboxGate) take() (wait func(time.Duration)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.h = nil
	if g.n == 0 {
		return func(time.Duration) {}
	}
	if g.drained == nil {
		g.drained = make(chan struct{})
	}
	ch := g.drained
	return func(d time.Duration) {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ch:
		case <-t.C:
		}
	}
}

// useSharedListener puts the inbox on the web GUI's listener at addr. Call it before the inbox is opened.
func (m *manager) useSharedListener(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sharedAddr = addr
	if s := m.state.Sync; s.Listen != addr && s.Listen != m.defaultListen {
		fmt.Fprintf(m.stderr, "ndesd: the saved sync address %s is not used: devices and the web GUI share %s (set NDESD_ADMIN_LISTEN for a separate admin port)\n", s.Listen, addr)
	}
	if m.state.Sync.TLSCert != "" {
		fmt.Fprintln(m.stderr, "ndesd: the saved HTTPS certificate is not used on the shared port; put an HTTPS proxy (tailscale serve, Caddy) in front")
	}
}

// prepareSettings returns what setSettings stores for s, or why it can't. On a shared port the address,
// port and HTTPS fields keep their saved values: the listener is not the GUI's to change.
func (m *manager) prepareSettings(s syncSettings) (syncSettings, error) {
	if s.MaxInboxAgeDays == 0 { // not given: the default
		s.MaxInboxAgeDays = int(defaultMaxInboxAge / (24 * time.Hour))
	}
	m.mu.Lock()
	shared, cur := m.sharedAddr != "", m.state.Sync
	m.mu.Unlock()
	if !shared {
		return s, s.validate()
	}
	s.Listen, s.TLSCert, s.TLSKey, s.AckPlainHTTP = cur.Listen, cur.TLSCert, cur.TLSKey, cur.AckPlainHTTP
	return s, s.validateLimits()
}

type runningSync struct {
	srv     *http.Server // nil on a shared listener
	handler *inboxServer
	cancel  context.CancelFunc
	done    chan struct{}
	addr    string
	tls     bool
}

func newManager(dataDir string, defaultListen string, ackDefault bool, stderr io.Writer) (*manager, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dataDir, inboxDirName), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(dataDir, confFileName)); err == nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dataDir, confFileName), errOldServerConf)
	}
	dir, err := openInboxDir(filepath.Join(dataDir, inboxDirName), stderr)
	if err != nil {
		return nil, err
	}
	m := &manager{dataDir: dataDir, dir: dir, reg: newTempRegistry(), stderr: stderr, defaultListen: defaultListen, ackDefault: ackDefault}
	m.tokens = newTokenStore(filepath.Join(dataDir, tokensFileName), func(ts *tokenSet) {
		if h := m.handler.Load(); h != nil {
			h.setTokens(ts)
		}
	})
	m.pair = newPairing(m.tokens)
	m.state.Sync = defaultSyncSettings(defaultListen)
	m.state.Sync.AckPlainHTTP = ackDefault
	data, err := os.ReadFile(filepath.Join(dataDir, stateFileName))
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &m.state); err != nil {
			dir.Close()
			return nil, fmt.Errorf("%s: %w", stateFileName, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		dir.Close()
		return nil, err
	}
	return m, nil
}

// finishSetup records that the owner went through the guided setup.
func (m *manager) finishSetup() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.SetupDone = true
	return m.saveStateLocked()
}

func (m *manager) path(name string) string { return filepath.Join(m.dataDir, name) }

// writePrivate atomically writes data to <data>/name with mode 0600.
func (m *manager) writePrivate(name string, data []byte) error {
	tmp, err := os.CreateTemp(m.dataDir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.path(name))
}

// saveStateLocked persists admin.json. Caller holds m.mu.
func (m *manager) saveStateLocked() error {
	data, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	return m.writePrivate(stateFileName, append(data, '\n'))
}

func (m *manager) setSettings(s syncSettings) error {
	s, err := m.prepareSettings(s)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.state.Sync
	m.state.Sync = s
	if err := m.saveStateLocked(); err != nil {
		m.state.Sync = old
		return err
	}
	if m.run != nil {
		return m.restartLocked()
	}
	return nil
}

// start launches the sync server if the vault is linked and it is not stopped.
func (m *manager) start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Stopped = false
	if err := m.saveStateLocked(); err != nil {
		return err
	}
	return m.startLocked()
}

func (m *manager) stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Stopped = true
	if err := m.saveStateLocked(); err != nil {
		return err
	}
	m.stopLocked()
	return nil
}

func (m *manager) restart() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restartLocked()
}

func (m *manager) restartLocked() error {
	m.stopLocked()
	if m.state.Stopped {
		return nil
	}
	return m.startLocked()
}

func (m *manager) startLocked() error {
	if m.run != nil {
		return nil
	}
	m.lastErr = ""
	fail := func(err error) error {
		m.lastErr = err.Error()
		return err
	}
	s := m.state.Sync
	shared := m.sharedAddr != ""
	check := s.validate
	if shared {
		check = s.validateLimits
	}
	if err := check(); err != nil {
		return fail(err)
	}
	trusted, err := m.trustedLocked()
	if err != nil {
		return fail(err)
	}
	maxAge := time.Duration(s.MaxInboxAgeDays) * 24 * time.Hour
	if m.envMaxAge > 0 {
		maxAge = m.envMaxAge
	}
	useTLS := s.TLSCert != "" && !shared
	if useTLS {
		if _, err := readProtectedFile(s.TLSKey); err != nil {
			return fail(fmt.Errorf("TLS key: %w", err))
		}
	}
	var ln net.Listener
	if !shared {
		ln, err = net.Listen("tcp", s.Listen)
		if err != nil {
			return fail(fmt.Errorf("cannot listen on %s: %w", s.Listen, err))
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := newInboxServer(ctx, m.dir, m.reg, serverOpts{
		maxSealedBytes:    s.MaxUploadBytes,
		ioTimeout:         defaultIOTimeout,
		writeTimeout:      defaultWriteTimeout,
		maxConcurrentPUTs: s.MaxConcurrentUploads,
		maxConcurrentReqs: defaultMaxConcurrentReqs,
		maxInboxFiles:     s.MaxInboxFiles,
		slotWaitTimeout:   defaultSlotWaitTimeout,
		minFreeBytes:      defaultMinFreeBytes, // L5: keep the same free-space margin as classic mode
		maxInboxAge:       maxAge,
		trustedProxies:    trusted,
		ownerViaProxy:     m.ownerViaProxy,
		ownerPublic:       m.ownerPublic,
	})
	h.setPairing(m.pair)
	if m.storageLocked() == storageVault {
		if m.vault == nil {
			v, err := openVaultStore(m.path(vaultDirName), defaultMinFreeBytes)
			if err != nil {
				cancel()
				if ln != nil {
					_ = ln.Close()
				}
				return fail(fmt.Errorf("vault copy: %w", err))
			}
			m.vault = v
		}
		h.vault = m.vault
	}
	m.handler.Store(h)
	if terr := m.tokens.loadApply(); terr != nil {
		m.handler.Store(nil)
		cancel()
		if ln != nil {
			_ = ln.Close()
		}
		return fail(fmt.Errorf("tokens file: %w", terr))
	}
	m.gate.set(h)
	if shared {
		m.run = &runningSync{handler: h, cancel: cancel, addr: m.sharedAddr}
		fmt.Fprintf(m.stderr, "ndesd: inbox open on %s\n", m.sharedAddr)
		m.markOpenedLocked()
		return nil
	}
	// A listener of its own: the web GUI is elsewhere, so /admin here is not found.
	srv := newHTTPServer(&frontHandler{m: m})
	r := &runningSync{srv: srv, handler: h, cancel: cancel, done: make(chan struct{}), addr: ln.Addr().String(), tls: useTLS}
	m.run = r
	go func() {
		defer close(r.done)
		var err error
		if useTLS {
			srv.TLSConfig = tlsConfig13()
			err = srv.ServeTLS(ln, s.TLSCert, s.TLSKey)
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.mu.Lock()
			if m.run == r {
				m.lastErr = err.Error()
			}
			m.mu.Unlock()
		}
	}()
	fmt.Fprintf(m.stderr, "ndesd: sync server listening on %s\n", r.addr)
	m.markOpenedLocked()
	return nil
}

func (m *manager) markOpenedLocked() {
	if !m.state.Opened {
		m.state.Opened = true
		if err := m.saveStateLocked(); err != nil {
			fmt.Fprintf(m.stderr, "ndesd: could not save admin state: %v\n", err)
		}
	}
}

// startsAtBoot says whether ndesd opens the inbox by itself when it starts: unless the owner closed it, once
// it was set up (finished the guided setup, or opened it before). A fresh install waits for the owner, so the
// sync port stays closed until someone has claimed the server.
func startsAtBoot(st adminState) bool {
	return !st.Stopped && (st.SetupDone || st.Opened)
}

// startAtBoot opens the inbox if startsAtBoot says so. It reports whether it tried.
func (m *manager) startAtBoot() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !startsAtBoot(m.state) {
		return false, nil
	}
	return true, m.startLocked()
}

// trustedLocked is the trusted proxy list in force: NDESD_TRUSTED_PROXIES if set, else the GUI's setting.
func (m *manager) trustedLocked() (proxySet, error) {
	if m.envTrustedSet {
		return m.envTrusted, nil
	}
	return parseProxySet(m.state.Sync.TrustedProxies)
}

// trusted is trustedLocked for callers without m.mu (the web GUI's rate limits). A broken setting trusts nobody.
func (m *manager) trusted() proxySet {
	m.mu.Lock()
	defer m.mu.Unlock()
	ps, err := m.trustedLocked()
	if err != nil {
		return nil
	}
	return ps
}

// reloadTokens re-reads <data>/tokens into the running server (SIGHUP). On any error the running server
// keeps what it has.
func (m *manager) reloadTokens() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.run == nil {
		return errNothingToReload
	}
	return m.tokens.loadApply()
}

func (m *manager) stopLocked() {
	m.handler.Store(nil)
	wait := m.gate.take()
	r := m.run
	if r == nil {
		return
	}
	m.run = nil
	r.cancel() // aborts uploads in progress
	defer r.handler.waitExpiry()
	if r.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := r.srv.Shutdown(ctx); err != nil {
			_ = r.srv.Close()
		}
		<-r.done
	} else {
		fmt.Fprintf(m.stderr, "ndesd: inbox closed\n")
	}
	wait(10 * time.Second)
}

// storageLocked is the storage mode in force: NDESD_STORAGE, else the GUI's setting, else inbox.
func (m *manager) storageLocked() string {
	if m.envStorage != "" {
		return m.envStorage
	}
	if validStorage(m.state.Storage) {
		return m.state.Storage
	}
	return storageInbox
}

var errStorageFromEnv = errors.New("the storage mode is set by NDESD_STORAGE on the server: change it there and restart")

// setStorage saves the GUI's storage mode and restarts the server so it takes effect. Turning vault storage off
// stops serving the copy but keeps the files; deleteVaultCopy removes them.
func (m *manager) setStorage(mode string) error {
	if !validStorage(mode) {
		return errors.New("storage must be inbox or vault")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.envStorage != "" {
		return errStorageFromEnv
	}
	m.state.Storage = mode
	if err := m.saveStateLocked(); err != nil {
		return err
	}
	if m.run != nil {
		return m.restartLocked()
	}
	return nil
}

// deleteVaultCopy removes every file of the vault copy and any key handover waiting. It returns how many files
// went. The mode stays as it is: in vault mode the owner's Mac uploads everything again on its next push.
func (m *manager) deleteVaultCopy() (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.vault
	if v == nil {
		if _, err := os.Lstat(m.path(vaultDirName)); errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		var err error
		if v, err = openVaultStore(m.path(vaultDirName), 0); err != nil {
			return 0, err
		}
		defer v.Close()
	}
	return v.wipe()
}

// vaultUsage is the vault copy's file count and size (0, 0 when there is none).
func (m *manager) vaultUsage() (int, int64) {
	m.mu.Lock()
	v := m.vault
	m.mu.Unlock()
	if v == nil {
		return 0, 0
	}
	return v.usage()
}

// shutdown stops everything and wipes secrets (called on signals and exit).
func (m *manager) shutdown() {
	m.mu.Lock()
	m.stopLocked()
	m.mu.Unlock()
}

type inboxFile struct {
	ID    string `json:"id"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
}

// listFiles returns the sealed files waiting in the inbox (names are IDs only;
// the server cannot see real file names).
func (m *manager) listFiles() ([]inboxFile, error) {
	entries, err := m.dir.list()
	if err != nil {
		return nil, err
	}
	out := []inboxFile{}
	for _, e := range entries {
		if !e.Type().IsRegular() || isJunk(e) || isPartFile(e) {
			continue
		}
		id, err := core.ParseInboxName(e.Name())
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, inboxFile{ID: id.String(), Size: info.Size(), MTime: info.ModTime().Unix()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MTime > out[j].MTime })
	return out, nil
}

func (m *manager) deleteFile(idStr string) error {
	id, err := core.ParseFileID(idStr)
	if err != nil {
		return errors.New("invalid file id")
	}
	if err := m.dir.unlink(core.InboxName(id)); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return errors.New("file is already gone")
		}
		return err
	}
	return nil
}

func (m *manager) freeBytes() int64 {
	var st unix.Statfs_t
	if err := unix.Statfs(m.dataDir, &st); err != nil {
		return -1
	}
	return int64(uint64(st.Bavail) * uint64(st.Bsize))
}

type syncStatus struct {
	Running   bool         `json:"running"`
	Stopped   bool         `json:"stopped"`
	Addr      string       `json:"addr,omitempty"`
	TLS       bool         `json:"tls"`
	Error     string       `json:"error,omitempty"`
	SetupDone bool         `json:"setup_done"`
	Settings  syncSettings `json:"settings"`
	// TrustedFromEnv / AgeFromEnv: NDESD_TRUSTED_PROXIES / NDESD_MAX_INBOX_AGE_DAYS override those settings;
	// the values in force are then TrustedInForce / AgeDaysInForce (Settings keeps what the GUI saved).
	TrustedFromEnv bool   `json:"trusted_from_env"`
	TrustedInForce string `json:"trusted_proxies_in_force"`
	AgeFromEnv     bool   `json:"age_from_env"`
	AgeDaysInForce int    `json:"max_inbox_age_days_in_force"`
	OwnerViaProxy  bool   `json:"owner_via_proxy"`
	// OnePort: devices and the web GUI share one port (the GUI under /admin). Settings.Listen is then that
	// port's address and the listen and HTTPS settings can't be changed in the GUI.
	OnePort bool `json:"one_port"`
	// Storage is the mode in force (inbox or vault); StorageFromEnv: NDESD_STORAGE set it.
	Storage        string `json:"storage"`
	StorageFromEnv bool   `json:"storage_from_env"`
	VaultFiles     int    `json:"vault_files"`
	VaultBytes     int64  `json:"vault_bytes"`
}

func (m *manager) status() syncStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := syncStatus{Stopped: m.state.Stopped, Error: m.lastErr, SetupDone: m.state.SetupDone, Settings: m.state.Sync,
		TrustedFromEnv: m.envTrustedSet, AgeFromEnv: m.envMaxAge > 0, OwnerViaProxy: m.ownerViaProxy,
		TrustedInForce: m.state.Sync.TrustedProxies, AgeDaysInForce: m.state.Sync.MaxInboxAgeDays}
	if m.envTrustedSet {
		st.TrustedInForce = m.envTrusted.String()
	}
	if m.envMaxAge > 0 {
		st.AgeDaysInForce = int(m.envMaxAge / (24 * time.Hour))
	}
	if m.sharedAddr != "" {
		st.OnePort = true
		st.Settings.Listen, st.Settings.TLSCert, st.Settings.TLSKey, st.Settings.AckPlainHTTP = m.sharedAddr, "", "", true
	}
	if m.run != nil {
		st.Running, st.Addr, st.TLS = true, m.run.addr, m.run.tls
	}
	st.Storage, st.StorageFromEnv = m.storageLocked(), m.envStorage != ""
	if m.vault != nil {
		st.VaultFiles, st.VaultBytes = m.vault.usage()
	}
	return st
}

// ---- admin password ----

// adminPasswordEnv names the environment variable that, when set, is the admin password.
const adminPasswordEnv = "NDESD_ADMIN_PASSWORD"

var errPasswordFromEnv = errors.New("the admin password is set by " + adminPasswordEnv + " on the server: change it there and restart")

func checkPasswordRules(pw string) error {
	if len([]rune(pw)) < 10 {
		return errors.New("password must be at least 10 characters")
	}
	if len(pw) > 256 {
		return errors.New("password is too long")
	}
	return nil
}

// usePasswordFromEnv makes pw the admin password for as long as the process runs. Only a salted hash is kept.
func (m *manager) usePasswordFromEnv(pw string) error {
	if err := checkPasswordRules(pw); err != nil {
		return fmt.Errorf("%s: %w", adminPasswordEnv, err)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.envPass = &envPassword{salt: salt, hash: hashPassword(pw, salt)}
	return nil
}

func (m *manager) passwordFromEnv() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.envPass != nil
}

func (m *manager) hasPassword() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.envPass != nil || m.state.PassHash != ""
}

func (m *manager) setPassword(pw string) error {
	if m.passwordFromEnv() {
		return errPasswordFromEnv
	}
	if err := checkPasswordRules(pw); err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.PassSalt = base64.RawStdEncoding.EncodeToString(salt)
	m.state.PassHash = base64.RawStdEncoding.EncodeToString(hashPassword(pw, salt))
	return m.saveStateLocked()
}

func (m *manager) checkPassword(pw string) bool {
	m.mu.Lock()
	env := m.envPass
	saltS, hashS := m.state.PassSalt, m.state.PassHash
	m.mu.Unlock()
	if env != nil {
		return len(pw) <= 256 && constantTimeEqual(hashPassword(pw, env.salt), env.hash)
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(saltS)
	want, err2 := base64.RawStdEncoding.DecodeString(hashS)
	if err1 != nil || err2 != nil || len(want) == 0 || len(pw) > 256 {
		return false
	}
	return constantTimeEqual(hashPassword(pw, salt), want)
}

// ---- setup code ----

// ensureSetupCode creates the one-time code needed to set the first admin
// password, so that whoever reaches the page first cannot claim the server.
func (m *manager) ensureSetupCode() (string, error) {
	p := m.path(setupCodeFile)
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		return strings.TrimSpace(string(b)), nil
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var raw [10]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	code := make([]byte, 0, 11)
	for i, b := range raw {
		if i == 5 {
			code = append(code, '-')
		}
		code = append(code, alphabet[int(b)%len(alphabet)])
	}
	if err := m.writePrivate(setupCodeFile, append(code, '\n')); err != nil {
		return "", err
	}
	return string(code), nil
}

func (m *manager) readSetupCode() string {
	b, err := os.ReadFile(m.path(setupCodeFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (m *manager) clearSetupCode() { _ = os.Remove(m.path(setupCodeFile)) }

// pairingView is what the web page shows of device pairing.
func (m *manager) pairingView() map[string]any {
	return map[string]any{
		"open":         m.pair.secondsOpen() > 0,
		"seconds_left": m.pair.secondsOpen(),
		"role":         m.pair.windowRole(),
		"requests":     m.pair.pending(),
		"devices":      m.tokens.devices(),
	}
}

// resetOptions say what "start over" removes. The admin password and the inbox files stay unless asked.
type resetOptions struct {
	Devices  bool `json:"devices"`  // every approved device and pending request; closes the pairing window
	Settings bool `json:"settings"` // reachability, limits and TLS back to the defaults
	Files    bool `json:"files"`    // the sealed files waiting in the inbox
	Vault    bool `json:"vault"`    // the server's copy of the vault (storage mode vault)
}

// reset removes what the owner picked and shows the guided setup again. The sync server is restarted.
func (m *manager) reset(o resetOptions) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	if o.Devices {
		m.pair.close()
		m.pair.mu.Lock()
		for _, r := range m.pair.reqs {
			clear(r.token)
		}
		m.pair.reqs = map[string]*pairRequest{}
		m.pair.mu.Unlock()
		if err := os.Remove(m.path(tokensFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if o.Settings {
		m.state.Sync = defaultSyncSettings(m.defaultListen)
		m.state.Sync.AckPlainHTTP = m.ackDefault
	}
	if o.Files {
		files, err := m.listFiles()
		if err != nil {
			return err
		}
		for _, f := range files {
			if err := m.deleteFile(f.ID); err != nil {
				return err
			}
		}
	}
	if o.Vault && m.vault != nil {
		if _, err := m.vault.wipe(); err != nil {
			return err
		}
	}
	m.state.SetupDone = false
	m.state.Stopped = false
	if err := m.saveStateLocked(); err != nil {
		return err
	}
	_ = m.startLocked() // a failure shows in the status panel
	return nil
}
