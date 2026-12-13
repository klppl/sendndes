// Command ndesd is the Ndes Mode B write-only inbox server (SPEC 8, 11 step 4).
//
// Usage:
//
//	ndesd [--data <dir>]                          (managed mode, with the web GUI)
//	ndesd --tokens-file <file> --inbox <dir> [flags]
//	ndesd setup-code [--data <dir>]
//
// ndesd stores files the devices sealed themselves. It holds only the SHA-256 of each device's token: never
// vault.json, VK, K_auth, the inbox private key or any plaintext, so it cannot decrypt or forge anything.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const usage = `usage: ndesd [--data <dir>] [web GUI flags]
       ndesd --tokens-file <file> --inbox <dir> [flags]
       ndesd setup-code [--data <dir>]

With no --tokens-file/--inbox, ndesd runs with a web GUI for setup (managed mode):
  --data <dir>                     where everything is kept (default $NDESD_DATA or ./ndesd-data)
  --sync-listen <addr>             the server's address (default $NDESD_SYNC_LISTEN or 127.0.0.1:8485): devices
                                   connect here and the web GUI is at /admin on the same port
  --admin-behind-proxy             let in public clients that come through a reverse proxy/tunnel on this host
                                   ($NDESD_ADMIN_BEHIND_PROXY=1); put an access policy (Cloudflare Access) on /admin
  --admin-allow-public             let the web GUI answer public addresses (not recommended)
  --admin-listen <addr>            advanced: serve the web GUI only on this separate address ($NDESD_ADMIN_LISTEN);
                                   the sync address is then set in the web GUI, --sync-listen is its first-run default
  The first run writes a one-time setup code to <data>/setup-code (mode 0600). It is never printed or put in a
  link: read it with "ndesd setup-code" (in Docker: docker exec <container> /ndesd setup-code).

Classic mode (no web GUI), flags:
  --tokens-file <file>             accepted tokens (mode 0600): one line per token, "<role> <label> <sha256-hex>" with the
                                   role upload, pull, both, read or upload+read (read: may read the vault copy)
                                   and a label of letters, digits, '.', '_' and '-'.
                                   Reloaded on SIGHUP (systemctl reload ndesd); a broken file keeps the old tokens.
  --inbox <dir>                    inbox storage directory
  --pairing                        let devices pair by approval (Mac app: Settings > Server > Connect; phone: QR code):
                                   needs --tokens-file in a folder ndesd may write to; the window is opened from the
                                   Mac app, or at start with --pairing-open-minutes
  --pairing-open-minutes <n>       open the pairing window for n minutes right at start
  --pairing-open-role <role>       the role that window is for: upload (a phone, default) or both (the owner's Mac)
  --listen <addr>                  listen address (default 127.0.0.1:8485)
  --tls-cert <file>                TLS certificate file (enables HTTPS)
  --tls-key <file>                 TLS private key file (mode 0600)
  --allow-insecure-http            allow plain HTTP on a non-loopback address (e.g. Tailscale IP)
  --max-sealed-bytes <n>           largest PUT /inbox/{id} body (default 95420416, the 90 MiB phone limit plus 1 MiB)
  --io-timeout <duration>          per-chunk streaming I/O timeout (default 30s)
  --max-concurrent-uploads <n>     maximum concurrent uploads (default 4)
  --max-inbox-files <n>            maximum number of files in the inbox directory (default 10000)
  --max-inbox-bytes <n>            maximum total size of stored inbox files (default 2147483648); uploads that
                                   would not fit, by their declared Content-Length, get 507
  --min-free-bytes <n>             free space to leave on the file system (default 268435456); an upload
                                   that would eat into it gets 507 "server out of space"
  --min-upload-rate <n>            slowest accepted upload in bytes/s (default 65536): an upload must finish
                                   within 60s + Content-Length / rate

Both modes:
  --storage <inbox|vault>          what the server keeps ($NDESD_STORAGE; default: the web GUI's setting, inbox;
                                   classic mode also needs --vault-dir <dir>):
                                   inbox: sealed uploads wait until your Mac pulls them, then they are deleted.
                                   vault: also keep an encrypted copy of the whole vault, uploaded by your Mac
                                   (ndes push), that devices you allow can read. The server never holds a key.

  --max-inbox-age-days <n>         delete an inbox file nobody fetched after n days, 1 to 3650 (default 30,
                                   $NDESD_MAX_INBOX_AGE_DAYS)
  --trusted-proxies <cidrs>        reverse proxies or tunnels in front of ndesd, comma-separated ($NDESD_TRUSTED_PROXIES):
                                   only their forwarding headers name the client for the rate limits (default: none,
                                   every limit counts the TCP peer)
  --owner-via-proxy                accept the owner's calls (approve devices, list, fetch, delete, wait, pair the
                                   Mac) through a proxy that reports a public client ($NDESD_OWNER_VIA_PROXY=1). Off by
                                   default: use Tailscale, or put Cloudflare Access (mTLS or a service token) in front
  --owner-public                   accept the owner's calls from any address, a direct public connection included
                                   ($NDESD_OWNER_PUBLIC=1); the bearer token is then their only guard. Off by default:
                                   owner calls are served only to loopback, private and Tailscale addresses

ndesd never seals files itself: there is no PUT /inbox, and it holds no vault keys.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if len(args) > 0 && args[0] == "setup-code" {
		return runSetupCode(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("ndesd", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		tokensPath     string
		pairingOn      bool
		pairingOpen    int
		pairingRole    string
		maxSealedBytes int64
		inboxPath      string
		listenAddr     string
		tlsCert        string
		tlsKey         string
		allowInsecure  bool
		ioTimeout      time.Duration
		maxPUTs        int
		maxFiles       int
		maxInboxBytes  int64
		minFreeBytes   int64
		minUploadRate  int64
		maxAgeDays     int
		trustedFlag    string
		ownerViaProxy  bool
		ownerPublic    bool
		dataDir        string
		storage        string
		vaultDir       string
		adminListen    string
		adminPublic    bool
		adminProxy     bool
		syncListen     string
	)
	fs.StringVar(&tokensPath, "tokens-file", "", "accepted tokens (role, label, sha256)")
	fs.BoolVar(&pairingOn, "pairing", false, "let devices pair by approval")
	fs.IntVar(&pairingOpen, "pairing-open-minutes", 0, "open the pairing window at start")
	fs.StringVar(&pairingRole, "pairing-open-role", "upload", "role of the pairing window opened at start")
	fs.Int64Var(&maxSealedBytes, "max-sealed-bytes", defaultMaxSealedBytes, "largest sealed upload")
	fs.StringVar(&inboxPath, "inbox", "", "inbox directory")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:8485", "listen address")
	fs.StringVar(&tlsCert, "tls-cert", "", "TLS certificate file")
	fs.StringVar(&tlsKey, "tls-key", "", "TLS key file")
	fs.BoolVar(&allowInsecure, "allow-insecure-http", false, "allow plain HTTP on non-loopback")
	fs.DurationVar(&ioTimeout, "io-timeout", defaultIOTimeout, "streaming I/O timeout")
	fs.IntVar(&maxPUTs, "max-concurrent-uploads", defaultMaxConcurrentPUTs, "max concurrent uploads")
	fs.IntVar(&maxFiles, "max-inbox-files", defaultMaxInboxFiles, "max inbox files")
	fs.Int64Var(&maxInboxBytes, "max-inbox-bytes", defaultMaxInboxBytes, "max stored inbox bytes")
	fs.Int64Var(&minFreeBytes, "min-free-bytes", defaultMinFreeBytes, "free space to keep")
	fs.Int64Var(&minUploadRate, "min-upload-rate", defaultMinUploadRate, "minimum upload rate in bytes/s")
	fs.IntVar(&maxAgeDays, "max-inbox-age-days", -1, "days an inbox file may wait")
	fs.StringVar(&trustedFlag, "trusted-proxies", os.Getenv("NDESD_TRUSTED_PROXIES"), "trusted reverse proxies (CIDRs)")
	fs.BoolVar(&ownerViaProxy, "owner-via-proxy", os.Getenv("NDESD_OWNER_VIA_PROXY") == "1", "accept owner calls through a public proxy")
	fs.BoolVar(&ownerPublic, "owner-public", os.Getenv("NDESD_OWNER_PUBLIC") == "1", "accept owner calls from any address")

	fs.StringVar(&dataDir, "data", os.Getenv("NDESD_DATA"), "data directory (managed mode)")
	fs.StringVar(&storage, "storage", os.Getenv("NDESD_STORAGE"), "inbox or vault")
	fs.StringVar(&vaultDir, "vault-dir", "", "classic mode with --storage vault: where the vault copy is kept")
	fs.StringVar(&adminListen, "admin-listen", os.Getenv("NDESD_ADMIN_LISTEN"), "separate web GUI address (default: /admin on the sync port)")
	fs.BoolVar(&adminPublic, "admin-allow-public", false, "let the web GUI answer public addresses")
	fs.BoolVar(&adminProxy, "admin-behind-proxy", os.Getenv("NDESD_ADMIN_BEHIND_PROXY") == "1", "web GUI is behind a reverse proxy/tunnel")
	fs.StringVar(&syncListen, "sync-listen", envOr("NDESD_SYNC_LISTEN", "127.0.0.1:8485"), "server address (devices and /admin)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return 0
		}
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ndesd: unexpected positional arguments (see ndesd --help)")
		return 1
	}
	if v := os.Getenv("NDESD_OWNER_VIA_PROXY"); v != "" && v != "0" && v != "1" {
		fmt.Fprintln(stderr, "ndesd: NDESD_OWNER_VIA_PROXY must be 1 (allow owner calls through a public proxy) or 0")
		return 1
	}
	if v := os.Getenv("NDESD_OWNER_PUBLIC"); v != "" && v != "0" && v != "1" {
		fmt.Fprintln(stderr, "ndesd: NDESD_OWNER_PUBLIC must be 1 (allow owner calls from any address) or 0")
		return 1
	}
	if storage != "" && !validStorage(storage) {
		fmt.Fprintln(stderr, "ndesd: --storage (NDESD_STORAGE) must be inbox or vault")
		return 1
	}
	classic := tokensPath != "" || inboxPath != ""
	if classic && storage == storageVault && vaultDir == "" {
		fmt.Fprintln(stderr, "ndesd: --storage vault with --inbox and --tokens-file needs --vault-dir <dir>")
		return 1
	}
	if vaultDir != "" && (!classic || storage != storageVault) {
		fmt.Fprintln(stderr, "ndesd: --vault-dir is for classic mode with --storage vault (managed mode keeps the copy in <data>/vault)")
		return 1
	}
	maxAge, err := inboxMaxAge(maxAgeDays)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	trusted, err := parseProxySet(trustedFlag)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: --trusted-proxies: %v\n", err)
		return 1
	}
	if tokensPath == "" && inboxPath == "" {
		if dataDir == "" {
			dataDir = "ndesd-data"
		}
		return runManaged(managedOpts{
			dataDir: dataDir, adminListen: adminListen, allowPublic: adminPublic, behindProxy: adminProxy,
			syncListen: syncListen, maxInboxAge: explicitAge(maxAgeDays, maxAge), trustedEnv: trustedFlag != "", trusted: trusted,
			ownerViaProxy: ownerViaProxy, ownerPublic: ownerPublic, storage: storage,
		}, stderr)
	}
	if inboxPath == "" || tokensPath == "" {
		fmt.Fprintln(stderr, "ndesd: --inbox and --tokens-file are both required (see ndesd --help)")
		return 1
	}
	if pairingOpen < 0 || pairingOpen > int(pairMaxWindow.Minutes()) || (pairingOpen > 0 && !pairingOn) {
		fmt.Fprintln(stderr, "ndesd: --pairing-open-minutes needs --pairing and a value from 1 to 60")
		return 1
	}
	openRole, ok := parseWindowRole(pairingRole)
	if !ok {
		fmt.Fprintln(stderr, "ndesd: --pairing-open-role must be upload or both")
		return 1
	}
	if maxSealedBytes <= 0 {
		fmt.Fprintln(stderr, "ndesd: --max-sealed-bytes must be positive")
		return 1
	}
	if maxInboxBytes <= 0 || minFreeBytes < 0 || minUploadRate <= 0 {
		fmt.Fprintln(stderr, "ndesd: --max-inbox-bytes and --min-upload-rate must be positive; --min-free-bytes must not be negative")
		return 1
	}
	if (tlsCert == "") != (tlsKey == "") {
		fmt.Fprintln(stderr, "ndesd: --tls-cert and --tls-key must be given together")
		return 1
	}
	useTLS := tlsCert != ""
	if !useTLS && !isLoopbackListen(listenAddr) && !allowInsecure {
		fmt.Fprintf(stderr, "ndesd: refusing plain HTTP on non-loopback address %s without --tls-cert/--tls-key (pass --allow-insecure-http for Tailscale or trusted private interfaces)\n", listenAddr)
		return 1
	}
	if useTLS {
		if _, err := readProtectedFile(tlsKey); err != nil {
			fmt.Fprintf(stderr, "ndesd: tls-key: %v\n", err)
			return 1
		}
	}

	if pairingOn {
		// The first device creates the file by pairing.
		if _, err := os.Lstat(tokensPath); errors.Is(err, os.ErrNotExist) {
			if err := os.WriteFile(tokensPath, nil, 0o600); err != nil {
				fmt.Fprintf(stderr, "ndesd: cannot create the tokens file: %v\n", err)
				return 1
			}
		}
	}
	fileTokens, err := readTokensFile(tokensPath, true)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	if len(fileTokens.entries) == 0 && !pairingOn {
		fmt.Fprintln(stderr, "ndesd: no tokens: the tokens file has no entries")
		return 1
	}

	dir, err := openInboxDir(inboxPath, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	defer dir.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := newTempRegistry()
	opts := serverOpts{
		ioTimeout:         ioTimeout,
		writeTimeout:      defaultWriteTimeout,
		maxConcurrentPUTs: maxPUTs,
		maxConcurrentReqs: defaultMaxConcurrentReqs,
		maxInboxFiles:     maxFiles,
		slotWaitTimeout:   defaultSlotWaitTimeout,
		maxInboxBytes:     maxInboxBytes,
		minFreeBytes:      minFreeBytes,
		minUploadRate:     minUploadRate,
		maxSealedBytes:    maxSealedBytes,
		maxInboxAge:       maxAge,
		trustedProxies:    trusted,
		ownerViaProxy:     ownerViaProxy,
		ownerPublic:       ownerPublic,
	}
	srvHandler := newInboxServer(ctx, dir, reg, opts)
	defer func() { cancel(); srvHandler.waitExpiry() }() // before dir.Close
	srvHandler.setTokens(fileTokens)
	if storage == storageVault {
		v, err := openVaultStore(vaultDir, minFreeBytes)
		if err != nil {
			fmt.Fprintf(stderr, "ndesd: --vault-dir: %v\n", err)
			return 1
		}
		defer v.Close()
		srvHandler.vault = v
		fmt.Fprintln(stderr, "ndesd: storage: vault: the server keeps an encrypted copy of the vault for devices allowed to read it")
	}
	var store *tokenStore
	if pairingOn {
		store = newTokenStore(tokensPath, srvHandler.setTokens)
		pair := newPairing(store)
		srvHandler.setPairing(pair)
		if pairingOpen > 0 {
			pair.open(time.Duration(pairingOpen)*time.Minute, openRole)
			fmt.Fprintf(stderr, "ndesd: pairing window open for %d minutes (role %s)\n", pairingOpen, roleString(openRole))
		}
	}
	// SIGHUP reloads the tokens file (an empty file revokes everything in it).
	stopReload := installReload(stderr, func() error {
		if store != nil {
			return store.loadApply()
		}
		t, err := readTokensFile(tokensPath, true)
		if err != nil {
			return err
		}
		srvHandler.setTokens(t)
		return nil
	})
	defer stopReload()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: listen: %v\n", err)
		return 1
	}
	defer ln.Close()

	httpSrv := newHTTPServer(srvHandler)
	reg.addHook(func() {
		cancel()
		_ = ln.Close()
	})
	stopSig := installSignalCleanup(reg, os.Exit, true)
	defer stopSig()

	if !useTLS && !isLoopbackListen(listenAddr) {
		fmt.Fprintf(stderr, "ndesd: warning: listening without TLS on %s (--allow-insecure-http)\n", ln.Addr())
	}
	if len(trusted) > 0 {
		fmt.Fprintf(stderr, "ndesd: trusted proxies: %s\n", trusted)
	}
	if ownerViaProxy {
		fmt.Fprintln(stderr, "ndesd: warning: the owner's calls are accepted through public proxies (--owner-via-proxy); keep an access policy in front")
	}
	if ownerPublic {
		fmt.Fprintln(stderr, "ndesd: warning: the owner's calls are accepted from any address (--owner-public); the bearer token is their only guard")
	}
	fmt.Fprintf(stderr, "ndesd: listening on %s\n", ln.Addr())

	if useTLS {
		httpSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		err = httpSrv.ServeTLS(ln, tlsCert, tlsKey)
	} else {
		err = httpSrv.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	return 0
}

// explicitAge is maxAge when the flag or $NDESD_MAX_INBOX_AGE_DAYS set it, and 0 otherwise, so managed mode
// keeps the GUI's setting unless the operator pinned it.
func explicitAge(days int, maxAge time.Duration) time.Duration {
	if days == -1 && os.Getenv("NDESD_MAX_INBOX_AGE_DAYS") == "" {
		return 0
	}
	return maxAge
}

// inboxMaxAge turns --max-inbox-age-days (or $NDESD_MAX_INBOX_AGE_DAYS; -1 means not given) into a duration.
func inboxMaxAge(days int) (time.Duration, error) {
	if days == -1 {
		v := os.Getenv("NDESD_MAX_INBOX_AGE_DAYS")
		if v == "" {
			return defaultMaxInboxAge, nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, errors.New("NDESD_MAX_INBOX_AGE_DAYS must be a whole number of days from 1 to 3650")
		}
		days = n
	}
	if days < 1 || days > 3650 {
		return 0, errors.New("the maximum inbox age must be from 1 to 3650 days")
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

// runSetupCode prints the one-time setup code of a managed server that has not been claimed yet. The code is
// never written to the log or put in a link (L10); this is how the owner reads it, also in a container whose
// image has no shell (docker exec <container> /ndesd setup-code).
func runSetupCode(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ndesd setup-code", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dataDir := fs.String("data", os.Getenv("NDESD_DATA"), "data directory")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: ndesd setup-code [--data <dir>]")
		return 1
	}
	if *dataDir == "" {
		*dataDir = "ndesd-data"
	}
	data, err := readProtectedFile(filepath.Join(*dataDir, setupCodeFile))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "ndesd: no setup code: the server is already claimed (or has not run yet)")
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, strings.TrimSpace(string(data)))
	return 0
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		IdleTimeout:       defaultIdleTimeout,
		// Discard net/http internal error logs so URLs, headers, or tokens are never logged.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

var errNothingToReload = errors.New("nothing to reload")

// installReload runs reload on every SIGHUP. A failure is reported without any detail beyond the
// parser's message (which never holds a token or hash) and the old configuration stays in force.
func installReload(stderr io.Writer, reload func() error) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				if err := reload(); errors.Is(err, errNothingToReload) {
					fmt.Fprintln(stderr, "ndesd: nothing to reload (no --tokens-file)")
				} else if err != nil {
					fmt.Fprintf(stderr, "ndesd: reload failed, keeping the previous tokens: %v\n", err)
				} else {
					fmt.Fprintln(stderr, "ndesd: tokens reloaded")
				}
			case <-done:
				return
			}
		}
	}()
	return func() { signal.Stop(ch); close(done) }
}
