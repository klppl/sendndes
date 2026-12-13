package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// runManaged runs ndesd with the owner-only web GUI. By default devices and the GUI share one listener on
// syncListen, with the GUI under /admin; opening and closing the inbox from the GUI only switches whether
// device requests are served. An explicit adminListen gives the GUI a listener of its own (the older layout)
// and the inbox then gets its own listener on the saved sync address.
// managedOpts are the flags and environment managed mode starts with.
type managedOpts struct {
	dataDir, adminListen, syncListen string
	allowPublic, behindProxy         bool
	maxInboxAge                      time.Duration // explicit --max-inbox-age-days / NDESD_MAX_INBOX_AGE_DAYS (0: the GUI's)
	trustedEnv                       bool          // --trusted-proxies / NDESD_TRUSTED_PROXIES was given
	trusted                          proxySet
	ownerViaProxy                    bool
	ownerPublic                      bool
	storage                          string // --storage / NDESD_STORAGE: inbox or vault ("": the GUI's setting)
}

func runManaged(o managedOpts, stderr io.Writer) int {
	dataDir, adminListen, allowPublic, behindProxy, syncListen := o.dataDir, o.adminListen, o.allowPublic, o.behindProxy, o.syncListen
	onePort := adminListen == ""
	if !onePort {
		host, _, err := net.SplitHostPort(adminListen)
		if err != nil {
			fmt.Fprintf(stderr, "ndesd: --admin-listen: %v\n", err)
			return 1
		}
		// Binding the GUI to a specific public address is refused. 0.0.0.0 is
		// allowed because every request is still checked against its source
		// address (needed for containers).
		if ip, perr := netip.ParseAddr(host); perr == nil && !ip.IsUnspecified() && !privateAddr(ip) && !allowPublic {
			fmt.Fprintf(stderr, "ndesd: refusing to serve the web GUI on public address %s (the GUI is for the owner only; use 127.0.0.1, a LAN or Tailscale address, or --admin-allow-public)\n", host)
			return 1
		}
	} else if _, _, err := net.SplitHostPort(syncListen); err != nil {
		fmt.Fprintf(stderr, "ndesd: --sync-listen: %v\n", err)
		return 1
	}
	// The admin password may come from the environment. Read it once and drop it from this process's
	// environment, so nothing started later inherits it.
	envPass, havePass := os.LookupEnv(adminPasswordEnv)
	os.Unsetenv(adminPasswordEnv)
	if havePass {
		if err := checkPasswordRules(envPass); err != nil {
			fmt.Fprintf(stderr, "ndesd: %s: %v\n", adminPasswordEnv, err)
			return 1
		}
	}
	if err := dropPrivileges(dataDir); err != nil {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	m, err := newManager(dataDir, syncListen, os.Getenv("NDESD_SYNC_LISTEN") != "", stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	defer m.dir.Close()
	defer m.shutdown()
	m.envTrusted, m.envTrustedSet, m.envMaxAge, m.ownerViaProxy, m.ownerPublic = o.trusted, o.trustedEnv, o.maxInboxAge, o.ownerViaProxy, o.ownerPublic
	m.envStorage = o.storage
	defer func() {
		if m.vault != nil {
			m.vault.Close()
		}
	}()
	if o.storage == storageVault {
		fmt.Fprintln(stderr, "ndesd: storage: vault (NDESD_STORAGE): the server keeps an encrypted copy of the vault for devices allowed to read it")
	}
	if o.ownerViaProxy {
		fmt.Fprintln(stderr, "ndesd: warning: the owner's calls are accepted through public proxies (NDESD_OWNER_VIA_PROXY=1); keep an access policy in front")
	}
	if o.ownerPublic {
		fmt.Fprintln(stderr, "ndesd: warning: the owner's calls are accepted from any address (NDESD_OWNER_PUBLIC=1); the bearer token is their only guard")
	}

	listen, what := adminListen, "admin listen"
	if onePort {
		listen, what = syncListen, "listen"
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: %s: %v\n", what, err)
		return 1
	}
	defer ln.Close()
	if onePort {
		m.useSharedListener(ln.Addr().String())
	}

	m.reg.addHook(m.shutdown)
	stopSig := installSignalCleanup(m.reg, os.Exit, true)
	defer stopSig()
	stopReload := installReload(stderr, m.reloadTokens)
	defer stopReload()

	if havePass {
		if err := m.usePasswordFromEnv(envPass); err != nil {
			fmt.Fprintf(stderr, "ndesd: %v\n", err)
			return 1
		}
		envPass = ""
		m.clearSetupCode()
		fmt.Fprintf(stderr, "ndesd: admin password: set by %s (it cannot be changed in the web GUI)\n", adminPasswordEnv)
	}
	if tried, err := m.startAtBoot(); tried && err != nil {
		fmt.Fprintf(stderr, "ndesd: sync server did not start: %v (fix it in the web GUI)\n", err)
	}
	open, sshHint := adminOpenURL(ln.Addr())
	page := open + "/"
	if onePort {
		page = open + adminPrefix + "/"
	}
	if !m.hasPassword() {
		if _, err := m.ensureSetupCode(); err != nil {
			fmt.Fprintf(stderr, "ndesd: %v\n", err)
			return 1
		}
		fmt.Fprint(stderr, setupBanner(page, sshHint, m.path(setupCodeFile), inContainer()))
	}
	fmt.Fprintf(stderr, "ndesd: web GUI: open %s%s\n", page, guiWhere(sshHint))
	if onePort {
		fmt.Fprintf(stderr, "ndesd: devices connect to %s (or the https address of a proxy in front of it); the web GUI is at /admin on the same address\n", open)
		if !isLoopbackListen(ln.Addr().String()) && !inContainer() {
			fmt.Fprintln(stderr, "ndesd: this port speaks plain HTTP: put an HTTPS proxy (tailscale serve, Caddy, a tunnel) in front for your devices")
		}
	}

	adm := newAdminServer(m, allowPublic)
	adm.behindProxy = behindProxy
	adm.onePort = onePort
	if behindProxy {
		fmt.Fprintln(stderr, "ndesd: web GUI is set to run behind a reverse proxy or tunnel. Keep it reachable only through that (for example Cloudflare Access) and the proxy's own login in front.")
	}
	var h http.Handler = adm
	if onePort {
		adm.cookiePath = adminPrefix + "/"
		h = &frontHandler{m: m, admin: adm}
	}
	srv := newHTTPServer(h)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	return 0
}

// adminPrefix is where the web GUI lives on the shared port.
const adminPrefix = "/admin"

// frontHandler serves the sync port. With admin set (one port) it routes /admin/ to the web GUI and sends a
// browser that opens / there; without it /admin is not found. Everything else goes to the inbox while it
// is open; while it is closed devices get 503.
type frontHandler struct {
	m     *manager
	admin *adminServer
}

func (f *frontHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == adminPrefix || strings.HasPrefix(p, adminPrefix+"/") {
		if f.admin == nil {
			httpError(w, http.StatusNotFound, "not found")
			return
		}
		if p == adminPrefix {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				httpError(w, http.StatusNotFound, "not found")
				return
			}
			redirectKeepQuery(w, r, adminPrefix+"/")
			return
		}
		http.StripPrefix(adminPrefix, f.admin).ServeHTTP(w, r)
		return
	}
	// Devices never ask for / as a web page; a browser that does (someone typed the address) gets the GUI,
	// if it may see it.
	if p == "/" && f.admin != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		strings.Contains(r.Header.Get("Accept"), "text/html") && f.admin.allowed(r) {
		redirectKeepQuery(w, r, adminPrefix+"/")
		return
	}
	h := f.m.gate.acquire()
	if h == nil {
		w.Header().Set("Cache-Control", "no-store")
		httpError(w, http.StatusServiceUnavailable, "the inbox is closed")
		return
	}
	defer f.m.gate.release()
	h.ServeHTTP(w, r)
}

func redirectKeepQuery(w http.ResponseWriter, r *http.Request, to string) {
	if r.URL.RawQuery != "" {
		to += "?" + r.URL.RawQuery
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, to, http.StatusFound)
}

// adminOpenURL is the address the owner opens the web GUI at. A GUI listening on every interface (as in a
// container, where the port mapping decides who gets in) or on loopback is opened at 127.0.0.1. sshHint is
// the tunnel command for reaching it from another computer, empty when the GUI listens on a specific address.
func adminOpenURL(addr net.Addr) (open, sshHint string) {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return "http://" + addr.String(), ""
	}
	ip := ap.Addr().Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() {
		if ip.IsUnspecified() {
			ip = netip.MustParseAddr("127.0.0.1")
		}
		local := netip.AddrPortFrom(ip, ap.Port()).String()
		return "http://" + local, fmt.Sprintf("ssh -L %d:%s <user>@<this-machine>", ap.Port(), local)
	}
	return "http://" + netip.AddrPortFrom(ip, ap.Port()).String(), ""
}

// guiWhere explains adminOpenURL's address in the startup log.
func guiWhere(sshHint string) string {
	if sshHint == "" {
		return ""
	}
	where := " on this machine"
	if inContainer() {
		where = " on the Docker host"
	}
	return where + " (from another computer: " + sshHint + ", then open the same address there)"
}

// setupBanner is the first-run notice. It never holds the setup code, and the page link carries none: the code
// stays in codePath (mode 0600), out of logs (docker logs, journald) and out of browser history (L10). The
// owner reads it with "ndesd setup-code" and types it in. page is the GUI's address with its trailing slash.
func setupBanner(page, sshHint, codePath string, container bool) string {
	const rule = "======================================================================\n"
	var b strings.Builder
	b.WriteString("\n" + rule)
	b.WriteString("  ndesd: first run. Claim this server in the web GUI.\n\n")
	fmt.Fprintf(&b, "    Open:        %s\n", page)
	if container {
		b.WriteString("    Setup code:  docker exec <container> /ndesd setup-code\n")
		b.WriteString("                 (docker compose exec ndesd /ndesd setup-code)\n")
	} else {
		fmt.Fprintf(&b, "    Setup code:  see %s (mode 0600), or run: ndesd setup-code --data %s\n", codePath, filepath.Dir(codePath))
	}
	if sshHint != "" {
		b.WriteString("\n  Server on another computer? Tunnel the page to yours first:\n")
		fmt.Fprintf(&b, "    %s\n", sshHint)
		b.WriteString("  then open the address above there.\n")
	}
	b.WriteString("\n  Type the code into the page. It works once and is never printed here.\n")
	b.WriteString(rule + "\n")
	return b.String()
}

// inContainer reports whether ndesd runs in a container. The image sets NDESD_CONTAINER=1; the marker files
// cover images built some other way. Inside a container a 127.0.0.1 listener cannot be reached through
// the port mapping, so the web GUI does not offer it there.
var inContainer = sync.OnceValue(func() bool {
	if v := os.Getenv("NDESD_CONTAINER"); v != "" {
		return v == "1"
	}
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
})
