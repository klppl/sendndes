package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
)

// runManaged runs ndesd with the owner-only web GUI. The sync server is
// started from the saved settings and is controlled from the GUI.
func runManaged(dataDir, adminListen string, allowPublic, behindProxy bool, syncListen string, stderr io.Writer) int {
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

	ln, err := net.Listen("tcp", adminListen)
	if err != nil {
		fmt.Fprintf(stderr, "ndesd: admin listen: %v\n", err)
		return 1
	}
	defer ln.Close()

	m.reg.addHook(m.shutdown)
	stopSig := installSignalCleanup(m.reg, os.Exit, true)
	defer stopSig()
	stopReload := installReload(stderr, m.reloadTokens)
	defer stopReload()

	if tried, err := m.startAtBoot(); tried && err != nil {
		fmt.Fprintf(stderr, "ndesd: sync server did not start: %v (fix it in the web GUI)\n", err)
	}
	open, sshHint := adminOpenURL(ln.Addr())
	if !m.hasPassword() {
		code, err := m.ensureSetupCode()
		if err != nil {
			fmt.Fprintf(stderr, "ndesd: %v\n", err)
			return 1
		}
		codePath := m.path(setupCodeFile)
		if inContainer() {
			codePath += " (inside the container)"
		}
		fmt.Fprint(stderr, setupBanner(code, open, sshHint, codePath))
	}
	fmt.Fprintf(stderr, "ndesd: web GUI: open %s%s\n", open, guiWhere(sshHint))

	adm := newAdminServer(m, allowPublic)
	adm.behindProxy = behindProxy
	if behindProxy {
		fmt.Fprintln(stderr, "ndesd: web GUI is set to run behind a reverse proxy or tunnel. Keep it reachable only through that (for example Cloudflare Access) and the proxy's own login in front.")
	}
	srv := newHTTPServer(adm)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "ndesd: %v\n", err)
		return 1
	}
	return 0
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

// setupBanner is the first-run notice: the setup code and a link that fills it in.
func setupBanner(code, open, sshHint, codePath string) string {
	const rule = "======================================================================\n"
	link := open + "/?code=" + code
	var b strings.Builder
	b.WriteString("\n" + rule)
	b.WriteString("  ndesd: first run. Claim this server in the web GUI.\n\n")
	fmt.Fprintf(&b, "    Setup code:  %s\n", code)
	fmt.Fprintf(&b, "    Open:        %s\n", link)
	if sshHint != "" {
		b.WriteString("\n  Server on another computer? Tunnel the page to yours first:\n")
		fmt.Fprintf(&b, "    %s\n", sshHint)
		b.WriteString("  then open the link above there.\n")
	}
	fmt.Fprintf(&b, "\n  The code works once. It is also saved in %s\n", codePath)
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
