package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

const (
	// maxProtectedFileSize bounds the small private files ndesd reads (a TLS key, the setup code).
	maxProtectedFileSize = 4096
	// maxTokenLen is the longest bearer token looked at; anything longer is refused before hashing.
	maxTokenLen = 512
)

// readProtectedFile opens p with O_NOFOLLOW, verifies it is a regular file of
// at most limit bytes with mode permissions that forbid group or
// world access (mode & 0o077 == 0), and returns its contents.
func readProtectedFile(p string) ([]byte, error) {
	return readProtectedFileMax(p, maxProtectedFileSize)
}

func readProtectedFileMax(p string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s: refusing to follow symlink", display(p))
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", display(p))
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: permissions %04o are too open (must not be accessible by group or others; chmod 0600)", display(p), st.Mode().Perm())
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", display(p), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, fmt.Errorf("%s: larger than %d bytes", display(p), limit)
	}
	return data, nil
}

// readTokensFile reads and parses a tokens file (mode 0600, SPEC 8). Nothing it returns or says holds a token.
func readTokensFile(path string, allowEmpty bool) (*tokenSet, error) {
	data, err := readProtectedFileMax(path, maxTokensFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	set, err := parseTokensFile(data, allowEmpty)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", display(path), err)
	}
	return set, nil
}

// errOldServerConf is returned when <data>/server.conf exists. Older versions kept the vault's inbox_pub and
// k_auth (server-side sealing) or a plaintext shared token there. This server never holds either (H1, L4), and
// it does not start next to a file that might, so the owner deletes it knowingly.
var errOldServerConf = errors.New("server.conf is from an older ndesd: it may hold the vault's k_auth or a plaintext " +
	"shared token, which this server never holds. Delete it (devices connect by pairing) and start again")

// ---- trusted proxies (L6, L8) ----

// proxySet is the list of TCP peers whose forwarding headers are believed: a reverse proxy or tunnel
// (tailscale serve, Caddy, cloudflared) in front of ndesd. Empty: no header is ever believed.
type proxySet []netip.Prefix

// parseProxySet reads a comma- or space-separated list of CIDRs or single addresses.
func parseProxySet(s string) (proxySet, error) {
	var out proxySet
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, fmt.Errorf("trusted proxy %q is not an address or CIDR", f)
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q is not an address or CIDR", f)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("trusted proxy %q is not an address or CIDR", f)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("trusted proxy %q would trust every address", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (ps proxySet) contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (ps proxySet) String() string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}

// realClient is the address a request comes from. Forwarding headers count only when the TCP peer is a
// trusted proxy: then X-Forwarded-For is read from the right, skipping trusted proxies, so the first address
// that is not one of them is the client (a client cannot forge what the proxies append after it). Without
// X-Forwarded-For a single Cf-Connecting-Ip or X-Real-IP is used. Anything unparsable falls back to the peer.
func realClient(r *http.Request, trusted proxySet) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		if a, err := netip.ParseAddr(clientIP(r.RemoteAddr)); err == nil {
			return a.Unmap()
		}
		return netip.Addr{}
	}
	peer := ap.Addr().Unmap()
	if len(trusted) == 0 || !trusted.contains(peer) {
		return peer
	}
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		var hops []string
		for _, v := range xff {
			hops = append(hops, strings.Split(v, ",")...)
		}
		client := peer
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				return client
			}
			client = a.Unmap()
			if !trusted.contains(client) {
				return client
			}
		}
		return client
	}
	for _, h := range []string{"Cf-Connecting-Ip", "X-Real-Ip"} {
		if vals := r.Header.Values(h); len(vals) == 1 {
			if a, err := netip.ParseAddr(strings.TrimSpace(vals[0])); err == nil {
				return a.Unmap()
			}
			return peer
		}
	}
	return peer
}
