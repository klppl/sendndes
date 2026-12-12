package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/klppl/sendndes/core"
)

// senderPayloadPrefix starts a pairing payload (SPEC 6.4).
const senderPayloadPrefix = "ndes-sender3:"

var errSenderConfig = errors.New("invalid device add argument")

// senderHTTPS checks and normalizes the server URL for a phone: https only, a host, and nothing else
// (no userinfo, query, fragment or path). The result is scheme://host[:port] with the host lower-cased.
func senderHTTPS(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: --server must be an https URL such as https://inbox.example.com", errSenderConfig)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || strings.ContainsAny(raw, " \t\r\n") {
		return "", fmt.Errorf("%w: --server must be just https://host[:port] (no user, path, query or fragment)", errSenderConfig)
	}
	host := strings.ToLower(u.Hostname())
	if !senderDNSName(host) {
		return "", fmt.Errorf("%w: --server needs a plain host name such as inbox.example.com (letters, digits, hyphens; no IP address)", errSenderConfig)
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") && port == "" {
		return "", fmt.Errorf("%w: --server has an empty port", errSenderConfig)
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", fmt.Errorf("%w: --server has an invalid port", errSenderConfig)
		}
		return "https://" + host + ":" + port, nil
	}
	return "https://" + host, nil
}

// senderDNSName: at least two labels of ASCII letters, digits and hyphens (no empty label, no trailing dot),
// and not all digits (an IP address in disguise).
func senderDNSName(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	allDigits := true
	numeric := func(l string) bool {
		if strings.HasPrefix(l, "0x") {
			l = l[2:]
			for i := 0; i < len(l); i++ {
				c := l[i]
				if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
					return false
				}
			}
			return true
		}
		for i := 0; i < len(l); i++ {
			if l[i] < '0' || l[i] > '9' {
				return false
			}
		}
		return len(l) > 0
	}
	if numeric(labels[len(labels)-1]) { // a numeric or hex last label is an IP address in disguise
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			switch {
			case c >= 'a' && c <= 'z', c == '-':
				allDigits = false
			case c >= '0' && c <= '9':
			default:
				return false
			}
		}
	}
	return !allDigits
}

// senderFingerprint is the payload's fp (SPEC 6.4): the first 8 bytes of
// SHA-256 over every other field, each variable-length one prefixed with its
// length as a big-endian uint16, as lowercase hex.
func senderFingerprint(url string, inboxPub [32]byte, device [16]byte, kAuth [32]byte, label string) string {
	h := sha256.New()
	field := func(s string) {
		var n [2]byte
		binary.BigEndian.PutUint16(n[:], uint16(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	field(url)
	h.Write(inboxPub[:])
	h.Write(device[:])
	h.Write(kAuth[:])
	field(label)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// senderPayload builds the ndes-sender3 payload of a device (SPEC 6.4).
// It holds the device's own K_auth_d, never VK or another device's key.
func senderPayload(url string, keys *core.VaultKeys, d core.Device) (payload, fp string) {
	kAuth := keys.SenderKey(d.ID)
	defer clear(kAuth[:])
	fp = senderFingerprint(url, keys.InboxPub, d.ID, kAuth, d.Label)
	std := base64.StdEncoding
	var sb strings.Builder
	sb.WriteString(`{"v":3,"url":` + jsonString(url))
	sb.WriteString(`,"inbox_pub":"` + std.EncodeToString(keys.InboxPub[:]) + `"`)
	sb.WriteString(`,"device_id":"` + d.ID.String() + `"`)
	sb.WriteString(`,"k_auth":"` + std.EncodeToString(kAuth[:]) + `"`)
	sb.WriteString(`,"label":` + jsonString(d.Label))
	sb.WriteString(`,"fp":"` + fp + `"}`)
	return senderPayloadPrefix + base64.RawURLEncoding.EncodeToString([]byte(sb.String())), fp
}

// cmdDevice manages sender devices (SPEC 4.8, 6.4).
func (a *app) cmdDevice(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "add":
			return a.cmdDeviceAdd(args[1:])
		case "list":
			return a.cmdDeviceList(args[1:])
		case "revoke":
			return a.cmdDeviceRevoke(args[1:])
		}
		return fmt.Errorf("device: unknown subcommand %q (add, list or revoke)", args[0])
	}
	return errors.New("device: add, list or revoke (see ndes help)")
}

// cmdDeviceAdd pairs a sender: it writes a device record with a new random
// device_id and the label, and prints the device's payload for the QR code.
func (a *app) cmdDeviceAdd(args []string) error {
	fs := a.flags("device add", true, false)
	server := fs.String("server", "", "https URL of the inbox server")
	label := fs.String("label", "", "name of the device; also the top folder its files land in")
	reservedID := fs.String("device-id", "", "preallocated random device ID (Mac app)")
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	fail := func(err error) error {
		if *jsonFlag {
			js.rec("error", "code", senderErrCode(err))
		}
		return err
	}
	if _, err := parse(fs, args, 0, 0); err != nil {
		return fail(err)
	}
	base, err := senderHTTPS(*server)
	if err != nil {
		return fail(err)
	}
	if !core.ValidLabel(*label) {
		return fail(fmt.Errorf("%w: --label must be 1 to 32 letters, digits, '.', '_' or '-', starting with a letter or digit", errSenderConfig))
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return fail(err)
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return fail(err)
	}
	defer keys.Wipe()
	_, st, err := a.vaultState(v, keys)
	if err != nil {
		return fail(err)
	}
	id := core.NewDeviceID()
	if *reservedID != "" {
		id, err = core.ParseDeviceID(*reservedID)
		if err != nil {
			return fail(err)
		}
	}
	for _, d := range st.Devices() {
		if d.ID == id {
			return fail(fmt.Errorf("%w: device ID is already in use", errSenderConfig))
		}
		if d.Label == *label && !d.Revoked {
			return fail(fmt.Errorf("%w: a device labelled %s exists; choose another label or revoke it first", errSenderConfig, *label))
		}
	}
	d := core.Device{ID: id, Label: *label, Created: time.Now().UnixNano()}
	// A redirect to a regular file gets mode 0600 before the secret is written.
	if f, ok := a.stdout.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
			if err := f.Chmod(0o600); err != nil {
				return fail(fmt.Errorf("could not restrict the output file to mode 0600: %w", err))
			}
		}
	}
	if _, err := writeRecord(v, keys, core.Record{Type: core.RecordDevice, Device: d.ID, Label: d.Label, Created: d.Created}); err != nil {
		return fail(err)
	}
	payload, fp := senderPayload(base, keys, d)
	fmt.Fprintln(a.stderr, "warning: the payload holds this device's secret sender key. Show it only to the device you are pairing (scan the QR code, then clear the screen); do not save it or send it. ndes device revoke undoes the pairing.")
	if *jsonFlag {
		js.rec("payload", "payload", payload, "fp", fp, "device_id", d.ID.String(), "label", d.Label)
		js.rec("end")
		return nil
	}
	_, err = fmt.Fprintf(a.stdout, "payload: %s\nfp: %s\ndevice_id: %s\n", payload, fp, d.ID)
	return err
}

func (a *app) cmdDeviceList(args []string) error {
	fs := a.flags("device list", true, false)
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	fail := func(err error) error {
		if *jsonFlag {
			js.rec("error", "code", jsonErrCode(err))
		}
		return err
	}
	if _, err := parse(fs, args, 0, 0); err != nil {
		return fail(err)
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return fail(err)
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return fail(err)
	}
	defer keys.Wipe()
	_, st, err := a.vaultState(v, keys)
	if err != nil {
		return fail(err)
	}
	for _, d := range st.Devices() {
		if *jsonFlag {
			js.rec("device", "device_id", d.ID.String(), "label", d.Label, "created", d.Created, "revoked", d.Revoked)
			continue
		}
		state := "active"
		if d.Revoked {
			state = "revoked"
		}
		fmt.Fprintf(a.stdout, "%s  %-7s  %s  %s\n", d.ID, state, time.Unix(0, d.Created).Format("2006-01-02 15:04"), d.Label)
	}
	if *jsonFlag {
		return js.rec("end")
	}
	return nil
}

// cmdDeviceRevoke writes a revoke record: ingest refuses the device's files
// from then on (SPEC 6.3). It cannot be undone; pair the device again.
func (a *app) cmdDeviceRevoke(args []string) error {
	fs := a.flags("device revoke", true, false)
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	fail := func(err error) error {
		if *jsonFlag {
			js.rec("error", "code", jsonErrCode(err))
		}
		return err
	}
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return fail(err)
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return fail(err)
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return fail(err)
	}
	defer keys.Wipe()
	_, st, err := a.vaultState(v, keys)
	if err != nil {
		return fail(err)
	}
	d, err := findDevice(st, pos[0])
	if err != nil {
		return fail(err)
	}
	if !d.Revoked {
		if _, err := writeRecord(v, keys, core.Record{Type: core.RecordRevoke, Device: d.ID}); err != nil {
			return fail(err)
		}
	}
	if *jsonFlag {
		js.rec("revoked", "device_id", d.ID.String(), "changed", !d.Revoked)
		return js.rec("end")
	}
	msg := "Revoked %s (%s). Files it sends are refused from now on; files already ingested stay.\n"
	if d.Revoked {
		msg = "%s (%s) was already revoked; nothing changed.\n"
	}
	_, err = fmt.Fprintf(a.stdout, msg, d.ID, display(d.Label))
	return err
}

func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func senderErrCode(err error) string {
	if errors.Is(err, errSenderConfig) {
		return "bad-argument"
	}
	return jsonErrCode(err)
}
