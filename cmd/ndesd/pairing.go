package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Device pairing: a new device asks to connect, the owner compares a short code on both screens and approves, and the
// server hands the new token to that device only. No token is ever typed, pasted or copied by a person.
//
//	POST /v1/pair/request        (no token) a device asks; needs the pairing window to be open for its role
//	GET  /v1/pair/status/{id}    (no token, header X-Pair-Secret) the device polls for the answer
//	GET  /v1/pair/pending, POST /v1/pair/{id}/approve|deny, POST /v1/pair/open|close   (role both)
//	GET  /v1/devices, DELETE /v1/devices/{label}                                        (role both)
//
// The window is opened for one role (upload unless the owner asks for both), and a request for any other
// role is refused (L7). Approval only mints the token; it is written to the tokens file when the device
// collects it, so a token nobody fetched never works. A timer expires requests and wipes uncollected tokens
// (L13). The admin web page (managed mode) uses the same functions.
const (
	pairRequestTTL   = 5 * time.Minute
	pairMaxPending   = 5
	pairPerClientMax = 2
	pairMaxWindow    = 60 * time.Minute
	pairDefaultOpen  = 10 * time.Minute
)

var (
	errPairClosed  = errors.New("pairing is closed")
	errPairBusy    = errors.New("too many pending requests")
	errPairBad     = errors.New("invalid pairing request")
	errPairUnknown = errors.New("unknown pairing request")
	errPairRole    = errors.New("the pairing window is open for another role")
	errPairSave    = errors.New("the new device could not be saved")
	// errPairIngress: the token of an owner device (role both) is not handed out off the owner's networks.
	errPairIngress = errors.New("owner pairing is not served on this connection")
	// errLabelInUse: a device of that label is already in the tokens file (or approved and waiting to be
	// collected). Labels are never renamed behind the owner's back (R4-X-03).
	errLabelInUse = errors.New("label in use")
)

const labelInUseMsg = "label in use: a device with this name is already paired; pick another name, or revoke that device first"

type pairState string

const (
	pairPending  pairState = "pending"
	pairApproved pairState = "approved"
	pairDone     pairState = "done"
	pairDenied   pairState = "denied"
	pairExpired  pairState = "expired"
)

type pairRequest struct {
	id         string
	label      string
	role       tokenRole
	secretHash [32]byte
	code       string // six digits
	client     string
	created    time.Time
	state      pairState
	approvedAt time.Time
	token      []byte // plaintext, only until the device fetches it or it expires; wiped then
}

// deviceInfo is what the owner sees of an accepted token.
type deviceInfo struct {
	Label string `json:"label"`
	Role  string `json:"role"`
	// Read: the device may fetch the server's copy of the vault (the owner always may).
	Read bool `json:"read"`
}

// tokenStore keeps the tokens file: devices that were approved are appended, revoked ones removed. The file holds
// only hashes. Anything written is applied to the running server at once (no signal needed).
type tokenStore struct {
	mu    sync.Mutex
	path  string
	apply func(*tokenSet)
}

func newTokenStore(path string, apply func(*tokenSet)) *tokenStore {
	return &tokenStore{path: path, apply: apply}
}

func (t *tokenStore) readRaw() ([]byte, error) {
	data, err := os.ReadFile(t.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// loadApply re-reads the file and applies it (startup and reload).
func (t *tokenStore) loadApply() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	data, err := t.readRaw()
	if err != nil {
		return err
	}
	set, err := parseTokensFile(data, true)
	if err != nil {
		return err
	}
	t.apply(set)
	return nil
}

func (t *tokenStore) writeLocked(data []byte) error {
	set, err := parseTokensFile(data, true)
	if err != nil {
		return err
	}
	dir := filepath.Dir(t.path)
	tmp, err := os.CreateTemp(dir, ".tokens-*")
	if err != nil {
		return fmt.Errorf("the tokens file cannot be written (is its folder writable by ndesd?): %w", err)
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
	if err := os.Rename(tmp.Name(), t.path); err != nil {
		return err
	}
	t.apply(set)
	return nil
}

// hasLabel reports whether the tokens file holds a device of this label.
func (t *tokenStore) hasLabel(label string) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	data, err := t.readRaw()
	if err != nil {
		return false, err
	}
	file, err := parseTokensFile(data, true)
	if err != nil {
		return false, err
	}
	for _, e := range file.entries {
		if e.label == label {
			return true, nil
		}
	}
	return false, nil
}

// add appends a token line under exactly this label. A label already in the file is refused with
// errLabelInUse: it is never renamed, so the owner revokes by the label they approved (R4-X-03).
func (t *tokenStore) add(role tokenRole, label string, hash [32]byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	data, err := t.readRaw()
	if err != nil {
		return err
	}
	file, err := parseTokensFile(data, true)
	if err != nil {
		return err
	}
	for _, e := range file.entries {
		if e.label == label {
			return errLabelInUse
		}
	}
	roleName := roleString(role)
	out := string(data)
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	out += roleName + " " + label + " " + hex.EncodeToString(hash[:]) + "\n"
	return t.writeLocked([]byte(out))
}

// remove deletes the line of a device (revoking its token).
func (t *tokenStore) remove(label string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	data, err := t.readRaw()
	if err != nil {
		return err
	}
	var out []string
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && !strings.HasPrefix(strings.TrimSpace(line), "#") && f[1] == label {
			found = true
			continue
		}
		out = append(out, line)
	}
	if !found {
		return errPairUnknown
	}
	return t.writeLocked([]byte(strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"))
}

// setRead grants or withdraws a device's permission to read the server's copy of the vault by rewriting its
// role (upload <-> upload+read). The owner's Mac (both) always reads; a pull-only token cannot be given it.
func (t *tokenStore) setRead(label string, allow bool) (tokenRole, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	data, err := t.readRaw()
	if err != nil {
		return 0, err
	}
	lines := strings.Split(string(data), "\n")
	found := false
	var role tokenRole
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasPrefix(strings.TrimSpace(line), "#") || f[1] != label {
			continue
		}
		r, ok := parseRole(f[0])
		if !ok {
			return 0, errors.New("the tokens file has an unknown role")
		}
		found = true
		switch {
		case r.isOwner():
			return r, errOwnerReads
		case r == rolePull:
			return r, errPullCannotRead
		}
		role = r &^ roleRead
		if allow {
			role |= roleRead
		}
		lines[i] = roleString(role) + " " + f[1] + " " + f[2]
	}
	if !found {
		return 0, errPairUnknown
	}
	return role, t.writeLocked([]byte(strings.Join(lines, "\n")))
}

var (
	errOwnerReads     = errors.New("the owner's Mac always reads the vault copy")
	errPullCannotRead = errors.New("a pull-only token cannot be given read access")
)

func (t *tokenStore) devices() []deviceInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	data, _ := t.readRaw()
	out := []deviceInfo{} // never null in the JSON the pages read
	file, err := parseTokensFile(data, true)
	if err != nil {
		return out
	}
	for _, e := range file.entries {
		out = append(out, deviceInfo{Label: e.label, Role: roleString(e.role), Read: e.role.canReadVault()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// pairing holds the window and the requests. Requests live in memory only.
type pairing struct {
	mu        sync.Mutex
	store     *tokenStore
	now       func() time.Time
	openUntil time.Time
	openRole  tokenRole // the only role a request may ask for while the window is open
	reqs      map[string]*pairRequest
	// afterFunc schedules the expiry timer (time.AfterFunc; tests replace it).
	afterFunc func(time.Duration, func())
}

func newPairing(store *tokenStore) *pairing {
	return &pairing{store: store, now: time.Now, reqs: map[string]*pairRequest{},
		afterFunc: func(d time.Duration, f func()) { time.AfterFunc(d, f) }}
}

// parseWindowRole reads the role a pairing window is opened for: "" or "upload" (a phone), or "both" (the
// owner's Mac). A pull-only device is never paired.
func parseWindowRole(s string) (tokenRole, bool) {
	switch s {
	case "", "upload":
		return roleUpload, true
	case "both":
		return roleBoth, true
	}
	return 0, false
}

// open opens the window for d (at most an hour) for devices that ask for role.
func (p *pairing) open(d time.Duration, role tokenRole) time.Time {
	if d <= 0 {
		d = pairDefaultOpen
	}
	d = min(d, pairMaxWindow)
	if role != roleBoth {
		role = roleUpload
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.openUntil = p.now().Add(d)
	p.openRole = role
	return p.openUntil
}

// windowRole is the role the window is (or was last) opened for.
func (p *pairing) windowRole() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return roleString(p.openRole)
}

// gc is the timer's entry point: it expires what is due now.
func (p *pairing) gc() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gcLocked()
}

// scheduleGC runs gc once d from now (plus a little, so the request is past its TTL by then).
func (p *pairing) scheduleGC(d time.Duration) {
	p.afterFunc(d+time.Second, p.gc)
}

func (p *pairing) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.openUntil = time.Time{}
}

func (p *pairing) secondsOpen() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if left := p.openUntil.Sub(p.now()); left > 0 {
		return int(left.Seconds()) + 1
	}
	return 0
}

// gcLocked expires old requests. An approved token that was never fetched is wiped: it was never written to
// the tokens file, so nothing has to be revoked.
func (p *pairing) gcLocked() {
	now := p.now()
	for id, r := range p.reqs {
		switch r.state {
		case pairPending:
			if now.Sub(r.created) > pairRequestTTL {
				r.state = pairExpired
			}
		case pairApproved:
			if now.Sub(r.approvedAt) > pairRequestTTL {
				clear(r.token)
				r.token, r.state = nil, pairExpired
			}
		}
		if r.state != pairPending && r.state != pairApproved && now.Sub(r.created) > 3*pairRequestTTL {
			delete(p.reqs, id)
		}
	}
}

func randomDigits(n int) (string, error) {
	var b strings.Builder
	for i := 0; i < n; i++ {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('0' + d.Int64()))
	}
	return b.String(), nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// request registers a device's ask. secretHash is the SHA-256 of a secret only the device knows.
func (p *pairing) request(label, roleName string, secretHashHex, client string) (id, code string, err error) {
	if validTokenLabel(label) != nil {
		return "", "", errPairBad
	}
	role, ok := parseRole(roleName)
	// A device asks for upload (a phone) or both (the owner's Mac). Read access is only ever granted afterwards,
	// by the owner, per device.
	if !ok || (role != roleUpload && role != roleBoth) {
		return "", "", errPairBad
	}
	raw, derr := hex.DecodeString(secretHashHex)
	if derr != nil || len(raw) != 32 || secretHashHex != strings.ToLower(secretHashHex) {
		return "", "", errPairBad
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gcLocked()
	if !p.now().Before(p.openUntil) {
		return "", "", errPairClosed
	}
	if role != p.openRole {
		return "", "", errPairRole
	}
	pending, mine := 0, 0
	for _, r := range p.reqs {
		if r.state == pairPending {
			pending++
			if r.client == client {
				mine++
			}
		}
	}
	if pending >= pairMaxPending || mine >= pairPerClientMax {
		return "", "", errPairBusy
	}
	code, err = randomDigits(6)
	if err != nil {
		return "", "", err
	}
	r := &pairRequest{id: randomHex(16), label: label, role: role, code: code, client: client, created: p.now(), state: pairPending}
	copy(r.secretHash[:], raw)
	p.reqs[r.id] = r
	p.scheduleGC(pairRequestTTL)
	return r.id, code, nil
}

type pairStatus struct {
	State pairState `json:"state"`
	Token string    `json:"token,omitempty"`
	Role  string    `json:"role,omitempty"`
	Label string    `json:"label,omitempty"`
}

// status is what the device sees. The token is released exactly once, to the holder of the secret, and only
// then written to the tokens file under the label the owner approved. ownerIngress says whether the caller is
// on the owner's networks: the token of a request of role both is released only then (R4-X-02). If the label
// was taken since the approval, the token is wiped and errLabelInUse returned (with the label in the status).
func (p *pairing) status(id, secret string, ownerIngress bool) (pairStatus, error) {
	h := sha256.Sum256([]byte(secret))
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gcLocked()
	r := p.reqs[id]
	if r == nil || subtle.ConstantTimeCompare(h[:], r.secretHash[:]) != 1 {
		return pairStatus{}, errPairUnknown
	}
	if r.role == roleBoth && !ownerIngress {
		return pairStatus{}, errPairIngress
	}
	switch r.state {
	case pairApproved:
		token := string(r.token)
		err := p.store.add(r.role, r.label, sha256.Sum256(r.token))
		clear(r.token)
		r.token = nil
		if errors.Is(err, errLabelInUse) {
			r.state = pairExpired
			return pairStatus{State: pairExpired, Label: r.label}, errLabelInUse
		}
		if err != nil {
			r.state = pairExpired
			return pairStatus{}, errPairSave
		}
		r.state = pairDone
		return pairStatus{State: pairApproved, Token: token, Role: roleString(r.role), Label: r.label}, nil
	default:
		return pairStatus{State: r.state}, nil
	}
}

type pendingInfo struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Role  string `json:"role"`
	Code  string `json:"code"`
	Age   int    `json:"age_seconds"`
}

func (p *pairing) pending() []pendingInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gcLocked()
	out := []pendingInfo{}
	for _, r := range p.reqs {
		if r.state == pairPending {
			out = append(out, pendingInfo{ID: r.id, Label: r.label, Role: roleString(r.role), Code: r.code, Age: int(p.now().Sub(r.created).Seconds())})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Age < out[j].Age })
	return out
}

// approve mints the token. It waits in memory for the device to fetch it (status), and only then is its hash
// written to the tokens file; a timer wipes it after pairRequestTTL. A label already in the tokens file, or
// held by another approved request still waiting to be collected, is refused with errLabelInUse (R4-X-03);
// the request stays pending, so the owner can revoke the old device and approve again, or deny it.
func (p *pairing) approve(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gcLocked()
	r := p.reqs[id]
	if r == nil || r.state != pairPending {
		return errPairUnknown
	}
	for _, o := range p.reqs {
		if o != r && o.state == pairApproved && o.label == r.label {
			return errLabelInUse
		}
	}
	if taken, err := p.store.hasLabel(r.label); err != nil {
		return err
	} else if taken {
		return errLabelInUse
	}
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return err
	}
	r.token = []byte(base64.RawURLEncoding.EncodeToString(tok))
	clear(tok)
	r.state, r.approvedAt = pairApproved, p.now()
	p.scheduleGC(pairRequestTTL)
	return nil
}

func (p *pairing) deny(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.reqs[id]
	if r == nil || r.state != pairPending {
		return errPairUnknown
	}
	r.state = pairDenied
	return nil
}
