package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

// Vault storage mode (SPEC 8.1): besides the inbox, the server keeps a copy of the owner's vault, encrypted
// exactly as it is on the Mac, in the normal layout under <data>/vault:
//
//	vault.json
//	objects/<xx>/<file_id>.obj
//	state/<record_id>.rec
//
// The owner's Mac (a token of role both) is the only writer: `ndes push` mirrors its vault here. Devices the
// owner allowed to read (role read or upload+read) list and fetch the files and decrypt them themselves. The
// server holds no key: it checks the structure of what it stores, never the contents.
const (
	vaultDirName         = "vault"
	maxVaultConfigBytes  = 64 << 10
	defaultMaxVaultFile  = int64(256) << 30 // one object; the free-space margin is the real limit
	handoverTTL          = 2 * time.Minute
	maxHandovers         = 8
	maxHandoverBlobBytes = 256
	sha256XattrName      = "user.ndes.sha256"
)

type vaultFileKind int

const (
	vaultConfig vaultFileKind = iota + 1
	vaultObject
	vaultRecord
)

// vaultPath checks a path inside the vault copy: exactly vault.json, objects/<xx>/<id>.obj with xx the first two
// hex digits of the id, or state/<id>.rec. Anything else (other names, "..", junk, temp files) is refused.
func vaultPath(rel string) (vaultFileKind, core.FileID, error) {
	var none core.FileID
	if rel == core.ConfigFile {
		return vaultConfig, none, nil
	}
	if strings.HasPrefix(rel, core.ObjectsDir+"/") {
		id, err := core.ParseObjectPath(rel)
		if err != nil || core.ObjectPath(id) != rel {
			return 0, none, errors.New("not an object path")
		}
		return vaultObject, id, nil
	}
	if strings.HasPrefix(rel, core.StateDir+"/") {
		id, err := core.ParseRecordName(strings.TrimPrefix(rel, core.StateDir+"/"))
		if err != nil || core.RecordPath(id) != rel {
			return 0, none, errors.New("not a record path")
		}
		return vaultRecord, id, nil
	}
	return 0, none, errors.New("not a vault path")
}

type vaultHash struct {
	size  int64
	mtime int64
	sum   string
}

type vaultHeader struct {
	size   int64
	mtime  int64
	header []byte
}

type handover struct {
	label   string
	blob    []byte
	expires time.Time
}

// vaultStore is the vault copy. Writes are serialized (there is one writer, the owner's Mac); reads run in
// parallel and see a file either before or after a write, since every write is a rename into place.
type vaultStore struct {
	root    *os.Root
	dirPath string
	maxFile int64
	minFree int64
	now     func() time.Time

	wmu sync.Mutex // writes

	cmu     sync.Mutex
	hashes  map[string]vaultHash
	headers map[string]vaultHeader

	hmu       sync.Mutex
	handovers map[string]handover
}

// openVaultStore opens (creating, mode 0700) the vault copy's directory and its objects/ and state/ folders.
// Leftover temp files from an interrupted write are removed.
func openVaultStore(dir string, minFree int64) (*vaultStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", display(dir))
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{core.ObjectsDir, core.StateDir} {
		if err := root.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			root.Close()
			return nil, err
		}
		if st, err := root.Lstat(d); err != nil || !st.IsDir() {
			root.Close()
			return nil, fmt.Errorf("%s/%s must be a real directory", display(dir), d)
		}
	}
	v := &vaultStore{root: root, dirPath: dir, maxFile: defaultMaxVaultFile, minFree: minFree, now: time.Now,
		hashes: map[string]vaultHash{}, headers: map[string]vaultHeader{}, handovers: map[string]handover{}}
	v.removeTemps()
	return v, nil
}

func (v *vaultStore) Close() error { return v.root.Close() }

func isVaultTemp(name string) bool {
	return strings.HasPrefix(name, ".ndes-") && strings.HasSuffix(name, core.PartSuffix)
}

func (v *vaultStore) removeTemps() {
	dirs := []string{".", core.StateDir}
	if ents, err := v.readDir(core.ObjectsDir); err == nil {
		for _, e := range ents {
			if e.IsDir() && len(e.Name()) == 2 {
				dirs = append(dirs, core.ObjectsDir+"/"+e.Name())
			}
		}
	}
	for _, d := range dirs {
		ents, _ := v.readDir(d)
		for _, e := range ents {
			if e.Type().IsRegular() && isVaultTemp(e.Name()) {
				_ = v.root.Remove(path.Join(d, e.Name()))
			}
		}
	}
}

func (v *vaultStore) readDir(dir string) ([]os.DirEntry, error) {
	f, err := v.root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

// vaultEntry is one stored file.
type vaultEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// walk lists the stored vault files (vault.json, every object and record), sorted by path. Junk, temp files
// and anything that is not a vault path are left out.
func (v *vaultStore) walk() ([]string, error) {
	var out []string
	if st, err := v.root.Lstat(core.ConfigFile); err == nil && st.Mode().IsRegular() {
		out = append(out, core.ConfigFile)
	}
	ents, err := v.readDir(core.StateDir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		p := core.StateDir + "/" + e.Name()
		if e.Type().IsRegular() {
			if k, _, err := vaultPath(p); err == nil && k == vaultRecord {
				out = append(out, p)
			}
		}
	}
	subs, err := v.readDir(core.ObjectsDir)
	if err != nil {
		return nil, err
	}
	for _, s := range subs {
		if !s.IsDir() || len(s.Name()) != 2 {
			continue
		}
		files, err := v.readDir(core.ObjectsDir + "/" + s.Name())
		if err != nil {
			return nil, err
		}
		for _, e := range files {
			p := core.ObjectsDir + "/" + s.Name() + "/" + e.Name()
			if e.Type().IsRegular() {
				if k, _, err := vaultPath(p); err == nil && k == vaultObject {
					out = append(out, p)
				}
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// openRegular opens a stored file for reading and checks that it is a regular file.
func (v *vaultStore) openRegular(rel string) (*os.File, os.FileInfo, error) {
	f, err := v.root.OpenFile(rel, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", rel)
	}
	return f, st, nil
}

// fileHash returns a stored file's SHA-256: from the memory cache, then from the xattr written with it, both
// only while size and mtime still match, else it reads the file once.
func (v *vaultStore) fileHash(rel string) (vaultEntry, error) {
	f, st, err := v.openRegular(rel)
	if err != nil {
		return vaultEntry{}, err
	}
	defer f.Close()
	size, mtime := st.Size(), st.ModTime().UnixNano()
	v.cmu.Lock()
	h, ok := v.hashes[rel]
	v.cmu.Unlock()
	if ok && h.size == size && h.mtime == mtime {
		return vaultEntry{Path: rel, Size: size, SHA256: h.sum}, nil
	}
	if sum, ok := readHashXattr(f, size, mtime); ok {
		v.remember(rel, vaultHash{size, mtime, sum})
		return vaultEntry{Path: rel, Size: size, SHA256: sum}, nil
	}
	hs := sha256.New()
	if _, err := io.Copy(hs, f); err != nil {
		return vaultEntry{}, err
	}
	sum := hex.EncodeToString(hs.Sum(nil))
	writeHashXattr(f, sum, size, mtime)
	v.remember(rel, vaultHash{size, mtime, sum})
	return vaultEntry{Path: rel, Size: size, SHA256: sum}, nil
}

func (v *vaultStore) remember(rel string, h vaultHash) {
	v.cmu.Lock()
	v.hashes[rel] = h
	v.cmu.Unlock()
}

func (v *vaultStore) forget(rel string) {
	v.cmu.Lock()
	delete(v.hashes, rel)
	delete(v.headers, rel)
	v.cmu.Unlock()
}

// The xattr holds "<sha256> <size> <mtime ns>", so a file changed behind the server's back is hashed again.
func readHashXattr(f *os.File, size, mtime int64) (string, bool) {
	buf := make([]byte, 128)
	n, err := unix.Fgetxattr(int(f.Fd()), sha256XattrName, buf)
	if err != nil {
		return "", false
	}
	parts := strings.Fields(string(buf[:n]))
	if len(parts) != 3 || len(parts[0]) != 64 || parts[1] != strconv.FormatInt(size, 10) || parts[2] != strconv.FormatInt(mtime, 10) {
		return "", false
	}
	if _, err := hex.DecodeString(parts[0]); err != nil {
		return "", false
	}
	return parts[0], true
}

func writeHashXattr(f *os.File, sum string, size, mtime int64) {
	val := sum + " " + strconv.FormatInt(size, 10) + " " + strconv.FormatInt(mtime, 10)
	_ = unix.Fsetxattr(int(f.Fd()), sha256XattrName, []byte(val), 0) // best effort: not every file system has xattrs
}

// list returns every stored file with its size and SHA-256, and the total size.
func (v *vaultStore) list() ([]vaultEntry, int64, error) {
	paths, err := v.walk()
	if err != nil {
		return nil, 0, err
	}
	out := make([]vaultEntry, 0, len(paths))
	var total int64
	for _, p := range paths {
		e, err := v.fileHash(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // deleted meanwhile
			}
			return nil, 0, err
		}
		out = append(out, e)
		total += e.Size
	}
	return out, total, nil
}

// usage is the number of stored files and their total size, without hashing anything (the admin page).
func (v *vaultStore) usage() (files int, total int64) {
	paths, err := v.walk()
	if err != nil {
		return 0, 0
	}
	for _, p := range paths {
		if st, err := v.root.Lstat(p); err == nil {
			files++
			total += st.Size()
		}
	}
	return files, total
}

// objectHeader returns the header (fixed part and meta_blob) of a stored object, cached while size and mtime
// match.
func (v *vaultStore) objectHeader(rel string) ([]byte, int64, error) {
	f, st, err := v.openRegular(rel)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	size, mtime := st.Size(), st.ModTime().UnixNano()
	v.cmu.Lock()
	h, ok := v.headers[rel]
	v.cmu.Unlock()
	if ok && h.size == size && h.mtime == mtime {
		return h.header, size, nil
	}
	fixed := make([]byte, core.ObjectFixedHeaderSize)
	if _, err := io.ReadFull(f, fixed); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", rel, core.ErrMalformed)
	}
	n, err := core.ObjectHeaderSize(fixed)
	if err != nil || n > size {
		return nil, 0, fmt.Errorf("%s: %w", rel, core.ErrMalformed)
	}
	header := make([]byte, n)
	copy(header, fixed)
	if _, err := io.ReadFull(f, header[len(fixed):]); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", rel, core.ErrMalformed)
	}
	v.cmu.Lock()
	v.headers[rel] = vaultHeader{size, mtime, header}
	v.cmu.Unlock()
	return header, size, nil
}

// vaultIndex is what a reader needs to show the vault without fetching every object: vault.json, every state
// record, and the header of every object (wrapped FK and encrypted metadata). All of it is ciphertext.
type vaultIndex struct {
	Config  string            `json:"config,omitempty"` // base64 of vault.json
	Records []vaultIndexBlob  `json:"records"`
	Objects []vaultIndexEntry `json:"objects"`
	// Inbox: sealed uploads still waiting for the owner's Mac, each with its header (74 + meta_len bytes:
	// sender device, ephemeral key and encrypted metadata). A reader holds the vault key and can show them
	// before they reach the vault copy (SPEC 8.1). Path is "<id>.inb".
	Inbox []vaultIndexEntry `json:"inbox"`
}

type vaultIndexBlob struct {
	Path string `json:"path"`
	Data string `json:"data"` // base64
}

type vaultIndexEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Header string `json:"header"` // base64 of bytes 0..86+meta_len
}

func (v *vaultStore) index() (vaultIndex, error) {
	paths, err := v.walk()
	if err != nil {
		return vaultIndex{}, err
	}
	idx := vaultIndex{Records: []vaultIndexBlob{}, Objects: []vaultIndexEntry{}, Inbox: []vaultIndexEntry{}}
	b64 := base64.StdEncoding
	for _, p := range paths {
		k, _, _ := vaultPath(p)
		switch k {
		case vaultConfig, vaultRecord:
			limit := int64(maxVaultConfigBytes)
			if k == vaultRecord {
				limit = core.RecordFileSize
			}
			data, err := v.readSmall(p, limit)
			if err != nil {
				continue // skipped, as a reader would skip it
			}
			if k == vaultConfig {
				idx.Config = b64.EncodeToString(data)
			} else {
				idx.Records = append(idx.Records, vaultIndexBlob{Path: p, Data: b64.EncodeToString(data)})
			}
		case vaultObject:
			h, size, err := v.objectHeader(p)
			if err != nil {
				continue
			}
			idx.Objects = append(idx.Objects, vaultIndexEntry{Path: p, Size: size, Header: b64.EncodeToString(h)})
		}
	}
	return idx, nil
}

func (v *vaultStore) readSmall(rel string, limit int64) ([]byte, error) {
	f, st, err := v.openRegular(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st.Size() > limit {
		return nil, errors.New("too large")
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

var (
	errVaultConflict = errors.New("a record with this id exists with different content")
	errVaultDigest   = errors.New("the body does not match X-Ndes-Sha256")
	errVaultTooLarge = errors.New("too large for this kind of vault file")
)

// put stores one vault file from body (exactly size bytes) after checking its structure, and returns its
// SHA-256 and whether it replaced an existing file. Objects and vault.json replace what is there (metadata and
// passphrase changes rewrite them); a record never changes, so a different record under the same id is
// refused. wantSum, when not empty, is the SHA-256 the writer computed: a mismatch stores nothing.
func (v *vaultStore) put(rel string, size int64, body io.Reader, wantSum string) (sum string, replaced bool, err error) {
	kind, id, err := vaultPath(rel)
	if err != nil {
		return "", false, err
	}
	switch kind {
	case vaultConfig:
		if size > maxVaultConfigBytes {
			return "", false, errVaultTooLarge
		}
	case vaultRecord:
		if size != core.RecordFileSize {
			return "", false, errVaultTooLarge
		}
	case vaultObject:
		if size > v.maxFile {
			return "", false, errVaultTooLarge
		}
	}
	if v.minFree > 0 {
		var st unix.Statfs_t
		if err := unix.Statfs(v.dirPath, &st); err == nil {
			free := int64(st.Bavail) * int64(st.Bsize)
			if free-size < v.minFree {
				return "", false, errNoSpace
			}
		}
	}
	v.wmu.Lock()
	defer v.wmu.Unlock()
	dir := path.Dir(rel)
	if kind == vaultObject {
		if err := v.root.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", false, err
		}
		if st, err := v.root.Lstat(dir); err != nil || !st.IsDir() {
			return "", false, fmt.Errorf("%s must be a real directory", dir)
		}
	}
	tmp := path.Join(dir, ".ndes-"+randomHex(8)+core.PartSuffix)
	f, err := v.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", false, err
	}
	done := false
	defer func() {
		if !done {
			f.Close()
			_ = v.root.Remove(tmp)
		}
	}()
	hs := sha256.New()
	bw := bufio.NewWriterSize(io.MultiWriter(f, hs), core.StoredChunkSize)
	switch kind {
	case vaultObject:
		if _, _, err := core.ValidateAndCopyObject(bw, body, id); err != nil {
			return "", false, err
		}
	case vaultRecord:
		data := make([]byte, core.RecordFileSize)
		if _, err := io.ReadFull(body, data); err != nil {
			return "", false, fmt.Errorf("%w: file ends early", core.ErrMalformed)
		}
		if err := checkRecordPrefix(data, id); err != nil {
			return "", false, err
		}
		if _, err := bw.Write(data); err != nil {
			return "", false, err
		}
	case vaultConfig:
		data, err := io.ReadAll(io.LimitReader(body, maxVaultConfigBytes+1))
		if err != nil {
			return "", false, err
		}
		// Only its shape: readers check vault.json themselves, and the server is not the judge of KDF costs
		// or bindings (a newer tool may write what this server does not know).
		var obj map[string]json.RawMessage
		if len(data) > maxVaultConfigBytes || json.Unmarshal(data, &obj) != nil || obj["v"] == nil {
			return "", false, fmt.Errorf("%w: vault.json is not a vault settings file", core.ErrMalformed)
		}
		if _, err := bw.Write(data); err != nil {
			return "", false, err
		}
	}
	if n, _ := io.Copy(io.Discard, io.LimitReader(body, 1)); n != 0 {
		return "", false, fmt.Errorf("%w: data after the end of the file", core.ErrMalformed)
	}
	if err := bw.Flush(); err != nil {
		return "", false, err
	}
	sum = hex.EncodeToString(hs.Sum(nil))
	if wantSum != "" && wantSum != sum {
		return "", false, errVaultDigest
	}
	if err := f.Sync(); err != nil {
		return "", false, err
	}
	st, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	writeHashXattr(f, sum, st.Size(), st.ModTime().UnixNano())
	if err := f.Close(); err != nil {
		return "", false, err
	}
	done = true
	existing, statErr := v.root.Lstat(rel)
	replaced = statErr == nil
	if replaced && !existing.Mode().IsRegular() {
		_ = v.root.Remove(tmp)
		return "", false, fmt.Errorf("%s exists and is not a regular file", rel)
	}
	if kind == vaultRecord && replaced {
		_ = v.root.Remove(tmp)
		old, err := v.fileHash(rel)
		if err != nil {
			return "", false, err
		}
		if old.SHA256 != sum {
			return "", false, errVaultConflict
		}
		return sum, true, nil
	}
	if err := v.root.Rename(tmp, rel); err != nil {
		_ = v.root.Remove(tmp)
		return "", false, err
	}
	v.forget(rel)
	v.remember(rel, vaultHash{st.Size(), st.ModTime().UnixNano(), sum})
	return sum, replaced, nil
}

func checkRecordPrefix(data []byte, id core.FileID) error {
	if string(data[:4]) != core.Magic || data[5] != core.KindRecord {
		return fmt.Errorf("%w: not a state record", core.ErrMalformed)
	}
	if data[4] != core.FormatVersion {
		return fmt.Errorf("%w: version %d", core.ErrUnsupported, data[4])
	}
	if !bytes.Equal(data[6:6+core.FileIDSize], id[:]) {
		return fmt.Errorf("%w: file_id does not match the name", core.ErrMalformed)
	}
	return nil
}

// remove deletes one stored file; fs.ErrNotExist when it is not there.
func (v *vaultStore) remove(rel string) error {
	if _, _, err := vaultPath(rel); err != nil {
		return err
	}
	v.wmu.Lock()
	defer v.wmu.Unlock()
	st, err := v.root.Lstat(rel)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", rel)
	}
	if err := v.root.Remove(rel); err != nil {
		return err
	}
	v.forget(rel)
	return nil
}

// wipe deletes every stored vault file (the owner's "delete the server's copy"). The directories stay.
func (v *vaultStore) wipe() (int, error) {
	paths, err := v.walk()
	if err != nil {
		return 0, err
	}
	v.wmu.Lock()
	defer v.wmu.Unlock()
	n := 0
	for _, p := range paths {
		if err := v.root.Remove(p); err == nil {
			n++
		}
		v.forget(p)
	}
	v.removeTemps()
	if subs, err := v.readDir(core.ObjectsDir); err == nil {
		for _, s := range subs {
			if s.IsDir() {
				_ = v.root.Remove(core.ObjectsDir + "/" + s.Name()) // only if empty
			}
		}
	}
	v.hmu.Lock()
	v.handovers = map[string]handover{}
	v.hmu.Unlock()
	return n, nil
}

// ---- key handover (SPEC 8.1) ----
//
// The owner's Mac gives a reader device the vault key without the server learning it: the Mac encrypts VK under
// a one-time transfer key that only travels in a QR code from the Mac's screen to the device's camera, and
// leaves the ciphertext here under an id derived from that key. The device presents its own token (which must
// be the label the Mac named and must be allowed to read) and the id, and gets the blob once. Blobs live in
// memory for two minutes at most.

func validHandoverID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (v *vaultStore) gcHandoversLocked() {
	now := v.now()
	for id, h := range v.handovers {
		if !now.Before(h.expires) {
			wipeBytes(h.blob)
			delete(v.handovers, id)
		}
	}
}

func (v *vaultStore) putHandover(id, label string, blob []byte) (time.Duration, error) {
	if !validHandoverID(id) || validTokenLabel(label) != nil || len(blob) == 0 || len(blob) > maxHandoverBlobBytes {
		return 0, errPairBad
	}
	v.hmu.Lock()
	defer v.hmu.Unlock()
	v.gcHandoversLocked()
	for old, h := range v.handovers { // one handover per device at a time
		if h.label == label {
			wipeBytes(h.blob)
			delete(v.handovers, old)
		}
	}
	if len(v.handovers) >= maxHandovers {
		return 0, errPairBusy
	}
	v.handovers[id] = handover{label: label, blob: append([]byte(nil), blob...), expires: v.now().Add(handoverTTL)}
	return handoverTTL, nil
}

// takeHandover returns the blob once to the device it was made for.
func (v *vaultStore) takeHandover(id, label string) ([]byte, bool) {
	v.hmu.Lock()
	defer v.hmu.Unlock()
	v.gcHandoversLocked()
	h, ok := v.handovers[id]
	if !ok || h.label != label {
		return nil, false
	}
	delete(v.handovers, id)
	return h.blob, true
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ---- HTTP ----

// serveVault answers /v1/vault/*. The caller has checked the token and the owner's networks.
func (s *inboxServer) serveVault(w http.ResponseWriter, r *http.Request, role tokenRole, label string) {
	v := s.vault
	if v == nil {
		httpError(w, http.StatusNotFound, "this server does not keep a copy of the vault (storage mode inbox)")
		return
	}
	p := r.URL.Path
	switch {
	case p == "/v1/vault/files" && r.Method == http.MethodGet:
		if !role.canReadVault() {
			forbidden(w)
			return
		}
		files, total, err := v.list()
		if err != nil {
			httpError(w, http.StatusInternalServerError, "cannot list the vault copy")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"files": files, "bytes": total})
	case p == "/v1/vault/index" && r.Method == http.MethodGet:
		if !role.canReadVault() {
			forbidden(w)
			return
		}
		idx, err := v.index()
		if err != nil {
			httpError(w, http.StatusInternalServerError, "cannot read the vault copy")
			return
		}
		idx.Inbox = s.inboxHeaders()
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(s.opts.writeTimeout))
		writeJSON(w, http.StatusOK, idx)
	case strings.HasPrefix(p, "/v1/vault/file/"):
		rel := strings.TrimPrefix(p, "/v1/vault/file/")
		if _, _, err := vaultPath(rel); err != nil {
			httpError(w, http.StatusBadRequest, "not a vault path")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if !role.canReadVault() {
				forbidden(w)
				return
			}
			s.handleVaultGet(w, r, rel)
		case http.MethodPut:
			if !role.isOwner() {
				forbidden(w)
				return
			}
			s.handleVaultPut(w, r, rel)
		case http.MethodDelete:
			if !role.isOwner() {
				forbidden(w)
				return
			}
			err := v.remove(rel)
			switch {
			case errors.Is(err, fs.ErrNotExist):
				httpError(w, http.StatusNotFound, "not found")
			case err != nil:
				httpError(w, http.StatusInternalServerError, "cannot delete")
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
			httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case p == "/v1/vault/handover" && r.Method == http.MethodPost:
		if !role.isOwner() {
			forbidden(w)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		var req struct {
			ID    string `json:"id"`
			Label string `json:"label"`
			Blob  string `json:"blob"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		blob, err := base64.StdEncoding.DecodeString(req.Blob)
		if err != nil {
			apiErr(w, http.StatusBadRequest, "blob must be base64")
			return
		}
		if !s.labelCanRead(req.Label) {
			apiErr(w, http.StatusConflict, "that device may not read the vault: allow it first")
			return
		}
		ttl, err := v.putHandover(req.ID, req.Label, blob)
		wipeBytes(blob)
		switch {
		case errors.Is(err, errPairBusy):
			apiErr(w, http.StatusTooManyRequests, "too many key handovers are waiting")
		case err != nil:
			apiErr(w, http.StatusBadRequest, "invalid handover")
		default:
			writeJSON(w, http.StatusCreated, map[string]any{"expires_in": int(ttl.Seconds())})
		}
	case strings.HasPrefix(p, "/v1/vault/handover/") && r.Method == http.MethodGet:
		id := strings.TrimPrefix(p, "/v1/vault/handover/")
		if !role.canReadVault() || role.isOwner() {
			forbidden(w)
			return
		}
		blob, ok := v.takeHandover(id, label)
		if !ok {
			httpError(w, http.StatusNotFound, "no key handover for this device (it may have expired)")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"blob": base64.StdEncoding.EncodeToString(blob)})
		wipeBytes(blob)
	default:
		httpError(w, http.StatusNotFound, "not found")
	}
}

// labelCanRead reports whether the tokens now accepted include a reader of this label.
func (s *inboxServer) labelCanRead(label string) bool {
	for _, e := range s.tokens.Load().entries {
		if e.label == label {
			return e.role.canReadVault() && !e.role.isOwner()
		}
	}
	return false
}

// handleVaultGet serves one stored file, with Range support so a reader can stream an object chunk by chunk.
func (s *inboxServer) handleVaultGet(w http.ResponseWriter, r *http.Request, rel string) {
	f, st, err := s.vault.openRegular(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			httpError(w, http.StatusNotFound, "not found")
			return
		}
		httpError(w, http.StatusInternalServerError, "cannot open")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if e, err := s.vault.fileHash(rel); err == nil {
		w.Header().Set("ETag", `"`+e.SHA256+`"`)
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			httpError(w, http.StatusInternalServerError, "cannot read")
			return
		}
	}
	rc := http.NewResponseController(w)
	http.ServeContent(&deadlineResponseWriter{ResponseWriter: w, rc: rc, ioTimeout: s.opts.ioTimeout}, r, "", st.ModTime(), f)
}

func (s *inboxServer) handleVaultPut(w http.ResponseWriter, r *http.Request, rel string) {
	if r.ContentLength < 0 {
		httpError(w, http.StatusLengthRequired, "Content-Length required")
		return
	}
	want := strings.ToLower(r.Header.Get("X-Ndes-Sha256"))
	if want != "" {
		if _, err := hex.DecodeString(want); err != nil || len(want) != 64 {
			httpError(w, http.StatusBadRequest, "X-Ndes-Sha256 must be 64 hex characters")
			return
		}
	}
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
	body := http.MaxBytesReader(w, r.Body, r.ContentLength)
	defer body.Close()
	br := &streamBodyReader{r: body, rc: rc, ioTimeout: s.opts.ioTimeout, contentLength: r.ContentLength,
		reqCtx: r.Context(), srvCtx: s.baseCtx, deadline: s.uploadDeadline(r.ContentLength, time.Now())}
	sum, replaced, err := s.vault.put(rel, r.ContentLength, br, want)
	if err == nil {
		err = br.verifyComplete()
	}
	if err != nil {
		var status int
		var msg string
		switch {
		case errors.Is(err, errVaultConflict):
			status, msg = http.StatusConflict, err.Error()
		case errors.Is(err, errVaultDigest):
			status, msg = http.StatusBadRequest, err.Error()
		case errors.Is(err, errVaultTooLarge):
			status, msg = http.StatusRequestEntityTooLarge, err.Error()
		case errors.Is(err, core.ErrMalformed) || errors.Is(err, core.ErrUnsupported) || errors.Is(err, core.ErrPathMismatch):
			status, msg = http.StatusBadRequest, "malformed vault file"
		default:
			status, msg = putErrorResponse(err)
		}
		httpError(w, status, msg)
		return
	}
	_ = rc.SetWriteDeadline(time.Now().Add(s.opts.writeTimeout))
	status := http.StatusCreated
	if replaced {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]string{"sha256": sum})
}

// deadlineResponseWriter pushes the write deadline forward on every write, so a long download that keeps
// moving is never cut, and a stalled one is.
type deadlineResponseWriter struct {
	http.ResponseWriter
	rc        *http.ResponseController
	ioTimeout time.Duration
}

func (d *deadlineResponseWriter) Write(p []byte) (int, error) {
	_ = d.rc.SetWriteDeadline(time.Now().Add(d.ioTimeout))
	return d.ResponseWriter.Write(p)
}

// setDeviceRead changes a device's read permission and, when it is withdrawn, drops any key handover waiting
// for it.
func setDeviceRead(store *tokenStore, v *vaultStore, label string, allow bool) (tokenRole, error) {
	role, err := store.setRead(label, allow)
	if err == nil && !allow && v != nil {
		v.hmu.Lock()
		for id, h := range v.handovers {
			if h.label == label {
				wipeBytes(h.blob)
				delete(v.handovers, id)
			}
		}
		v.hmu.Unlock()
	}
	return role, err
}

func apiErrForRead(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errPairUnknown):
		apiErr(w, http.StatusNotFound, "no such device")
	case errors.Is(err, errOwnerReads), errors.Is(err, errPullCannotRead):
		apiErr(w, http.StatusConflict, err.Error())
	default:
		apiErr(w, http.StatusInternalServerError, "could not save the device")
	}
}

// inboxHeaders lists the inbox files waiting for the owner's Mac with their headers, for the vault index. A file
// that cannot be read or is not an inbox file is left out, as a reader would skip it.
func (s *inboxServer) inboxHeaders() []vaultIndexEntry {
	out := []vaultIndexEntry{}
	ids, _, err := s.dir.listInboxIDs()
	if err != nil {
		return out
	}
	for _, idStr := range ids {
		id, err := core.ParseFileID(idStr)
		if err != nil {
			continue
		}
		name := core.InboxName(id)
		h, size, err := s.readInboxHeader(name)
		if err != nil {
			continue
		}
		out = append(out, vaultIndexEntry{Path: name, Size: size, Header: base64.StdEncoding.EncodeToString(h)})
	}
	return out
}

func (s *inboxServer) readInboxHeader(name string) ([]byte, int64, error) {
	f, size, err := s.dir.openFile(name)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	fixed := make([]byte, core.InboxFixedHeaderSize)
	if _, err := io.ReadFull(f, fixed); err != nil {
		return nil, 0, err
	}
	n, err := core.InboxHeaderSize(fixed)
	if err != nil || n > size {
		return nil, 0, fmt.Errorf("%w: inbox header", core.ErrMalformed)
	}
	h := make([]byte, n)
	copy(h, fixed)
	if _, err := io.ReadFull(f, h[len(fixed):]); err != nil {
		return nil, 0, err
	}
	return h, size, nil
}
