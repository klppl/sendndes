package main

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"
)

func (a *app) cmdInit(args []string) (retErr error) {
	fs := a.flags("init", false, true)
	jsonFlag := fs.Bool("json", false, "machine-readable output for the Mac app")
	labelFlag := fs.String("device-label", "mac", "label of this Mac's own device record (SPEC 4.8)")
	js := jsonLines{a.stdout}
	// With --json the recovery key is printed as a record and the run ends
	// with one "end" or "error" record (D-A4b).
	defer func() {
		if *jsonFlag {
			if retErr != nil {
				js.rec("error", "code", initErrCode(retErr))
			}
		}
	}()
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	if *jsonFlag && !a.passStdin && !a.generatePassphrase {
		return errors.New("init: --json needs --passphrase-stdin")
	}
	dir := pos[0]
	if !core.ValidLabel(*labelFlag) {
		return fmt.Errorf("%w: --device-label must be 1 to 32 letters, digits, '.', '_' or '-', starting with a letter or digit", core.ErrMalformed)
	}
	// Open the target (or its nearest existing parent) before any prompt;
	// everything is created relative to this handle (SPEC 8).
	base, missing, err := openInitTarget(dir)
	if err != nil {
		return err
	}
	defer base.Close()
	if len(missing) == 0 {
		entries, err := base.list()
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			return notEmptyError(base, entries, dir)
		}
	}
	pass, err := a.newPassphrase()
	if err != nil {
		return err
	}
	data, keys, recoveryKey, err := core.CreateVault(pass, newVaultKDF)
	if err != nil {
		return err
	}
	defer keys.Wipe()

	if err := a.showGeneratedPassphrase(pass, *jsonFlag); err != nil {
		return err
	}
	// Show the recovery key before anything is written (SPEC 4.3).
	if *jsonFlag {
		if err := js.rec("recovery-key", "key", recoveryKey); err != nil {
			return errors.New("could not write the recovery key")
		}
	} else if _, err := fmt.Fprintf(a.stdout, "Recovery key (shown once; store it offline):\n\n  %s\n\n", recoveryKey); err != nil {
		return fmt.Errorf("could not write the recovery key (%v); vault not created", err)
	}
	if a.interactive() && !*jsonFlag && (!a.generatePassphrase || a.term.IsTerminal()) {
		if err := a.confirmRecoveryKey(&keys.VK); err != nil {
			return fmt.Errorf("%w; vault not created", err)
		}
	}

	// Create the directories and write vault.json last. Until vault.json is
	// in place, an error or a handled signal removes exactly the directories
	// created here (SPEC 4.3).
	var mu sync.Mutex
	var undo []func()
	removeCreated := func() {
		mu.Lock()
		defer mu.Unlock()
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]() // only directories created here, and only if empty
		}
		undo = nil
	}
	mkdir := func(parent *dirHandle, name string) (*dirHandle, error) {
		h, created, err := parent.mkdirSub(name)
		if created {
			mu.Lock()
			undo = append(undo, func() { unix.Unlinkat(parent.fd(), name, unix.AT_REMOVEDIR) })
			mu.Unlock()
		}
		return h, err
	}
	var handles []*dirHandle
	defer func() {
		for _, h := range handles {
			h.Close()
		}
	}()
	unhook := addCleanupHook(removeCreated)
	defer unhook()
	vd := base
	for _, name := range missing {
		h, err := mkdir(vd, name)
		if err != nil {
			removeCreated()
			return err
		}
		handles = append(handles, h)
		vd = h
	}
	if h, err := mkdir(vd, core.ObjectsDir); err != nil {
		removeCreated()
		return err
	} else {
		h.Close()
	}
	// The vault's first state record: this Mac as a device (SPEC 4.8). It
	// also lets a vault key be checked from the first unlock on (SPEC 4.3).
	stateD, err := mkdir(vd, core.StateDir)
	if err != nil {
		removeCreated()
		return err
	}
	handles = append(handles, stateD)
	deviceID := core.NewDeviceID()
	recID, rec, err := core.SealRecord(keys, core.Record{Type: core.RecordDevice, Device: deviceID, Label: *labelFlag, Created: time.Now().UnixNano()})
	if err == nil {
		err = writeAt(stateD, core.RecordName(recID), writeOpts{}, func(w io.Writer) error {
			_, err := w.Write(rec)
			return err
		})
	}
	if err != nil {
		removeCreated()
		return err
	}
	mu.Lock()
	undo = append(undo, func() { stateD.unlink(core.RecordName(recID)) })
	mu.Unlock()
	check := configChecker(pass, nil, keys)
	err = writeAt(vd, core.ConfigFile, writeOpts{check: func(r *os.File) error {
		if initTestHook != nil {
			if err := initTestHook(); err != nil {
				return err
			}
		}
		return check(r)
	}}, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
	if err != nil {
		removeCreated()
		return fmt.Errorf("writing %s: %w; vault not created", core.ConfigFile, err)
	}
	unhook() // vault.json is committed: keep the directories from now on
	if *jsonFlag {
		js.rec("device", "device_id", deviceID.String(), "label", *labelFlag)
		js.rec("end", "config_sha256", configSHA256(data))
		return nil
	}
	if _, err := fmt.Fprintf(a.stdout, "Created vault in %s. Unlock self-check passed.\n", dir); err != nil {
		return err
	}
	return nil
}

var errNotEmpty = errors.New("not empty")

func initErrCode(err error) string {
	if errors.Is(err, errNotEmpty) {
		return "not-empty"
	}
	return "other"
}

// initTestHook, if set (only by tests), runs inside init once the vault.json
// temp file exists and before it is committed.
var initTestHook func() error

// openInitTarget opens init's target directory with no-follow if it exists;
// otherwise it opens the nearest existing parent (resolved physically) and
// returns the names still to create beneath it, outermost first.
func openInitTarget(p string) (*dirHandle, []string, error) {
	d, err := openVaultDir(p)
	if err == nil {
		return d, nil, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	return openMissingParent(p, err)
}

func openMissingParent(p string, notExist error) (*dirHandle, []string, error) {
	parent, name := splitPath(p)
	if name == "" || name == "." || name == ".." {
		return nil, nil, notExist
	}
	d, err := openDir(parent)
	if err == nil {
		return d, []string{name}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	d, missing, err := openMissingParent(parent, err)
	return d, append(missing, name), err
}

// notEmptyError refuses a non-empty init target. It never deletes anything,
// but recognises what an interrupted init leaves behind (SPEC 4.3).
func notEmptyError(d *dirHandle, entries []os.DirEntry, dir string) error {
	interrupted := true
	for _, e := range entries {
		n := e.Name()
		switch {
		case (n == core.ObjectsDir || n == core.StateDir) && e.IsDir():
			sub, err := d.openSub(n)
			if err != nil {
				interrupted = false
				continue
			}
			inside, err := sub.list()
			sub.Close()
			if err != nil {
				interrupted = false
			}
			for _, f := range inside {
				// init writes one state record before vault.json.
				if _, rerr := core.ParseRecordName(f.Name()); n != core.StateDir || rerr != nil || len(inside) > 1 {
					interrupted = false
				}
			}
		case strings.HasPrefix(n, ".ndes-") && strings.HasSuffix(n, core.PartSuffix) && e.Type().IsRegular():
		default:
			interrupted = false
		}
	}
	if interrupted {
		return &notVaultError{msg: fmt.Sprintf("%s is not empty; this looks like an interrupted init; remove the directory and run init again", dir), is: errNotEmpty}
	}
	return &notVaultError{msg: fmt.Sprintf("%s is not empty", dir), is: errNotEmpty}
}

// openVault opens the vault directory once, before any prompt, and checks
// its directories (SPEC 8).
func (a *app) openVault(dir string) (*dirHandle, error) {
	v, err := openVaultDir(dir)
	if err != nil {
		return nil, err
	}
	if err := requireRealDirs(v); err != nil {
		v.Close()
		return nil, err
	}
	return v, nil
}

// configChecker returns a writeAt check that reads the temp vault.json back
// through the directory handle, unlocks it with pass and requires the
// expected VK (SPEC 4.4).
func configChecker(pass string, secret *core.DeviceSecret, want *core.VaultKeys) func(*os.File) error {
	return func(r *os.File) error {
		data, err := io.ReadAll(io.LimitReader(r, maxConfigSize+1))
		if err != nil {
			return err
		}
		if len(data) > maxConfigSize {
			return fmt.Errorf("%s is larger than %d bytes", core.ConfigFile, maxConfigSize)
		}
		c, err := core.ParseConfig(data)
		if err != nil {
			return err
		}
		got, err := core.UnlockBound(c, pass, secret)
		if err != nil {
			return fmt.Errorf("written vault.json does not unlock: %w", err)
		}
		defer got.Wipe()
		if subtle.ConstantTimeCompare(got.VK[:], want.VK[:]) != 1 {
			return errors.New("written vault.json unlocks to a different key")
		}
		return nil
	}
}

func (a *app) cmdAdd(args []string) (retErr error) {
	fs := a.flags("add", true, false)
	dirFlag := fs.String("dir", "", "folder inside the vault")
	nameFlag := fs.String("name", "", "file name inside the vault")
	jsonFlag := fs.Bool("json", false, "machine-readable output for the Mac app")
	defer func() {
		if *jsonFlag && retErr != nil {
			jsonLines{a.stdout}.rec("error", "code", jsonErrCode(retErr))
		}
	}()
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	// O_NOFOLLOW (L15c): a symlink is refused, not followed to whatever it
	// points at now.
	src, err := os.OpenFile(pos[0], os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%s is a symlink; add the file it points to instead", display(pos[0]))
		}
		return err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", display(pos[0]))
	}
	name := *nameFlag
	if name == "" {
		name = filepath.Base(pos[0])
	}
	obj, err := core.PrepareObject(core.Metadata{
		Name:  name,
		Dir:   *dirFlag,
		MTime: before.ModTime().UnixNano(),
		MIME:  mimeType(name),
		Rev:   1,
		Size:  before.Size(),
	})
	if err != nil {
		return fmt.Errorf("%w (names must be non-empty, without / or NUL, not . or ..; --dir has no leading or trailing /)", err)
	}
	defer obj.Wipe()
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	xx, name, err := objectsDirFor(v, obj.ID())
	if err != nil {
		return err
	}
	defer xx.Close()
	err = writeAt(xx, name, writeOpts{}, func(w io.Writer) error {
		return encryptSource(w, obj, keys, src, before)
	})
	if err != nil {
		return err
	}
	if *jsonFlag {
		js := jsonLines{a.stdout}
		js.rec("added", "id", obj.ID().String())
		js.rec("end")
		return nil
	}
	_, err = fmt.Fprintln(a.stdout, obj.ID())
	return err
}

var errSourceChanged = errors.New("the file changed while it was being read; nothing added")

// encryptSource encrypts src into w and then checks that src did not change
// while it was read (SPEC 5.4). This narrows the race; it cannot close it.
func encryptSource(w io.Writer, obj *core.NewObject, keys *core.VaultKeys, src *os.File, before os.FileInfo) error {
	bw := bufio.NewWriterSize(w, core.StoredChunkSize)
	if err := obj.Encrypt(bw, keys, src); err != nil {
		if errors.Is(err, core.ErrContentSize) {
			return errSourceChanged
		}
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	after, err := src.Stat()
	if err != nil {
		return err
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return errSourceChanged
	}
	return nil
}

// mimeType guesses a media type from the extension, without parameters.
func mimeType(name string) string {
	t := mime.TypeByExtension(filepath.Ext(name))
	if t == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(t)
	if err != nil {
		return ""
	}
	return mt
}

func logicalPath(m core.Metadata) string {
	if m.Dir == "" {
		return m.Name
	}
	return m.Dir + "/" + m.Name
}

func (a *app) cmdLs(args []string) error {
	fs := a.flags("ls", true, false)
	dirFlag := fs.String("dir", "", "only list this folder and its subfolders")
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
	filter := norm.NFC.String(strings.Trim(*dirFlag, "/"))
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
	s, st, err := a.vaultState(v, keys)
	if err != nil {
		return fail(err)
	}
	type row struct {
		path string
		info core.ObjectInfo
	}
	var rows []row
	problems := len(s.unexpected)
	for _, u := range s.unexpected {
		fmt.Fprintf(a.stderr, "warning: %s\n", u)
		if *jsonFlag {
			js.rec("warning", "code", "unexpected")
		}
	}
	for _, f := range s.objects {
		if st.Tombstoned(f.id) {
			fmt.Fprintf(a.stderr, "warning: %s was deleted but its file is still there; run `ndes rm %s` to finish\n", f.id, f.id)
			if *jsonFlag {
				js.rec("warning", "code", "tombstoned", "id", f.id.String())
			}
			continue
		}
		info, err := readObjectInfo(v, f, keys)
		if err != nil {
			problems++
			fmt.Fprintf(a.stderr, "warning: %s\n", fmtProblem(f.rel, err))
			if *jsonFlag {
				js.rec("warning", "code", "unreadable", "id", f.id.String())
			}
			continue
		}
		d := norm.NFC.String(info.Meta.Dir)
		if filter != "" && d != filter && !strings.HasPrefix(d, filter+"/") {
			continue
		}
		rows = append(rows, row{logicalPath(info.Meta), info})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].path != rows[j].path {
			return rows[i].path < rows[j].path
		}
		return rows[i].info.ID.String() < rows[j].info.ID.String()
	})
	w := bufio.NewWriter(a.stdout)
	for _, r := range rows {
		if *jsonFlag {
			continue
		}
		mt := time.Unix(0, r.info.Meta.MTime).Format("2006-01-02 15:04:05")
		fmt.Fprintf(w, "%s  %12d  %s  %s\n", r.info.ID, r.info.PlaintextSize, mt, display(r.path))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if *jsonFlag {
		for _, r := range rows {
			js.rec("file", "id", r.info.ID.String(), "size", r.info.PlaintextSize,
				"mtime", r.info.Meta.MTime, "name", r.info.Meta.Name, "dir", r.info.Meta.Dir)
		}
		js.rec("end", "files", len(rows), "problems", problems)
	}
	if problems > 0 {
		return fmt.Errorf("%d problem(s) while listing; run ndes verify", problems)
	}
	return nil
}

// openedTarget is an object opened once for get (review L3).
type openedTarget struct {
	f      vaultFile
	file   *os.File
	reader *core.ObjectReader
}

func (t *openedTarget) close() {
	t.reader.Close()
	t.file.Close()
}

func (a *app) cmdGet(args []string) error {
	fs := a.flags("get", true, false)
	out := fs.String("o", "", "output file, or - for stdout")
	force := fs.Bool("force", false, "replace an existing output file")
	unverified := fs.Bool("unverified-stream", false, "allow -o - (plaintext before authentication finishes)")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	if *out == "-" && !*unverified {
		return errors.New("-o - writes plaintext before the file is authenticated; add --unverified-stream to accept that")
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	vid, err := v.identity()
	if err != nil {
		return err
	}
	// The output directory is opened and checked before the prompt, and the
	// file is later written relative to this same handle (SPEC 5.4). Without
	// -o it is the current directory; the name is checked once known.
	var outDir *dirHandle
	var outName string
	switch *out {
	case "-":
	case "":
		if outDir, err = openOutputDir(".", vid); err != nil {
			return err
		}
		defer outDir.Close()
	default:
		if outDir, outName, err = openOutput(*out, vid); err != nil {
			return err
		}
		defer outDir.Close()
		if !*force {
			if _, err := outDir.lstat(outName); err == nil {
				return errOutputExists
			}
		}
	}
	keys, err := a.unlock(v)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	_, st, err := a.vaultState(v, keys)
	if err != nil {
		return err
	}
	t, err := a.openTarget(v, pos[0], keys, st)
	if err != nil {
		return err
	}
	defer t.close()
	meta := t.reader.Info().Meta

	if *out == "-" {
		// Plaintext goes out as it is decrypted; on error the output so far
		// is not trustworthy and the exit status says so.
		bw := bufio.NewWriterSize(a.stdout, core.ChunkSize)
		if err := t.reader.DecryptTo(bw); err != nil {
			return fmt.Errorf("%s: %w (output so far is invalid)", display(t.f.rel), err)
		}
		return bw.Flush()
	}
	if *out == "" {
		if err := checkDefaultName(meta.Name); err != nil {
			return err
		}
		outName = meta.Name
		if err := checkOutputName(outDir, outName); err != nil {
			return err
		}
	}
	mtime := time.Unix(0, meta.MTime)
	opts := writeOpts{
		overwrite: *force,
		mtime:     &mtime,
		// Repeat the walk-up check on the same handle right before the
		// rename (SPEC 5.4); a race after it remains and is accepted.
		beforeRename: func() error { return checkOutside(outDir, vid) },
	}
	err = writeAt(outDir, outName, opts, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, core.ChunkSize)
		if err := t.reader.DecryptTo(bw); err != nil {
			return err
		}
		return bw.Flush()
	})
	switch {
	case errors.Is(err, errExists):
		return errOutputExists
	case errors.Is(err, errInsideVault):
		return err
	case err != nil:
		return fmt.Errorf("%s: %w", display(t.f.rel), err)
	}
	return nil
}

var errOutputExists = errors.New("the output file already exists (use --force to replace it)")

// checkDefaultName decides whether a stored name may be used as the output
// file name without an explicit -o (SPEC 5.4).
func checkDefaultName(name string) error {
	bad := len(name) > 200 || name == core.ConfigFile || strings.HasPrefix(name, ".") ||
		strings.HasPrefix(name, " ") || strings.HasSuffix(name, " ")
	for _, r := range name {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\\' || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			bad = true
		}
	}
	if bad {
		return errors.New("the stored name is not safe to use as a file name here; pass -o <path>")
	}
	return nil
}

// openTarget resolves a file_id or a path inside the vault and opens the
// object once.
func (a *app) openTarget(v *dirHandle, arg string, keys *core.VaultKeys, st *core.State) (*openedTarget, error) {
	open := func(f vaultFile) (*openedTarget, error) {
		if st.Tombstoned(f.id) {
			return nil, fmt.Errorf("%w: %s was deleted", core.ErrTombstoned, f.id)
		}
		file, size, err := v.openFileRel(f.rel)
		if err != nil {
			return nil, err
		}
		r, err := core.OpenObject(file, size, f.id, keys)
		if err != nil {
			file.Close()
			return nil, err
		}
		return &openedTarget{f, file, r}, nil
	}
	if id, err := core.ParseFileID(arg); err == nil {
		rel := core.ObjectPath(id)
		t, err := open(vaultFile{rel, path.Base(rel), id})
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no object with id %s", id)
		}
		if errors.Is(err, core.ErrTombstoned) {
			return nil, err
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
		return t, nil
	}
	want := norm.NFC.String(strings.Trim(arg, "/"))
	s, err := scanVault(v)
	if err != nil {
		return nil, err
	}
	var matches []*openedTarget
	unreadable := 0
	for _, f := range s.objects {
		if st.Tombstoned(f.id) {
			continue
		}
		t, err := open(f)
		if err != nil {
			unreadable++
			continue
		}
		if norm.NFC.String(logicalPath(t.reader.Info().Meta)) == want {
			matches = append(matches, t)
		} else {
			t.close()
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		if unreadable > 0 {
			return nil, fmt.Errorf("no such file (%d object(s) could not be read; run ndes verify)", unreadable)
		}
		return nil, errors.New("no such file")
	default:
		ids := make([]string, len(matches))
		for i, m := range matches {
			ids[i] = m.f.id.String()
			m.close()
		}
		return nil, fmt.Errorf("%d files have this path; use an id: %s", len(matches), strings.Join(ids, ", "))
	}
}

func (a *app) cmdIngest(args []string) error {
	fs := a.flags("ingest", true, false)
	inboxFlag := fs.String("inbox", "", "directory of inbox files (.inb) to ingest")
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *inboxFlag == "" {
		return errors.New("ingest: --inbox <dir> is required (a vault has no inbox; ndes pull ingests from the server directly)")
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	// The inbox is opened before the prompt too; inbox files are opened and
	// deleted relative to this handle.
	inboxD, err := openDir(*inboxFlag)
	if err != nil {
		return err
	}
	defer inboxD.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	_, st, err := a.vaultState(v, keys)
	if err != nil {
		return err
	}
	s, err := scanInboxDir(inboxD, *inboxFlag)
	if err != nil {
		return err
	}
	var ingested, already, replays, failed int
	report := func(msg string) {
		failed++
		fmt.Fprintf(a.stderr, "error: %s\n", msg)
	}
	for _, u := range s.unexpected {
		report(u + " (kept)")
	}
	for _, f := range s.inbox {
		result, err := ingestFile(v, inboxD, f, keys, st)
		switch {
		case err != nil:
			report(ingestProblem(f.rel, err) + " (inbox file kept)")
			continue
		case result == ingestReplay:
			replays++
			fmt.Fprintf(a.stderr, "warning: %s: a replay of a deleted file (its object has a tombstone); removed\n", display(f.rel))
		case result == ingestAlready:
			already++
		default:
			ingested++
		}
		if err := inboxD.unlink(f.name); err != nil {
			fmt.Fprintf(a.stderr, "warning: %s: %v\n", display(f.rel), err)
		}
	}
	fmt.Fprintf(a.stdout, "ingested %d, already ingested %d, replays removed %d, failed %d\n", ingested, already, replays, failed)
	if failed > 0 {
		return fmt.Errorf("%d inbox file(s) could not be ingested", failed)
	}
	return nil
}

// ingestProblem words an ingest failure.
func ingestProblem(rel string, err error) string {
	switch {
	case errors.Is(err, core.ErrUnknownDevice):
		return fmtProblem(rel, fmt.Errorf("%w (add the device with ndes device add, or it was never paired)", err))
	case errors.Is(err, core.ErrDeviceRevoked):
		return fmtProblem(rel, fmt.Errorf("%w (sent by a revoked device)", err))
	case errors.Is(err, core.ErrAuth):
		return fmtProblem(rel, fmt.Errorf("not authentic (not sealed with its device's key, or damaged): %w", err))
	}
	return fmtProblem(rel, err)
}

type ingestResult int

const (
	ingestNew     ingestResult = iota + 1
	ingestAlready              // the object exists and is this file's ingest result
	ingestReplay               // the ingest id has a tombstone: nothing written
)

// ingestFile ingests the inbox file f in inboxD.
func ingestFile(v, inboxD *dirHandle, f vaultFile, keys *core.VaultKeys, st *core.State) (ingestResult, error) {
	in, inSize, err := inboxD.openFile(f.name)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	return ingestOne(v, in, inSize, f.id, keys, st)
}

// ingestOne ingests one inbox file (SPEC 6.3) straight into objects/: the
// object gets the id keys.IngestID(id) and is re-encrypted under a fresh
// FK. It is read back from its final path and fully authenticated before
// this returns ingestNew; only then may the caller delete the inbox file
// (or the server's copy). An existing object at the ingest id counts only
// if it is this file's ingest result (ingestAlready). A tombstoned ingest
// id is a replay (ingestReplay); nothing is written.
func ingestOne(v *dirHandle, in io.Reader, inSize int64, id core.FileID, keys *core.VaultKeys, st *core.State) (ingestResult, error) {
	oid := keys.IngestID(id)
	rel := core.ObjectPath(oid)
	// objects/<xx>/ is opened from the vault's handle without following
	// symlinks, and every step below happens relative to it (SPEC 8).
	xx, name, err := objectsDirFor(v, oid)
	if err != nil {
		return 0, err
	}
	defer xx.Close()
	if st.Tombstoned(oid) {
		// Only an authentic file from a known device counts as a replay.
		if _, err := core.IngestInbox(bufio.NewReaderSize(in, core.StoredChunkSize), inSize, id, keys, st, io.Discard); errors.Is(err, core.ErrTombstoned) {
			return ingestReplay, nil
		} else if err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("%w: tombstoned but ingested", core.ErrConflict)
	}
	if _, err := xx.lstat(name); err == nil {
		obj, objSize, err := xx.openFile(name)
		if err != nil {
			return 0, fmt.Errorf("%w: existing %s: %v", core.ErrConflict, rel, err)
		}
		defer obj.Close()
		if err := core.CheckAlreadyIngested(in, inSize, obj, objSize, id, keys, st); err != nil {
			return 0, err
		}
		return ingestAlready, nil
	}
	err = writeAt(xx, name, writeOpts{}, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, core.StoredChunkSize)
		if _, err := core.IngestInbox(bufio.NewReaderSize(in, core.StoredChunkSize), inSize, id, keys, st, bw); err != nil {
			return err
		}
		return bw.Flush()
	})
	if errors.Is(err, core.ErrTombstoned) {
		return ingestReplay, nil
	}
	if err != nil {
		return 0, err
	}
	// Read the object back from its final place before the inbox file goes.
	if err := verifyObjectAt(xx, name, oid, keys); err != nil {
		xx.unlink(name)
		return 0, fmt.Errorf("read-back of %s failed, object removed: %w", rel, err)
	}
	return ingestNew, nil
}

func verifyObjectAt(d *dirHandle, name string, id core.FileID, keys *core.VaultKeys) error {
	r, size, err := d.openFile(name)
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = core.VerifyObject(bufio.NewReaderSize(r, core.StoredChunkSize), size, id, keys)
	return err
}

func (a *app) cmdVerify(args []string) error {
	fs := a.flags("verify", true, false)
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	// verify reports symlinked directories instead of refusing them.
	v, err := openVaultDir(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	s, err := scanVault(v)
	if err != nil {
		return err
	}
	st, recordProblems := loadState(v, s, keys)
	w := bufio.NewWriter(a.stdout)
	defer w.Flush()
	problems := 0
	problem := func(msg string) {
		problems++
		fmt.Fprintf(w, "FAIL  %s\n", msg)
	}
	for _, d := range s.symlinkDirs {
		problem(d)
	}
	for _, u := range s.unexpected {
		problem(u)
	}
	for _, p := range recordProblems {
		problem(p)
	}
	// Paths that differ only in normalization form coexist (SPEC 5.2).
	byNFC := map[string]map[string]bool{}
	for _, f := range s.objects {
		if st.Tombstoned(f.id) {
			fmt.Fprintf(w, "warn  %s: deleted (tombstone) but still present; run ndes rm %s\n", display(f.rel), f.id)
			continue
		}
		r, size, err := v.openFileRel(f.rel)
		var meta core.Metadata
		if err == nil {
			meta, err = core.VerifyObject(bufio.NewReaderSize(r, core.StoredChunkSize), size, f.id, keys)
			r.Close()
		}
		switch {
		case err != nil:
			problem(fmtProblem(f.rel, err))
			continue
		case !meta.IsNFC():
			fmt.Fprintf(w, "warn  %s: name or dir is not NFC (readable; written by another tool?)\n", display(f.rel))
		}
		p := logicalPath(meta)
		k := norm.NFC.String(p)
		if byNFC[k] == nil {
			byNFC[k] = map[string]bool{}
		}
		byNFC[k][p] = true
	}
	for k, forms := range byNFC {
		if len(forms) > 1 {
			fmt.Fprintf(w, "warn  %d files have paths that differ only in Unicode normalization (%s); get them by id\n", len(forms), display(k))
		}
	}
	for _, p := range s.partial {
		fmt.Fprintf(w, "note  %s: incomplete write (ignored)\n", p)
	}
	for _, j := range s.junk {
		fmt.Fprintf(w, "note  %s: OS junk (ignored)\n", j)
	}
	fmt.Fprintf(w, "checked %d object(s) and %d state record(s): %d problem(s), %d junk file(s) ignored\n", len(s.objects), len(s.records), problems, len(s.junk))
	if err := w.Flush(); err != nil {
		return err
	}
	if problems > 0 {
		return fmt.Errorf("verify found %d problem(s)", problems)
	}
	return nil
}

// cmdPasswd sets a new passphrase. The new vault.json keeps the old one's
// KDF cost (SPEC 4.4). A bound vault stays bound when the device secret
// that its kid names is supplied (R3-02), also after unlocking with
// --vault-key-stdin; --unbind is only for when that secret is unavailable
// (the vault was opened with the recovery key on another Mac), and writes
// it unbound. Under --vault-key-stdin, --expect-config-sha256 is required
// (R3-01).
func (a *app) cmdPasswd(args []string) (retErr error) {
	fs := a.flags("passwd", true, true)
	unbind := fs.Bool("unbind", false, "write the new vault.json unbound (a bound vault whose device key is not available)")
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	defer func() {
		if *jsonFlag && retErr != nil {
			js.rec("error", "code", rewriteErrCode(retErr))
		}
	}()
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	a.writesConfig = true
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	var secret *core.DeviceSecret
	switch c := a.config; {
	case c.Bound && c.SecretMatches(a.deviceSecret):
		if *unbind {
			return errors.New("passwd: --unbind is for a bound vault whose device key is not available; with the device key, use ndes unbind (passphrase not changed)")
		}
		secret = a.deviceSecret
	case c.Bound && !*unbind:
		return fmt.Errorf("%w; passphrase not changed (supply this Mac's device key with --device-secret-stdin, or pass --unbind to set a new passphrase that works without it)", core.ErrDeviceBound)
	}
	pass, err := a.newPassphrase()
	if err != nil {
		return err
	}
	// The same KDF cost, bound to secret or (--unbind, or never bound) not.
	data, err := core.WrapVaultKey(keys, pass, a.config.KDF, secret)
	if err != nil {
		return err
	}
	// Lock and check that vault.json is still the file unlocked before a
	// generated passphrase is shown: one that is never used must not be shown.
	if err := lockVault(v, true); err != nil {
		return err
	}
	if err := unchangedSince(v, a.configBytes)(); err != nil {
		return fmt.Errorf("%w; passphrase not changed, run passwd again", err)
	}
	sweepStaleTemps(v)
	if err := a.showGeneratedPassphrase(pass, *jsonFlag); err != nil {
		return err
	}
	if err := replaceConfigIfUnchanged(v, data, pass, secret, keys, a.configBytes); err != nil {
		if errors.Is(err, errConfigChanged) {
			return fmt.Errorf("%w; passphrase not changed, run passwd again", err)
		}
		return fmt.Errorf("%w; passphrase not changed", err)
	}
	if *jsonFlag {
		if err := js.rec("passwd", "bound", secret != nil, "config_sha256", configSHA256(data)); err != nil {
			return err
		}
		return js.rec("end")
	}
	_, err = fmt.Fprintln(a.stdout, "Passphrase changed.")
	return err
}

// replaceConfig writes vault.json through a temp file that is read back and
// unlocked before it replaces the old one. No backup is kept (SPEC 4.4).
func replaceConfig(v *dirHandle, data []byte, pass string, keys *core.VaultKeys) error {
	return replaceConfigIfUnchanged(v, data, pass, nil, keys, nil)
}

// replaceConfigIfUnchanged is replaceConfig that, when read is not nil, also
// refuses (errConfigChanged) if vault.json is no longer those bytes just
// before the rename.
func replaceConfigIfUnchanged(v *dirHandle, data []byte, pass string, secret *core.DeviceSecret, keys *core.VaultKeys, read []byte) error {
	opts := writeOpts{overwrite: true, check: configChecker(pass, secret, keys)}
	if read != nil {
		opts.beforeRename = unchangedSince(v, read)
	}
	return writeAt(v, core.ConfigFile, opts, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

func (a *app) cmdRecover(args []string) error {
	fs := a.flags("recover", false, true)
	force := fs.Bool("force", false, "replace an existing vault.json")
	labelFlag := fs.String("device-label", "mac", "label of the device record written when no state record confirms the key")
	unverifiedKey := fs.Bool("unverified-key", false, "write vault.json even if nothing in the vault can confirm the key")
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	if !core.ValidLabel(*labelFlag) {
		return fmt.Errorf("%w: --device-label must be 1 to 32 letters, digits, '.', '_' or '-'", core.ErrMalformed)
	}
	v, err := a.openVault(pos[0])
	if err != nil {
		return err
	}
	defer v.Close()
	if _, err := v.lstat(core.ConfigFile); err == nil && !*force {
		return errors.New("vault.json exists; use --force to replace it")
	}
	rk, err := a.readSecret("Recovery key: ")
	if err != nil {
		return err
	}
	vk, err := core.DecodeRecoveryKey(rk)
	if err != nil {
		return err
	}
	defer clear(vk[:])
	s, err := scanVault(v)
	if err != nil {
		return err
	}
	samples := vaultSamples(v, s)

	// SPEC 4.5: check the key before asking for a passphrase.
	rc, err := core.CheckRecoveryKey(rk, samples)
	switch {
	case errors.Is(err, core.ErrKeyUnverifiable) && !*unverifiedKey:
		return fmt.Errorf("%w; nothing written (pass --unverified-key to write vault.json anyway)", err)
	case errors.Is(err, core.ErrKeyUnverifiable):
		fmt.Fprintf(a.stderr, "warning: %s; writing anyway because of --unverified-key\n", oneLine(err.Error()))
	case err != nil:
		return fmt.Errorf("%w; nothing written", err)
	case rc.How == core.ChecksumOnly:
		fmt.Fprintln(a.stderr, "warning: the vault has no state records or objects, so only the recovery key's checksum vouches for it")
	case rc.Unwrapped < rc.Readable:
		fmt.Fprintf(a.stderr, "note: %d of %d objects do not unwrap with this key; run verify after recovery\n", rc.Readable-rc.Unwrapped, rc.Readable)
	}
	verif := rc.How
	if (verif == core.Unverifiable || verif == core.ChecksumOnly) && a.interactive() {
		if err := a.confirmRecoveryKey(&vk); err != nil {
			return fmt.Errorf("%w; nothing written", err)
		}
	}
	pass, err := a.newPassphrase()
	if err != nil {
		return err
	}
	data, rc, err := core.RecoverVault(rk, pass, newVaultKDF, samples, *unverifiedKey)
	verif = rc.How
	if err != nil {
		return fmt.Errorf("%w; nothing written", err)
	}
	c, _ := core.ParseConfig(data)
	keys, err := core.Unlock(c, pass)
	if err != nil {
		return fmt.Errorf("rebuilt vault.json does not unlock: %w", err)
	}
	defer keys.Wipe()
	if err := a.showGeneratedPassphrase(pass, false); err != nil {
		return err
	}
	if err := lockVault(v, true); err != nil {
		return err
	}
	if err := replaceConfig(v, data, pass, keys); err != nil {
		return err
	}
	if rc.Records == 0 {
		// No state record opens with this key: write one, so the vault key
		// can be checked from now on (SPEC 4.3, 4.5).
		if _, err := writeRecord(v, keys, core.Record{Type: core.RecordDevice, Device: core.NewDeviceID(), Label: *labelFlag, Created: time.Now().UnixNano()}); err != nil {
			fmt.Fprintf(a.stderr, "warning: vault.json is rebuilt, but no device record could be written (%v); the app cannot unlock with the vault key until one exists\n", err)
		}
	}
	how := map[core.Verification]string{
		core.Verified:     "verified against the vault's files",
		core.Unverifiable: "NOT verified (--unverified-key)",
		core.ChecksumOnly: "checked by its checksum only",
	}[verif]
	if _, err := fmt.Fprintf(a.stdout, "vault.json rebuilt from the recovery key (%s).\n", how); err != nil {
		return err
	}
	if verif == core.Unverifiable {
		_, err = fmt.Fprintln(a.stdout, "Run `ndes ls`. If every file fails with an authentication error, the key was probably wrong: run recover again with the right key and --force. If only some files fail, those objects may be damaged: run `ndes verify`.")
	}
	return err
}

// readPrefix returns up to the first n bytes of a regular vault file and its
// size, or nothing if it cannot be read.
func readPrefix(v *dirHandle, rel string, n int) ([]byte, int64) {
	r, size, err := v.openFileRel(rel)
	if err != nil {
		return nil, 0
	}
	defer r.Close()
	b := make([]byte, min(int64(n), size)) // never more than the file has
	k, err := io.ReadFull(r, b)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, 0
	}
	return b[:k], size
}

// cmdRecoveryKey prints the recovery key of an unlocked vault. The key is VK in
// another encoding (SPEC 3), so nothing extra is stored to show it again. The
// Mac app runs it with --json once per unlock and hands the key back with
// --vault-key-stdin for the rest of the session, with config_sha256 as the
// --expect-config-sha256 pin of commands that write vault.json (R3-01).
func (a *app) cmdRecoveryKey(args []string) (retErr error) {
	fs := a.flags("recovery-key", true, false)
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	defer func() {
		if *jsonFlag && retErr != nil {
			js.rec("error", "code", jsonErrCode(retErr))
		}
	}()
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	keys, err := a.unlock(v)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	if *jsonFlag {
		if err := js.rec("recovery-key", "key", core.EncodeRecoveryKey(keys.VK), "config_sha256", configSHA256(a.configBytes)); err != nil {
			return err
		}
		return js.rec("end")
	}
	_, err = fmt.Fprintln(a.stdout, core.EncodeRecoveryKey(keys.VK))
	return err
}
