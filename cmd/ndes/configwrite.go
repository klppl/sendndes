package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

// newVaultKDF is the Argon2id cost of new vault.json files (SPEC 4.2). Only
// tests and the ndes_testkdf build lower it.
var newVaultKDF = core.DefaultKDF()

// errVaultBusy: another ndes process holds the vault's write lock.
var errVaultBusy = errors.New("another ndes process is writing vault.json")

// lockVault takes the advisory write lock on the vault directory handle, so
// two ndes processes on this machine never replace vault.json at the same
// time. With wait false it fails with errVaultBusy instead of waiting. A file
// system without flock (some network shares) gets no lock; the re-read before
// the rename still applies. The lock goes with the handle.
func lockVault(v *dirHandle, wait bool) error {
	how := unix.LOCK_EX
	if !wait {
		how |= unix.LOCK_NB
	}
	for {
		err := unix.Flock(v.fd(), how)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			return errVaultBusy
		case errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EOPNOTSUPP):
			return nil
		}
		return err
	}
}

// unchangedSince returns a beforeRename check: vault.json must still be the
// bytes that were unlocked, so a concurrent passwd or bind is never undone.
func unchangedSince(v *dirHandle, read []byte) func() error {
	return func() error {
		cur, err := v.readConfig()
		if err != nil {
			return err
		}
		if !bytes.Equal(cur, read) {
			return errConfigChanged
		}
		return nil
	}
}

// rewriteErrCode is jsonErrCode plus the failures of a vault.json rewrite
// (passwd, bind, unbind).
func rewriteErrCode(err error) string {
	switch {
	case errors.Is(err, errConfigChanged):
		return "config_changed"
	case errors.Is(err, unix.EROFS), errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return "read-only"
	}
	return jsonErrCode(err)
}

// rewriteConfig replaces vault.json (SPEC 4.4) for bind and unbind (SPEC
// 4.7). The caller holds the
// vault lock and read the bytes read. Argon2id runs in build, before the
// temp file exists (so a kill or an out-of-memory during the minutes-long
// worst case leaves nothing behind): build derives the new KEK once and
// checks the new bytes open with it to the same VK. The temp
// file is then written, fsynced, read back and compared byte for byte with
// those checked bytes, vault.json is re-read to check it is still the file
// unlocked, and one rename replaces it. A signal before the rename removes
// the temp file and leaves vault.json as it was; after it, the new file is
// complete.
func rewriteConfig(v *dirHandle, read []byte, build func() ([]byte, error)) error {
	still := unchangedSince(v, read)
	if err := still(); err != nil {
		return err
	}
	// A read-only vault fails here, before the KDF.
	if err := unix.Faccessat(v.fd(), ".", unix.W_OK, 0); err != nil {
		return err
	}
	sweepStaleTemps(v)
	data, err := build()
	if err != nil {
		return err
	}
	return writeAt(v, core.ConfigFile, writeOpts{
		overwrite: true,
		check: func(r *os.File) error {
			back, err := io.ReadAll(io.LimitReader(r, maxConfigSize+1))
			if err != nil {
				return err
			}
			if !bytes.Equal(back, data) {
				return errors.New("written vault.json reads back different")
			}
			return nil
		},
		beforeRename: still,
	}, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// sweepStaleTemps removes .ndes-<16 hex>.part files (exactly createTempAt's
// names, nothing a user might have named alike) in the vault root that are older
// than staleTempAge and that no process holds open (left by SIGKILL, an
// out-of-memory kill or a power loss during a vault.json write; SPEC 4.4).
// The caller holds the vault lock, so no other vault.json write is running.
func sweepStaleTemps(v *dirHandle) {
	entries, err := v.list()
	if err != nil {
		return
	}
	for _, e := range entries {
		if n := e.Name(); isOwnTempName(n) {
			v.removeIfStale(n)
		}
	}
}

// isOwnTempName reports whether n is exactly a name createTempAt makes:
// ".ndes-" + 16 lowercase hex digits + ".part".
func isOwnTempName(n string) bool {
	const prefix = ".ndes-"
	if len(n) != len(prefix)+16+len(core.PartSuffix) || !strings.HasPrefix(n, prefix) || !strings.HasSuffix(n, core.PartSuffix) {
		return false
	}
	for _, c := range n[len(prefix) : len(prefix)+16] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
