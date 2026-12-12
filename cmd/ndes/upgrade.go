package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

// newVaultKDF is the Argon2id cost of new vault.json files and the level
// upgrade-kdf raises older ones to (SPEC 4.2, 4.6). Only tests lower it.
var newVaultKDF = core.DefaultKDF()

// upgradeTestHook, if set (only by tests), runs inside the upgrade after the
// temp vault.json has been written and checked, just before the rename.
var upgradeTestHook func() error

// errConfigChanged: vault.json changed after it was read; whoever wrote it wins.
var errConfigChanged = errors.New("vault.json changed while this command ran")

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
// bytes that were unlocked, so a concurrent passwd or upgrade is never undone.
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

// upgradeHint is what an interactive passphrase unlock prints for a vault
// below newVaultKDF. Nothing is rewritten without upgrade-kdf (SPEC 4.6).
const upgradeHint = "note: this vault uses the older passphrase protection (Argon2id 64 MiB); run `ndes upgrade-kdf` to raise it to 1 GiB (send n*des 0.1.5 and older can't open it afterwards)"

// kdfUpgradeAvailable reports whether the vault.json that unlock read is
// below newVaultKDF (a v1 file, or a lower t or m_kib).
func (a *app) kdfUpgradeAvailable() bool {
	if a.config == nil {
		return false
	}
	_, need := core.UpgradeTarget(a.config, newVaultKDF)
	return need
}

// cmdUpgradeKDF raises vault.json's KDF cost after a passphrase unlock (SPEC
// 4.6): VK is re-wrapped under the same passphrase as a version 2 file with t
// and m_kib raised to at least newVaultKDF, a fresh salt and a fresh nonce,
// and vault.json is replaced atomically. Running it again changes nothing.
func (a *app) cmdUpgradeKDF(args []string) (retErr error) {
	fs := a.flags("upgrade-kdf", true, false)
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	defer func() {
		if *jsonFlag && retErr != nil {
			js.rec("error", "code", upgradeErrCode(retErr))
		}
	}()
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if a.vaultKeyStdin {
		return errors.New("upgrade-kdf: needs the passphrase (--passphrase-stdin or the terminal), not --vault-key-stdin")
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	if err := a.readDeviceSecret(); err != nil {
		return err
	}
	// A bound vault without its device key: refuse before asking for a
	// passphrase that cannot work on its own (the locked re-read below
	// decides for real).
	if data, err := v.readConfig(); err == nil {
		if c, err := core.ParseConfig(data); err == nil && c.Bound() && a.deviceSecret == nil {
			return errBoundHint(core.ErrDeviceBound)
		}
	}
	pass, err := a.readSecret("Passphrase: ")
	if err != nil {
		return err
	}
	// Hold the vault lock from before the read to after the rename, so
	// concurrent runs take turns: a later one finds the file already raised.
	if err := lockVault(v, true); err != nil {
		return err
	}
	data, err := v.readConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &notVaultError{msg: fmt.Sprintf("no %s in %s (not a vault?)", core.ConfigFile, display(v.path))}
		}
		return fmt.Errorf("%s: %w", core.ConfigFile, err)
	}
	c, err := core.ParseConfig(data)
	if err != nil {
		return err
	}
	keys, err := core.UnlockBound(c, pass, a.deviceSecret)
	if err != nil {
		if errors.Is(err, core.ErrDeviceBound) {
			return errBoundHint(err)
		}
		return err
	}
	defer keys.Wipe()
	target, need := core.UpgradeTarget(c, newVaultKDF)
	if need {
		// A bound vault stays bound (SPEC 4.7).
		err := rewriteConfig(v, data, func() ([]byte, error) {
			return core.UpgradeVaultKey(keys, pass, c, target, a.deviceSecret)
		})
		if err != nil {
			return rewriteErr("upgrade-kdf", err)
		}
	} else {
		target = c.KDF
	}
	if *jsonFlag {
		if err := js.rec("kdf", "upgraded", need, "t", target.T, "m_kib", target.MKiB); err != nil {
			return err
		}
		return js.rec("end")
	}
	msg := "vault.json upgraded to Argon2id t=%d, %d MiB. The passphrase and recovery key are unchanged.\n"
	if !need {
		msg = "vault.json is already at Argon2id t=%d, %d MiB; nothing changed.\n"
	}
	_, err = fmt.Fprintf(a.stdout, msg, target.T, target.MKiB/1024)
	return err
}

// upgradeErrCode is jsonErrCode plus the failures of a vault.json rewrite
// (upgrade-kdf, bind, unbind).
func upgradeErrCode(err error) string {
	switch {
	case errors.Is(err, errConfigChanged):
		return "changed"
	case errors.Is(err, unix.EROFS), errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return "read-only"
	}
	return jsonErrCode(err)
}

// rewriteConfig replaces vault.json like passwd does (SPEC 4.4), for
// upgrade-kdf (SPEC 4.6), bind and unbind (SPEC 4.7). The caller holds the
// vault lock and read the bytes read. Argon2id runs in build, before the
// temp file exists (so a kill or an out-of-memory during the minutes-long
// worst case leaves nothing behind): build derives the new KEK once and
// checks the new bytes open with it to the same VK and inbox_pub. The temp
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
		beforeRename: func() error {
			if upgradeTestHook != nil {
				if err := upgradeTestHook(); err != nil {
					return err
				}
			}
			return still()
		},
	}, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// sweepStaleTemps removes .ndes-<16 hex>.part files (exactly createTempAt's
// names, nothing a user might have named alike) in the vault root that are older
// than staleTempAge and that no process holds open (left by SIGKILL, an
// out-of-memory kill or a power loss during a vault.json write; SPEC 4.6).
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
