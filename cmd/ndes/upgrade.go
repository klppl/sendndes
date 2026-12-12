package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

// newVaultKDF is the Argon2id cost of new vault.json files and the level older
// ones are raised to after a passphrase unlock (SPEC 4.2, 4.6). Only tests
// lower it.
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

// maybeUpgrade raises vault.json's KDF cost after a successful passphrase
// unlock (SPEC 4.6): a v1 file, or a v2 file below newVaultKDF, is re-wrapped
// with a fresh salt and nonce at the new cost. VK, objects and inbox_pub do not
// change. It never fails the command: a read-only vault or a busy lock is
// skipped silently, anything else gets a note on stderr.
func (a *app) maybeUpgrade(v *dirHandle, read []byte, c *core.Config, pass string, keys *core.VaultKeys) {
	if a.noUpgrade {
		return
	}
	target, need := core.UpgradeTarget(c, newVaultKDF)
	if !need {
		return
	}
	err := upgradeConfig(v, read, target, pass, keys)
	switch {
	case err == nil, errors.Is(err, errVaultBusy), errors.Is(err, errConfigChanged),
		errors.Is(err, unix.EROFS), errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return
	}
	fmt.Fprintf(a.stderr, "note: vault.json was not upgraded to the stronger passphrase protection (it still works as it is): %s\n", oneLine(err.Error()))
}

// upgradeConfig replaces vault.json like passwd does (SPEC 4.4): temp file,
// fsync, read back and unlock with the same passphrase, then one rename. The
// temp file is created before Argon2id runs, so a read-only vault costs no KDF.
func upgradeConfig(v *dirHandle, read []byte, target core.KDFParams, pass string, keys *core.VaultKeys) error {
	if err := lockVault(v, false); err != nil {
		return err
	}
	defer unix.Flock(v.fd(), unix.LOCK_UN)
	still := unchangedSince(v, read)
	if err := still(); err != nil {
		return err
	}
	return writeAt(v, core.ConfigFile, writeOpts{
		overwrite: true,
		check:     configChecker(pass, keys),
		beforeRename: func() error {
			if upgradeTestHook != nil {
				if err := upgradeTestHook(); err != nil {
					return err
				}
			}
			return still()
		},
	}, func(w io.Writer) error {
		data, err := core.WrapVaultKey(keys, pass, target)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	})
}
