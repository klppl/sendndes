package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"

	"github.com/klppl/sendndes/core"
	"golang.org/x/sys/unix"
)

// errRecoveryKeyNotThisVault: bind was given a well-formed recovery key for
// another vault.
var errRecoveryKeyNotThisVault = errors.New("that recovery key does not belong to this vault")

// errNotARecoveryKey: bind was given something that does not decode as a
// recovery key at all (wrong length or characters).
var errNotARecoveryKey = errors.New("that is not a recovery key (56 letters and digits in groups of four)")

// errBoundElsewhere: bind found vault.json already bound to another device key.
var errBoundElsewhere = errors.New("vault.json is already bound to another device key")

// bindErrCode is upgradeErrCode plus bind's own failures.
func bindErrCode(err error) string {
	switch {
	case errors.Is(err, errRecoveryKeyNotThisVault), errors.Is(err, errNotARecoveryKey):
		return "wrong-recovery-key"
	case errors.Is(err, core.ErrRecoveryKeyTypo):
		return "recovery-typo"
	case errors.Is(err, errBoundElsewhere):
		return "bound-elsewhere"
	}
	return upgradeErrCode(err)
}

// readLockedConfig takes the vault lock and reads and parses vault.json. The
// lock stays held (it goes with the handle) until the rename is done.
func readLockedConfig(v *dirHandle) (*core.Config, []byte, error) {
	if err := lockVault(v, true); err != nil {
		return nil, nil, err
	}
	data, err := v.readConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, &notVaultError{msg: fmt.Sprintf("no %s in %s (not a vault?)", core.ConfigFile, display(v.path))}
		}
		return nil, nil, fmt.Errorf("%s: %w", core.ConfigFile, err)
	}
	c, err := core.ParseConfig(data)
	if err != nil {
		return nil, nil, err
	}
	return c, data, nil
}

// rewriteErr words a failed rewriteConfig like upgrade-kdf does.
func rewriteErr(cmd string, err error) error {
	if errors.Is(err, errConfigChanged) {
		return fmt.Errorf("%w; nothing written, run %s again", err, cmd)
	}
	if errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return fmt.Errorf("the vault is read-only (%w); nothing written", err)
	}
	return fmt.Errorf("%w; vault.json is unchanged", err)
}

// cmdBind binds vault.json to a device secret (SPEC 4.7): stdin carries the
// device secret, the passphrase and the recovery key, one per line. The
// recovery key must decode to this vault's VK, so nobody binds a vault
// without holding the one key that still opens it elsewhere. VK is re-wrapped
// as version 3 under the same passphrase and the device secret, at the same
// KDF cost, and vault.json is replaced as upgrade-kdf does. Binding again to
// the same secret changes nothing.
func (a *app) cmdBind(args []string) (retErr error) {
	fs := a.flags("bind", true, false)
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	defer func() {
		if *jsonFlag && retErr != nil {
			js.rec("error", "code", bindErrCode(retErr))
		}
	}()
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if a.vaultKeyStdin || !a.deviceSecretStdin {
		return errors.New("bind: needs --device-secret-stdin and the passphrase, not --vault-key-stdin")
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	if err := a.readDeviceSecret(); err != nil {
		return err
	}
	pass, err := a.readSecret("")
	if err != nil {
		return err
	}
	rk, err := a.readSecret("")
	if err != nil {
		return err
	}
	vk, err := core.DecodeRecoveryKey(rk)
	if errors.Is(err, core.ErrRecoveryKeyTypo) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w; nothing written", errNotARecoveryKey)
	}
	defer clear(vk[:])
	c, data, err := readLockedConfig(v)
	if err != nil {
		return err
	}
	changed := !c.Bound()
	if c.Bound() {
		kid := a.deviceSecret.KID()
		if subtle.ConstantTimeCompare(kid[:], c.KID[:]) != 1 {
			return fmt.Errorf("%w; turn the binding off on that Mac first, or open the vault with the recovery key and set a new passphrase", errBoundElsewhere)
		}
	}
	keys, err := core.UnlockBound(c, pass, a.deviceSecret)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	if subtle.ConstantTimeCompare(vk[:], keys.VK[:]) != 1 {
		return fmt.Errorf("%w; nothing written", errRecoveryKeyNotThisVault)
	}
	if changed {
		err := rewriteConfig(v, data, func() ([]byte, error) {
			return core.BindVaultKey(keys, pass, c, a.deviceSecret)
		})
		if err != nil {
			return rewriteErr("bind", err)
		}
	}
	if *jsonFlag {
		if err := js.rec("bind", "bound", true, "changed", changed); err != nil {
			return err
		}
		return js.rec("end")
	}
	msg := "vault.json is now bound to this device key. The passphrase alone no longer opens it; the recovery key still does.\n"
	if !changed {
		msg = "vault.json is already bound to this device key; nothing changed.\n"
	}
	_, err = fmt.Fprint(a.stdout, msg)
	return err
}

// cmdUnbind removes the binding (SPEC 4.7): stdin carries the device secret
// and the passphrase. VK is re-wrapped as version 2 under the same
// passphrase at the same KDF cost. An unbound vault is left as it is.
func (a *app) cmdUnbind(args []string) (retErr error) {
	fs := a.flags("unbind", true, false)
	jsonFlag := fs.Bool("json", false, "one JSON object per line (for the Mac app)")
	js := jsonLines{a.stdout}
	defer func() {
		if *jsonFlag && retErr != nil {
			js.rec("error", "code", bindErrCode(retErr))
		}
	}()
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if a.vaultKeyStdin || !a.deviceSecretStdin {
		return errors.New("unbind: needs --device-secret-stdin and the passphrase (without the device key, use `ndes passwd --unbind --vault-key-stdin` with the recovery key)")
	}
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	if err := a.readDeviceSecret(); err != nil {
		return err
	}
	pass, err := a.readSecret("")
	if err != nil {
		return err
	}
	c, data, err := readLockedConfig(v)
	if err != nil {
		return err
	}
	changed := c.Bound()
	keys, err := core.UnlockBound(c, pass, a.deviceSecret)
	if err != nil {
		if errors.Is(err, core.ErrDeviceBound) {
			return errBoundHint(err)
		}
		return err
	}
	defer keys.Wipe()
	if changed {
		err := rewriteConfig(v, data, func() ([]byte, error) {
			return core.UnbindVaultKey(keys, pass, c)
		})
		if err != nil {
			return rewriteErr("unbind", err)
		}
	}
	if *jsonFlag {
		if err := js.rec("bind", "bound", false, "changed", changed); err != nil {
			return err
		}
		return js.rec("end")
	}
	msg := "vault.json is no longer bound; the passphrase opens it on any Mac again.\n"
	if !changed {
		msg = "vault.json is not bound; nothing changed.\n"
	}
	_, err = fmt.Fprint(a.stdout, msg)
	return err
}
