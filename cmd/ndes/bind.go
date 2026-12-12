package main

import (
	"bytes"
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

// bindErrCode is rewriteErrCode plus bind's own failures.
func bindErrCode(err error) string {
	switch {
	case errors.Is(err, errRecoveryKeyNotThisVault), errors.Is(err, errNotARecoveryKey):
		return "wrong-recovery-key"
	case errors.Is(err, core.ErrRecoveryKeyTypo):
		return "recovery-typo"
	case errors.Is(err, errBoundElsewhere):
		return "bound-elsewhere"
	}
	return rewriteErrCode(err)
}

// readLockedConfig takes the vault lock and reads and parses vault.json. The
// lock stays held (it goes with the handle) until the rename is done. When
// the command unlocked before (unlocked not nil), vault.json must still be
// those bytes.
func readLockedConfig(v *dirHandle, unlocked []byte) (*core.Config, []byte, error) {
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
	if unlocked != nil && !bytes.Equal(data, unlocked) {
		return nil, nil, errConfigChanged
	}
	c, err := core.ParseConfig(data)
	if err != nil {
		return nil, nil, err
	}
	return c, data, nil
}

// rewriteErr words a failed rewriteConfig.
func rewriteErr(cmd string, err error) error {
	if errors.Is(err, errConfigChanged) {
		return fmt.Errorf("%w; nothing written, run %s again", err, cmd)
	}
	if errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return fmt.Errorf("the vault is read-only (%w); nothing written", err)
	}
	return fmt.Errorf("%w; vault.json is unchanged", err)
}

// sameVK checks that pass opens c (with secret if c is bound) to keys' VK.
func sameVK(c *core.Config, pass string, secret *core.DeviceSecret, keys *core.VaultKeys) error {
	got, err := core.UnlockBound(c, pass, secret)
	if err != nil {
		return err
	}
	defer got.Wipe()
	if subtle.ConstantTimeCompare(got.VK[:], keys.VK[:]) != 1 {
		return core.ErrWrongPassphrase
	}
	return nil
}

// bindKeys unlocks for bind and unbind. With the passphrase (stdin: device
// secret, passphrase[, recovery key]) it takes the lock, reads vault.json
// and opens it. With --vault-key-stdin (stdin: device secret, vault key,
// passphrase; R3-01 needs --expect-config-sha256) the vault key is checked
// against the vault's own files and the passphrase against vault.json.
// withRecoveryKey: the passphrase form also reads a recovery key, which
// must be this vault's (bind).
func (a *app) bindKeys(v *dirHandle, cmd string, withRecoveryKey bool) (*core.VaultKeys, *core.Config, []byte, string, error) {
	if !a.deviceSecretStdin {
		return nil, nil, nil, "", fmt.Errorf("%s: needs --device-secret-stdin", cmd)
	}
	if a.vaultKeyStdin {
		a.writesConfig = true
		keys, err := a.unlock(v)
		if err != nil {
			return nil, nil, nil, "", err
		}
		pass, err := a.readSecret("")
		if err != nil {
			keys.Wipe()
			return nil, nil, nil, "", err
		}
		c, data, err := readLockedConfig(v, a.configBytes)
		if err != nil {
			keys.Wipe()
			return nil, nil, nil, "", err
		}
		return keys, c, data, pass, nil
	}
	if err := a.readDeviceSecret(); err != nil {
		return nil, nil, nil, "", err
	}
	pass, err := a.readSecret("")
	if err != nil {
		return nil, nil, nil, "", err
	}
	var vk [core.KeySize]byte
	if withRecoveryKey {
		rk, err := a.readSecret("")
		if err != nil {
			return nil, nil, nil, "", err
		}
		vk, err = core.DecodeRecoveryKey(rk)
		if errors.Is(err, core.ErrRecoveryKeyTypo) {
			return nil, nil, nil, "", err
		}
		if err != nil {
			return nil, nil, nil, "", fmt.Errorf("%w; nothing written", errNotARecoveryKey)
		}
		defer clear(vk[:])
	}
	c, data, err := readLockedConfig(v, nil)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if err := a.checkConfigPin(data); err != nil {
		return nil, nil, nil, "", err
	}
	if c.Bound && !c.SecretMatches(a.deviceSecret) {
		if withRecoveryKey {
			return nil, nil, nil, "", fmt.Errorf("%w; turn the binding off on that Mac first, or open the vault with the recovery key and set a new passphrase", errBoundElsewhere)
		}
		return nil, nil, nil, "", errBoundHint(core.ErrDeviceBound)
	}
	keys, err := core.UnlockBound(c, pass, a.deviceSecret)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if withRecoveryKey && subtle.ConstantTimeCompare(vk[:], keys.VK[:]) != 1 {
		keys.Wipe()
		return nil, nil, nil, "", fmt.Errorf("%w; nothing written", errRecoveryKeyNotThisVault)
	}
	a.config, a.configBytes = c, data
	return keys, c, data, pass, nil
}

// cmdBind binds vault.json to a device secret (SPEC 4.7). VK is re-wrapped
// under the same passphrase and the device secret, at the same KDF cost,
// and vault.json is replaced atomically. Binding again to the same secret
// changes nothing.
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
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	keys, c, data, pass, err := a.bindKeys(v, "bind", true)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	if c.Bound && !c.SecretMatches(a.deviceSecret) {
		return fmt.Errorf("%w; turn the binding off on that Mac first, or set a new passphrase with passwd --unbind", errBoundElsewhere)
	}
	changed := !c.Bound
	out := data
	if changed {
		if a.vaultKeyStdin {
			// The passphrase must be the one vault.json holds now.
			if err := sameVK(c, pass, nil, keys); err != nil {
				return err
			}
		}
		err := rewriteConfig(v, data, func() ([]byte, error) {
			var err error
			out, err = core.WrapVaultKey(keys, pass, c.KDF, a.deviceSecret)
			return out, err
		})
		if err != nil {
			return rewriteErr("bind", err)
		}
	}
	if *jsonFlag {
		if err := js.rec("bind", "bound", true, "changed", changed, "config_sha256", configSHA256(out)); err != nil {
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

// cmdUnbind removes the binding (SPEC 4.7). VK is re-wrapped unbound under
// the same passphrase at the same KDF cost. An unbound vault is left as it
// is. Without the device secret, passwd --unbind sets a new passphrase.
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
	v, err := a.openVault(a.vaultDir())
	if err != nil {
		return err
	}
	defer v.Close()
	keys, c, data, pass, err := a.bindKeys(v, "unbind", false)
	if err != nil {
		return err
	}
	defer keys.Wipe()
	changed := c.Bound
	out := data
	if changed {
		if !c.SecretMatches(a.deviceSecret) {
			return errBoundHint(core.ErrDeviceBound)
		}
		if a.vaultKeyStdin {
			if err := sameVK(c, pass, a.deviceSecret, keys); err != nil {
				return err
			}
		}
		err := rewriteConfig(v, data, func() ([]byte, error) {
			var err error
			out, err = core.WrapVaultKey(keys, pass, c.KDF, nil)
			return out, err
		})
		if err != nil {
			return rewriteErr("unbind", err)
		}
	}
	if *jsonFlag {
		if err := js.rec("bind", "bound", false, "changed", changed, "config_sha256", configSHA256(out)); err != nil {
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
