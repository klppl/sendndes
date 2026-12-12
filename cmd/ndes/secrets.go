package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/klppl/sendndes/core"
	"github.com/klppl/sendndes/swift/NdesCore/Sources/NdesCore/PassphraseData"
	"golang.org/x/term"
)

// terminal reads secrets interactively. Tests replace it.
type terminal interface {
	IsTerminal() bool
	ReadPassword(prompt string) (string, error)
}

// osTerminal reads from stdin when it is a terminal, without echo.
type osTerminal struct {
	in     io.Reader
	prompt io.Writer
}

func (t osTerminal) IsTerminal() bool {
	f, ok := t.in.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func (t osTerminal) ReadPassword(prompt string) (string, error) {
	f := t.in.(*os.File)
	fd := int(f.Fd())
	// If a signal arrives while echo is off, the handler restores it.
	if state, err := term.GetState(fd); err == nil {
		defer addCleanupHook(func() { term.Restore(fd, state) })()
	}
	fmt.Fprint(t.prompt, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(t.prompt)
	if err != nil {
		return "", errors.New("could not read from the terminal")
	}
	s := string(b)
	clear(b)
	return s, nil
}

// lineReader reads one secret per line for --passphrase-stdin.
type lineReader struct{ r *bufio.Reader }

// next returns the next line with exactly one trailing "\n" or "\r\n"
// removed, and nothing else.
func (l *lineReader) next() (string, error) {
	line, err := l.r.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", errors.New("could not read a line from stdin")
	}
	if s, ok := strings.CutSuffix(line, "\r\n"); ok {
		return s, nil
	}
	return strings.TrimSuffix(line, "\n"), nil
}

// interactive reports whether secrets come from a terminal.
func (a *app) interactive() bool { return !a.passStdin }

// readSecret reads a passphrase or recovery key: the next stdin line with
// --passphrase-stdin, otherwise from the terminal without echo.
func (a *app) readSecret(prompt string) (string, error) {
	if a.passStdin {
		if a.lines == nil {
			a.lines = &lineReader{bufio.NewReader(a.stdin)}
		}
		return a.lines.next()
	}
	if !a.term.IsTerminal() {
		return "", errors.New("stdin is not a terminal; use --passphrase-stdin")
	}
	return a.term.ReadPassword(prompt)
}

// newPassphrase generates a phrase or reads and checks a user-chosen one.
func (a *app) newPassphrase() (string, error) {
	if a.generatePassphrase {
		return passphrase.Generate()
	}
	p, err := a.readSecret("New passphrase: ")
	if err != nil {
		return "", err
	}
	if p == "" {
		return "", errors.New("the passphrase must not be empty")
	}
	if !a.allowWeak {
		if _, refusal := passphrase.Assess(p); refusal != "" {
			return "", errors.New(refusal)
		}
	}
	if a.interactive() {
		again, err := a.readSecret("Repeat passphrase: ")
		if err != nil {
			return "", err
		}
		if again != p {
			return "", errors.New("the passphrases do not match")
		}
	}
	return p, nil
}

// showGeneratedPassphrase runs before the vault config is installed so a
// failed write to stdout cannot leave the user with an undisclosed secret.
func (a *app) showGeneratedPassphrase(pass string, json bool) error {
	if !a.generatePassphrase {
		return nil
	}
	var err error
	if json {
		err = (jsonLines{a.stdout}).rec("generated-passphrase", "passphrase", pass)
	} else {
		_, err = fmt.Fprintf(a.stdout, "Generated passphrase (shown once, save it now):\n\n  %s\n\n", pass)
	}
	if err != nil {
		return errors.New("could not write the generated passphrase")
	}
	return nil
}

// confirmRecoveryKey makes an interactive user retype the recovery key; it
// must decode to vk.
func (a *app) confirmRecoveryKey(vk *[core.KeySize]byte) error {
	typed, err := a.readSecret("Retype the recovery key to confirm: ")
	if err != nil {
		return err
	}
	got, err := core.DecodeRecoveryKey(typed)
	if err != nil {
		return err
	}
	defer clear(got[:])
	if subtle.ConstantTimeCompare(got[:], vk[:]) != 1 {
		return errors.New("that is not the same recovery key")
	}
	return nil
}

// readDeviceSecret reads the device secret of a bound vault (SPEC 4.7) from
// the first stdin line when --device-secret-stdin is set: canonical base64
// of exactly 32 bytes. Every later secret then comes from stdin too. It does
// nothing without the flag or when the secret has been read already.
func (a *app) readDeviceSecret() error {
	if !a.deviceSecretStdin || a.deviceSecret != nil {
		return nil
	}
	a.passStdin = true
	line, err := a.readSecret("")
	if err != nil {
		return err
	}
	b, err := base64.StdEncoding.Strict().DecodeString(line)
	if err != nil || len(b) != core.DeviceSecretSize {
		clear(b)
		return fmt.Errorf("%w: --device-secret-stdin needs base64 of %d bytes", core.ErrMalformed, core.DeviceSecretSize)
	}
	a.deviceSecret = new(core.DeviceSecret)
	copy(a.deviceSecret[:], b)
	clear(b)
	return nil
}

func (a *app) wipeDeviceSecret() {
	if a.deviceSecret != nil {
		clear(a.deviceSecret[:])
		a.deviceSecret = nil
	}
}

// errBoundHint explains what works for a bound vault without its device key.
func errBoundHint(err error) error {
	return fmt.Errorf("%w (the recovery key opens it anywhere: pass it to --vault-key-stdin, or set a new passphrase with `ndes passwd --unbind --vault-key-stdin`, which removes the binding)", err)
}

// unlock reads vault.json through the vault handle and unlocks it: with the
// passphrase (and for a vault bound to a Mac with the device secret from
// --device-secret-stdin, SPEC 4.7), or with --vault-key-stdin from the vault
// key in recovery-key form, which runs no KDF and needs no device secret
// (SPEC 4.3). vault.json holds nothing that checks a vault key, so that key
// must be confirmed by a state record or an object of the vault. With
// --expect-config-sha256, vault.json must be exactly the file the caller
// unlocked or wrote last (R3-01); a command that writes vault.json under
// --vault-key-stdin requires it.
func (a *app) unlock(v *dirHandle) (*core.VaultKeys, error) {
	data, err := v.readConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &notVaultError{msg: fmt.Sprintf("no %s in %s (not a vault?)", core.ConfigFile, display(v.path))}
		}
		return nil, fmt.Errorf("%s: %w", core.ConfigFile, err)
	}
	if err := a.checkConfigPin(data); err != nil {
		return nil, err
	}
	c, err := core.ParseConfig(data)
	if err != nil {
		return nil, err
	}
	a.config, a.configBytes = c, data
	if err := a.readDeviceSecret(); err != nil {
		return nil, err
	}
	if a.vaultKeyStdin {
		a.passStdin = true // every later secret comes from stdin too
		key, err := a.readSecret("")
		if err != nil {
			return nil, err
		}
		s, err := scanVault(v)
		if err != nil {
			return nil, err
		}
		records, objects := vaultSamples(v.openFileRel, s)
		return core.UnlockWithVaultKeySamples(key, records, objects)
	}
	if c.Bound && a.deviceSecret == nil {
		// Before asking for a passphrase that cannot work on its own.
		return nil, errBoundHint(core.ErrDeviceBound)
	}
	pass, err := a.readSecret("Passphrase: ")
	if err != nil {
		return nil, err
	}
	keys, err := core.UnlockBound(c, pass, a.deviceSecret)
	if err != nil {
		if errors.Is(err, core.ErrDeviceBound) {
			return nil, errBoundHint(err)
		}
		return nil, err
	}
	return keys, nil
}

// errConfigChanged: vault.json is not the file the caller expected, or it
// changed while this command ran. Its JSON code is config_changed.
var errConfigChanged = errors.New("config_changed: vault.json is not the file that was unlocked (it changed since)")

// configSHA256 is the pin of a vault.json (R3-01): lowercase hex of the
// SHA-256 of its exact bytes.
func configSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// checkConfigPin enforces --expect-config-sha256 (R3-01).
func (a *app) checkConfigPin(data []byte) error {
	if a.writesConfig && a.vaultKeyStdin && a.expectConfig == "" {
		return errors.New("--vault-key-stdin with a command that writes vault.json needs --expect-config-sha256=<hex> (the SHA-256 of the vault.json the passphrase unlocked)")
	}
	if a.expectConfig == "" {
		return nil
	}
	want, err := hex.DecodeString(a.expectConfig)
	if err != nil || len(want) != sha256.Size || hex.EncodeToString(want) != a.expectConfig {
		return fmt.Errorf("%w: --expect-config-sha256 needs 64 lowercase hex digits", core.ErrMalformed)
	}
	got := sha256.Sum256(data)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return errConfigChanged
	}
	return nil
}
