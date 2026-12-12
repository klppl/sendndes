package main

import (
	"bufio"
	"crypto/subtle"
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

// unlock reads vault.json through the vault handle and unlocks it: with the
// passphrase (never rewriting vault.json; an interactive unlock of a vault
// below newVaultKDF gets a hint to run upgrade-kdf, SPEC 4.6), or with
// --vault-key-stdin from the vault key in recovery-key form, which
// runs no KDF (SPEC 4.3 recovery-key unlock).
func (a *app) unlock(v *dirHandle) (*core.VaultKeys, error) {
	data, err := v.readConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &notVaultError{msg: fmt.Sprintf("no %s in %s (not a vault?)", core.ConfigFile, display(v.path))}
		}
		return nil, fmt.Errorf("%s: %w", core.ConfigFile, err)
	}
	c, err := core.ParseConfig(data)
	if err != nil {
		return nil, err
	}
	a.config, a.configBytes = c, data
	if a.vaultKeyStdin {
		a.passStdin = true // every later secret comes from stdin too
		key, err := a.readSecret("")
		if err != nil {
			return nil, err
		}
		return core.UnlockWithRecoveryKey(c, key, nil)
	}
	pass, err := a.readSecret("Passphrase: ")
	if err != nil {
		return nil, err
	}
	keys, err := core.Unlock(c, pass)
	if err != nil {
		return nil, err
	}
	if a.interactive() && a.kdfUpgradeAvailable() {
		fmt.Fprintln(a.stderr, upgradeHint)
	}
	return keys, nil
}
