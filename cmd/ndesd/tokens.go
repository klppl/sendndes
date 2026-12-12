package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// tokenRole says which calls a token may make. A phone that only sends gets roleUpload, so a stolen phone
// cannot read or delete anything in the inbox. roleRead lets a device fetch the server's copy of the vault
// (vault storage mode); the owner's role both may always read and write that copy.
type tokenRole uint8

const (
	roleUpload tokenRole = 1 << iota
	rolePull
	roleRead
	roleBoth = roleUpload | rolePull
)

func (r tokenRole) canUpload() bool { return r&roleUpload != 0 }
func (r tokenRole) canPull() bool   { return r&rolePull != 0 }

// isOwner: the owner's Mac (both). Only it may write the vault copy, administer devices and hand over keys.
func (r tokenRole) isOwner() bool { return r&roleBoth == roleBoth }

// canReadVault: the owner, or a device the owner allowed to read the vault copy.
func (r tokenRole) canReadVault() bool { return r.isOwner() || r&roleRead != 0 }

// roleNames are the spellings in the tokens file and the APIs.
var roleNames = map[tokenRole]string{
	roleUpload:            "upload",
	rolePull:              "pull",
	roleBoth:              "both",
	roleRead:              "read",
	roleUpload | roleRead: "upload+read",
}

func parseRole(s string) (tokenRole, bool) {
	for r, name := range roleNames {
		if name == s {
			return r, true
		}
	}
	return 0, false
}

func roleString(r tokenRole) string {
	if n, ok := roleNames[r]; ok {
		return n
	}
	return "upload"
}

const (
	maxTokenLabelLen  = 32
	maxTokensFileSize = 64 << 10
	maxTokenEntries   = 256
)

// tokenEntry is one accepted token, known only by its SHA-256 (the server never holds the token itself).
type tokenEntry struct {
	role  tokenRole
	label string
	hash  [32]byte
}

// tokenSet is immutable once built; a reload swaps the whole set.
type tokenSet struct {
	entries []tokenEntry
}

// lookup checks a presented token against every entry without stopping at the first match, so the
// time taken does not depend on which entry (if any) matched.
func (t *tokenSet) lookup(token string) (tokenRole, string, bool) {
	h := sha256.Sum256([]byte(token))
	var role tokenRole
	var label string
	found := 0
	for i := range t.entries {
		eq := subtle.ConstantTimeCompare(h[:], t.entries[i].hash[:])
		if eq == 1 {
			role, label = t.entries[i].role, t.entries[i].label
		}
		found |= eq
	}
	return role, label, found == 1
}

// parseTokensFile reads lines of `<role> <label> <sha256-hex>`: role upload, pull or both; a label of
// 1 to 32 characters from validTokenLabel's set; the lowercase hex SHA-256 of the token. Blank lines
// and lines starting with # are ignored. Error messages never repeat a hash.
func parseTokensFile(data []byte, allowEmpty bool) (*tokenSet, error) {
	if len(data) > maxTokensFileSize {
		return nil, fmt.Errorf("tokens file is larger than %d bytes", maxTokensFileSize)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("tokens file is not valid UTF-8")
	}
	set := &tokenSet{}
	seenHash := map[[32]byte]bool{}
	seenLabel := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("line %d: expected `<role> <label> <sha256-hex>`", i+1)
		}
		role, ok := parseRole(f[0])
		if !ok {
			return nil, fmt.Errorf("line %d: role must be upload, pull, both, read or upload+read", i+1)
		}
		if err := validTokenLabel(f[1]); err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if len(f[2]) != 64 || f[2] != strings.ToLower(f[2]) {
			return nil, fmt.Errorf("line %d: the token hash must be 64 lowercase hex characters", i+1)
		}
		raw, err := hex.DecodeString(f[2])
		if err != nil {
			return nil, fmt.Errorf("line %d: the token hash must be 64 lowercase hex characters", i+1)
		}
		var h [32]byte
		copy(h[:], raw)
		if seenHash[h] {
			return nil, fmt.Errorf("line %d: the same token appears twice", i+1)
		}
		if seenLabel[f[1]] {
			return nil, fmt.Errorf("line %d: label %q appears twice", i+1, f[1])
		}
		seenHash[h], seenLabel[f[1]] = true, true
		set.entries = append(set.entries, tokenEntry{role: role, label: f[1], hash: h})
		if len(set.entries) > maxTokenEntries {
			return nil, fmt.Errorf("more than %d tokens", maxTokenEntries)
		}
	}
	if len(set.entries) == 0 && !allowEmpty {
		return nil, errors.New("no tokens in the file")
	}
	return set, nil
}

// validTokenLabel accepts ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ without "..": a label is one safe URL path segment
// (DELETE /v1/devices/{label}), so no proxy that normalizes paths can turn one device's label into another's (L12).
func validTokenLabel(s string) error {
	if s == "" || len(s) > maxTokenLabelLen {
		return fmt.Errorf("label must be 1 to %d characters", maxTokenLabelLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || (c != '.' && c != '_' && c != '-')) {
			return errors.New("label must start with a letter or digit and hold only letters, digits, '.', '_' and '-'")
		}
	}
	if strings.Contains(s, "..") {
		return errors.New(`label must not contain ".."`)
	}
	return nil
}
