//go:build ndes_testvectors

// Test-vector generator. It uses fixed keys, ids and nonces, so it exists
// only in this test file behind the ndes_testvectors build tag (SPEC 10.9).
// Regenerate with:
//
//	go test -tags ndes_testvectors -run TestGenerateVectors ./core

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/text/unicode/norm"
)

const testPassphrase = "correct horse battery staple"

// fixed derives a deterministic test value from a label.
func fixed(label string, n int) []byte {
	sum := sha256.Sum256([]byte("valv-testvector/" + label))
	return sum[:n]
}

func fixed32(label string) *[KeySize]byte {
	var k [KeySize]byte
	copy(k[:], fixed(label, KeySize))
	return &k
}

func fixedID(label string) FileID {
	var id FileID
	copy(id[:], fixed(label, FileIDSize))
	return id
}

// pattern is the plaintext of the content vectors: byte i is (i+seed) mod 251.
func pattern(n int, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i + seed) % 251)
	}
	return b
}

const mtimeNow = 1792310400123456789 // 2026-10-18, above 2^53

type generator struct {
	t    *testing.T
	keys *VaultKeys
	out  vectorFile
}

func (g *generator) write(name string, data []byte) {
	g.t.Helper()
	path := filepath.Join(vectorDir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		g.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		g.t.Fatal(err)
	}
}

func sha(b []byte) hexBytes { s := sha256.Sum256(b); return s[:] }

func smallHex(b []byte) hexBytes {
	if len(b) <= 4096 {
		return b
	}
	return nil
}

func TestGenerateVectors(t *testing.T) {
	for _, dir := range []string{"vault", "objects", "inbox", "negative"} {
		if err := os.RemoveAll(filepath.Join(vectorDir, dir)); err != nil {
			t.Fatal(err)
		}
	}
	g := &generator{t: t}
	g.out.Format = "ndes-testvectors-v1"
	vaultJSON := g.genVault()
	g.genObjects()
	g.genInbox()
	g.genMetadata()
	g.genNegative(vaultJSON)

	data, err := json.MarshalIndent(&g.out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	g.write("vectors.json", append(data, '\n'))
}

func (g *generator) genVault() []byte {
	vk := fixed32("vk")
	salt := fixed("vault/salt", SaltSize)
	nonce := fixed("vault/wrap_nonce", NonceSize)
	keys, err := DeriveVaultKeys(*vk)
	if err != nil {
		g.t.Fatal(err)
	}
	g.keys = keys
	c, kek := newConfig(1, v1KDF, []byte(testPassphrase), vk, salt, nonce, &keys.InboxPub)
	data := c.Marshal()
	unclamped := hkdf32(vk[:], nil, infoInboxX25519)
	g.out.Vault = vaultVector{
		File:               "vault/vault.json",
		Passphrase:         testPassphrase,
		PassphraseHex:      []byte(testPassphrase),
		Salt:               salt,
		T:                  kdfV1T,
		MKiB:               kdfV1MKiB,
		P:                  kdfP,
		KEK:                kek[:],
		VK:                 vk[:],
		WrapNonce:          nonce,
		ConfigAAD:          c.configAAD(),
		WrappedVK:          c.WrappedVK[:],
		KWrap:              keys.Wrap[:],
		KAuth:              keys.InboxAuth[:],
		InboxPrivUnclamped: unclamped[:],
		InboxPriv:          keys.InboxPriv[:],
		InboxPub:           keys.InboxPub[:],
		RecoveryKey:        EncodeRecoveryKey(*vk),
		RecoveryChecksum:   recoveryChecksum(vk),
		VaultJSONHex:       data,
	}
	nfd := "Ra\u0308ksmo\u0308rga\u030as pa\u030a O\u0308land"
	nfc := norm.NFC.String(nfd)
	if nfd == nfc {
		g.t.Fatal("NFD passphrase is already NFC")
	}
	p1, _ := normalizePassphrase(nfd)
	p2, _ := normalizePassphrase(nfc)
	k1, k2 := deriveKEK(p1, &c.Salt, v1KDF), deriveKEK(p2, &c.Salt, v1KDF)
	if k1 != k2 {
		g.t.Fatal("NFD and NFC passphrases give different KEKs")
	}
	pn := &g.out.Vault.PassphraseNormalization
	pn.NFD, pn.NFC, pn.KEK = []byte(nfd), []byte(nfc), k1[:]
	g.write("vault/vault.json", data)
	g.genRecoveryKeys(*vk)
	g.genVaultV2(vk)
	g.genVaultV3(vk)
	return data
}

// v3VectorSecret is the device secret of the bound vector.
func v3VectorSecret() *DeviceSecret {
	var d DeviceSecret
	copy(d[:], fixed("vault_v3/device_secret", DeviceSecretSize))
	return &d
}

// genVaultV3 writes a version 3 (device-bound) vault.json for the same VK
// at the v2 vector's cost (SPEC 4.7).
func (g *generator) genVaultV3(vk *[KeySize]byte) {
	salt := fixed("vault_v3/salt", SaltSize)
	nonce := fixed("vault_v3/wrap_nonce", NonceSize)
	secret := v3VectorSecret()
	c, kek := newConfigBound(3, v2VectorKDF, []byte(testPassphrase), vk, salt, nonce, &g.keys.InboxPub, secret)
	argon := deriveKEK([]byte(testPassphrase), &c.Salt, v2VectorKDF)
	data := c.Marshal()
	g.out.VaultV3 = vaultV3Vector{
		File:         "vault/vault_v3_bound.json",
		Passphrase:   testPassphrase,
		DeviceSecret: secret[:],
		KID:          c.KID[:],
		Salt:         salt,
		T:            int(v2VectorKDF.T),
		MKiB:         int(v2VectorKDF.MKiB),
		P:            kdfP,
		ArgonOut:     argon[:],
		KEK:          kek[:],
		VK:           vk[:],
		WrapNonce:    nonce,
		ConfigAAD:    c.configAAD(),
		WrappedVK:    c.WrappedVK[:],
		InboxPub:     c.InboxPub[:],
		VaultJSONHex: data,
	}
	g.write("vault/vault_v3_bound.json", data)
}

// v2VectorKDF is the cost of the v2 vector: legal, cheap, and different from
// the v1 values in both t and m_kib so a reader that ignores them fails.
var v2VectorKDF = KDFParams{T: 4, MKiB: 98304}

// genVaultV2 writes a version 2 vault.json for the same VK (SPEC 4.2).
func (g *generator) genVaultV2(vk *[KeySize]byte) {
	salt := fixed("vault_v2/salt", SaltSize)
	nonce := fixed("vault_v2/wrap_nonce", NonceSize)
	c, kek := newConfig(2, v2VectorKDF, []byte(testPassphrase), vk, salt, nonce, &g.keys.InboxPub)
	data := c.Marshal()
	g.out.VaultV2 = vaultV2Vector{
		File:         "vault/vault_v2.json",
		Passphrase:   testPassphrase,
		Salt:         salt,
		T:            int(v2VectorKDF.T),
		MKiB:         int(v2VectorKDF.MKiB),
		P:            kdfP,
		KEK:          kek[:],
		VK:           vk[:],
		WrapNonce:    nonce,
		ConfigAAD:    c.configAAD(),
		WrappedVK:    c.WrappedVK[:],
		InboxPub:     c.InboxPub[:],
		VaultJSONHex: data,
	}
	g.write("vault/vault_v2.json", data)
}

// fillEncrypted fills the fields shared by object and inbox vectors.
func fillEncrypted(e *encryptedFile, file []byte, headerLen int, plain []byte, id FileID, fk *[KeySize]byte, meta Metadata, readable string, metaPlain, metaNonce []byte) {
	fkeys := deriveFileKeys(fk)
	ct := file[headerLen:]
	n, _ := chunkCount(int64(len(ct)))
	var chunks []chunkVector
	for i := int64(0); i < n; i++ {
		off := i * StoredChunkSize
		end := min(off+StoredChunkSize, int64(len(ct)))
		nonce := chunkNonce(uint64(i), i == n-1)
		chunks = append(chunks, chunkVector{
			Index:        i,
			Final:        i == n-1,
			Offset:       int64(headerLen) + off,
			PlaintextLen: int(end-off) - TagSize,
			StoredLen:    int(end - off),
			Nonce:        nonce[:],
			Tag:          ct[end-TagSize : end],
		})
	}
	*e = encryptedFile{
		Description:     e.Description,
		File:            e.File,
		Path:            e.Path,
		FileSHA256:      sha(file),
		FileHex:         smallHex(file),
		PlaintextFile:   e.PlaintextFile,
		PlaintextLen:    int64(len(plain)),
		PaddedLen:       PaddedSize(int64(len(plain))),
		PlaintextSHA256: sha(plain),
		PlaintextHex:    smallHex(plain),
		FileID:          id[:],
		FK:              fk[:],
		KContent:        fkeys.content[:],
		KMeta:           fkeys.meta[:],
		Meta:            newMetaFields(meta, readable),
		MetaPlaintext:   metaPlain,
		MetaNonce:       metaNonce,
		MetaAAD:         metaAAD(id),
		MetaBlob:        file[headerLen-len(metaPlain)-metaOverhead : headerLen],
		Header:          file[:headerLen],
		CtTotal:         int64(len(ct)),
		Chunks:          chunks,
	}
}

// makeObjectRaw encrypts plain with fixed values derived from label.
func (g *generator) makeObjectRaw(label string, metaPlain, plain []byte) []byte {
	var buf bytes.Buffer
	err := encryptObject(&buf, g.keys, metaPlain, bytes.NewReader(plain), int64(len(plain)), fixedID(label+"/file_id"),
		fixed32(label+"/fk"), fixed(label+"/wrap_nonce", NonceSize), fixed(label+"/meta_nonce", NonceSize))
	if err != nil {
		g.t.Fatal(err)
	}
	return buf.Bytes()
}

func (g *generator) genObjects() {
	specs := []struct {
		label, desc, readable string
		meta                  Metadata
		plain                 []byte
		raw                   bool // write meta as given, bypassing NFC normalization
	}{
		{"tiny", "Tiny object: 13 bytes, padded to 4096 (one final chunk)", "hello.txt in the root",
			Metadata{Name: "hello.txt", Dir: "", MTime: mtimeNow, MIME: "text/plain", Rev: 1},
			[]byte("Hello, Valv!\n"), false},
		{"multi", "Multi-chunk object: 197842 bytes (3 full chunks plus 1234), padded to 200704 (3 full chunks plus a 4096-byte final chunk)", "Räkning åäö.pdf in Dokument/Kvitton 2026",
			Metadata{Name: "Räkning åäö.pdf", Dir: "Dokument/Kvitton 2026", MTime: mtimeNow + 1, MIME: "application/pdf", Rev: 3},
			pattern(3*ChunkSize+1234, 0), false},
		{"exact", "Exact multiple of the chunk size: 131072 bytes, already a padded size, 2 full chunks, the second is final", "café.bin in Photos/한국",
			Metadata{Name: "café.bin", Dir: "Photos/한국", MTime: mtimeNow + 2, MIME: "application/octet-stream", Rev: 1},
			pattern(2*ChunkSize, 7), false},
		{"empty", "Empty file: 0 bytes, padded to 4096 (one final chunk)", "empty in a/b/c",
			Metadata{Name: "empty", Dir: "a/b/c", MTime: mtimeNow + 3, MIME: "", Rev: 1},
			nil, false},
		{"nfd_name", "Name and dir stored in NFD by another writer: readers accept it, tools warn", "Räksmörgås.txt in Kök, in NFD",
			Metadata{Name: "Ra\u0308ksmo\u0308rga\u030as.txt", Dir: "Ko\u0308k", MTime: -1, MIME: "text/plain", Rev: 2},
			[]byte("NFD"), true},
	}
	for _, s := range specs {
		s.meta.Size = int64(len(s.plain))
		metaPlain, meta, err := EncodeMetadata(s.meta)
		if s.raw {
			meta = s.meta
			metaPlain, err = padMetadata(canonicalMetadataJSON(&meta))
			if meta.IsNFC() {
				g.t.Fatal("raw vector is NFC")
			}
		}
		if err != nil {
			g.t.Fatal(err)
		}
		file := g.makeObjectRaw(s.label, metaPlain, s.plain)
		v := objectVector{WarnNonNFC: !meta.IsNFC()}
		v.Description = s.desc
		v.File = "objects/" + s.label + ".obj"
		v.Path = ObjectPath(fixedID(s.label + "/file_id"))
		v.PlaintextFile = "objects/" + s.label + ".plain"
		headerLen := objectFixedHeader + len(metaPlain) + metaOverhead
		fillEncrypted(&v.encryptedFile, file, headerLen, s.plain, fixedID(s.label+"/file_id"), fixed32(s.label+"/fk"),
			meta, s.readable, metaPlain, fixed(s.label+"/meta_nonce", NonceSize))
		v.WrapNonce = fixed(s.label+"/wrap_nonce", NonceSize)
		v.WrapAAD = wrapAAD(fixedID(s.label + "/file_id"))
		v.WrappedFK = file[34:82]
		g.write(v.File, file)
		g.write(v.PlaintextFile, s.plain)
		g.out.Objects = append(g.out.Objects, v)
	}
}

func (g *generator) genInbox() {
	const label = "inbox"
	plain := pattern(ChunkSize+5, 3)
	meta := Metadata{Name: "scan-0001.pdf", Dir: "Inbox", MTime: mtimeNow + 4, MIME: "application/pdf", Rev: 1, Size: int64(len(plain))}
	metaPlain, meta, err := EncodeMetadata(meta)
	if err != nil {
		g.t.Fatal(err)
	}
	id := fixedID(label + "/file_id")
	ephPriv := fixed32(label + "/eph_priv")
	metaNonce := fixed(label+"/meta_nonce", NonceSize)
	var buf bytes.Buffer
	if err := sealInbox(&buf, &g.keys.InboxPub, g.keys.InboxAuth[:], metaPlain, bytes.NewReader(plain), int64(len(plain)), id, ephPriv, metaNonce); err != nil {
		g.t.Fatal(err)
	}
	file := buf.Bytes()
	ephPub, _ := curve25519.X25519(ephPriv[:], curve25519.Basepoint)
	dh, _ := curve25519.X25519(ephPriv[:], g.keys.InboxPub[:])
	var ep [KeySize]byte
	copy(ep[:], ephPub)
	fk := inboxFK(dh, g.keys.InboxAuth[:], &ep, &g.keys.InboxPub)

	v := inboxVector{}
	v.Description = "Inbox file sealed to inbox_pub: 65541 bytes, padded to 67584 (one full chunk plus a 2048-byte final chunk)"
	v.File = "inbox/inbox.inb"
	v.Path = InboxDir + "/" + InboxName(id)
	v.PlaintextFile = "inbox/inbox.plain"
	headerLen := inboxFixedHeader + len(metaPlain) + metaOverhead
	fillEncrypted(&v.encryptedFile, file, headerLen, plain, id, &fk, meta, "scan-0001.pdf in Inbox", metaPlain, metaNonce)
	v.InboxPub = g.keys.InboxPub[:]
	v.EphPriv = ephPriv[:]
	v.EphPub = ephPub
	v.DH = dh
	v.HKDFSalt = append(append([]byte{}, ephPub...), g.keys.InboxPub[:]...)
	v.KAuth = g.keys.InboxAuth[:]
	v.HKDFIKM = append(append([]byte{}, dh...), g.keys.InboxAuth[:]...)

	wrapNonce := fixed(label+"/ingest_wrap_nonce", NonceSize)
	var obj bytes.Buffer
	if _, _, err := ingestInbox(bytes.NewReader(file), int64(len(file)), id, g.keys, &obj, wrapNonce); err != nil {
		g.t.Fatal(err)
	}
	objBytes := obj.Bytes()
	v.Ingest.File = "inbox/inbox_ingested.obj"
	v.Ingest.FileSHA256 = sha(objBytes)
	v.Ingest.WrapNonce = wrapNonce
	v.Ingest.WrapAAD = wrapAAD(id)
	v.Ingest.WrappedFK = objBytes[34:82]
	v.Ingest.Header = objBytes[:objectFixedHeader+len(metaPlain)+metaOverhead]

	g.write(v.File, file)
	g.write(v.PlaintextFile, plain)
	g.write(v.Ingest.File, objBytes)
	g.out.Inbox = append(g.out.Inbox, v)
}

func (g *generator) genMetadata() {
	ok := func(desc string, m Metadata, readable string) {
		padded, norm, err := EncodeMetadata(m)
		if err != nil {
			g.t.Fatalf("%s: %v", desc, err)
		}
		g.out.Metadata = append(g.out.Metadata, metadataVector{
			Description: desc,
			Input:       newMetaFields(m, readable),
			Canonical:   canonicalMetadataJSON(&norm),
			PaddedLen:   len(padded),
		})
	}
	bad := func(desc string, m Metadata) {
		if _, _, err := EncodeMetadata(m); err == nil {
			g.t.Fatalf("%s: writer accepted it", desc)
		}
		g.out.Metadata = append(g.out.Metadata, metadataVector{Description: desc, Input: newMetaFields(m, ""), Error: "metadata"})
	}
	m := func(name, dir string) Metadata {
		return Metadata{Name: name, Dir: dir, MTime: mtimeNow, MIME: "text/plain", Rev: 1}
	}

	ok("ASCII name in the root", m("notes.txt", ""), "notes.txt")
	ok("Swedish å ä ö (NFC input)", m("Räksmörgås.txt", "Hem/Kök"), "Räksmörgås.txt in Hem/Kök")
	ok("é (NFC input)", m("café.pdf", "Résumé"), "café.pdf in Résumé")
	ok("Hangul syllables (NFC input)", m("한글.txt", "문서"), "한글.txt in 문서")
	ok("NFD input must be written as NFC", m("Ra\u0308ksmo\u0308rga\u030as.txt", "Ko\u0308k/Cafe\u0301"),
		"Räksmörgås.txt in Kök/Café, given in NFD")
	ok("Escapes: quote, backslash, control characters; DEL and / are literal",
		Metadata{Name: "say \"hi\" \\ back\n\ttab\x1f\x7f", Dir: "a/b", MTime: mtimeNow, MIME: "text/x-weird/é", Rev: 1}, "")
	ok("Negative mtime and the largest rev", Metadata{Name: "old.txt", MTime: -1, Rev: 9223372036854775807}, "")
	ok("Size 1 TiB", Metadata{Name: "big.bin", MTime: mtimeNow, MIME: "application/octet-stream", Rev: 1, Size: 1 << 40}, "")
	ok("Largest size, 2^60", Metadata{Name: "max.bin", MTime: 0, Rev: 1, Size: MaxPlaintextSize}, "")
	empty := Metadata{Name: "", MTime: 0, Rev: 1}
	base := len(canonicalMetadataJSON(&empty))
	ok("Canonical JSON exactly 512 bytes: no padding added",
		Metadata{Name: strings.Repeat("a", metaBlock-base), MTime: 0, Rev: 1}, "")
	ok("Canonical JSON 513 bytes: padded to 1024",
		Metadata{Name: strings.Repeat("a", metaBlock-base+1), MTime: 0, Rev: 1}, "")

	bad("Empty name", m("", ""))
	bad("Name is .", m(".", ""))
	bad("Name is ..", m("..", ""))
	bad("Name contains /", m("a/b", ""))
	bad("Name contains NUL", m("a\x00b", ""))
	bad("Name is invalid UTF-8", m("a\xffb", ""))
	bad("Dir has an empty component", m("x", "a//b"))
	bad("Dir has a leading slash", m("x", "/a"))
	bad("Dir has a trailing slash", m("x", "a/"))
	bad("Dir has a .. component", m("x", "a/../b"))
	bad("Dir has a . component", m("x", "./a"))
	bad("rev 0", Metadata{Name: "x", MTime: mtimeNow, Rev: 0})
	bad("Negative size", Metadata{Name: "x", MTime: mtimeNow, Rev: 1, Size: -1})
	bad("Size above 2^60", Metadata{Name: "x", MTime: mtimeNow, Rev: 1, Size: MaxPlaintextSize + 1})
	bad("Padded metadata larger than 65536 bytes", m(strings.Repeat("a", MaxMetaPadded), ""))
}

func (g *generator) negative(name, kind, desc, expect string, data []byte) *negativeVector {
	file := "negative/" + name + map[string]string{"vault": ".json", "object": ".obj", "inbox": ".inb"}[kind]
	g.write(file, data)
	nv := negativeVector{Name: name, Description: desc, Kind: kind, File: file, Expect: expect}
	if kind != "vault" {
		// Default: the path the header's file_id asks for.
		var id FileID
		copy(id[:], data[6:22])
		if kind == "object" {
			nv.Path = ObjectPath(id)
		} else {
			nv.Path = InboxDir + "/" + InboxName(id)
		}
	}
	g.out.Negative = append(g.out.Negative, nv)
	return &g.out.Negative[len(g.out.Negative)-1]
}

func flip(b []byte, at int) []byte {
	c := bytes.Clone(b)
	c[at] ^= 0x01
	return c
}

func (g *generator) objectBytes(i int) []byte {
	data, err := os.ReadFile(filepath.Join(vectorDir, g.out.Objects[i].File))
	if err != nil {
		g.t.Fatal(err)
	}
	return data
}

// genNegativeV2 writes the version 2 vault.json cases (SPEC 4.2).
func (g *generator) genNegativeV2() {
	v2 := g.out.VaultV2.VaultJSONHex
	vault := func(name, desc, expect string, data []byte) {
		g.negative(name, "vault", desc, expect, data).Passphrase = testPassphrase
	}
	replace := func(in []byte, old, new string) []byte {
		if !bytes.Contains(in, []byte(old)) {
			g.t.Fatalf("vault.json has no %q", old)
		}
		return bytes.Replace(in, []byte(old), []byte(new), 1)
	}
	t, m := `"t": 4`, `"m_kib": 98304`
	pre := " rejected before the KDF runs"
	vault("vault_v2_t_below", "v2, t = 2 (floor 3):"+pre, "unsupported", replace(v2, t, `"t": 2`))
	vault("vault_v2_t_above", "v2, t = 11 (ceiling 10):"+pre, "unsupported", replace(v2, t, `"t": 11`))
	vault("vault_v2_t_wraps", "v2, t = 2^32 + 4 (4 if truncated to 32 bits):"+pre, "unsupported", replace(v2, t, `"t": 4294967300`))
	vault("vault_v2_t_negative", "v2, t = -4:"+pre, "unsupported", replace(v2, t, `"t": -4`))
	vault("vault_v2_m_kib_below", "v2, m_kib = 65535 (floor 65536):"+pre, "unsupported", replace(v2, m, `"m_kib": 65535`))
	vault("vault_v2_m_kib_above", "v2, m_kib = 4194305 (ceiling 4194304, 4 GiB):"+pre, "unsupported", replace(v2, m, `"m_kib": 4194305`))
	vault("vault_v2_m_kib_wraps", "v2, m_kib = 2^32 + 98304 (98304 if truncated to 32 bits):"+pre, "unsupported",
		replace(v2, m, `"m_kib": 4295065600`))
	vault("vault_v2_p", "v2, p = 2:"+pre, "unsupported", replace(v2, `"p": 1`, `"p": 2`))
	vault("vault_v2_alg", "v2, alg = argon2i:"+pre, "unsupported", replace(v2, `"argon2id"`, `"argon2i"`))
	vault("vault_v2_tampered_t", "v2, t raised to 5 within the bounds: the KDF runs, unwrap fails (t is in config_aad and the KEK)",
		"wrong_passphrase", replace(v2, t, `"t": 5`))
	vault("vault_v2_tampered_m_kib", "v2, m_kib lowered to 65536 within the bounds: unwrap fails", "wrong_passphrase",
		replace(v2, m, `"m_kib": 65536`))
	vault("vault_v2_relabelled_v1", "The v2 vault.json with v = 1: v1 rejects its KDF parameters before the KDF runs", "unsupported",
		replace(v2, `"v": 2`, `"v": 1`))
	vault("vault_v2_noncanonical", "v2 with t written as 04: not the canonical writer format", "malformed", replace(v2, t, `"t": 04`))

	// A v2 vault at exactly the v1 cost, relabelled v = 1: v1 accepts the
	// parameters, so only the label in config_aad stops the downgrade.
	floor, _ := newConfig(2, v1KDF, []byte(testPassphrase), &g.keys.VK, fixed("negative/v2_floor_salt", SaltSize),
		fixed("negative/v2_floor_nonce", NonceSize), &g.keys.InboxPub)
	vault("vault_v2_floor_relabelled_v1", "A v2 vault.json at t = 3, m_kib = 65536 relabelled v = 1: parses as v1, but wrapped_vk was sealed with the v2 config_aad label",
		"wrong_passphrase", replace(floor.Marshal(), `"v": 2`, `"v": 1`))
}

// genNegativeV3 writes the version 3 (device-bound) vault.json cases (SPEC 4.7).
func (g *generator) genNegativeV3() {
	v3 := g.out.VaultV3.VaultJSONHex
	v2 := g.out.VaultV2.VaultJSONHex
	secret := v3VectorSecret()
	var other DeviceSecret
	copy(other[:], fixed("negative/v3_other_device_secret", DeviceSecretSize))
	vault := func(name, desc, expect string, data []byte, s *DeviceSecret) {
		nv := g.negative(name, "vault", desc, expect, data)
		nv.Passphrase = testPassphrase
		if s != nil {
			nv.DeviceSecret = bytes.Clone(s[:])
		}
	}
	replace := func(in []byte, old, new string) []byte {
		if !bytes.Contains(in, []byte(old)) {
			g.t.Fatalf("vault.json has no %q", old)
		}
		return bytes.Replace(in, []byte(old), []byte(new), 1)
	}
	kid := secret.KID()
	otherKID := other.KID()
	bindLine := "  \"bind\": { \"kid\": \"" + b64.EncodeToString(kid[:]) + "\" },\n"
	withSecret := " (with the right device secret)"

	vault("vault_v3_no_device_secret", "Correct bound vault.json, correct passphrase, no device secret: refused before the KDF runs",
		"device_bound", v3, nil)
	vault("vault_v3_wrong_device_secret", "Correct bound vault.json, correct passphrase, another device secret (its kid differs): refused before the KDF runs",
		"device_bound", v3, &other)
	vault("vault_v3_wrong_passphrase", "Correct bound vault.json and device secret, wrong passphrase", "wrong_passphrase", v3, secret)
	g.out.Negative[len(g.out.Negative)-1].Passphrase = "wrong passphrase"
	vault("vault_v3_bind_stripped", "The bound vault.json with bind removed and v = 2: parses as v2, but wrapped_vk was sealed under the device-bound KEK and the v3 config_aad"+withSecret,
		"wrong_passphrase", replace(replace(v3, bindLine, ""), `"v": 3`, `"v": 2`), secret)
	vault("vault_v3_bind_stripped_no_secret", "The same stripped file without any device secret: still not an unbound vault",
		"wrong_passphrase", replace(replace(v3, bindLine, ""), `"v": 3`, `"v": 2`), nil)
	vault("vault_v3_missing_bind", "v = 3 without bind", "malformed", replace(v3, bindLine, ""), secret)
	vault("vault_v3_relabelled_v2", "The bound vault.json with v = 2 and bind kept: bind is only allowed in version 3", "malformed",
		replace(v3, `"v": 3`, `"v": 2`), secret)
	vault("vault_v2_relabelled_v3", "The v2 vault.json with v = 3 and a bind for the device secret: parses, but wrapped_vk was sealed with the v2 label and without the device secret",
		"wrong_passphrase", replace(replace(v2, `"v": 2`, `"v": 3`), "  \"wrapped_vk\"", strings.TrimSuffix(bindLine, "\n")+"\n  \"wrapped_vk\""), secret)
	vault("vault_v3_tampered_kid", "bind.kid replaced by the kid of another device secret, opened with that secret: the kid check passes, unwrap fails (kid is in config_aad, the secret in the KEK)",
		"wrong_passphrase", replace(v3, b64.EncodeToString(kid[:]), b64.EncodeToString(otherKID[:])), &other)
	vault("vault_v3_kid_short", "bind.kid decodes to 15 bytes", "malformed",
		replace(v3, b64.EncodeToString(kid[:]), b64.EncodeToString(kid[:15])), secret)
	vault("vault_v3_bind_extra_key", "bind has a second key", "malformed",
		replace(v3, "\" },\n  \"wrapped_vk\"", "\", \"x\": \"\" },\n  \"wrapped_vk\""), secret)
	vault("vault_v3_t_above", "v3, t = 11 (ceiling 10): rejected before the KDF runs", "unsupported",
		replace(v3, `"t": 4`, `"t": 11`), secret)
}

func (g *generator) genNegative(vaultJSON []byte) {
	// vault.json
	vault := func(name, desc, expect string, data []byte, pass string) {
		g.negative(name, "vault", desc, expect, data).Passphrase = pass
	}
	other := fixed32("negative/other_inbox_pub")
	replace := func(old, new string) []byte {
		if !bytes.Contains(vaultJSON, []byte(old)) {
			g.t.Fatalf("vault.json has no %q", old)
		}
		return bytes.Replace(vaultJSON, []byte(old), []byte(new), 1)
	}
	c, _ := ParseConfig(vaultJSON)
	vault("vault_wrong_passphrase", "Correct vault.json, wrong passphrase", "wrong_passphrase", vaultJSON, "wrong passphrase")
	vault("vault_tampered_inbox_pub", "inbox_pub replaced (it is in config_aad)", "wrong_passphrase",
		replace(b64.EncodeToString(c.InboxPub[:]), b64.EncodeToString(other[:])), testPassphrase)
	vault("vault_tampered_salt", "salt replaced", "wrong_passphrase",
		replace(b64.EncodeToString(c.Salt[:]), b64.EncodeToString(fixed("negative/other_salt", SaltSize))), testPassphrase)
	vault("vault_kdf_t", "t = 2: rejected before the KDF runs", "unsupported", replace(`"t": 3`, `"t": 2`), testPassphrase)
	vault("vault_kdf_m_kib", "m_kib = 32768: rejected before the KDF runs", "unsupported",
		replace(`"m_kib": 65536`, `"m_kib": 32768`), testPassphrase)
	vault("vault_version", "v = 4", "unsupported", replace(`"v": 1`, `"v": 4`), testPassphrase)
	vault("vault_v1_relabelled_v3", "The v1 vault.json with v = 3 and no bind: version 3 requires bind", "malformed",
		replace(`"v": 1`, `"v": 3`), testPassphrase)
	vault("vault_version_0", "v = 0", "unsupported", replace(`"v": 1`, `"v": 0`), testPassphrase)
	vault("vault_v1_t_4", "v1 with t = 4: legal in v2, but v1 takes only t = 3; rejected before the KDF runs", "unsupported",
		replace(`"t": 3`, `"t": 4`), testPassphrase)
	vault("vault_v1_m_kib_1gib", "v1 with m_kib = 1048576: legal in v2, but v1 takes only 65536; rejected before the KDF runs", "unsupported",
		replace(`"m_kib": 65536`, `"m_kib": 1048576`), testPassphrase)
	vault("vault_v1_relabelled_v2", "The v1 vault.json with v = 2: parses as v2, but wrapped_vk was sealed with the v1 config_aad label", "wrong_passphrase",
		replace(`"v": 1`, `"v": 2`), testPassphrase)
	vault("vault_noncanonical", "Extra whitespace: not the canonical writer format", "malformed",
		replace(`"v": 1,`, `"v":  1,`), testPassphrase)
	vault("vault_unknown_key", "Unknown key", "malformed", replace("{\n", "{\n  \"x\": 1,\n"), testPassphrase)
	mismatch, _ := newConfig(1, v1KDF, []byte(testPassphrase), &g.keys.VK, c.Salt[:], fixed("negative/mismatch_nonce", NonceSize), other)
	vault("vault_inbox_pub_mismatch", "wrapped_vk opens (inbox_pub is in its AAD) but inbox_pub is not the one derived from VK",
		"inbox_key_mismatch", mismatch.Marshal(), testPassphrase)
	g.genNegativeV2()
	g.genNegativeV3()

	// Objects. multi = 197842 bytes padded to 200704: 3 full chunks + a 4096-byte final chunk.
	tiny, multi, exact := g.objectBytes(0), g.objectBytes(1), g.objectBytes(2)
	h := len(g.out.Objects[1].Header)
	obj := func(name, desc, expect string, data []byte) { g.negative(name, "object", desc, expect, data) }
	obj("obj_flipped_chunk_bit", "One bit flipped in chunk 1", "auth", flip(multi, h+StoredChunkSize+100))
	obj("obj_flipped_meta_bit", "One bit flipped in meta_blob ciphertext", "auth", flip(multi, objectFixedHeader+20))
	obj("obj_flipped_wrapped_fk", "One bit flipped in wrapped_fk", "auth", flip(multi, 40))
	obj("obj_wrong_file_id", "file_id in the header changed (it is in wrap_aad)", "auth", flip(multi, 6))
	obj("obj_tampered_version", "Header version byte set to 3", "unsupported", setByte(multi, 4, 3))
	obj("obj_tampered_kind", "Header kind byte set to 2 (inbox)", "malformed", setByte(multi, 5, 2))
	obj("obj_tampered_magic", "Magic changed", "malformed", setByte(multi, 0, 'X'))
	obj("obj_bad_meta_len", "meta_len + 1: not 28 plus a multiple of 512", "malformed", addMetaLen(multi, 82, 1))
	obj("obj_meta_len_shifted", "meta_len + 512 with 512 bytes appended: passes the bounds and structural checks, meta_blob then fails", "auth",
		addMetaLen(concat(multi, make([]byte, 512)), 82, 512))
	obj("obj_truncated_final_chunk", "Last 10 bytes removed: the stored length is no longer a padded size", "malformed", multi[:len(multi)-10])
	obj("obj_truncated_at_chunk_boundary", "Final chunk removed: 196608 is a padded size, but not the one the metadata size (197842) gives", "malformed",
		multi[:h+3*StoredChunkSize])
	obj("obj_dropped_middle_chunk", "Chunk 1 removed: the stored length no longer matches the metadata size", "malformed",
		concat(multi[:h+StoredChunkSize], multi[h+2*StoredChunkSize:]))
	obj("obj_swapped_chunks", "Chunks 0 and 1 swapped", "auth",
		concat(multi[:h], multi[h+StoredChunkSize:h+2*StoredChunkSize], multi[h:h+StoredChunkSize], multi[h+2*StoredChunkSize:]))
	th := len(g.out.Objects[0].Header)
	obj("obj_ct_less_than_16", "Structural: ct_total = 10 (< 16)", "malformed", tiny[:th+10])
	obj("obj_ct_zero", "Structural: header only, ct_total = 0 (< 16)", "malformed", tiny[:th])
	obj("obj_ct_residue_5", "Structural: 2 full chunks + 5 bytes (ct_total mod 65552 = 5)", "malformed",
		concat(exact, fixed("negative/residue", 5)))
	g.negativePadding(obj)
	obj("obj_empty_final_after_full", "Structural: one full chunk then a correctly encrypted empty final chunk (ct_total mod 65552 = 16)",
		"malformed", g.emptyFinalAfterFull())

	// Metadata, each in an otherwise valid object.
	j := `{"name":"a.txt","dir":"","mtime":1792310400000000000,"mime":"text/plain","rev":1,"size":1}`
	meta := func(name, desc, plainJSON string, padTo int, padByte byte) {
		p := []byte(plainJSON)
		if padTo == 0 {
			padTo = (len(p) + metaBlock - 1) / metaBlock * metaBlock
		}
		p = append(p, bytes.Repeat([]byte{padByte}, padTo-len(p))...)
		data := g.makeObjectRaw("negative/"+name, p, []byte("x"))
		g.negative(name, "object", desc, "metadata", data).MetaPlaintext = p
	}
	sub := func(old, new string) string {
		if !strings.Contains(j, old) {
			g.t.Fatalf("no %q", old)
		}
		return strings.Replace(j, old, new, 1)
	}
	meta("meta_duplicate_key", "name appears twice", sub(`"dir"`, `"name":"b.txt","dir"`), 0, ' ')
	meta("meta_invalid_utf8", "Invalid UTF-8 byte in name", sub("a.txt", "a\xff.txt"), 0, ' ')
	meta("meta_wrong_key_order", "dir before name", `{"dir":"","name":"a.txt","mtime":1792310400000000000,"mime":"text/plain","rev":1,"size":1}`, 0, ' ')
	meta("meta_extra_key", "Unknown key x", sub(`"size":1}`, `"size":1,"x":1}`), 0, ' ')
	meta("meta_missing_key", "No size", sub(`,"size":1}`, `}`), 0, ' ')
	meta("meta_missing_rev", "No rev", sub(`,"rev":1`, ``), 0, ' ')
	meta("meta_escaped_slash", "dir written as a\\/b", sub(`"dir":""`, `"dir":"a\/b"`), 0, ' ')
	meta("meta_uppercase_escape", "\\u001F with uppercase hex", sub("a.txt", `a\u001Fb`), 0, ' ')
	meta("meta_needless_escape", "\\u0041 for A", sub("a.txt", "\\u0041.txt"), 0, ' ')
	meta("meta_float_mtime", "mtime with a fraction", sub("1792310400000000000", "1792310400000000000.0"), 0, ' ')
	meta("meta_exponent_mtime", "mtime with an exponent", sub("1792310400000000000", "1.7923104e18"), 0, ' ')
	meta("meta_leading_zero", "rev written as 01", sub(`"rev":1`, `"rev":01`), 0, ' ')
	meta("meta_negative_zero", "mtime written as -0", sub("1792310400000000000", "-0"), 0, ' ')
	meta("meta_int64_overflow", "mtime above int64 max", sub("1792310400000000000", "9223372036854775808"), 0, ' ')
	meta("meta_whitespace", "Space after a colon", sub(`"name":"a.txt"`, `"name": "a.txt"`), 0, ' ')
	meta("meta_non_space_padding", "Padded with 0x00 instead of spaces", j, 0, 0x00)
	meta("meta_non_minimal_padding", "Padded to 1024 bytes when 512 is enough", j, 1024, ' ')
	meta("meta_empty_name", "Empty name", sub(`"name":"a.txt"`, `"name":""`), 0, ' ')
	meta("meta_dotdot_dir", "dir component ..", sub(`"dir":""`, `"dir":"a/../b"`), 0, ' ')
	meta("meta_rev_zero", "rev 0", sub(`"rev":1`, `"rev":0`), 0, ' ')
	meta("meta_rev_negative", "rev -1", sub(`"rev":1`, `"rev":-1`), 0, ' ')
	meta("meta_size_negative", "size -1", sub(`"size":1`, `"size":-1`), 0, ' ')
	meta("meta_size_too_large", "size 2^60 + 1", sub(`"size":1`, `"size":1152921504606846977`), 0, ' ')
	meta("meta_size_before_rev", "size and rev swapped", `{"name":"a.txt","dir":"","mtime":1792310400000000000,"mime":"text/plain","size":1,"rev":1}`, 0, ' ')

	// Paths (SPEC 4.1), using the valid tiny object.
	tinyID := fixedID("tiny/file_id")
	renamedID := fixedID("negative/renamed")
	g.negative("path_renamed_object", "object", "Valid object stored under another file_id's name", "path", tiny).Path = ObjectPath(renamedID)
	wrongPrefix := "ff"
	if tinyID.String()[:2] == wrongPrefix {
		wrongPrefix = "00"
	}
	g.negative("path_wrong_prefix", "object", "Valid object in the wrong prefix directory", "path", tiny).Path =
		ObjectsDir + "/" + wrongPrefix + "/" + tinyID.String() + ObjectExt
	upper := strings.ToUpper(tinyID.String())
	if upper == tinyID.String() {
		g.t.Fatal("tiny file_id has no letters")
	}
	g.negative("path_uppercase_name", "object", "Valid object whose name uses uppercase hex", "path", tiny).Path =
		ObjectsDir + "/" + upper[:2] + "/" + upper + ObjectExt

	// Inbox. 1 full chunk + 5-byte final chunk.
	inb, err := os.ReadFile(filepath.Join(vectorDir, g.out.Inbox[0].File))
	if err != nil {
		g.t.Fatal(err)
	}
	ih := len(g.out.Inbox[0].Header)
	in := func(name, desc, expect string, data []byte) *negativeVector {
		return g.negative(name, "inbox", desc, expect, data)
	}
	in("inb_flipped_chunk_bit", "One bit flipped in chunk 0", "auth", flip(inb, ih+10))
	in("inb_no_k_auth", "Sealed by someone with only inbox_pub: FK from DH alone, without K_auth", "auth", g.forgedInbox("negative/inb_no_k_auth", nil))
	in("inb_wrong_k_auth", "Sealed with a wrong K_auth", "auth", g.forgedInbox("negative/inb_wrong_k_auth", fixed("negative/wrong_k_auth", KeySize)))
	in("inb_flipped_eph_pub", "One bit flipped in eph_pub: different FK, meta_blob fails", "auth", flip(inb, 30))
	in("inb_zero_eph_pub", "eph_pub all zeros: X25519 result is all zero", "malformed", zeroRange(inb, 22, 54))
	in("inb_tampered_kind", "Header kind byte set to 1 (object)", "malformed", setByte(inb, 5, 1))
	in("inb_ct_residue_11", "Structural: last 10 bytes removed, the final chunk is 2038 bytes and the stored length is not a padded size", "malformed", inb[:len(inb)-10])
	in("path_renamed_inbox", "Valid inbox file stored under another file_id's name", "path", inb).Path =
		InboxDir + "/" + InboxName(renamedID)
}

// sealedObject builds an object with the fixed values for label whose stored
// plaintext is exactly stored (no padding is added) and whose metadata says
// size. finalFlag decides each chunk's nonce flag (nil: the last chunk).
func (g *generator) sealedObject(label string, size int64, stored []byte, finalFlag func(i, n int) bool) []byte {
	metaPlain, _, err := EncodeMetadata(Metadata{Name: "x", MTime: mtimeNow, Rev: 1, Size: size})
	if err != nil {
		g.t.Fatal(err)
	}
	head := g.makeObjectRaw(label, metaPlain, nil)[:objectFixedHeader+len(metaPlain)+metaOverhead]
	fkeys := deriveFileKeys(fixed32(label + "/fk"))
	id := fixedID(label + "/file_id")
	out := bytes.Clone(head)
	n := (len(stored) + ChunkSize - 1) / ChunkSize
	for i := 0; i < n; i++ {
		final := i == n-1
		if finalFlag != nil {
			final = finalFlag(i, n)
		}
		nonce := chunkNonce(uint64(i), final)
		out = append(out, seal(&fkeys.content, nonce[:], stored[i*ChunkSize:min(len(stored), (i+1)*ChunkSize)], id[:])...)
	}
	return out
}

// negativePadding adds the padding rules (SPEC 5.3): each file is otherwise
// well formed and correctly encrypted.
func (g *generator) negativePadding(obj func(name, desc, expect string, data []byte)) {
	zeros := func(n int) []byte { return make([]byte, n) }
	obj("obj_final_flag_clear", "Correct padded layout, but the only chunk was encrypted with the final flag clear", "auth",
		g.sealedObject("negative/obj_final_flag_clear", 5, zeros(4096), func(int, int) bool { return false }))
	obj("obj_unpadded_below_min", "Content stored without padding: 100 bytes, below the 4096-byte minimum", "malformed",
		g.sealedObject("negative/obj_unpadded_below_min", 100, pattern(100, 5), nil))
	obj("obj_unpadded_not_padme", "Content stored without padding: 5000 bytes is not a padded size (the next one is 5120)", "malformed",
		g.sealedObject("negative/obj_unpadded_not_padme", 5000, pattern(5000, 5), nil))
	obj("obj_size_bucket_mismatch", "Stored length 4096 is a padded size, but the metadata size 5000 pads to 5120", "malformed",
		g.sealedObject("negative/obj_size_bucket_mismatch", 5000, zeros(4096), nil))
	nz := zeros(4096)
	nz[4000] = 1
	obj("obj_nonzero_padding", "Metadata size 100, one non-zero byte at offset 4000 in the padding", "malformed",
		g.sealedObject("negative/obj_nonzero_padding", 100, nz, nil))
	nz = zeros(4096)
	nz[100] = 1
	obj("obj_nonzero_padding_after_content", "Metadata size 100, one non-zero byte at offset 100, the first padding byte", "malformed",
		g.sealedObject("negative/obj_nonzero_padding_after_content", 100, nz, nil))
}

// forgedInbox seals a valid-looking inbox file with kAuth instead of the
// vault's K_auth (nil: none at all).
func (g *generator) forgedInbox(label string, kAuth []byte) []byte {
	metaPlain, _, _ := EncodeMetadata(Metadata{Name: "invoice.pdf", MTime: mtimeNow, MIME: "application/pdf", Rev: 1, Size: 100})
	var buf bytes.Buffer
	err := sealInbox(&buf, &g.keys.InboxPub, kAuth, metaPlain, bytes.NewReader(pattern(100, 9)), 100,
		fixedID(label+"/file_id"), fixed32(label+"/eph_priv"), fixed(label+"/meta_nonce", NonceSize))
	if err != nil {
		g.t.Fatal(err)
	}
	return buf.Bytes()
}

// genRecoveryKeys writes valid and invalid recovery key inputs.
func (g *generator) genRecoveryKeys(vk [KeySize]byte) {
	rk := EncodeRecoveryKey(vk)
	flat := strings.ReplaceAll(rk, "-", "")
	ok := func(desc, in string) {
		if got, err := DecodeRecoveryKey(in); err != nil || got != vk {
			g.t.Fatalf("%s: %v", desc, err)
		}
		g.out.RecoveryKeys = append(g.out.RecoveryKeys, recoveryVector{Description: desc, Input: in, VK: vk[:]})
	}
	bad := func(desc, in, class string) {
		_, err := DecodeRecoveryKey(in)
		if got := errorClass(err); got != class {
			g.t.Fatalf("%s: got %s, want %s", desc, got, class)
		}
		g.out.RecoveryKeys = append(g.out.RecoveryKeys, recoveryVector{Description: desc, Input: in, Error: class})
	}
	ok("Canonical form", rk)
	ok("Lowercase, spaces instead of hyphens", strings.ToLower(strings.ReplaceAll(rk, "-", " ")))
	ok("No separators", flat)
	other := byte('A')
	if flat[10] == 'A' {
		other = 'B'
	}
	bad("One character changed", flat[:10]+string(other)+flat[11:], "recovery_typo")
	swapAt := -1
	for i := 0; i+1 < len(flat); i++ {
		if flat[i] != flat[i+1] {
			swapAt = i
			break
		}
	}
	bad("Two adjacent characters swapped", flat[:swapAt]+string(flat[swapAt+1])+string(flat[swapAt])+flat[swapAt+2:], "recovery_typo")
	bad("Old 52-character format (no checksum)", flat[:52], "malformed")
	bad("One character missing", flat[:55], "malformed")
	bad("Digit 1 is not in the alphabet", "1"+flat[1:], "malformed")
	// Only ASCII is case-folded: dotless i and long s must not become I and S.
	if i := strings.IndexAny(flat, "IS"); i >= 0 {
		repl := map[byte]string{'I': "\u0131", 'S': "\u017f"}[flat[i]]
		bad("Non-ASCII look-alike of "+string(flat[i]), flat[:i]+repl+flat[i+1:], "malformed")
	} else {
		g.t.Fatal("fixed recovery key has neither I nor S")
	}
}

// emptyFinalAfterFull builds an object whose content is one full non-final
// chunk followed by a correctly encrypted empty final chunk.
func (g *generator) emptyFinalAfterFull() []byte {
	const label = "negative/obj_empty_final_after_full"
	metaPlain, _, _ := EncodeMetadata(Metadata{Name: "x", MTime: mtimeNow, Rev: 1, Size: ChunkSize})
	plain := pattern(ChunkSize, 1)
	full := g.makeObjectRaw(label, metaPlain, plain)
	h := objectFixedHeader + len(metaPlain) + metaOverhead
	fkeys := deriveFileKeys(fixed32(label + "/fk"))
	id := fixedID(label + "/file_id")
	n0 := chunkNonce(0, false)
	n1 := chunkNonce(1, true)
	c0 := seal(&fkeys.content, n0[:], plain, id[:])
	c1 := seal(&fkeys.content, n1[:], nil, id[:])
	return concat(full[:h], c0, c1)
}

func setByte(b []byte, at int, v byte) []byte {
	c := bytes.Clone(b)
	c[at] = v
	return c
}

func addMetaLen(b []byte, at int, d uint32) []byte {
	c := bytes.Clone(b)
	binary.BigEndian.PutUint32(c[at:], binary.BigEndian.Uint32(c[at:])+d)
	return c
}

func zeroRange(b []byte, from, to int) []byte {
	c := bytes.Clone(b)
	clear(c[from:to])
	return c
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
