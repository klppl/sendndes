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
	sum := sha256.Sum256([]byte("ndes-testvector-v4/" + label))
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

func fixedDevice(label string) DeviceID { return DeviceID(fixedID("device/" + label)) }

// pattern is the plaintext of the content vectors: byte i is (i+seed) mod 251.
func pattern(n int, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i + seed) % 251)
	}
	return b
}

const mtimeNow = 1792310400123456789 // 2026-10-18, above 2^53

// vectorKDF is the cost of the vault vectors: the real floor and default,
// so every implementation's floor is tested.
var vectorKDF = DefaultKDF()

// normKDF is the cost of the passphrase normalization vector, a KDF-only
// vector that is not a vault.json.
var normKDF = KDFParams{T: 3, MKiB: KDFTestMinMKiB}

type generator struct {
	t     *testing.T
	keys  *VaultKeys
	state *State
	out   vectorFile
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
	kdfFloorMKiB = KDFMinMKiB
	for _, dir := range []string{"vault", "objects", "inbox", "state", "negative"} {
		if err := os.RemoveAll(filepath.Join(vectorDir, dir)); err != nil {
			t.Fatal(err)
		}
	}
	g := &generator{t: t}
	g.out.Format = "ndes-testvectors-v4"
	g.genVault()
	g.genDevices()
	g.genState()
	g.genObjects()
	g.genInbox()
	g.genMetadata()
	g.genNegative()

	data, err := json.MarshalIndent(&g.out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	g.write("vectors.json", append(data, '\n'))
}

func (g *generator) genVault() {
	vk := fixed32("vk")
	salt := fixed("vault/salt", SaltSize)
	nonce := fixed("vault/wrap_nonce", NonceSize)
	keys, err := DeriveVaultKeys(*vk)
	if err != nil {
		g.t.Fatal(err)
	}
	g.keys = keys
	c, kek := newConfig(vectorKDF, []byte(testPassphrase), vk, salt, nonce, nil)
	data := c.Marshal()
	unclamped := hkdf32(vk[:], nil, infoInboxX25519)
	g.out.Vault = vaultVector{
		File:               "vault/vault.json",
		Passphrase:         testPassphrase,
		PassphraseHex:      []byte(testPassphrase),
		Salt:               salt,
		T:                  int(vectorKDF.T),
		MKiB:               int(vectorKDF.MKiB),
		P:                  kdfP,
		KEK:                kek[:],
		VK:                 vk[:],
		WrapNonce:          nonce,
		ConfigAAD:          c.configAAD(),
		WrappedVK:          c.WrappedVK[:],
		KWrap:              keys.Wrap[:],
		KState:             keys.State[:],
		InboxPrivUnclamped: unclamped[:],
		InboxPriv:          keys.InboxPriv[:],
		InboxPub:           keys.InboxPub[:],
		RecoveryKey:        EncodeRecoveryKey(*vk),
		RecoveryChecksum:   recoveryChecksum(vk),
		VaultJSONHex:       data,
	}
	nfd := "Räksmörgås på Öland"
	nfc := norm.NFC.String(nfd)
	if nfd == nfc {
		g.t.Fatal("NFD passphrase is already NFC")
	}
	nsalt := fixed("vault/normalization_salt", SaltSize)
	var ns [SaltSize]byte
	copy(ns[:], nsalt)
	p1, _ := normalizePassphrase(nfd)
	p2, _ := normalizePassphrase(nfc)
	k1, k2 := deriveKEK(p1, &ns, normKDF), deriveKEK(p2, &ns, normKDF)
	if k1 != k2 {
		g.t.Fatal("NFD and NFC passphrases give different KEKs")
	}
	pn := &g.out.Vault.PassphraseNormalization
	pn.NFD, pn.NFC, pn.Salt, pn.T, pn.MKiB, pn.KEK = []byte(nfd), []byte(nfc), nsalt, int(normKDF.T), int(normKDF.MKiB), k1[:]
	g.write("vault/vault.json", data)
	g.genRecoveryKeys(*vk)
	g.genBound(vk)
}

// boundSecret is the device secret of the bound vector.
func boundSecret() *DeviceSecret {
	var d DeviceSecret
	copy(d[:], fixed("vault_bound/device_secret", DeviceSecretSize))
	return &d
}

// genBound writes a device-bound vault.json for the same VK (SPEC 4.7).
func (g *generator) genBound(vk *[KeySize]byte) {
	salt := fixed("vault_bound/salt", SaltSize)
	nonce := fixed("vault_bound/wrap_nonce", NonceSize)
	secret := boundSecret()
	c, kek := newConfig(vectorKDF, []byte(testPassphrase), vk, salt, nonce, secret)
	argon := deriveKEK([]byte(testPassphrase), &c.Salt, vectorKDF)
	data := c.Marshal()
	g.out.VaultBound = boundVector{
		File:         "vault/vault_bound.json",
		Passphrase:   testPassphrase,
		DeviceSecret: secret[:],
		KID:          c.KID[:],
		Salt:         salt,
		T:            int(vectorKDF.T),
		MKiB:         int(vectorKDF.MKiB),
		P:            kdfP,
		ArgonOut:     argon[:],
		KEK:          kek[:],
		VK:           vk[:],
		WrapNonce:    nonce,
		ConfigAAD:    c.configAAD(),
		WrappedVK:    c.WrappedVK[:],
		VaultJSONHex: data,
	}
	g.write("vault/vault_bound.json", data)
}

// The devices of the vector vault: phone and tablet are known, laptop is
// revoked, stranger has no device record.
var vectorDevices = []string{"phone", "laptop", "tablet", "stranger"}

func (g *generator) genDevices() {
	for _, l := range vectorDevices {
		d := fixedDevice(l)
		k := g.keys.SenderKey(d)
		g.out.Devices = append(g.out.Devices, deviceVector{DeviceID: d[:], Label: l, KAuth: k[:]})
	}
}

// replayInboxID is the inbox file whose ingest id is tombstoned.
func replayInboxID() FileID { return fixedID("inbox_replay/file_id") }

func (g *generator) genState() {
	g.state = &State{}
	rec := func(label, desc string, r Record) {
		id := fixedID("state/" + label + "/record_id")
		nonce := fixed("state/"+label+"/nonce", NonceSize)
		data, err := sealRecord(g.keys, r, id, nonce)
		if err != nil {
			g.t.Fatal(err)
		}
		plain, _ := r.encode()
		v := recordVector{
			Description: desc,
			File:        "state/" + label + RecordExt,
			Path:        RecordPath(id),
			RecordID:    id[:],
			Nonce:       nonce,
			AAD:         headerPrefix(KindRecord, id),
			Plaintext:   plain,
			FileHex:     data,
			Type:        map[RecordType]string{RecordDevice: "device", RecordRevoke: "revoke", RecordTombstone: "tombstone"}[r.Type],
		}
		switch r.Type {
		case RecordDevice:
			v.DeviceID, v.Label, v.Created = r.Device[:], r.Label, strconvI(r.Created)
		case RecordRevoke:
			v.DeviceID = r.Device[:]
		case RecordTombstone:
			v.ObjectID = r.Object[:]
		}
		g.write(v.File, data)
		g.out.State = append(g.out.State, v)
		g.state.Add(id, r)
	}
	dev := func(l string) DeviceID { return fixedDevice(l) }
	rec("device_phone", "Device record: phone", Record{Type: RecordDevice, Device: dev("phone"), Label: "phone", Created: mtimeNow})
	rec("device_laptop", "Device record: laptop (revoked below)", Record{Type: RecordDevice, Device: dev("laptop"), Label: "laptop", Created: mtimeNow + 1})
	rec("revoke_laptop", "Revoke record: laptop", Record{Type: RecordRevoke, Device: dev("laptop")})
	rec("device_tablet", "Device record: tablet, with the longest label and a negative created time", Record{Type: RecordDevice, Device: dev("tablet"), Label: "tablet.Kitchen_2-abcdefghijklmno", Created: -1})
	rec("tombstone_replay", "Tombstone of the ingest id of inbox file inbox_replay (negative/inb_tombstoned_replay)",
		Record{Type: RecordTombstone, Object: g.keys.IngestID(replayInboxID())})
}

func strconvI(n int64) string { return newMetaFields(Metadata{MTime: n}, "").MTime }

// fillEncrypted fills the fields shared by object and inbox vectors.
func fillEncrypted(e *encryptedFile, kind byte, file []byte, headerLen int, plain []byte, id FileID, fk *[KeySize]byte, meta Metadata, readable string, metaPlain, metaNonce []byte) {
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
		MetaAAD:         metaAAD(kind, id),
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
			[]byte("Hello, ndes!\n"), false},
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
		fillEncrypted(&v.encryptedFile, KindObject, file, headerLen, s.plain, fixedID(s.label+"/file_id"), fixed32(s.label+"/fk"),
			meta, s.readable, metaPlain, fixed(s.label+"/meta_nonce", NonceSize))
		v.WrapNonce = fixed(s.label+"/wrap_nonce", NonceSize)
		v.WrapAAD = wrapAAD(fixedID(s.label + "/file_id"))
		v.WrappedFK = file[34:82]
		g.write(v.File, file)
		g.write(v.PlaintextFile, s.plain)
		g.out.Objects = append(g.out.Objects, v)
	}
}

// sealVector seals an inbox file from device with fixed values for label.
func (g *generator) sealVector(label string, device DeviceID, kAuth []byte, meta Metadata, plain []byte, id FileID) []byte {
	metaPlain, _, err := EncodeMetadata(meta)
	if err != nil {
		g.t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := sealInbox(&buf, &g.keys.InboxPub, device, kAuth, metaPlain, bytes.NewReader(plain), int64(len(plain)), id,
		fixed32(label+"/eph_priv"), fixed(label+"/meta_nonce", NonceSize)); err != nil {
		g.t.Fatal(err)
	}
	return buf.Bytes()
}

func (g *generator) genInbox() {
	const label = "inbox"
	plain := pattern(ChunkSize+5, 3)
	meta := Metadata{Name: "scan-0001.pdf", Dir: "Scans", MTime: mtimeNow + 4, MIME: "application/pdf", Rev: 1, Size: int64(len(plain))}
	metaPlain, meta, err := EncodeMetadata(meta)
	if err != nil {
		g.t.Fatal(err)
	}
	id := fixedID(label + "/file_id")
	device := fixedDevice("phone")
	kAuth := g.keys.SenderKey(device)
	ephPriv := fixed32(label + "/eph_priv")
	metaNonce := fixed(label+"/meta_nonce", NonceSize)
	file := g.sealVector(label, device, kAuth[:], meta, plain, id)
	ephPub, _ := curve25519.X25519(ephPriv[:], curve25519.Basepoint)
	dh, _ := curve25519.X25519(ephPriv[:], g.keys.InboxPub[:])
	var ep [KeySize]byte
	copy(ep[:], ephPub)
	fk := inboxFK(dh, kAuth[:], &ep, &g.keys.InboxPub, device)

	v := inboxVector{}
	v.Description = "Inbox file from device phone: 65541 bytes, padded to 67584 (one full chunk plus a 2048-byte final chunk)"
	v.File = "inbox/inbox.inb"
	v.Path = InboxName(id)
	v.PlaintextFile = "inbox/inbox.plain"
	headerLen := inboxFixedHeader + len(metaPlain) + metaOverhead
	fillEncrypted(&v.encryptedFile, KindInbox, file, headerLen, plain, id, &fk, meta, "scan-0001.pdf in Scans", metaPlain, metaNonce)
	v.DeviceID = device[:]
	v.InboxPub = g.keys.InboxPub[:]
	v.EphPriv = ephPriv[:]
	v.EphPub = ephPub
	v.DH = dh
	v.KAuth = kAuth[:]
	v.HKDFIKM = concat(dh, kAuth[:])
	v.HKDFSalt = concat(ephPub, g.keys.InboxPub[:], device[:])

	ofk := fixed32(label + "/ingest_fk")
	wrapNonce := fixed(label+"/ingest_wrap_nonce", NonceSize)
	objMetaNonce := fixed(label+"/ingest_meta_nonce", NonceSize)
	var obj bytes.Buffer
	info, err := ingestInbox(bytes.NewReader(file), int64(len(file)), id, g.keys, g.state, &obj, ofk, wrapNonce, objMetaNonce)
	if err != nil {
		g.t.Fatal(err)
	}
	om := IngestedMeta(meta, "phone")
	omPlain, _, _ := EncodeMetadata(om)
	objBytes := obj.Bytes()
	v.Ingest.ObjectID = info.ObjectID[:]
	v.Ingest.Path = ObjectPath(info.ObjectID)
	v.Ingest.File = "inbox/inbox_ingested.obj"
	v.Ingest.FileSHA256 = sha(objBytes)
	v.Ingest.FK = ofk[:]
	v.Ingest.WrapNonce = wrapNonce
	v.Ingest.MetaNonce = objMetaNonce
	v.Ingest.Meta = newMetaFields(om, "scan-0001.pdf in Inbox/phone/Scans")
	v.Ingest.MetaPlaintext = omPlain
	v.Ingest.Header = objBytes[:objectFixedHeader+len(omPlain)+metaOverhead]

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
	file := "negative/" + name + map[string]string{"vault": ".json", "object": ".obj", "inbox": ".inb", "record": ".rec"}[kind]
	g.write(file, data)
	return g.negativeAt(name, kind, desc, expect, file, data)
}

// negativeAt adds a negative vector for a file that is already written.
func (g *generator) negativeAt(name, kind, desc, expect, file string, data []byte) *negativeVector {
	nv := negativeVector{Name: name, Description: desc, Kind: kind, File: file, Expect: expect}
	var id FileID
	if len(data) >= prefixSize {
		copy(id[:], data[6:22])
	}
	switch kind { // default: the path the header's id asks for
	case "object":
		nv.Path = ObjectPath(id)
	case "inbox":
		nv.Path = InboxName(id)
	case "record":
		nv.Path = RecordPath(id)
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

func replaceOnce(t *testing.T, in []byte, old, new string) []byte {
	t.Helper()
	if bytes.Count(in, []byte(old)) != 1 {
		t.Fatalf("vault.json has %d of %q", bytes.Count(in, []byte(old)), old)
	}
	return bytes.Replace(in, []byte(old), []byte(new), 1)
}

// genNegativeVault writes the vault.json cases (SPEC 4.2, 4.7). Every case
// is checked at the release floor of 1 GiB.
func (g *generator) genNegativeVault() {
	plain := g.out.Vault.VaultJSONHex
	bound := g.out.VaultBound.VaultJSONHex
	secret := boundSecret()
	var other DeviceSecret
	copy(other[:], fixed("negative/other_device_secret", DeviceSecretSize))
	vault := func(name, desc, expect string, data []byte, s *DeviceSecret) *negativeVector {
		nv := g.negative(name, "vault", desc, expect, data)
		nv.Passphrase = testPassphrase
		if s != nil {
			nv.DeviceSecret = bytes.Clone(s[:])
		}
		return nv
	}
	r := func(in []byte, old, new string) []byte { return replaceOnce(g.t, in, old, new) }
	t, m := `"t": 3`, `"m_kib": 1048576`
	pre := ": rejected before the KDF runs"

	// Earlier formats: the committed files of the previous release.
	for _, l := range []struct{ name, file, desc string }{
		{"vault_legacy_v1", "legacy/vault_v1.json", "A version 1 vault.json (64 MiB, with inbox_pub)"},
		{"vault_legacy_v2", "legacy/vault_v2.json", "A version 2 vault.json (with inbox_pub)"},
		{"vault_legacy_v3", "legacy/vault_v3_bound.json", "A version 3 (bound) vault.json (with inbox_pub)"},
	} {
		data, err := os.ReadFile(filepath.Join(vectorDir, l.file))
		if err != nil {
			g.t.Fatal(err)
		}
		g.negativeAt(l.name, "vault", l.desc+": no reader for earlier versions"+pre, "unsupported", l.file, data).Passphrase = testPassphrase
	}
	vault("vault_version_3", "The v4 file relabelled v = 3"+pre, "unsupported", r(plain, `"v": 4`, `"v": 3`), nil)
	vault("vault_version_5", "v = 5"+pre, "unsupported", r(plain, `"v": 4`, `"v": 5`), nil)
	vault("vault_version_0", "v = 0"+pre, "unsupported", r(plain, `"v": 4`, `"v": 0`), nil)
	vault("vault_with_inbox_pub", "A v4 file with an inbox_pub (M8: no longer a field)", "malformed",
		r(plain, "\n}\n", ",\n  \"inbox_pub\": \""+b64.EncodeToString(g.keys.InboxPub[:])+"\"\n}\n"), nil)
	vault("vault_m_kib_64mib", "m_kib = 65536 (64 MiB, the old v1 cost; the floor is 1048576)"+pre, "unsupported", r(plain, m, `"m_kib": 65536`), nil)
	vault("vault_m_kib_below", "m_kib = 1048575 (floor 1048576)"+pre, "unsupported", r(plain, m, `"m_kib": 1048575`), nil)
	vault("vault_m_kib_above", "m_kib = 4194305 (ceiling 4194304)"+pre, "unsupported", r(plain, m, `"m_kib": 4194305`), nil)
	vault("vault_m_kib_wraps", "m_kib = 2^32 + 1048576 (1048576 if truncated to 32 bits)"+pre, "unsupported", r(plain, m, `"m_kib": 4296015872`), nil)
	vault("vault_t_below", "t = 2 (floor 3)"+pre, "unsupported", r(plain, t, `"t": 2`), nil)
	vault("vault_t_above", "t = 11 (ceiling 10)"+pre, "unsupported", r(plain, t, `"t": 11`), nil)
	vault("vault_t_wraps", "t = 2^32 + 3 (3 if truncated to 32 bits)"+pre, "unsupported", r(plain, t, `"t": 4294967299`), nil)
	vault("vault_t_negative", "t = -3"+pre, "unsupported", r(plain, t, `"t": -3`), nil)
	vault("vault_p", "p = 2"+pre, "unsupported", r(plain, `"p": 1`, `"p": 2`), nil)
	vault("vault_alg", "alg = argon2i"+pre, "unsupported", r(plain, `"argon2id"`, `"argon2i"`), nil)
	vault("vault_noncanonical", "Extra whitespace: not the canonical writer format", "malformed", r(plain, `"v": 4,`, `"v":  4,`), nil)
	vault("vault_t_leading_zero", "t written as 03", "malformed", r(plain, t, `"t": 03`), nil)
	vault("vault_unknown_key", "Unknown key", "malformed", r(plain, "{\n", "{\n  \"x\": 1,\n"), nil)
	c, _ := ParseConfig(plain)
	saltLine := "  \"salt\": \"" + b64.EncodeToString(c.Salt[:]) + "\",\n"
	vault("vault_salt_in_kdf", "salt inside the kdf object, where versions 1 to 3 kept it", "malformed",
		r(r(plain, saltLine, ""), `"p": 1 }`, `"p": 1, "salt": "`+b64.EncodeToString(c.Salt[:])+`" }`), nil)
	vault("vault_missing_salt", "No salt", "malformed", r(plain, saltLine, ""), nil)
	vault("vault_salt_short", "salt decodes to 15 bytes", "malformed", r(plain, b64.EncodeToString(c.Salt[:]), b64.EncodeToString(c.Salt[:15])), nil)
	vault("vault_wrapped_vk_short", "wrapped_vk decodes to 59 bytes", "malformed",
		r(plain, b64.EncodeToString(c.WrappedVK[:]), b64.EncodeToString(c.WrappedVK[:59])), nil)
	vault("vault_wrong_passphrase", "Correct vault.json, wrong passphrase", "wrong_passphrase", plain, nil).Passphrase = "wrong passphrase"
	vault("vault_tampered_t", "t raised to 4 within the bounds: the KDF runs, unwrap fails (t is in config_aad and the KEK)",
		"wrong_passphrase", r(plain, t, `"t": 4`), nil)

	kid := secret.KID()
	otherKID := other.KID()
	bindLine := "  \"bind\": { \"kid\": \"" + b64.EncodeToString(kid[:]) + "\" },\n"
	vault("vault_bound_no_device_secret", "Bound vault.json, correct passphrase, no device secret"+pre, "device_bound", bound, nil)
	vault("vault_bound_wrong_device_secret", "Bound vault.json, correct passphrase, another device secret (its kid differs)"+pre, "device_bound", bound, &other)
	vault("vault_bound_tampered_kid", "bind.kid changed, opened with the right device secret: the kid check fails"+pre, "device_bound",
		r(bound, b64.EncodeToString(kid[:]), b64.EncodeToString(otherKID[:])), secret)
	vault("vault_bound_kid_for_attacker", "bind.kid replaced by the kid of the attacker's own secret, opened with that secret: the kid check passes, unwrap fails (kid is in config_aad, the secret in the KEK)",
		"wrong_passphrase", r(bound, b64.EncodeToString(kid[:]), b64.EncodeToString(otherKID[:])), &other)
	vault("vault_bind_stripped", "The bound vault.json with bind removed: parses as unbound, but wrapped_vk was sealed under the device-bound KEK and a config_aad with the bound flag",
		"wrong_passphrase", r(bound, bindLine, ""), nil)
	vault("vault_bind_added", "The unbound vault.json with a bind for the device secret, opened with that secret: parses, but wrapped_vk was sealed without the secret and with the unbound flag",
		"wrong_passphrase", r(plain, "  \"wrapped_vk\"", strings.TrimSuffix(bindLine, "\n")+"\n  \"wrapped_vk\""), secret)
	vault("vault_bound_kid_short", "bind.kid decodes to 15 bytes", "malformed", r(bound, b64.EncodeToString(kid[:]), b64.EncodeToString(kid[:15])), secret)
	vault("vault_bound_extra_key", "bind has a second key", "malformed", r(bound, "\" },\n  \"wrapped_vk\"", "\", \"x\": \"\" },\n  \"wrapped_vk\""), secret)
	vault("vault_bound_empty_bind", "bind is an empty object", "malformed", r(bound, "{ \"kid\": \""+b64.EncodeToString(kid[:])+"\" }", "{ }"), secret)
}

func (g *generator) genNegative() {
	g.genNegativeVault()

	// Objects. multi = 197842 bytes padded to 200704: 3 full chunks + a 4096-byte final chunk.
	tiny, multi, exact := g.objectBytes(0), g.objectBytes(1), g.objectBytes(2)
	h := len(g.out.Objects[1].Header)
	obj := func(name, desc, expect string, data []byte) { g.negative(name, "object", desc, expect, data) }
	obj("obj_flipped_chunk_bit", "One bit flipped in chunk 1", "auth", flip(multi, h+StoredChunkSize+100))
	obj("obj_flipped_meta_bit", "One bit flipped in meta_blob ciphertext", "auth", flip(multi, objectFixedHeader+20))
	obj("obj_flipped_wrapped_fk", "One bit flipped in wrapped_fk", "auth", flip(multi, 40))
	obj("obj_wrong_file_id", "file_id in the header changed (it is in wrap_aad)", "auth", flip(multi, 6))
	obj("obj_tampered_version", "Header version byte set to 2 (the previous format)", "unsupported", setByte(multi, 4, 2))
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

	// Inbox files: ingested with the vector vault's keys and the state of
	// vectors.json -> state. 1 full chunk + a 2048-byte final chunk.
	inb, err := os.ReadFile(filepath.Join(vectorDir, g.out.Inbox[0].File))
	if err != nil {
		g.t.Fatal(err)
	}
	ih := len(g.out.Inbox[0].Header)
	in := func(name, desc, expect string, data []byte) *negativeVector {
		return g.negative(name, "inbox", desc, expect, data)
	}
	small := Metadata{Name: "invoice.pdf", MTime: mtimeNow, MIME: "application/pdf", Rev: 1, Size: 100}
	sealAs := func(label, device string, kAuth []byte, id FileID) []byte {
		return g.sealVector(label, fixedDevice(device), kAuth, small, pattern(100, 9), id)
	}
	key := func(device string) []byte { k := g.keys.SenderKey(fixedDevice(device)); return k[:] }
	in("inb_flipped_chunk_bit", "One bit flipped in chunk 0", "auth", flip(inb, ih+10))
	in("inb_no_k_auth", "Sealed by someone with only inbox_pub: FK from DH alone, without K_auth_d", "auth",
		sealAs("negative/inb_no_k_auth", "phone", nil, fixedID("negative/inb_no_k_auth/file_id")))
	in("inb_wrong_k_auth", "Sealed with a wrong K_auth_d", "auth",
		sealAs("negative/inb_wrong_k_auth", "phone", fixed("negative/wrong_k_auth", KeySize), fixedID("negative/inb_wrong_k_auth/file_id")))
	oldKAuth := hkdf32(g.keys.VK[:], nil, "ndes/v1/inbox-auth")
	in("inb_vault_wide_k_auth", "Sealed with the vault-wide K_auth of format version 2 (HKDF(VK, \"ndes/v1/inbox-auth\")) instead of the device's", "auth",
		sealAs("negative/inb_vault_wide_k_auth", "phone", oldKAuth[:], fixedID("negative/inb_vault_wide_k_auth/file_id")))
	in("inb_other_devices_k_auth", "Header names phone, sealed with tablet's K_auth_d", "auth",
		sealAs("negative/inb_other_devices_k_auth", "phone", key("tablet"), fixedID("negative/inb_other_devices_k_auth/file_id")))
	tablet := fixedDevice("tablet")
	in("inb_wrong_device_id", "The valid inbox file with its device_id changed to tablet's (a known device): the FK binds the device_id", "auth",
		concat(inb[:22], tablet[:], inb[38:]))
	in("inb_unknown_device", "Correctly sealed by device stranger, which has no device record", "unknown_device",
		sealAs("negative/inb_unknown_device", "stranger", key("stranger"), fixedID("negative/inb_unknown_device/file_id")))
	in("inb_revoked_device", "Correctly sealed by device laptop, which is revoked", "revoked_device",
		sealAs("negative/inb_revoked_device", "laptop", key("laptop"), fixedID("negative/inb_revoked_device/file_id")))
	in("inb_tombstoned_replay", "Correctly sealed by phone, but its ingest id has a tombstone: a replay of a deleted file", "tombstoned",
		sealAs("inbox_replay", "phone", key("phone"), replayInboxID()))
	in("inb_flipped_eph_pub", "One bit flipped in eph_pub: different FK, meta_blob fails", "auth", flip(inb, 45))
	in("inb_zero_eph_pub", "eph_pub all zeros: X25519 result is all zero", "malformed", zeroRange(inb, 38, 70))
	in("inb_tampered_kind", "Header kind byte set to 1 (object)", "malformed", setByte(inb, 5, 1))
	in("inb_tampered_version", "Header version byte set to 2", "unsupported", setByte(inb, 4, 2))
	in("inb_ct_residue_11", "Structural: last 10 bytes removed, the stored length is not a padded size", "malformed", inb[:len(inb)-10])
	in("path_renamed_inbox", "Valid inbox file stored under another file_id's name", "path", inb).Path = InboxName(fixedID("negative/renamed"))
	legacyInb, err := os.ReadFile(filepath.Join(vectorDir, "legacy/inbox_v2.inb"))
	if err != nil {
		g.t.Fatal(err)
	}
	g.negativeAt("inb_legacy_v2", "inbox", "An inbox file of format version 2", "unsupported", "legacy/inbox_v2.inb", legacyInb)

	// An ingest that copies instead of re-encrypting (format version 2's
	// ingest): the object sits at the ingest id with a correct header and
	// metadata, but its chunks are the inbox file's, sealed under the inbox
	// FK with the inbox id as AAD.
	iv := g.out.Inbox[0]
	ingested, err := os.ReadFile(filepath.Join(vectorDir, iv.Ingest.File))
	if err != nil {
		g.t.Fatal(err)
	}
	g.negative("obj_ingest_not_reencrypted", "object", "Ingest result whose chunks were copied from the inbox file, not re-encrypted", "auth",
		concat(ingested[:len(iv.Ingest.Header)], inb[ih:]))
	var ifk [KeySize]byte
	copy(ifk[:], iv.FK)
	copied := bytes.Clone(ingested)
	copy(copied[34:82], seal(&g.keys.Wrap, iv.Ingest.WrapNonce, ifk[:], wrapAAD(FileID(iv.Ingest.ObjectID))))
	g.negative("obj_ingest_inbox_fk", "object", "Ingest result that kept the inbox file's FK (wrapped correctly) with the re-encrypted body: meta_blob fails", "auth", copied)
	legacyObj, err := os.ReadFile(filepath.Join(vectorDir, "legacy/object_v2.obj"))
	if err != nil {
		g.t.Fatal(err)
	}
	g.negativeAt("obj_legacy_v2", "object", "An object file of format version 2", "unsupported", "legacy/object_v2.obj", legacyObj)

	// State records.
	recFile, err := os.ReadFile(filepath.Join(vectorDir, g.out.State[0].File))
	if err != nil {
		g.t.Fatal(err)
	}
	rec := func(name, desc, expect string, data []byte) *negativeVector {
		return g.negative(name, "record", desc, expect, data)
	}
	sealPlain := func(label string, plain []byte, key *[KeySize]byte) []byte {
		id := fixedID(label + "/record_id")
		nonce := fixed(label+"/nonce", NonceSize)
		prefix := headerPrefix(KindRecord, id)
		return concat(prefix, nonce, seal(key, nonce, plain, prefix))
	}
	good := bytes.Clone([]byte(g.out.State[0].Plaintext))
	with := func(at int, v byte) []byte { b := bytes.Clone(good); b[at] = v; return b }
	rec("rec_flipped_bit", "One bit flipped in the ciphertext", "auth", flip(recFile, 40))
	rec("rec_flipped_id", "One bit flipped in the record id (it is in the AAD), stored under the flipped name", "auth", flip(recFile, 10))
	rec("rec_truncated", "Last byte removed", "malformed", recFile[:len(recFile)-1])
	rec("rec_tampered_version", "Version byte set to 2", "unsupported", setByte(recFile, 4, 2))
	rec("rec_tampered_kind", "Kind byte set to 1 (object)", "malformed", setByte(recFile, 5, 1))
	rec("path_renamed_record", "Valid record stored under another record id's name", "path", recFile).Path = RecordPath(fixedID("negative/renamed"))
	rec("rec_other_vault", "A device record sealed under another vault's K_state", "auth",
		sealPlain("negative/rec_other_vault", good, fixed32("negative/other_k_state")))
	rec("rec_unknown_type", "Record type 4", "malformed", sealPlain("negative/rec_unknown_type", with(0, 4), &g.keys.State))
	rec("rec_type_zero", "Record type 0", "malformed", sealPlain("negative/rec_type_zero", with(0, 0), &g.keys.State))
	rec("rec_nonzero_padding", "Device record with a non-zero byte in the padding", "malformed", sealPlain("negative/rec_nonzero_padding", with(63, 1), &g.keys.State))
	rec("rec_label_slash", "Device label containing /", "malformed", sealPlain("negative/rec_label_slash", with(27, '/'), &g.keys.State))
	rec("rec_label_dot", "Device label starting with .", "malformed", sealPlain("negative/rec_label_dot", with(26, '.'), &g.keys.State))
	rec("rec_label_empty", "Device label of length 0", "malformed", sealPlain("negative/rec_label_empty", with(25, 0), &g.keys.State))
	rec("rec_label_too_long", "Device label length 33", "malformed", sealPlain("negative/rec_label_too_long", with(25, 33), &g.keys.State))
	tomb := make([]byte, recordPlainSize)
	tomb[0] = byte(RecordTombstone)
	tomb[17] = 1
	rec("rec_tombstone_padding", "Tombstone with a non-zero byte after the object id", "malformed", sealPlain("negative/rec_tombstone_padding", tomb, &g.keys.State))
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
