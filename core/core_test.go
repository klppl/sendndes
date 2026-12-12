package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

var roundTripSizes = []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 1}

func testKeys(t *testing.T) *VaultKeys {
	t.Helper()
	var vk [KeySize]byte
	randomBytes(vk[:])
	keys, err := DeriveVaultKeys(vk)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func randomContent(n int) []byte {
	b := make([]byte, n)
	randomBytes(b)
	return b
}

var testMeta = Metadata{Name: "file.bin", Dir: "x/y", MTime: 1792310400123456789, MIME: "application/octet-stream", Rev: 1}

// msz is testMeta for a file of n bytes.
func msz(n int) Metadata {
	m := testMeta
	m.Size = int64(n)
	return m
}

func TestObjectRoundTrip(t *testing.T) {
	keys := testKeys(t)
	for _, n := range roundTripSizes {
		plain := randomContent(n)
		var file bytes.Buffer
		// OneByteReader makes the lookahead work with short reads.
		id, err := EncryptObject(&file, keys, msz(n), iotest.OneByteReader(bytes.NewReader(plain)))
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		data := file.Bytes()
		headerLen := objectFixedHeader + metaBlock + metaOverhead
		padded := int(PaddedSize(int64(n)))
		chunks := (padded + ChunkSize - 1) / ChunkSize
		if len(data) != headerLen+padded+TagSize*chunks {
			t.Fatalf("%d: file is %d bytes, want %d", n, len(data), headerLen+padded+TagSize*chunks)
		}
		if size, err := StoredPlaintextSize(int64(len(data) - headerLen)); err != nil || size != int64(padded) {
			t.Fatalf("%d: StoredPlaintextSize = %d, %v", n, size, err)
		}
		var out bytes.Buffer
		meta, err := DecryptObject(bytes.NewReader(data), int64(len(data)), id, keys, &out)
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		if meta != msz(n) || !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("%d: round trip differs", n)
		}
		info, err := ReadObjectInfo(bytes.NewReader(data), int64(len(data)), id, keys)
		if err != nil || info.ID != id || info.Meta != msz(n) || info.PlaintextSize != int64(n) {
			t.Fatalf("%d: ReadObjectInfo: %v", n, err)
		}
		var other FileID
		randomBytes(other[:])
		if _, err := DecryptObject(bytes.NewReader(data), int64(len(data)), other, keys, &out); !errors.Is(err, ErrPathMismatch) {
			t.Fatalf("%d: wrong expected id: %v", n, err)
		}
	}
}

func TestValidateAndCopyInboxErrors(t *testing.T) {
	keys := testKeys(t)
	var inb bytes.Buffer
	id, err := sealTest(&inb, keys, msz(11), strings.NewReader("hello world"))
	if err != nil {
		t.Fatal(err)
	}
	valid := inb.Bytes()

	// Truncated header (< 74 bytes)
	for i := 0; i < inboxFixedHeader; i++ {
		var out bytes.Buffer
		if _, err := ValidateAndCopyInbox(&out, bytes.NewReader(valid[:i]), id); !errors.Is(err, ErrMalformed) {
			t.Fatalf("truncated header at %d: want ErrMalformed, got %v", i, err)
		}
	}

	// Bad magic
	badMagic := append([]byte{}, valid...)
	copy(badMagic[:4], "NOPE")
	var out bytes.Buffer
	if _, err := ValidateAndCopyInbox(&out, bytes.NewReader(badMagic), id); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad magic: %v", err)
	}

	// Bad version
	badVer := append([]byte{}, valid...)
	badVer[4] = 99
	out.Reset()
	if _, err := ValidateAndCopyInbox(&out, bytes.NewReader(badVer), id); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("bad version: %v", err)
	}

	// Bad kind (object instead of inbox)
	badKind := append([]byte{}, valid...)
	badKind[5] = KindObject
	out.Reset()
	if _, err := ValidateAndCopyInbox(&out, bytes.NewReader(badKind), id); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad kind: %v", err)
	}

	// Truncated chunks (remaining ciphertext < 16 bytes)
	// In valid, ciphertext starts after the fixed header (74) + metaLen.
	metaLen := int(binary.BigEndian.Uint32(valid[70:74]))
	ctStart := inboxFixedHeader + metaLen
	for ctLen := 0; ctLen < TagSize; ctLen++ {
		out.Reset()
		if _, err := ValidateAndCopyInbox(&out, bytes.NewReader(valid[:ctStart+ctLen]), id); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ciphertext length %d (< 16): want ErrMalformed, got %v", ctLen, err)
		}
	}

	// Invalid chunk residue (e.g. multi-chunk with final chunk < 16 bytes)
	// Add 5 bytes to a full chunk or test residue < 16 after full chunk.
	ctResidue := make([]byte, StoredChunkSize+5)
	var residueInb bytes.Buffer
	residueInb.Write(valid[:ctStart])
	residueInb.Write(ctResidue)
	out.Reset()
	if _, err := ValidateAndCopyInbox(&out, bytes.NewReader(residueInb.Bytes()), id); !errors.Is(err, ErrMalformed) {
		t.Fatalf("chunk residue 5: want ErrMalformed, got %v", err)
	}
}

func TestEncryptIsRandomized(t *testing.T) {
	keys := testKeys(t)
	var a, b bytes.Buffer
	idA, _ := EncryptObject(&a, keys, msz(4), strings.NewReader("same"))
	idB, _ := EncryptObject(&b, keys, msz(4), strings.NewReader("same"))
	if idA == idB || bytes.Equal(a.Bytes()[22:], b.Bytes()[22:]) {
		t.Fatal("two encryptions share file_id, FK or nonces")
	}
}

// ctFor is ct_total for a stored plaintext length p.
func ctFor(p int64) int64 { return p + TagSize*((p+ChunkSize-1)/ChunkSize) }

func TestStructuralCheck(t *testing.T) {
	cases := []struct {
		ct int64
		ok bool
	}{
		{0, false}, {15, false}, {16, false}, {17, false}, // empty or tiny: below MinPadded
		{ctFor(4095), false}, {ctFor(4096), true}, {ctFor(4097), false}, {ctFor(4352), true},
		{ctFor(ChunkSize), true}, {ctFor(ChunkSize) + 1, false}, {ctFor(ChunkSize) + 15, false},
		{ctFor(ChunkSize) + 16, false}, // empty final chunk after a full one
		{ctFor(ChunkSize + 1), false}, {ctFor(ChunkSize + 2048), true},
		{ctFor(3 * ChunkSize), true}, {-1, false},
	}
	for _, c := range cases {
		if _, err := chunkCount(c.ct); (err == nil) != c.ok {
			t.Errorf("ct_total %d: err = %v, want ok = %v", c.ct, err, c.ok)
		}
	}
}

func TestPaddedSize(t *testing.T) {
	prev := int64(0)
	sizes := []int64{0, 1, 4095, 4096, 4097, 5000, 65535, 65536, 65537, 1 << 20, 1<<20 + 1, 123456789, 1 << 40, MaxPlaintextSize}
	for l := int64(4096); l < 300000; l += 997 {
		sizes = append(sizes, l)
	}
	for _, l := range sizes {
		p := PaddedSize(l)
		if p < l || p < MinPadded || padme(p) != p {
			t.Errorf("PaddedSize(%d) = %d: too small or not a fixed point", l, p)
		}
		if l >= MinPadded && float64(p-l) > 0.125*float64(l) {
			t.Errorf("PaddedSize(%d) = %d: overhead above 12.5%%", l, p)
		}
		if l > prev && PaddedSize(prev) > p {
			t.Errorf("PaddedSize not monotone at %d", l)
		}
		prev = max(prev, l)
	}
	for _, c := range [][2]int64{{0, 4096}, {1, 4096}, {4096, 4096}, {4097, 4352}} {
		if got := PaddedSize(c[0]); got != c[1] {
			t.Errorf("PaddedSize(%d) = %d, want %d", c[0], got, c[1])
		}
	}
}

func TestContentSizeMustMatch(t *testing.T) {
	keys := testKeys(t)
	for _, c := range []struct{ declared, actual int }{{10, 9}, {10, 11}, {0, 1}, {ChunkSize + 5, ChunkSize + 4}, {5, 5 + ChunkSize}} {
		var w bytes.Buffer
		_, err := EncryptObject(&w, keys, msz(c.declared), bytes.NewReader(randomContent(c.actual)))
		if !errors.Is(err, ErrContentSize) {
			t.Errorf("declared %d, actual %d: %v", c.declared, c.actual, err)
		}
	}
}

// A reader must reject a file whose stored length is not a padded size, whose
// metadata size does not match it, or whose padding is not zero.
func TestPaddingRejected(t *testing.T) {
	keys := testKeys(t)
	fk := [KeySize]byte{7}
	nonce := make([]byte, NonceSize)
	id := newFileID()
	build := func(meta Metadata, stored []byte) []byte {
		mp, _, err := EncodeMetadata(meta)
		if err != nil {
			t.Fatal(err)
		}
		fkeys := deriveFileKeys(&fk)
		h := &objectHeader{fileID: id, metaBlob: encryptMeta(mp, &fkeys.meta, KindObject, id, nonce)}
		copy(h.wrapNonce[:], nonce)
		copy(h.wrappedFK[:], seal(&keys.Wrap, nonce, fk[:], wrapAAD(id)))
		var w bytes.Buffer
		w.Write(h.marshal())
		// Seal the chunks as given, without adding any padding.
		n := (len(stored) + ChunkSize - 1) / ChunkSize
		for i := 0; i < n; i++ {
			nonce := chunkNonce(uint64(i), i == n-1)
			w.Write(seal(&fkeys.content, nonce[:], stored[i*ChunkSize:min(len(stored), (i+1)*ChunkSize)], id[:]))
		}
		return w.Bytes()
	}
	dec := func(data []byte) error {
		_, err := DecryptObject(bytes.NewReader(data), int64(len(data)), id, keys, io.Discard)
		return err
	}
	// Sanity: a correctly built file passes.
	if err := dec(build(msz(100), make([]byte, 4096))); err != nil {
		t.Fatalf("valid: %v", err)
	}
	// The raw 100 bytes with no padding at all (v1 layout).
	if err := dec(build(msz(100), make([]byte, 100))); !errors.Is(err, ErrMalformed) {
		t.Errorf("unpadded: %v", err)
	}
	// Padded to a valid length, but the metadata claims another bucket.
	if err := dec(build(msz(5000), make([]byte, 4096))); !errors.Is(err, ErrMalformed) {
		t.Errorf("size/length mismatch: %v", err)
	}
	// Non-zero byte inside the padding.
	stored := make([]byte, 4096)
	stored[4000] = 1
	if err := dec(build(msz(100), stored)); !errors.Is(err, ErrMalformed) {
		t.Errorf("non-zero padding: %v", err)
	}
	// Non-zero byte just after the content is padding too, not content.
	stored = make([]byte, 4096)
	stored[100] = 1
	if err := dec(build(msz(100), stored)); !errors.Is(err, ErrMalformed) {
		t.Errorf("non-zero padding right after content: %v", err)
	}
}

// testKDF is the cheapest cost a test build accepts, so tests stay fast.
var testKDF = KDFParams{T: KDFMinT, MKiB: KDFTestMinMKiB}

func TestCreateUnlockChangePassphrase(t *testing.T) {
	data, keys, rk, err := CreateVault("first", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(c, "nope"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if vk, err := DecodeRecoveryKey(strings.ToLower(strings.ReplaceAll(rk, "-", " "))); err != nil || vk != keys.VK {
		t.Fatalf("recovery key: %v", err)
	}

	newData, err := WrapVaultKey(keys, "second", testKDF, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := ParseConfig(newData)
	if c2.Salt == c.Salt || [NonceSize]byte(c2.WrappedVK[:NonceSize]) == [NonceSize]byte(c.WrappedVK[:NonceSize]) {
		t.Fatal("passphrase change reused salt or nonce")
	}
	if _, err := Unlock(c2, "first"); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatal("old passphrase still works")
	}
	k3, err := Unlock(c2, "second")
	if err != nil || k3.VK != keys.VK {
		t.Fatalf("new passphrase: %v", err)
	}
}

func TestRecoveryKeyFormat(t *testing.T) {
	var vk [KeySize]byte
	randomBytes(vk[:])
	rk := EncodeRecoveryKey(vk)
	if len(rk) != 56+13 || strings.Count(rk, "-") != 13 || strings.ToUpper(rk) != rk {
		t.Fatalf("format: %s", rk)
	}
	for _, in := range []string{rk, strings.ToLower(rk), strings.ReplaceAll(rk, "-", ""), strings.ReplaceAll(rk, "-", " ")} {
		if got, err := DecodeRecoveryKey(in); err != nil || got != vk {
			t.Fatalf("decode %q: %v", in, err)
		}
	}
	flat := strings.ReplaceAll(rk, "-", "")
	// Every single-character change is caught by the checksum or the alphabet.
	for i := 0; i < len(flat); i++ {
		for _, c := range "A7Q2" {
			if byte(c) == flat[i] {
				continue
			}
			in := flat[:i] + string(c) + flat[i+1:]
			if _, err := DecodeRecoveryKey(in); !errors.Is(err, ErrRecoveryKeyTypo) {
				t.Fatalf("change at %d: got %v", i, err)
			}
		}
	}
	for _, in := range []string{flat[:52], flat + "A", flat[:55] + "1", "\u0131" + flat[1:]} {
		if _, err := DecodeRecoveryKey(in); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: got %v", in, err)
		}
	}
}

// TestRecoveryKeyASCIIUppercaseOnly is the regression test for review I1:
// strings.ToUpper turned the dotless i into I.
func TestRecoveryKeyASCIIUppercaseOnly(t *testing.T) {
	for {
		var vk [KeySize]byte
		randomBytes(vk[:])
		flat := strings.ReplaceAll(EncodeRecoveryKey(vk), "-", "")
		i := strings.IndexAny(flat, "IS")
		if i < 0 {
			continue
		}
		repl := map[byte]string{'I': "\u0131", 'S': "\u017f"}[flat[i]]
		if _, err := DecodeRecoveryKey(flat[:i] + repl + flat[i+1:]); err == nil {
			t.Fatalf("accepted a non-ASCII look-alike of %c", flat[i])
		}
		return
	}
}

func sampleOf(t *testing.T, file []byte, id FileID) ObjectSample {
	t.Helper()
	return ObjectSample{Prefix: file[:min(len(file), 86)], Size: int64(len(file)), ID: id}
}

func TestMetadataDecodeEdgeCases(t *testing.T) {
	good, _, _ := EncodeMetadata(msz(0))
	if _, err := DecodeMetadata(good); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string][]byte{
		"empty":          nil,
		"not multiple":   good[:511],
		"too large":      bytes.Repeat([]byte{' '}, MaxMetaPadded+metaBlock),
		"all spaces":     bytes.Repeat([]byte{' '}, metaBlock),
		"trailing tab":   append(bytes.Clone(good[:len(good)-1]), '\t'),
		"raw control":    []byte(strings.Replace(string(good), "file.bin", "fi\nle.bin", 1)),
		"truncated \\u":  padTo512(`{"name":"a\u00`),
		"escaped \\b":    padTo512(`{"name":"a\bb","dir":"","mtime":0,"mime":"","rev":1}`),
		"int overflow":   padTo512(`{"name":"a","dir":"","mtime":0,"mime":"","rev":99999999999999999999}`),
		"plus sign":      padTo512(`{"name":"a","dir":"","mtime":+1,"mime":"","rev":1}`),
		"trailing bytes": padTo512(`{"name":"a","dir":"","mtime":0,"mime":"","rev":1}}`),
	} {
		if _, err := DecodeMetadata(p); !errors.Is(err, ErrMetadata) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func padTo512(s string) []byte {
	p, err := padMetadata([]byte(s))
	if err != nil {
		panic(err)
	}
	return p
}

func TestPaths(t *testing.T) {
	var id FileID
	randomBytes(id[:])
	id[0] = 0xab
	p := ObjectPath(id)
	if got, err := ParseObjectPath(p); err != nil || got != id {
		t.Fatalf("ParseObjectPath(%s) = %v, %v", p, got, err)
	}
	if got, err := ParseInboxName(InboxName(id)); err != nil || got != id {
		t.Fatalf("ParseInboxName: %v", err)
	}
	s := id.String()
	for _, bad := range []string{
		"objects/AB/" + strings.ToUpper(s) + ".obj",
		"objects/ab/" + strings.ToUpper(s) + ".obj",
		"objects/00/" + s + ".obj",
		"objects/ab/" + s + ".OBJ",
		"objects/ab/" + s,
		"objects/ab/" + s[:31] + ".obj",
		"objects/ab/" + s + "0.obj",
		"objects/ab/" + s + ".obj.part",
		"objects/" + s + ".obj",
		"inbox/ab/" + s + ".obj",
		"objects/ab/x/" + s + ".obj",
	} {
		if _, err := ParseObjectPath(bad); !errors.Is(err, ErrPathMismatch) {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, bad := range []string{strings.ToUpper(s) + ".inb", s + ".obj", s, s + ".inb.part"} {
		if _, err := ParseInboxName(bad); !errors.Is(err, ErrPathMismatch) {
			t.Errorf("accepted inbox name %s", bad)
		}
	}
}

func TestPassphraseNormalization(t *testing.T) {
	if _, err := Unlock(&Config{}, "bad\xff"); !errors.Is(err, ErrMalformed) {
		t.Fatalf("invalid UTF-8 passphrase: %v", err)
	}
	if _, _, _, err := CreateVault("bad\xff", testKDF); !errors.Is(err, ErrMalformed) {
		t.Fatalf("CreateVault with invalid UTF-8: %v", err)
	}
	// NFD at create, NFC at unlock. Spaces are kept, case matters.
	data, _, _, err := CreateVault(" Ko\u0308k ", testKDF)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := ParseConfig(data)
	if k, err := Unlock(c, " K\u00f6k "); err != nil {
		t.Fatalf("NFC form: %v", err)
	} else {
		k.Wipe()
	}
	for _, wrong := range []string{"K\u00f6k", " k\u00f6k "} {
		if _, err := Unlock(c, wrong); !errors.Is(err, ErrWrongPassphrase) {
			t.Errorf("%q unlocked", wrong)
		}
	}
}

// TestRecoverySampleOpensLikeAReader is the regression test for review L1:
// the key check must bind to the expected file_id and run the structural check.
func TestRecoverySampleOpensLikeAReader(t *testing.T) {
	keys := testKeys(t)
	var obj bytes.Buffer
	id, _ := EncryptObject(&obj, keys, msz(5), strings.NewReader("hello"))
	good := sampleOf(t, obj.Bytes(), id)
	if fk, err := good.unwrapFK(keys); err != nil {
		t.Fatal(err)
	} else {
		clear(fk[:])
	}
	var other FileID
	randomBytes(other[:])
	wrongID := good
	wrongID.ID = other
	if _, err := wrongID.unwrapFK(keys); !errors.Is(err, ErrPathMismatch) {
		t.Fatalf("wrong expected id: %v", err)
	}
	truncated := good
	truncated.Size = int64(objectFixedHeader + metaBlock + metaOverhead + 5)
	if _, err := truncated.unwrapFK(keys); !errors.Is(err, ErrMalformed) {
		t.Fatalf("structural check: %v", err)
	}
	short := good
	short.Prefix = short.Prefix[:82]
	if _, err := short.unwrapFK(keys); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short prefix: %v", err)
	}
}

// TestNewObjectEncryptOnce is the regression test for review M7: a second
// Encrypt would reuse the FK and nonces (ct1 XOR ct2 == pt1 XOR pt2).
func TestNewObjectEncryptOnce(t *testing.T) {
	keys := testKeys(t)
	o, err := PrepareObject(msz(5))
	if err != nil {
		t.Fatal(err)
	}
	defer o.Wipe()
	var a, b bytes.Buffer
	if err := o.Encrypt(&a, keys, strings.NewReader("first")); err != nil {
		t.Fatal(err)
	}
	if err := o.Encrypt(&b, keys, strings.NewReader("other")); err == nil || b.Len() != 0 {
		t.Fatalf("second Encrypt: err %v, wrote %d bytes", err, b.Len())
	}
	// The same holds for streaming an opened object twice.
	data := a.Bytes()
	or, err := OpenObject(bytes.NewReader(data), int64(len(data)), o.ID(), keys)
	if err != nil {
		t.Fatal(err)
	}
	defer or.Close()
	if err := or.DecryptTo(io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := or.DecryptTo(io.Discard); err == nil {
		t.Fatal("second DecryptTo succeeded")
	}
}

// TestReadersAcceptNonNFC covers review S2: readers no longer reject NFD.
func TestReadersAcceptNonNFC(t *testing.T) {
	m := Metadata{Name: "Ra\u0308ksmo\u0308rga\u030as.txt", Dir: "Ko\u0308k", MTime: 1, Rev: 1}
	padded, err := padMetadata(canonicalMetadataJSON(&m))
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeMetadata(padded)
	if err != nil || got != m || got.IsNFC() {
		t.Fatalf("decode NFD: %+v, %v", got, err)
	}
	// Writers still normalize.
	_, norm, err := EncodeMetadata(m)
	if err != nil || !norm.IsNFC() {
		t.Fatalf("writer did not normalize: %v", err)
	}
}
