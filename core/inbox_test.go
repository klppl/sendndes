package core

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// testDevice is the sender the inbox tests seal as; testState knows it.
var testDevice = DeviceID{0xd0, 0x0d, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}

const testLabel = "phone"

func testState() *State {
	st := &State{}
	st.Add(FileID{1}, Record{Type: RecordDevice, Device: testDevice, Label: testLabel, Created: 1})
	return st
}

func sealTest(w io.Writer, keys *VaultKeys, meta Metadata, content io.Reader) (FileID, error) {
	return SealInbox(w, keys.InboxPub, testDevice, keys.SenderKey(testDevice), meta, content)
}

func ingestTest(t *testing.T, keys *VaultKeys, st *State, inbox []byte, id FileID) ([]byte, InboxInfo) {
	t.Helper()
	var obj bytes.Buffer
	info, err := IngestInbox(bytes.NewReader(inbox), int64(len(inbox)), id, keys, st, &obj)
	if err != nil {
		t.Fatal(err)
	}
	return obj.Bytes(), info
}

func TestInboxRoundTrip(t *testing.T) {
	keys := testKeys(t)
	st := testState()
	for _, n := range roundTripSizes {
		plain := randomContent(n)
		meta := msz(n)
		meta.Rev = 7 // SealInbox must force rev 1
		var inb bytes.Buffer
		id, err := sealTest(&inb, keys, meta, bytes.NewReader(plain))
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		inbox := inb.Bytes()
		if info, err := VerifyInbox(bytes.NewReader(inbox), int64(len(inbox)), id, keys, st); err != nil || info.Device.Label != testLabel {
			t.Fatalf("%d: verify: %+v %v", n, info, err)
		}
		obj, info := ingestTest(t, keys, st, inbox, id)
		if info.ObjectID != keys.IngestID(id) || info.ObjectID == id || info.Meta.Rev != 1 {
			t.Fatalf("%d: ingest info %+v", n, info)
		}
		var out bytes.Buffer
		got, err := DecryptObject(bytes.NewReader(obj), int64(len(obj)), info.ObjectID, keys, &out)
		if err != nil || !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("%d: decrypt ingested: %v", n, err)
		}
		want := msz(n)
		want.Dir = "Inbox/" + testLabel + "/" + testMeta.Dir
		if got != want {
			t.Fatalf("%d: ingested metadata %+v, want %+v", n, got, want)
		}

		// ValidateAndCopyInbox accepts the valid inbox stream.
		var copied bytes.Buffer
		nCopied, err := ValidateAndCopyInbox(&copied, bytes.NewReader(inbox), id)
		if err != nil || nCopied != int64(len(inbox)) || !bytes.Equal(copied.Bytes(), inbox) {
			t.Fatalf("%d: ValidateAndCopyInbox: %v", n, err)
		}
		var other FileID
		randomBytes(other[:])
		if _, err := ValidateAndCopyInbox(io.Discard, bytes.NewReader(inbox), other); !errors.Is(err, ErrPathMismatch) {
			t.Fatalf("%d: ValidateAndCopyInbox wrong ID: %v", n, err)
		}
	}
}

// TestIngestReencrypts is the regression test for M2: the object shares no
// id, key or ciphertext with the inbox file the host saw.
func TestIngestReencrypts(t *testing.T) {
	keys := testKeys(t)
	plain := randomContent(2*ChunkSize + 10)
	var inb bytes.Buffer
	id, err := sealTest(&inb, keys, msz(len(plain)), bytes.NewReader(plain))
	if err != nil {
		t.Fatal(err)
	}
	inbox := inb.Bytes()
	obj, info := ingestTest(t, keys, testState(), inbox, id)
	if bytes.Contains(obj, id[:]) {
		t.Fatal("object carries the inbox id")
	}
	inMeta := inbox[inboxFixedHeader : inboxFixedHeader+metaBlock+metaOverhead]
	if bytes.Contains(obj, inMeta[NonceSize:NonceSize+32]) {
		t.Fatal("object carries the inbox meta_blob")
	}
	inChunks := inbox[inboxFixedHeader+metaBlock+metaOverhead:]
	objChunks := obj[objectFixedHeader+metaBlock+metaOverhead:]
	if len(inChunks) != len(objChunks) {
		t.Fatal("chunk region length differs")
	}
	for off := 0; off+64 <= len(inChunks); off += StoredChunkSize {
		if bytes.Equal(inChunks[off:off+64], objChunks[off:off+64]) {
			t.Fatalf("chunk at %d copied, not re-encrypted", off)
		}
	}
	// Two ingests of one inbox file: same object id, different bytes (fresh FK).
	obj2, info2 := ingestTest(t, keys, testState(), inbox, id)
	if info2.ObjectID != info.ObjectID || bytes.Equal(obj, obj2) {
		t.Fatal("ingest id not deterministic, or FK reused")
	}
	// Another vault key gives another ingest id.
	if testKeys(t).IngestID(id) == info.ObjectID {
		t.Fatal("ingest id does not depend on VK")
	}
}

// TestIngestRefusesDevices covers M1: ingest needs a device record, and a
// revoke record stops it. Each device has its own K_auth_d.
func TestIngestRefusesDevices(t *testing.T) {
	keys := testKeys(t)
	other := DeviceID{0xee}
	if keys.SenderKey(other) == keys.SenderKey(testDevice) {
		t.Fatal("two devices share K_auth")
	}
	var inb bytes.Buffer
	id, err := sealTest(&inb, keys, msz(3), strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	inbox := inb.Bytes()
	try := func(st *State) error {
		_, err := IngestInbox(bytes.NewReader(inbox), int64(len(inbox)), id, keys, st, io.Discard)
		return err
	}
	if err := try(&State{}); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("no device records: %v", err)
	}
	if err := try(nil); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("nil state: %v", err)
	}
	st := testState()
	st.Add(FileID{9}, Record{Type: RecordRevoke, Device: testDevice})
	if err := try(st); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := VerifyInbox(bytes.NewReader(inbox), int64(len(inbox)), id, keys, st); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("VerifyInbox revoked: %v", err)
	}
	// A known device's file relabelled with another known device's id: the
	// FK binds the device_id, so it does not authenticate.
	st = testState()
	st.Add(FileID{2}, Record{Type: RecordDevice, Device: other, Label: "laptop", Created: 2})
	swapped := bytes.Clone(inbox)
	copy(swapped[22:38], other[:])
	if _, err := IngestInbox(bytes.NewReader(swapped), int64(len(swapped)), id, keys, st, io.Discard); !errors.Is(err, ErrAuth) {
		t.Fatalf("device_id swapped: %v", err)
	}
	// Sealed with the right device_id but another device's key.
	var forged bytes.Buffer
	fid, _ := SealInbox(&forged, keys.InboxPub, testDevice, keys.SenderKey(other), msz(3), strings.NewReader("abc"))
	if _, err := IngestInbox(bytes.NewReader(forged.Bytes()), int64(forged.Len()), fid, keys, st, io.Discard); !errors.Is(err, ErrAuth) {
		t.Fatalf("another device's K_auth: %v", err)
	}
}

// TestIngestRefusesTombstoned covers M3: after `ndes rm`, a replay of the
// inbox file is refused.
func TestIngestRefusesTombstoned(t *testing.T) {
	keys := testKeys(t)
	var inb bytes.Buffer
	id, err := sealTest(&inb, keys, msz(3), strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	inbox := inb.Bytes()
	obj, info := ingestTest(t, keys, testState(), inbox, id)
	st := testState()
	st.Add(FileID{3}, Record{Type: RecordTombstone, Object: info.ObjectID})
	var out bytes.Buffer
	if _, err := IngestInbox(bytes.NewReader(inbox), int64(len(inbox)), id, keys, st, &out); !errors.Is(err, ErrTombstoned) || out.Len() != 0 {
		t.Fatalf("replay after rm: %v, wrote %d bytes", err, out.Len())
	}
	err = CheckAlreadyIngested(bytes.NewReader(inbox), int64(len(inbox)), bytes.NewReader(obj), int64(len(obj)), id, keys, st)
	if !errors.Is(err, ErrTombstoned) {
		t.Fatalf("CheckAlreadyIngested on a tombstoned id: %v", err)
	}
	// A tombstone of another object does not matter.
	st = testState()
	st.Add(FileID{3}, Record{Type: RecordTombstone, Object: id})
	if _, err := IngestInbox(bytes.NewReader(inbox), int64(len(inbox)), id, keys, st, io.Discard); err != nil {
		t.Fatalf("tombstone of the inbox id (not the object id): %v", err)
	}
}

func TestCheckAlreadyIngested(t *testing.T) {
	keys := testKeys(t)
	st := testState()
	plain := randomContent(ChunkSize + 100)
	var inb bytes.Buffer
	id, err := sealTest(&inb, keys, msz(len(plain)), bytes.NewReader(plain))
	if err != nil {
		t.Fatal(err)
	}
	inbox := inb.Bytes()
	oid := keys.IngestID(id)
	check := func(obj []byte) error {
		return CheckAlreadyIngested(bytes.NewReader(inbox), int64(len(inbox)), bytes.NewReader(obj), int64(len(obj)), id, keys, st)
	}
	obj, _ := ingestTest(t, keys, st, inbox, id)
	if err := check(obj); err != nil {
		t.Fatalf("own ingest result: %v", err)
	}
	// A second ingest (fresh FK) also counts.
	obj2, _ := ingestTest(t, keys, st, inbox, id)
	if err := check(obj2); err != nil {
		t.Fatalf("another ingest result: %v", err)
	}
	// Renamed after ingest: new meta_blob under the same FK. Still ingested.
	o, err := openObject(bytes.NewReader(obj), int64(len(obj)), oid, keys)
	if err != nil {
		t.Fatal(err)
	}
	renamed := o.meta
	renamed.Name, renamed.Rev = "renamed.bin", 2
	metaPlain, _, _ := EncodeMetadata(renamed)
	nonce := randomContent(NonceSize)
	o.hdr.metaBlob = encryptMeta(metaPlain, &o.keys.meta, KindObject, oid, nonce)
	headerLen := objectFixedHeader + metaBlock + metaOverhead
	if err := check(append(o.hdr.marshal(), obj[headerLen:]...)); err != nil {
		t.Fatalf("renamed object: %v", err)
	}
	// Same id, other content. Conflict.
	other := bytes.Clone(plain)
	other[5] ^= 1
	var otherObj bytes.Buffer
	var fk [KeySize]byte
	randomBytes(fk[:])
	if err := encryptObject(&otherObj, keys, metaPlain, bytes.NewReader(other), int64(len(other)), oid, &fk, nonce, nonce); err != nil {
		t.Fatal(err)
	}
	if err := check(otherObj.Bytes()); !errors.Is(err, ErrConflict) {
		t.Fatalf("different content: %v", err)
	}
	// One chunk byte changed, truncated, or metadata damaged. Conflict.
	tampered := bytes.Clone(obj)
	tampered[len(tampered)-1] ^= 1
	if err := check(tampered); !errors.Is(err, ErrConflict) {
		t.Fatalf("different chunk bytes: %v", err)
	}
	if err := check(obj[:len(obj)-5]); !errors.Is(err, ErrConflict) {
		t.Fatalf("truncated object: %v", err)
	}
	damaged := bytes.Clone(obj)
	damaged[objectFixedHeader+NonceSize+3] ^= 1
	if err := check(damaged); !errors.Is(err, ErrConflict) {
		t.Fatalf("damaged meta_blob: %v", err)
	}
	// A bad inbox file is its own error, not a conflict.
	badInbox := bytes.Clone(inbox)
	badInbox[len(badInbox)-1] ^= 1
	err = CheckAlreadyIngested(bytes.NewReader(badInbox), int64(len(badInbox)), bytes.NewReader(obj), int64(len(obj)), id, keys, st)
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("bad inbox file: %v", err)
	}
}

func TestIngestWritesNothingAfterBadChunk(t *testing.T) {
	keys := testKeys(t)
	var inb bytes.Buffer
	id, err := sealTest(&inb, keys, msz(2*ChunkSize+10), bytes.NewReader(randomContent(2*ChunkSize+10)))
	if err != nil {
		t.Fatal(err)
	}
	data := inb.Bytes()
	headerLen := inboxFixedHeader + metaBlock + metaOverhead
	data[headerLen+StoredChunkSize+5] ^= 1 // corrupt chunk 1
	var obj bytes.Buffer
	if _, err = IngestInbox(bytes.NewReader(data), int64(len(data)), id, keys, testState(), &obj); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
	// Header and chunk 0 only: chunk 1 was never written.
	if obj.Len() != objectFixedHeader+metaBlock+metaOverhead+StoredChunkSize {
		t.Fatalf("wrote %d bytes", obj.Len())
	}
}

// TestInboxNeedsKAuth: someone holding only inbox_pub (or a wrong K_auth_d)
// seals a file with a name of their choice. Ingest must reject it.
func TestInboxNeedsKAuth(t *testing.T) {
	keys := testKeys(t)
	plain, _, _ := EncodeMetadata(Metadata{Name: "vault.json", MTime: 1, Rev: 1, Size: 2})
	for name, kAuth := range map[string][]byte{"without K_auth": nil, "wrong K_auth": randomContent(KeySize), "vault-wide key of v3": randomContent(KeySize)} {
		var forged bytes.Buffer
		var eph [KeySize]byte
		randomBytes(eph[:])
		id := newFileID()
		if err := sealInbox(&forged, &keys.InboxPub, testDevice, kAuth, plain, strings.NewReader("hi"), 2, id, &eph, randomContent(NonceSize)); err != nil {
			t.Fatal(err)
		}
		data := forged.Bytes()
		if _, err := IngestInbox(bytes.NewReader(data), int64(len(data)), id, keys, testState(), io.Discard); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: got %v, want an authentication failure", name, err)
		}
		if _, err := VerifyInbox(bytes.NewReader(data), int64(len(data)), id, keys, testState()); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: VerifyInbox: %v", name, err)
		}
	}
}

// TestNewObjectWipe covers I2: Wipe clears the metadata plaintext too.
func TestNewObjectWipe(t *testing.T) {
	o, err := PrepareObject(msz(1))
	if err != nil {
		t.Fatal(err)
	}
	plain := o.metaPlain
	o.Wipe()
	if !allZero(plain) || o.fk != ([KeySize]byte{}) {
		t.Fatal("Wipe left the metadata plaintext or FK")
	}
}
