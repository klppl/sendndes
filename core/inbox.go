package core

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

type inboxHeader struct {
	fileID   FileID
	device   DeviceID
	ephPub   [KeySize]byte
	metaBlob []byte
}

func (h *inboxHeader) size() int64 { return inboxFixedHeader + int64(len(h.metaBlob)) }

func (h *inboxHeader) marshal() []byte {
	b := make([]byte, 0, h.size())
	b = append(b, headerPrefix(KindInbox, h.fileID)...)
	b = append(b, h.device[:]...)
	b = append(b, h.ephPub[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(h.metaBlob)))
	return append(b, h.metaBlob...)
}

func readInboxHeader(r io.Reader) (*inboxHeader, error) {
	var fixed [inboxFixedHeader]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, shortRead(err)
	}
	h := &inboxHeader{}
	var err error
	if h.fileID, err = checkPrefix(fixed[:], KindInbox); err != nil {
		return nil, err
	}
	copy(h.device[:], fixed[22:38])
	copy(h.ephPub[:], fixed[38:70])
	if h.metaBlob, err = readMetaBlob(r, fixed[70:74]); err != nil {
		return nil, err
	}
	return h, nil
}

// SealInbox writes an inbox file for content to w, sealed to inboxPub by the
// sender device with K_auth_d kAuth (SPEC 6.2). It is what a sender runs; it
// needs no vault keys. meta.Rev is set to 1 and meta.Size must be the exact
// length of content.
func SealInbox(w io.Writer, inboxPub [KeySize]byte, device DeviceID, kAuth [KeySize]byte, meta Metadata, content io.Reader) (FileID, error) {
	meta.Rev = 1
	plain, _, err := EncodeMetadata(meta)
	if err != nil {
		return FileID{}, err
	}
	defer clear(plain)
	id := newFileID()
	var ephPriv [KeySize]byte
	randomBytes(ephPriv[:])
	defer clear(ephPriv[:])
	var metaNonce [NonceSize]byte
	randomBytes(metaNonce[:])
	return id, sealInbox(w, &inboxPub, device, kAuth[:], plain, content, meta.Size, id, &ephPriv, metaNonce[:])
}

// sealInbox writes an inbox file with the given id, ephemeral key and nonce.
// Release code reaches it only through SealInbox, with random values.
func sealInbox(w io.Writer, inboxPub *[KeySize]byte, device DeviceID, kAuth, metaPlain []byte, content io.Reader, size int64, id FileID, ephPriv *[KeySize]byte, metaNonce []byte) error {
	ephPub, err := curve25519.X25519(ephPriv[:], curve25519.Basepoint)
	if err != nil {
		return err
	}
	dh, err := x25519(ephPriv[:], inboxPub[:])
	if err != nil {
		return err
	}
	defer clear(dh)
	h := &inboxHeader{fileID: id, device: device}
	copy(h.ephPub[:], ephPub)
	fk := inboxFK(dh, kAuth, &h.ephPub, inboxPub, device)
	defer clear(fk[:])
	fkeys := deriveFileKeys(&fk)
	defer fkeys.wipe()
	h.metaBlob = encryptMeta(metaPlain, &fkeys.meta, KindInbox, id, metaNonce)
	if _, err := w.Write(h.marshal()); err != nil {
		return err
	}
	return encryptChunks(w, &fkeys.content, id, content, size)
}

// openedInbox is an inbox file whose header passed the structural check, whose
// device is known and not revoked, and whose metadata authenticated. Call
// wipe when done.
type openedInbox struct {
	hdr     *inboxHeader
	sender  Device
	fk      [KeySize]byte
	keys    fileKeys
	meta    Metadata
	ctTotal int64
}

func (o *openedInbox) wipe() {
	clear(o.fk[:])
	o.keys.wipe()
}

// openInbox does ingest steps 1 to 3 (SPEC 6.3). r is left at the first chunk.
func openInbox(r io.Reader, size int64, expected FileID, keys *VaultKeys, st *State) (*openedInbox, error) {
	hdr, err := readInboxHeader(r)
	if err != nil {
		return nil, err
	}
	if err := checkExpected(hdr.fileID, expected); err != nil {
		return nil, err
	}
	o := &openedInbox{hdr: hdr, ctTotal: size - hdr.size()}
	if _, err := chunkCount(o.ctTotal); err != nil {
		return nil, err
	}
	if o.sender, err = st.Sender(hdr.device); err != nil {
		return nil, err
	}
	dh, err := x25519(keys.InboxPriv[:], hdr.ephPub[:])
	if err != nil {
		return nil, err
	}
	kAuth := keys.SenderKey(hdr.device)
	o.fk = inboxFK(dh, kAuth[:], &hdr.ephPub, &keys.InboxPub, hdr.device)
	clear(dh)
	clear(kAuth[:])
	o.keys = deriveFileKeys(&o.fk)
	if o.meta, err = decryptMeta(hdr.metaBlob, &o.keys.meta, KindInbox, hdr.fileID); err != nil {
		o.wipe()
		return nil, err
	}
	if err := checkSizeMatches(o.meta.Size, o.ctTotal); err != nil {
		o.wipe()
		return nil, err
	}
	return o, nil
}

// InboxInfo describes an authenticated inbox file.
type InboxInfo struct {
	ID       FileID   // the inbox file's id
	Device   Device   // its sender, from the vault's state records
	Meta     Metadata // the metadata the sender wrote
	ObjectID FileID   // the id its ingested object gets (VaultKeys.IngestID)
}

// IngestedMeta returns the metadata an ingested object gets (SPEC 6.3): the
// sender's, moved under <device label>/ at the vault root, with rev 1.
func IngestedMeta(sender Metadata, label string) Metadata {
	m := sender
	m.Dir = label
	if sender.Dir != "" {
		m.Dir += "/" + sender.Dir
	}
	m.Rev = 1
	return m
}

// VerifyInbox authenticates every byte of an inbox file from a known,
// unrevoked device without writing anything. It does not look at
// tombstones.
func VerifyInbox(r io.Reader, size int64, expected FileID, keys *VaultKeys, st *State) (InboxInfo, error) {
	in, err := openInbox(r, size, expected, keys, st)
	if err != nil {
		return InboxInfo{}, err
	}
	defer in.wipe()
	err = readPadded(r, in.ctTotal, in.meta.Size, &in.keys.content, in.hdr.fileID, nil)
	return in.info(keys), err
}

func (o *openedInbox) info(keys *VaultKeys) InboxInfo {
	return InboxInfo{ID: o.hdr.fileID, Device: o.sender, Meta: o.meta, ObjectID: keys.IngestID(o.hdr.fileID)}
}

// IngestInbox verifies an inbox file of length size and writes its object to
// w, re-encrypted under a fresh FK with the id keys.IngestID(expected)
// (SPEC 6.3). expected is the inbox file_id from its name. Each chunk is
// authenticated before its re-encryption is written. On error the caller
// must discard what was written to w and keep the inbox file. An inbox file
// whose ingest id is tombstoned fails with ErrTombstoned, after its
// metadata authenticated and before anything is written.
func IngestInbox(r io.Reader, size int64, expected FileID, keys *VaultKeys, st *State, w io.Writer) (InboxInfo, error) {
	var fk [KeySize]byte
	randomBytes(fk[:])
	defer clear(fk[:])
	var wrapNonce, metaNonce [NonceSize]byte
	randomBytes(wrapNonce[:])
	randomBytes(metaNonce[:])
	return ingestInbox(r, size, expected, keys, st, w, &fk, wrapNonce[:], metaNonce[:])
}

func ingestInbox(r io.Reader, size int64, expected FileID, keys *VaultKeys, st *State, w io.Writer, fk *[KeySize]byte, wrapNonce, metaNonce []byte) (InboxInfo, error) {
	in, err := openInbox(r, size, expected, keys, st)
	if err != nil {
		return InboxInfo{}, err
	}
	defer in.wipe()
	info := in.info(keys)
	if st.Tombstoned(info.ObjectID) {
		return info, fmt.Errorf("%w: object %s", ErrTombstoned, info.ObjectID)
	}
	metaPlain, _, err := EncodeMetadata(IngestedMeta(in.meta, in.sender.Label))
	if err != nil {
		return info, err
	}
	defer clear(metaPlain)
	oid := info.ObjectID
	okeys := deriveFileKeys(fk)
	defer okeys.wipe()
	h := &objectHeader{fileID: oid, metaBlob: encryptMeta(metaPlain, &okeys.meta, KindObject, oid, metaNonce)}
	copy(h.wrapNonce[:], wrapNonce)
	copy(h.wrappedFK[:], seal(&keys.Wrap, wrapNonce, fk[:], wrapAAD(oid)))
	if _, err := w.Write(h.marshal()); err != nil {
		return info, err
	}
	aead, err := chacha20poly1305.New(okeys.content[:])
	if err != nil {
		return info, err
	}
	n, _ := chunkCount(in.ctTotal)
	out := make([]byte, 0, StoredChunkSize)
	ps := padSplitter{left: in.meta.Size}
	var index int64
	err = readChunks(r, in.ctTotal, &in.keys.content, in.hdr.fileID, func(_, plain []byte) error {
		if _, err := ps.split(plain); err != nil {
			return err
		}
		nonce := chunkNonce(uint64(index), index == n-1)
		index++
		out = aead.Seal(out[:0], nonce[:], plain, oid[:])
		_, err := w.Write(out)
		return err
	})
	if err != nil {
		return info, err
	}
	return info, nil
}

// CheckAlreadyIngested decides whether an existing object at the inbox
// file's ingest id is the result of ingesting it (SPEC 6.3): both must
// authenticate in full and hold the same content (same size, same stored
// plaintext); the object's metadata may differ (a rename). It returns nil if
// so, so the inbox file may be deleted, and an error wrapping ErrConflict if
// not. ErrTombstoned comes first. Any other error means the inbox file itself
// is bad. Nothing is deleted here.
func CheckAlreadyIngested(inbox io.Reader, inboxSize int64, object io.Reader, objectSize int64, expected FileID, keys *VaultKeys, st *State) error {
	in, err := openInbox(inbox, inboxSize, expected, keys, st)
	if err != nil {
		return err
	}
	defer in.wipe()
	oid := keys.IngestID(expected)
	if st.Tombstoned(oid) {
		return fmt.Errorf("%w: object %s", ErrTombstoned, oid)
	}
	conflict := func(why string) error { return fmt.Errorf("%w: %s", ErrConflict, why) }
	obj, err := openObject(object, objectSize, oid, keys)
	if err != nil {
		// Authenticate the inbox file anyway: a bad inbox file is its own error.
		if verr := readPadded(inbox, in.ctTotal, in.meta.Size, &in.keys.content, in.hdr.fileID, nil); verr != nil {
			return verr
		}
		return conflict("existing object unreadable: " + err.Error())
	}
	defer obj.wipe()
	// Every inbox chunk is authenticated whatever the outcome, so a bad
	// inbox file is reported as such, not as a conflict.
	var oc *chunkReader
	if obj.meta.Size == in.meta.Size && obj.ctTotal == in.ctTotal {
		if oc, err = newChunkReader(object, obj.ctTotal, &obj.keys.content, oid); err != nil {
			oc = nil
		} else {
			defer oc.wipe()
		}
	}
	why := ""
	if oc == nil {
		why = "content length differs"
	}
	err = readChunks(inbox, in.ctTotal, &in.keys.content, in.hdr.fileID, func(_, plain []byte) error {
		if why != "" {
			return nil
		}
		_, got, oerr := oc.next()
		switch {
		case oerr != nil:
			why = "existing object does not authenticate: " + oerr.Error()
		case subtle.ConstantTimeCompare(got, plain) != 1:
			why = "content differs"
		}
		return nil
	})
	if err != nil {
		return err
	}
	if why != "" {
		return conflict(why)
	}
	return nil
}

// ValidateAndCopyInbox writes an inbox stream from r to w, checking that its
// magic, version, kind, header file_id (matching expected), meta_blob length
// and chunk structure are valid (SPEC 8). It returns the total bytes written.
// A server runs it; it decrypts nothing.
func ValidateAndCopyInbox(w io.Writer, r io.Reader, expected FileID) (int64, error) {
	var fixed [inboxFixedHeader]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return 0, shortRead(err)
	}
	id, err := checkPrefix(fixed[:], KindInbox)
	if err != nil {
		return 0, err
	}
	if err := checkExpected(id, expected); err != nil {
		return 0, err
	}
	metaLen := binary.BigEndian.Uint32(fixed[70:74])
	if !validMetaLen(metaLen) {
		return 0, fmt.Errorf("%w: meta_len %d", ErrMalformed, metaLen)
	}
	if _, err := w.Write(fixed[:]); err != nil {
		return 0, err
	}
	metaBlob := make([]byte, metaLen)
	if _, err := io.ReadFull(r, metaBlob); err != nil {
		return int64(inboxFixedHeader), shortRead(err)
	}
	if _, err := w.Write(metaBlob); err != nil {
		return int64(inboxFixedHeader), err
	}
	buf := make([]byte, StoredChunkSize)
	n, err := io.CopyBuffer(w, r, buf)
	total := int64(inboxFixedHeader) + int64(metaLen) + n
	if err != nil {
		return total, err
	}
	if _, err := chunkCount(n); err != nil {
		return total, err
	}
	return total, nil
}

// ValidateAndCopyObject writes an object stream from r to w after the same structural checks as
// ValidateAndCopyInbox, for kind 0x01 (SPEC 5.1, 5.3): magic, version, kind, header file_id (matching
// expected), meta_len and the chunk structure. It returns the total bytes written and the header (fixed part
// and meta_blob), which a server hands to readers so they can list names without fetching whole objects. A
// server runs it to keep a copy of the vault; it decrypts nothing.
func ValidateAndCopyObject(w io.Writer, r io.Reader, expected FileID) (int64, []byte, error) {
	h, err := readObjectHeader(r)
	if err != nil {
		return 0, nil, err
	}
	if err := checkExpected(h.fileID, expected); err != nil {
		return 0, nil, err
	}
	header := h.marshal()
	if _, err := w.Write(header); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, StoredChunkSize)
	n, err := io.CopyBuffer(w, r, buf)
	total := int64(len(header)) + n
	if err != nil {
		return total, nil, err
	}
	if _, err := chunkCount(n); err != nil {
		return total, nil, err
	}
	return total, header, nil
}

// ObjectHeaderSize reads an object's fixed header and returns the length of its whole header (86 + meta_len),
// after checking magic, version, kind and meta_len. A server uses it to cut the header out of a stored object.
func ObjectHeaderSize(fixed []byte) (int64, error) {
	if len(fixed) < objectFixedHeader {
		return 0, fmt.Errorf("%w: file ends early", ErrMalformed)
	}
	if _, err := checkPrefix(fixed, KindObject); err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint32(fixed[82:86])
	if !validMetaLen(n) {
		return 0, fmt.Errorf("%w: meta_len %d", ErrMalformed, n)
	}
	return objectFixedHeader + int64(n), nil
}

// ObjectFixedHeaderSize is the part of an object header before meta_blob (SPEC 5.1).
const ObjectFixedHeaderSize = objectFixedHeader

// InboxHeaderSize is ObjectHeaderSize for an inbox file: 74 + meta_len (SPEC 6.1).
func InboxHeaderSize(fixed []byte) (int64, error) {
	if len(fixed) < inboxFixedHeader {
		return 0, fmt.Errorf("%w: file ends early", ErrMalformed)
	}
	if _, err := checkPrefix(fixed, KindInbox); err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint32(fixed[70:74])
	if !validMetaLen(n) {
		return 0, fmt.Errorf("%w: meta_len %d", ErrMalformed, n)
	}
	return inboxFixedHeader + int64(n), nil
}

// InboxFixedHeaderSize is the part of an inbox file header before meta_blob (SPEC 6.1).
const InboxFixedHeaderSize = inboxFixedHeader
