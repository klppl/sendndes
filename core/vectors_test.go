package core

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// These tests read the committed vectors and run without the build tag.

// vectorKeys derives the vector vault's keys from its VK (TestVectorVault
// checks that the passphrase unlocks to it).
func vectorKeys(t *testing.T, v *vectorFile) *VaultKeys {
	t.Helper()
	keys, err := DeriveVaultKeys([KeySize]byte(v.Vault.VK))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// vectorState merges the state records of vectors.json.
func vectorState(t *testing.T, v *vectorFile, keys *VaultKeys) *State {
	t.Helper()
	st := &State{}
	for _, r := range v.State {
		rec, err := OpenRecord(readVectorFile(t, r.File), FileID(r.RecordID), keys)
		if err != nil {
			t.Fatalf("%s: %v", r.File, err)
		}
		st.Add(FileID(r.RecordID), rec)
	}
	return st
}

// skipKDF skips the 1 GiB Argon2id under the race detector.
func skipKDF(t *testing.T) {
	t.Helper()
	if raceEnabled {
		t.Skip("1 GiB Argon2id: checked in the run without -race")
	}
}

func TestVectorVault(t *testing.T) {
	withProductionFloor(t)
	v := loadVectors(t)
	vv := v.Vault
	data := readVectorFile(t, vv.File)
	if !bytes.Equal(data, vv.VaultJSONHex) {
		t.Fatal("vault.json differs from vault_json_hex")
	}
	c, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if c.Bound || c.KDF != (KDFParams{T: uint32(vv.T), MKiB: uint32(vv.MKiB)}) || vv.P != 1 || !bytes.Equal(c.Salt[:], vv.Salt) ||
		!bytes.Equal(c.WrappedVK[:], vv.WrappedVK) || !bytes.Equal(c.WrappedVK[:NonceSize], vv.WrapNonce) {
		t.Fatal("parsed fields")
	}
	if c.KDF != DefaultKDF() {
		t.Fatal("the vault vector is not at the default (floor) cost")
	}
	if !bytes.Equal(c.configAAD(), vv.ConfigAAD) || len(vv.ConfigAAD) != 52 {
		t.Fatalf("config_aad %x", c.configAAD())
	}
	vk := [KeySize]byte(vv.VK)
	keys, err := DeriveVaultKeys(vk)
	if err != nil {
		t.Fatal(err)
	}
	unclamped := hkdf32(vk[:], nil, infoInboxX25519)
	if !bytes.Equal(keys.Wrap[:], vv.KWrap) || !bytes.Equal(keys.State[:], vv.KState) || !bytes.Equal(unclamped[:], vv.InboxPrivUnclamped) ||
		!bytes.Equal(keys.InboxPriv[:], vv.InboxPriv) || !bytes.Equal(keys.InboxPub[:], vv.InboxPub) {
		t.Fatal("derived keys")
	}
	if EncodeRecoveryKey(vk) != vv.RecoveryKey || !bytes.Equal(recoveryChecksum(&vk), vv.RecoveryChecksum) {
		t.Fatal("recovery key")
	}
	if bytes.Contains(data, []byte("inbox_pub")) {
		t.Fatal("vault.json names inbox_pub")
	}
	// Normalization: a KDF-only vector at a cheap cost.
	pn := vv.PassphraseNormalization
	for _, p := range [][]byte{pn.NFD, pn.NFC} {
		norm, err := normalizePassphrase(string(p))
		if err != nil {
			t.Fatal(err)
		}
		k := deriveKEK(norm, (*[SaltSize]byte)(pn.Salt), KDFParams{T: uint32(pn.T), MKiB: uint32(pn.MKiB)})
		if !bytes.Equal(k[:], pn.KEK) {
			t.Fatal("passphrase normalization KEK")
		}
	}
	skipKDF(t)
	kek := deriveKEK([]byte(vv.Passphrase), &c.Salt, c.KDF)
	if !bytes.Equal(kek[:], vv.KEK) {
		t.Fatal("KEK")
	}
	got, err := openConfig(c, &kek)
	if err != nil || got.VK != vk {
		t.Fatalf("unwrap: %v", err)
	}
	if re := seal(&kek, vv.WrapNonce, vk[:], vv.ConfigAAD); !bytes.Equal(re, vv.WrappedVK[NonceSize:]) {
		t.Fatal("re-wrap differs")
	}
}

func TestVectorVaultBound(t *testing.T) {
	withProductionFloor(t)
	v := loadVectors(t)
	bv := v.VaultBound
	data := readVectorFile(t, bv.File)
	if !bytes.Equal(data, bv.VaultJSONHex) {
		t.Fatal("file differs from vault_json_hex")
	}
	c, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	secret := (*DeviceSecret)(bv.DeviceSecret)
	kid := secret.KID()
	if !c.Bound || !bytes.Equal(c.KID[:], bv.KID) || !bytes.Equal(kid[:], bv.KID) || !bytes.Equal(c.Salt[:], bv.Salt) {
		t.Fatal("kid or salt")
	}
	if !bytes.Equal(c.configAAD(), bv.ConfigAAD) || len(bv.ConfigAAD) != 68 {
		t.Fatalf("config_aad %x", c.configAAD())
	}
	if _, err := Unlock(c, bv.Passphrase); !errors.Is(err, ErrDeviceBound) {
		t.Fatalf("without the secret: %v", err)
	}
	skipKDF(t)
	argon := deriveKEK([]byte(bv.Passphrase), &c.Salt, c.KDF)
	if !bytes.Equal(argon[:], bv.ArgonOut) {
		t.Fatal("argon2id_out")
	}
	kek := argon
	bindKEK(&kek, secret)
	if !bytes.Equal(kek[:], bv.KEK) {
		t.Fatal("KEK")
	}
	got, err := openConfig(c, &kek)
	if err != nil || !bytes.Equal(got.VK[:], bv.VK) {
		t.Fatalf("unwrap: %v", err)
	}
	if re := seal(&kek, bv.WrapNonce, bv.VK, bv.ConfigAAD); !bytes.Equal(re, bv.WrappedVK[NonceSize:]) {
		t.Fatal("re-wrap differs")
	}
}

func TestVectorDevices(t *testing.T) {
	v := loadVectors(t)
	keys := vectorKeys(t, v)
	if len(v.Devices) < 4 {
		t.Fatal("device vectors missing")
	}
	for _, d := range v.Devices {
		k := keys.SenderKey(DeviceID(d.DeviceID))
		if !bytes.Equal(k[:], d.KAuth) {
			t.Errorf("K_auth of %s", d.Label)
		}
	}
}

func TestVectorState(t *testing.T) {
	v := loadVectors(t)
	keys := vectorKeys(t, v)
	types := map[string]RecordType{"device": RecordDevice, "revoke": RecordRevoke, "tombstone": RecordTombstone}
	for _, r := range v.State {
		t.Run(r.File, func(t *testing.T) {
			data := readVectorFile(t, r.File)
			id, err := ParseRecordName(r.Path[len(StateDir)+1:])
			if err != nil || !bytes.Equal(id[:], r.RecordID) || !bytes.Equal(data, r.FileHex) || len(data) != RecordFileSize {
				t.Fatalf("path, id or bytes: %v", err)
			}
			if !bytes.Equal(headerPrefix(KindRecord, id), r.AAD) {
				t.Fatal("aad")
			}
			rec, err := OpenRecord(data, id, keys)
			if err != nil {
				t.Fatal(err)
			}
			want := Record{Type: types[r.Type], Label: r.Label}
			copy(want.Device[:], r.DeviceID)
			copy(want.Object[:], r.ObjectID)
			if r.Created != "" {
				want.Created, _ = strconv.ParseInt(r.Created, 10, 64)
			}
			if rec != want {
				t.Fatalf("record %+v, want %+v", rec, want)
			}
			plain, _ := rec.encode()
			if !bytes.Equal(plain, r.Plaintext) {
				t.Fatal("plaintext")
			}
			re, err := sealRecord(keys, rec, id, r.Nonce)
			if err != nil || !bytes.Equal(re, data) {
				t.Fatal("re-seal differs")
			}
		})
	}
}

func checkEncryptedFile(t *testing.T, kind byte, e *encryptedFile, file []byte, plain []byte) {
	t.Helper()
	if s := sha256.Sum256(file); !bytes.Equal(s[:], e.FileSHA256) {
		t.Error("file sha256")
	}
	if e.FileHex != nil && !bytes.Equal(e.FileHex, file) {
		t.Error("file_hex")
	}
	if s := sha256.Sum256(plain); !bytes.Equal(s[:], e.PlaintextSHA256) || int64(len(plain)) != e.PlaintextLen {
		t.Error("plaintext sha256 or length")
	}
	if e.PlaintextHex != nil && !bytes.Equal(e.PlaintextHex, plain) {
		t.Error("plaintext_hex")
	}
	if !bytes.HasPrefix(file, e.Header) || int64(len(file)-len(e.Header)) != e.CtTotal {
		t.Error("header or ct_total")
	}
	if !bytes.HasSuffix(e.Header, e.MetaBlob) || !bytes.Equal(e.MetaBlob[:NonceSize], e.MetaNonce) {
		t.Error("meta_blob placement or nonce")
	}
	var fk [KeySize]byte
	copy(fk[:], e.FK)
	fkeys := deriveFileKeys(&fk)
	if !bytes.Equal(fkeys.content[:], e.KContent) || !bytes.Equal(fkeys.meta[:], e.KMeta) {
		t.Error("k_content or k_meta")
	}
	var id FileID
	copy(id[:], e.FileID)
	if !bytes.Equal(metaAAD(kind, id), e.MetaAAD) {
		t.Error("meta_aad")
	}
	metaPlain, err := open(&fkeys.meta, e.MetaNonce, e.MetaBlob[NonceSize:], e.MetaAAD)
	if err != nil || !bytes.Equal(metaPlain, e.MetaPlaintext) {
		t.Error("meta_plaintext")
	}
	if size, err := StoredPlaintextSize(e.CtTotal); err != nil || size != e.PaddedLen || size != PaddedSize(e.PlaintextLen) {
		t.Errorf("StoredPlaintextSize(%d) = %d, %v; padded_len %d", e.CtTotal, size, err, e.PaddedLen)
	}
	if m, err := e.Meta.metadata(); err != nil || m.Size != e.PlaintextLen {
		t.Errorf("meta size %d, plaintext_len %d: %v", m.Size, e.PlaintextLen, err)
	}
	if n, _ := chunkCount(e.CtTotal); int(n) != len(e.Chunks) {
		t.Errorf("chunk count %d, vectors list %d", n, len(e.Chunks))
	}
	for _, c := range e.Chunks {
		nonce := chunkNonce(uint64(c.Index), c.Final)
		stored := file[c.Offset : c.Offset+int64(c.StoredLen)]
		pt, err := open(&fkeys.content, nonce[:], stored, e.FileID)
		if !bytes.Equal(nonce[:], c.Nonce) || err != nil || len(pt) != c.PlaintextLen ||
			!bytes.Equal(stored[len(stored)-TagSize:], c.Tag) {
			t.Errorf("chunk %d", c.Index)
		}
	}
}

func TestVectorObjects(t *testing.T) {
	v := loadVectors(t)
	keys := vectorKeys(t, v)
	for _, o := range v.Objects {
		t.Run(o.File, func(t *testing.T) {
			file := readVectorFile(t, o.File)
			want := readVectorFile(t, o.PlaintextFile)
			checkEncryptedFile(t, KindObject, &o.encryptedFile, file, want)

			id, err := ParseObjectPath(o.Path)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			meta, err := DecryptObject(bytes.NewReader(file), int64(len(file)), id, keys, &got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) || !bytes.Equal(id[:], o.FileID) {
				t.Fatal("plaintext or file_id differs")
			}
			wantMeta, _ := o.Meta.metadata()
			if meta != wantMeta {
				t.Fatalf("metadata %+v, want %+v", meta, wantMeta)
			}
			if meta.IsNFC() == o.WarnNonNFC {
				t.Fatalf("IsNFC = %v but warn_non_nfc = %v", meta.IsNFC(), o.WarnNonNFC)
			}
			if !bytes.Equal(wrapAAD(id), o.WrapAAD) || !bytes.Equal(file[34:82], o.WrappedFK) {
				t.Fatal("wrap_aad or wrapped_fk")
			}

			var fk [KeySize]byte
			copy(fk[:], o.FK)
			var re bytes.Buffer
			if err := encryptObject(&re, keys, o.MetaPlaintext, bytes.NewReader(want), int64(len(want)), id, &fk, o.WrapNonce, o.MetaNonce); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(re.Bytes(), file) {
				t.Fatal("re-encryption gives different bytes")
			}
		})
	}
}

func TestVectorInbox(t *testing.T) {
	v := loadVectors(t)
	keys := vectorKeys(t, v)
	st := vectorState(t, v, keys)
	for _, iv := range v.Inbox {
		t.Run(iv.File, func(t *testing.T) {
			file := readVectorFile(t, iv.File)
			plain := readVectorFile(t, iv.PlaintextFile)
			checkEncryptedFile(t, KindInbox, &iv.encryptedFile, file, plain)

			id, err := ParseInboxName(iv.Path)
			if err != nil || !bytes.Equal(id[:], iv.FileID) {
				t.Fatalf("path %s: %v", iv.Path, err)
			}
			in, err := openInbox(bytes.NewReader(file), int64(len(file)), id, keys, st)
			if err != nil {
				t.Fatal(err)
			}
			device := DeviceID(iv.DeviceID)
			if !bytes.Equal(in.fk[:], iv.FK) || !bytes.Equal(in.hdr.ephPub[:], iv.EphPub) || !bytes.Equal(iv.InboxPub, keys.InboxPub[:]) || in.hdr.device != device {
				t.Fatal("fk, eph_pub, inbox_pub or device_id")
			}
			dh, _ := x25519(keys.InboxPriv[:], iv.EphPub)
			kAuth := keys.SenderKey(device)
			if !bytes.Equal(dh, iv.DH) || !bytes.Equal(iv.KAuth, kAuth[:]) ||
				!bytes.Equal(iv.HKDFSalt, concatB(iv.EphPub, iv.InboxPub, iv.DeviceID)) || !bytes.Equal(iv.HKDFIKM, concatB(dh, iv.KAuth)) {
				t.Fatal("dh, k_auth, hkdf_salt or hkdf_ikm")
			}

			// Sender side: re-seal with the same values.
			var re bytes.Buffer
			if err := sealInbox(&re, (*[KeySize]byte)(iv.InboxPub), device, iv.KAuth, iv.MetaPlaintext, bytes.NewReader(plain), int64(len(plain)), id,
				(*[KeySize]byte)(iv.EphPriv), iv.MetaNonce); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(re.Bytes(), file) {
				t.Fatal("re-sealing gives different bytes")
			}

			// Ingest with the same FK and nonces.
			ing := iv.Ingest
			wantObj := readVectorFile(t, ing.File)
			oid := keys.IngestID(id)
			if !bytes.Equal(oid[:], ing.ObjectID) || ObjectPath(oid) != ing.Path {
				t.Fatal("ingest id")
			}
			var obj bytes.Buffer
			if _, err := ingestInbox(bytes.NewReader(file), int64(len(file)), id, keys, st, &obj, (*[KeySize]byte)(ing.FK), ing.WrapNonce, ing.MetaNonce); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(obj.Bytes(), wantObj) || !bytes.HasPrefix(wantObj, ing.Header) {
				t.Fatal("ingested object differs")
			}
			if s := sha256.Sum256(wantObj); !bytes.Equal(s[:], ing.FileSHA256) {
				t.Fatal("ingested object sha256")
			}
			if bytes.Contains(wantObj, file[len(iv.Header):len(iv.Header)+64]) {
				t.Fatal("ingested chunks are copied, not re-encrypted")
			}
			var got bytes.Buffer
			meta, err := DecryptObject(bytes.NewReader(wantObj), int64(len(wantObj)), oid, keys, &got)
			if err != nil || !bytes.Equal(got.Bytes(), plain) {
				t.Fatalf("decrypt ingested object: %v", err)
			}
			wantMeta, _ := ing.Meta.metadata()
			if meta != wantMeta || meta.Dir != "Inbox/phone/Scans" {
				t.Fatalf("ingested metadata %+v", meta)
			}
			if mp, _, _ := EncodeMetadata(meta); !bytes.Equal(mp, ing.MetaPlaintext) {
				t.Fatal("ingested meta_plaintext")
			}
		})
	}
}

func concatB(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestVectorMetadata(t *testing.T) {
	v := loadVectors(t)
	for _, mv := range v.Metadata {
		t.Run(mv.Description, func(t *testing.T) {
			in, err := mv.Input.metadata()
			if err != nil {
				t.Fatal(err)
			}
			padded, norm, err := EncodeMetadata(in)
			if mv.Error != "" {
				if got := errorClass(err); got != mv.Error {
					t.Fatalf("got %s, want %s", got, mv.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(padded) != mv.PaddedLen || !bytes.Equal(bytes.TrimRight(padded, " "), mv.Canonical) {
				t.Fatalf("got %q (%d), want %q (%d)", bytes.TrimRight(padded, " "), len(padded), mv.Canonical, mv.PaddedLen)
			}
			back, err := DecodeMetadata(padded)
			if err != nil || back != norm {
				t.Fatalf("decode: %+v, %v", back, err)
			}
		})
	}
}

// kdfNegatives are the vault cases whose rejection needs the KDF to run.
func kdfNegative(expect string) bool { return expect == "wrong_passphrase" }

func TestVectorNegative(t *testing.T) {
	withProductionFloor(t)
	v := loadVectors(t)
	keys := vectorKeys(t, v)
	st := vectorState(t, v, keys)
	seen := map[string]bool{}
	for _, nv := range v.Negative {
		seen[nv.Name] = true
		t.Run(nv.Name, func(t *testing.T) {
			data := readVectorFile(t, nv.File)
			var err error
			switch nv.Kind {
			case "vault":
				if kdfNegative(nv.Expect) {
					skipKDF(t)
				}
				var c *Config
				if c, err = ParseConfig(data); err == nil {
					var secret *DeviceSecret
					if nv.DeviceSecret != nil {
						secret = (*DeviceSecret)(nv.DeviceSecret)
					}
					var k *VaultKeys
					if k, err = UnlockBound(c, nv.Passphrase, secret); err == nil {
						k.Wipe()
					}
				}
			case "object":
				var id FileID
				if id, err = ParseObjectPath(nv.Path); err == nil {
					_, err = DecryptObject(bytes.NewReader(data), int64(len(data)), id, keys, &bytes.Buffer{})
				}
			case "inbox":
				var id FileID
				if id, err = ParseInboxName(nv.Path); err == nil {
					_, err = IngestInbox(bytes.NewReader(data), int64(len(data)), id, keys, st, &bytes.Buffer{})
				}
			case "record":
				name, ok := strings.CutPrefix(nv.Path, StateDir+"/")
				if !ok {
					t.Fatalf("bad record path %s", nv.Path)
				}
				var id FileID
				if id, err = ParseRecordName(name); err == nil {
					_, err = OpenRecord(data, id, keys)
				}
			default:
				t.Fatalf("unknown kind %q", nv.Kind)
			}
			if err == nil {
				t.Fatalf("accepted: %s", nv.Description)
			}
			if got := errorClass(err); got != nv.Expect {
				t.Fatalf("got %s (%v), want %s", got, err, nv.Expect)
			}
			if nv.MetaPlaintext != nil {
				if _, derr := DecodeMetadata(nv.MetaPlaintext); !errors.Is(derr, ErrMetadata) {
					t.Fatalf("DecodeMetadata on the raw plaintext: %v", derr)
				}
			}
		})
	}
	// Every case SPEC 11 asks for must be present.
	for _, name := range []string{
		"obj_flipped_chunk_bit", "obj_truncated_final_chunk", "obj_truncated_at_chunk_boundary",
		"obj_dropped_middle_chunk", "obj_swapped_chunks", "vault_wrong_passphrase", "obj_wrong_file_id",
		"obj_tampered_version", "obj_ct_less_than_16", "obj_ct_residue_5", "obj_empty_final_after_full",
		"meta_duplicate_key", "meta_invalid_utf8", "meta_wrong_key_order", "meta_extra_key",
		"meta_escaped_slash", "meta_float_mtime", "meta_leading_zero", "meta_non_space_padding",
		"inb_no_k_auth", "inb_wrong_k_auth", "inb_wrong_device_id", "inb_unknown_device", "inb_revoked_device",
		"inb_tombstoned_replay", "obj_ingest_not_reencrypted", "vault_with_inbox_pub", "vault_m_kib_64mib",
		"vault_legacy_v1", "vault_legacy_v2", "vault_legacy_v3", "vault_bind_stripped", "obj_legacy_v2", "inb_legacy_v2",
		"meta_rev_zero", "path_renamed_object", "path_wrong_prefix", "path_uppercase_name", "rec_flipped_bit",
	} {
		if !seen[name] {
			t.Errorf("missing negative vector %s", name)
		}
	}
}

func TestVectorMTimeAbove2To53(t *testing.T) {
	v := loadVectors(t)
	for _, o := range v.Objects {
		if m, _ := o.Meta.metadata(); m.MTime > 1<<53 {
			return
		}
	}
	t.Fatal("no object vector has an mtime above 2^53")
}

func TestVectorRecoveryKeys(t *testing.T) {
	v := loadVectors(t)
	if len(v.RecoveryKeys) == 0 {
		t.Fatal("no recovery key vectors")
	}
	for _, rv := range v.RecoveryKeys {
		t.Run(rv.Description, func(t *testing.T) {
			vk, err := DecodeRecoveryKey(rv.Input)
			if rv.Error != "" {
				if got := errorClass(err); got != rv.Error {
					t.Fatalf("got %s (%v), want %s", got, err, rv.Error)
				}
				return
			}
			if err != nil || !bytes.Equal(vk[:], rv.VK) {
				t.Fatalf("decode: %v", err)
			}
		})
	}
	if rk := v.Vault.RecoveryKey; len(rk) != 56+13 || strings.Count(rk, "-") != 13 {
		t.Fatalf("recovery key format: %s", rk)
	}
}
