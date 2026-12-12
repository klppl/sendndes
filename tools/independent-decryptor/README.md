# Independent Ndes Decryptor & Validator

A clean-room Python 3 implementation of the **Ndes format v4** (vault.json `"v": 4`; object, inbox and state-record files at version byte 0x03) decoder, validator and decryptor, written against `SPEC.md`, to verify the Go and Swift implementations from the outside. Older formats are not read (SPEC 15).

---

## Prerequisites

Python 3.9+ with `cryptography` and `argon2-cffi`. Install them in a virtual environment rather than system-wide:

```bash
python3 -m venv "$TMPDIR/ndes-pyvenv"
"$TMPDIR/ndes-pyvenv/bin/pip" install cryptography argon2-cffi
```

Then run the scripts with `"$TMPDIR/ndes-pyvenv/bin/python"`. The vault vectors use the 1 GiB production cost, so each Argon2id run needs about 1 GiB of memory.

---

## Components

- **`dec.py`**: library and CLI: vault.json parsing (canonical form, bounds, `config_aad`, device binding) and unlock, key derivations (K_wrap, K_state, inbox keypair, per-device K_auth_d, ingest id), recovery keys, strict canonical metadata, chunked object and inbox decryption, state records (device, revoke, tombstone) and the device/tombstone checks ingest makes, path validation (SPEC 4.1).
- **`test_vectors.py`**: checks every positive and negative vector in `testvectors/vectors.json`.
- **`diff_fuzz.py`**: differential mutation fuzzer comparing the Go CLI, the Swift tool and `dec.py`.

---

## Running Against Test Vectors

```bash
"$TMPDIR/ndes-pyvenv/bin/python" tools/independent-decryptor/test_vectors.py
```

It checks vault unlock (unbound and bound), passphrase normalization, device keys, recovery keys, metadata encodings, state records, objects, the inbox file and its re-encrypted ingested object, and every negative vector with its error class.

---

## Running Against Real Files

### 1. Unlocking `vault.json`

```bash
python3 tools/independent-decryptor/dec.py unlock /path/to/vault.json --passphrase-stdin [--device-secret-hex <HEX>]
```

prints `vk`, `kek`, `k_wrap`, `k_state`, `inbox_pub` and `inbox_priv` as hex.

### 2. Decrypting an Object File (`.obj`)

```bash
python3 tools/independent-decryptor/dec.py decrypt-object \
  /path/to/vault/objects/7c/7c600a1cfb7fd7f124bf7bfc7df095f6.obj \
  --vk-hex <VK_HEX> --out recovered.bin
```

Options: `--out`, `--meta-out` (metadata as JSON), `--no-path-check`, `--vault-path` (the vault-relative path to check).

### 3. Opening an Inbox File (`.inb`)

Opens it as ingest would, with the vault's state records (the sender must be a known, unrevoked device; a tombstoned replay is refused unless `--no-tombstone-check`):

```bash
python3 tools/independent-decryptor/dec.py decrypt-inbox \
  /path/to/c6f7c8ec171c775706aa8f5dd4764d25.inb \
  --vk-hex <VK_HEX> --vault /path/to/vault --out recovered.bin
```

`--meta-out` writes the metadata the ingested object gets (under `Inbox/<label>/`).

### 4. State records

```bash
python3 tools/independent-decryptor/dec.py list-state /path/to/vault --vk-hex <VK_HEX>
```

### 5. Recovery Keys

```bash
python3 tools/independent-decryptor/dec.py decode-recovery-key <KEY>
python3 tools/independent-decryptor/dec.py format-recovery-key <VK_HEX>
```

---

## Differential Fuzzing

```bash
go build -o "$TMPDIR/ndes-bin/ndes" ./cmd/ndes
swift build -c release --package-path swift/NdesCore --scratch-path "$TMPDIR/ndescore-rel"
NDES_GO_BIN="$TMPDIR/ndes-bin/ndes" NDES_SWIFT_BIN="$TMPDIR/ndescore-rel/release/ndes-swift-tool" \
  "$TMPDIR/ndes-pyvenv/bin/python" tools/independent-decryptor/diff_fuzz.py
```

Makes a fresh vault under `$TMPDIR/ndes-diff-fuzz` with the Go CLI (1 GiB Argon2id per process, so it takes a few minutes), then mutates objects, an inbox file the Swift tool sealed as the vault's own device, recovery keys and paths, and checks that Go, Swift and Python accept or reject each case alike.

---

## Security Audit Notice

This tool contains no hardcoded secrets, embedded private keys, or credentials. It operates strictly on standard cryptographic primitives and user-supplied files.
