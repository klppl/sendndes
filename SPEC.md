# Ndes: Format and Architecture Spec, format v4 (vault.json `"v": 4`; object, inbox and state-record files at version byte 0x03)

Personal, single-user, open-source encrypted vault. Own format, not compatible with anything else.
Status: format v4 (owner decision D-V4, 2026-12-12, after the second security audit). There is one format and no reader for an older one: vault.json must be `"v": 4`, and object, inbox and state-record files must carry version byte 0x03. Anything older is rejected as `unsupported`, with no migration (there is one user and no production data; a fresh vault is created). v4 removes `inbox_pub` from vault.json (M8), gives every sender its own key and an identity bound into the inbox file (M1), re-encrypts every ingested file and records deletions so a replay is refused (M2, M3), and pins the vault.json bytes that session-key writers may replace (R3-01). Made by AI for one person: the design has had model-assisted review and independent implementations that agree, and no human review, none planned (owner decision D-NR1). It exists to satisfy its creator. Keep plaintext backups of anything important; entropy wins in the end.

You (the AI implementing this) are building a tool for exactly one user. Prefer simple and correct over flexible. Anything not specified here is a question for the human, not a decision for you.

Each rule is stated once, in the section listed for it in section 13. Section 14 lists what changed. Section 15 says what may still change.

## 1. Goals and non-goals

Goals
- File contents, filenames, and folder structure are unreadable to whoever hosts or syncs the vault (Google Drive, a NAS, a server).
- Works with dumb file sync: no central mutable index, no locking. Vault state (devices, revocations, deletions) is a set of append-only records that never conflict (section 4.8).
- Paired sender devices can add files to the vault through an inbox server that can never read them and never holds a key (section 6).
- One spec, two implementations (Go for reference and server, Swift for Mac/iOS) that must agree byte for byte.
- The vault does not care where it is stored. Any storage that can put/get/list/delete files works (section 8).
- Platforms: macOS, iOS and Linux only. Windows is unsupported; the Go code refuses to build there.

Non-goals
- Multi-user, sharing, compatibility with other tools or older versions of this one, hiding file count or approximate sizes, protecting against malware on an unlocked device, freshness/rollback protection (a host that deletes or restores whole files, state records included, section 7).

## 2. Primitives (fixed, no negotiation)

| Purpose | Choice |
|---|---|
| Password KDF | Argon2id, p=1; t and m from vault.json within bounds (section 4.2), new vaults t=3, m=1 GiB |
| AEAD | ChaCha20-Poly1305 (RFC 8439): 32-byte key, 12-byte nonce, 16-byte tag |
| Key derivation | HKDF-SHA256 (RFC 5869) |
| Inbox key agreement | X25519 (RFC 7748) |
| Randomness | OS CSPRNG only |

- Go: golang.org/x/crypto (argon2, chacha20poly1305, hkdf, curve25519).
- Swift: CryptoKit (ChaChaPoly, HKDF, Curve25519.KeyAgreement). CryptoKit has no Argon2, so use a vetted package (e.g. a libsodium wrapper; libsodium's Argon2id supports p=1). Do not hand-roll Argon2.
- No other algorithms. No algorithm fields that let a file choose its cipher. SHA-256 is used directly, outside HKDF, only for the recovery-key checksum (section 3), the pairing fingerprint (section 6.4), the config pin (section 4.6) and the Mac-only vault identity (section 4.7).
- Non-crypto dependency: Unicode NFC normalization (section 5.2). Go: golang.org/x/text/unicode/norm. Swift: `String.precomposedStringWithCanonicalMapping`.

## 3. Keys

- **VK**: 32 random bytes, the vault master key. Generated once at `init`.
- **KEK** = Argon2id(passphrase, salt, t, m_kib KiB, p=1) -> 32 bytes, with `t`, `m_kib` and `salt` from vault.json (section 4.2). Its only job is to wrap VK. A bound vault mixes a device secret into it with HKDF (section 4.7).
- **Passphrase encoding.** Reject a passphrase that is not valid UTF-8 as malformed, normalize it to NFC, and pass its UTF-8 bytes to Argon2. No trimming, no case folding. The core library takes the passphrase as a string and does this itself, so callers cannot skip it. Unicode normalization can differ between Unicode versions, so a passphrase with unusual characters could normalize differently on another platform or OS version, with no way to tell it from a wrong passphrase. The recovery key (below) does not depend on normalization and is the only fallback in that case; for a vault you cannot afford to lose, use an ASCII or word-based passphrase and keep the recovery key.
- **New passphrases.** `init`, `passwd` and `recover` require at least 12 Unicode code points after NFC and a strength estimate of at least 60 bits. Go and Swift use the same common-password, EFF and Swedish dictionaries and discount predictable patterns, including product names, repetitions, sequences, dates and common letter substitutions. The estimator lowercases with shared Unicode 17 tables. Unfamiliar letters normally get three bits each. Unmatched characters in a run containing at least three of uppercase letters, lowercase letters, digits and symbols get four bits each. Four or more distinct EFF words separated by spaces, hyphens or underscores also qualify (an accepted tradeoff, owner decision). Four independently sampled words give about 52 bits. The CLI's `--allow-weak-passphrase` override is intended for tests. The policy applies only when setting a passphrase.
- **Generated passphrases.** The Mac app can generate a passphrase and the CLI offers `--generate-passphrase`. The generator samples six independent words uniformly from 7,772 EFF entries via the system CSPRNG and rejection sampling, separated by ASCII hyphens (four entries that contain hyphens are excluded): about 77.5 bits. The CLI displays the generated phrase once, before writing the new vault configuration.
- **HKDF.** Every derivation is HKDF-SHA256 with L = 32 (an id is then cut to 16 bytes where stated). An empty salt is the same as 32 zero bytes (RFC 5869); both implementations must match the test vectors on this. All labels are ASCII and start with `ndes/v4/`.

| Output | ikm | salt | info |
|---|---|---|---|
| K_wrap (wraps per-file keys) | VK | empty | `ndes/v4/wrap` |
| inbox X25519 private key (clamp it: `b[0] &= 248; b[31] &= 127; b[31] \|= 64`, and use the clamped bytes) | VK | empty | `ndes/v4/inbox-x25519` |
| K_state (state records, section 4.8) | VK | empty | `ndes/v4/state` |
| K_auth_d, the key of sender device d (section 6) | VK | device_id (16 bytes) | `ndes/v4/inbox-auth` |
| ingest id of an inbox file, first 16 bytes (section 6.3) | VK | the inbox file's file_id (16 bytes) | `ndes/v4/ingest-id` |
| FK of an inbox file (section 6.2) | DH \| K_auth_d (64 bytes) | eph_pub \| inbox_pub \| device_id (80 bytes) | `ndes/v4/inbox-fk` |
| K_content | FK | empty | `ndes/v4/content` |
| K_meta | FK | empty | `ndes/v4/meta` |
| bind kid, first 16 bytes (section 4.7) | device secret | empty | `ndes/v4/bind-kid` |
| KEK of a bound vault (section 4.7) | Argon2id output | device secret (32 bytes) | `ndes/v4/kek-device-bound` |

- **inbox_pub** = X25519(inbox private key, base point 9). It is not stored in vault.json (M8). It travels only to sender devices, in their pairing payload (section 6.4); a client that needs it derives it from VK.
- **K_auth_d** is per device: a leaked device key lets its holder create inbox files only as that device, and revoking the device (section 4.8) makes ingest refuse them. There is no vault-wide K_auth and no key on the inbox server.
- **FK**: per-file random 32-byte key (objects, section 5), or derived (inbox files, section 6.2).
- **Recovery key**: the 35 bytes `VK | checksum`, where checksum is the first 3 bytes of `SHA-256("ndes/v4/recovery-checksum" | VK)`, encoded as RFC 4648 base32 (alphabet `A-Z2-7`), uppercase, no padding: exactly 56 characters, written as 14 groups of 4 separated by `-`. Shown once at init, to be stored offline. On input, spaces and hyphens are ignored and ASCII letters are uppercased (no other case mapping); what remains must be exactly 56 base32 characters, and the checksum must match (compared in constant time). A wrong checksum is reported as "recovery key has a typo" (class `recovery_typo`). The checksum is 24 bits and exists only to catch typing errors; it is not a MAC. What vouches for a key is the check against the vault in sections 4.3 and 4.5. If the passphrase is lost and there is no recovery key, the data is gone.
- Changing the passphrase only re-wraps VK (section 4.4). VK is never rotated.

## 4. Vault layout

### 4.1 Files

```
vault/
  vault.json
  objects/<first 2 hex of file_id>/<file_id hex>.obj
  state/<record_id hex>.rec
```

- `file_id` and `record_id`: 16 bytes, written as 32 lowercase hex chars. An object added with `add` has a random file_id; an ingested object has its inbox file's ingest id (section 6.3). File names reveal nothing about content.
- There is no `inbox/` directory in the vault (mode A is gone, section 8). Inbox files live on the inbox server and in the puller's private scratch directory, and are named `<file_id hex>.inb`.
- Readers derive the expected id from the path and reject any file whose path does not match it (class `path`):
  - the path must be `objects/<xx>/<32 lowercase hex>.obj` for an object, `state/<32 lowercase hex>.rec` for a state record and `<32 lowercase hex>.inb` for an inbox file; uppercase hex is rejected;
  - an object's directory `<xx>` under `objects/` must equal the first two hex chars of its file_id;
  - the id in the header must equal the one in the name.

  Every function that opens one of these files takes the expected id as a parameter, so this check cannot be skipped.
- No directory objects. Folder structure lives in each file's encrypted metadata (`dir`).
- Temporary files follow section 8. Readers ignore `*.part`.
- Local-only scratch/cache (never in the synced vault): temp files, downloads by `pull` (section 8), a listing cache.

### 4.2 vault.json (plaintext, public)

Writers produce exactly these bytes: LF line endings, two-space indent, the `kdf` and `bind` objects each on one line with the spacing shown, and one trailing LF. Integers are written in decimal without leading zeros. The `bind` line is present only in a bound vault (section 4.7).

```json
{
  "v": 4,
  "kdf": { "alg": "argon2id", "t": 3, "m_kib": 1048576, "p": 1 },
  "salt": "<b64, 16 bytes>",
  "bind": { "kid": "<b64, 16 bytes>" },
  "wrapped_vk": "<b64: nonce(12) | ct(32) | tag(16)>"
}
```

Reading, in this order:
1. A file larger than 4096 bytes is malformed, before parsing.
2. Parse it as JSON (malformed on a syntax error). `v` is looked at first, on its own: it must be present and an integer (malformed otherwise), and any value other than 4 is `unsupported`, whatever else the file carries. Files of versions 1, 2 and 3 are therefore unsupported; there is no reader for them.
3. Keys: exactly `v`, `kdf`, `salt`, `wrapped_vk`, and optionally `bind`; `kdf` has exactly `alg`, `t`, `m_kib`, `p`; `bind` has exactly `kid`. A missing or unknown key (including the v1-v3 field `inbox_pub`, and `salt` inside `kdf`) is malformed.
4. `alg` must be `"argon2id"` and `p` must be 1; `t` must be in 3..10 and `m_kib` in 1048576..4194304 (1 GiB to 4 GiB), both inclusive, checked on the integers as written, before any conversion to a 32-bit type, so no value can wrap into range. Anything else is `unsupported`, before the KDF runs. The floor equals the cost of a new vault, so a host cannot cheapen a file; the ceiling keeps a crafted file from making a reader allocate more than 4 GiB. Test builds (the Go `ndes_testkdf` build tag and Go test binaries, the Swift `NDES_TESTVECTORS` trait) lower the `m_kib` floor to 65536 so tests run fast; release builds cannot.
5. `salt` and `bind.kid` decode to exactly 16 bytes and `wrapped_vk` to exactly 60. Base64 is RFC 4648 standard alphabet with padding, canonical (unused trailing bits zero); any Base64 or length error is malformed.
6. Re-serialize the parsed values in the writer format and reject the file (malformed) unless the result is byte-identical.

`wrapped_vk` = `wrap_nonce(12) | ChaCha20-Poly1305(KEK, wrap_nonce, VK, AAD = config_aad)`, with a random nonce. `config_aad`, 52 bytes (68 for a bound vault):

```
offset size  field
0      14    "ndes-config-v4" (ASCII)
14     1     0x08 (length of alg)
15     8     "argon2id"
23     4     t, u32 big-endian
27     4     m_kib, u32 big-endian
31     4     p, u32 big-endian (1)
35     16    salt
51     1     bound: 0x00, or 0x01 for a bound vault
52     16    bind.kid (only when bound)
```

Every field of the file is bound: `v` through the label, the KDF parameters, the salt, and the presence and value of `bind`. Any change to them makes the unwrap fail. There is nothing in vault.json to check VK against afterwards: success of the AEAD unwrap is the only check that the passphrase is right.

### 4.3 Unlocking

Passphrase unlock:
1. Parse and check vault.json (section 4.2) before running the KDF. A bound file also needs this device's secret (section 4.7); without it, or with one whose kid does not match, unlock fails as `device_bound` before the KDF.
2. If `m_kib` KiB is more than half of this machine's physical memory, refuse before the KDF with class `kdf-memory` ("it asks for N MiB and this machine has M MiB; the recovery key opens the vault without the KDF"). An implementation that cannot read the machine's memory skips this check.
3. Compute KEK with the file's parameters and open `wrapped_vk` with `config_aad`. On failure report "wrong passphrase or altered vault.json" (class `wrong_passphrase`).
4. Nothing is written: an unlock never changes vault.json.

`init`:
1. Generate VK, salt and nonce, and build vault.json in memory at the writer's cost (t = 3, m_kib = 1048576).
2. Show the recovery key and check that writing it out succeeded. Interactively, the user must retype it, and it must decode to the same VK. Non-interactively (`--passphrase-stdin`) there is no retype, but a failed write of the key is still an error.
3. Only then create `objects/` and `state/`, write one device record for this machine (section 4.8; label from `--device-label`, default `mac`), write vault.json (section 8), read it back and run passphrase unlock on it. The device record is what lets a vault key be verified before the first object exists. If any step fails, or `init` is interrupted by a handled signal (section 8) before vault.json is in place, it removes what it created (the record, the temp file, the directories), and nothing that existed before. SIGKILL or a power loss can leave a half-created tree: delete the directory by hand and run `init` again. `init` refuses a non-empty directory and never deletes anything itself; when the directory holds only empty `objects/`, a `state/` with at most one record, and `.ndes-*.part` files, the error says it looks like an interrupted `init`.

Vault-key unlock (the recovery key, or a client's session key, section 4.6; no `wrapped_vk` involved):
1. Parse and check vault.json (section 4.2). A malformed or unsupported file fails here.
2. Decode the key to VK (section 3) and derive the subkeys.
3. The key must be confirmed by the vault's own files: unlock succeeds if at least one state record authenticates with K_state, or, if none does, one readable object's `wrapped_fk` unwraps with K_wrap. Otherwise it fails as "wrong recovery key" (class `wrong_recovery_key`). Records are tried first; the first that authenticates ends the check.

Failing is the default. Rebuilding vault.json from the recovery key is a separate, explicit operation (section 4.5).

### 4.4 Changing the passphrase

The new passphrase follows the policy in section 3. The current passphrase, or a session key (section 4.6), unlocks the vault first.

Every passphrase change generates a fresh random 16-byte salt and a fresh random wrap nonce, and keeps the file's `t` and `m_kib`. A bound file keeps its binding when the device secret is supplied (`--device-secret-stdin`), whether the vault was unlocked with the passphrase or with a session key (R3-02). To replace or create a binding in the same write, use `passwd --bind-new --device-secret-stdin --vault-key-stdin --expect-config-sha256=…`. To remove the existing binding without its device secret, use `passwd --unbind` with the vault key and config pin. To remove it with its device secret, use `ndes unbind`, which keeps the passphrase. A bound file without its device secret needs an explicit `--bind-new` or `--unbind`; otherwise `passwd` refuses (`device_bound`) before it reads the new passphrase. `config_aad` is recomputed. VK, the state records and all objects are unchanged.

Replacing vault.json (here, in sections 4.5 and 4.7): build the new bytes in memory and check that they open with the new KEK to the same VK; take an advisory lock (`flock`) on the vault directory handle; write a temp file in the vault directory (section 8), fsync it, read it back through the directory handle and compare it byte for byte; just before the rename, read vault.json again and give up (class `config_changed`) if it is not the file that was unlocked; rename; fsync the directory. No backup copy is kept: old wrapped keys would linger on the host. On storage whose rename is not atomic, a crash can leave vault.json missing; the recovery key and section 4.5 are the fallback. Across machines that share the vault through a sync service there is no lock; the re-read narrows the window. Stale `.ndes-*.part` temp files in the vault root that are older than 10 minutes and that nobody holds open are removed by the next writer.

Changing the passphrase does not rotate VK. It does not help if the old passphrase and an old copy of vault.json are both compromised.

### 4.5 Rebuilding vault.json from the recovery key

Objects need only VK, so the recovery key must work even when vault.json is missing, damaged or altered (the CLI's `recover`).

1. Decode the recovery key, including its checksum (section 3).
2. Check the key against the vault. A state record *authenticates* if it opens with K_state (section 4.8). An object is *readable* if it passes the path check (section 4.1), the `meta_len` bounds and the structural check (section 5.3); only its `wrapped_fk` unwrap can then fail. A correct key must never be refusable by files the host can plant, so no failed check counts against the key on its own. The cases, in order:
   1. At least one state record authenticates, or at least one readable object unwraps: verified. If readable objects do not unwrap, say how many ("N of M objects do not unwrap with this key; run verify after recovery").
   2. Nothing authenticates or unwraps, but there are record or object files: report "cannot be verified: no state record authenticates and 0 of M readable objects unwrap with this key; the key may be wrong or the vault damaged" and refuse, unless the user explicitly overrides (`--unverified-key`). With the override, vault.json is written and labelled "NOT verified", and the user is told: run `ndes ls`; if every file fails with an authentication error, the key was probably wrong, so run recovery again with the right key and `--force`; if only some files fail, run `ndes verify`.
   3. Nothing to check against (no record and no object files at all): only the checksum vouches for the key; warn the user.

   In cases 2 (with the override) and 3, an interactive user must retype the recovery key, which must decode to the same VK, before anything is written. A record is read whole (114 bytes) and an object only up to its header, so planted files cost little memory.
3. Take a new passphrase and write a new, unbound vault.json at the writer's cost (there may be no old file to take the cost from): fresh salt and wrap nonce, replaced as in section 4.4.
4. If no state record authenticated, write a device record for this machine (label from `--device-label`, default `mac`), so later vault-key unlocks can be verified.

### 4.6 Unlocking once per session, and the config pin

A client that runs a separate process per job (the Mac app runs `ndes` for every listing, export, add and pull) must not pay the KDF per job. It unlocks once with the passphrase (`ndes recovery-key --json --passphrase-stdin`) and gets VK back in recovery-key form, with `config_sha256`, the SHA-256 (lowercase hex) of the exact vault.json bytes it unlocked. It keeps both in memory only, never on disk, in arguments or in the environment, overwrites them when it locks, and passes the key to every later job on stdin with `--vault-key-stdin` (the vault-key unlock of section 4.3, no KDF).

**Config pin (R3-01).** A job that writes vault.json while unlocked with `--vault-key-stdin` (`passwd`, `bind`, `unbind`) has checked no passphrase against the file it replaces, so it must be told which file that is: it requires `--expect-config-sha256=<64 lowercase hex>`, the SHA-256 of the exact vault.json bytes the client unlocked with its passphrase, or wrote itself last (every writer reports the new file's `config_sha256` in its JSON output). The job compares it with the vault.json it reads, before asking for anything else, and again under the lock just before the rename (section 4.4). On a mismatch it refuses with the stable error code `config_changed` and writes nothing. Without the flag it refuses as a usage error. Passphrase-unlocked writers do not need it (the passphrase unlock checks the file), but accept it.

Trade-offs:
- While unlocked, the client holds VK. Anyone who can read the client's memory already got VK from the passphrase and the public vault.json, so this exposes nothing new. A leaked VK cannot be fixed with `passwd` (no VK rotation).
- A passphrase change made on another device does not end a running session (VK has not changed), but it changes vault.json, so the session's pinned writers then refuse with `config_changed` until the next passphrase unlock.
- Per job: no Argon2id, no 1 GiB allocation, no 2.5 s wait.

**Stdin order.** Every secret a job reads from stdin comes one per line, in this order: the device secret (`--device-secret-stdin`, base64), then the passphrase (`--passphrase-stdin`) or the vault key (`--vault-key-stdin`), then the command's own lines in the order its usage lists them: `passwd` the new passphrase, `bind` the recovery key, `recover` the recovery key then the new passphrase, `pull --token-stdin` the pull token. For `passwd --bind-new`, the first line is the new device secret, followed by the vault key and new passphrase. Lines end in LF (a trailing CR is removed).

### 4.7 Binding vault.json to a device

Optional, off by default (owner decision D-B1). A user can mix a secret that never leaves one Mac into the key that wraps VK, so that a copy of the vault folder cannot be attacked with passphrase guesses at all. The recovery key (VK itself) is not affected and still opens the vault anywhere.

- **Device secret**: 32 random bytes from the OS CSPRNG, generated by the client that binds, stored only on that device (section 9) and never written to the vault, to arguments or to the environment.
- **kid** = the first 16 bytes of `HKDF(ikm = device secret, salt = empty, info = "ndes/v4/bind-kid")`.
- **KEK of a bound vault** = `HKDF(ikm = Argon2id(passphrase, salt, t, m_kib, p=1), salt = device secret, info = "ndes/v4/kek-device-bound")`.
- A bound vault.json has the `bind` line of section 4.2, and `config_aad` has bound = 0x01 followed by the kid. Stripping `bind` changes `config_aad` and the KEK (no device secret), so unwrap fails (`wrong_passphrase`); adding a `bind` to an unbound file fails the same way; a tampered kid either fails the kid check (`device_bound`) or the unwrap.
- **Unlocking with the passphrase** (section 4.3, step 1): a bound file needs the device secret. If there is none, or the kid derived from it is not `bind.kid` (constant-time compare), unlock fails with "this vault is bound to another Mac; unlock with the recovery key" (class `device_bound`) before the KDF. A reader given a device secret for an unbound vault ignores it.
- **The recovery key and the session key** need no device secret.
- **Binding** (`ndes bind --device-secret-stdin`; stdin: device secret, passphrase or vault key, recovery key). The writer requires the recovery key to be this vault's VK (constant-time compare; "that recovery key does not belong to this vault" otherwise), then re-wraps VK under the same passphrase and the device secret, keeping `t` and `m_kib`, with a fresh salt and wrap nonce, replaced as in section 4.4. Under `--vault-key-stdin` it needs the passphrase too (on the line after the key; it is the passphrase the new file opens with) and the config pin (section 4.6). A file already bound to the same kid is left as it is; one bound to another kid is refused.
- **Unbinding** (`ndes unbind --device-secret-stdin`; device secret, passphrase or vault key and then passphrase) re-wraps VK unbound under the same passphrase at the same cost, replaced the same way, with the config pin under `--vault-key-stdin`.
- **Other writers keep the binding** (section 4.4). `recover` always writes an unbound file.
- **Order in the client (Mac app).** Binding: the user types the passphrase and the recovery key; the app checks both, creates the secret, stores it, reads it back, and only then runs `bind`. If vault.json does not end up bound to that kid, the app deletes the stored secret; if it does (even after an error reported late), the secret is kept. Unbinding: `unbind`, then the stored secret is deleted only after vault.json is read back unbound. After a recovery-key unlock, the app can create a binding as part of setting the new passphrase. It stores and reads back the new secret before one pinned `passwd --bind-new` rewrite, and retains the secret only when the resulting wrapper names that kid. The app records the local binding by a hash derived from VK. If the record says the vault was bound here and the current wrapper is missing the binding, writing an unbound wrapper requires explicit confirmation. Provider history can retain any unbound wrapper ever written.
- **What it costs.** The vault opens with the passphrase only on the device that holds the secret. Elsewhere, or after the secret is lost, only the recovery key opens it: this is why binding demands the recovery key first.

### 4.8 State records

The vault's mutable state is a set of small encrypted files, `state/<record_id>.rec`. Each is written once, never changed, and never conflicts with another, so dumb file sync needs no merge: the state is the union of every record that authenticates.

Record file, exactly 114 bytes:

```
offset size  field
0      4     magic "NDES"
4      1     version 0x03
5      1     kind 0x03
6      16    record_id (random; equals the name)
22     12    nonce (random)
34     80    ChaCha20-Poly1305(K_state, nonce, plaintext, AAD = bytes 0..22) : ct 64 | tag 16
```

The AAD is the 22-byte header prefix (magic, version, kind, record_id), so a record cannot be moved to another name or reinterpreted as another kind.

Plaintext, exactly 64 bytes; every byte the type does not use must be zero:

```
type 0x01 device:     [0] 0x01 | [1:17] device_id | [17:25] created (i64 BE, Unix ns) | [25] label_len (1..32) | [26:26+label_len] label
type 0x02 revoke:     [0] 0x02 | [1:17] device_id
type 0x03 tombstone:  [0] 0x03 | [1:17] object_id
```

- A label matches `[A-Za-z0-9][A-Za-z0-9._-]{0,31}` (ASCII). Any other type, label, or non-zero unused byte is malformed.
- Reading: a record whose name, size, prefix or tag is wrong is skipped and reported (it is not part of the state); `verify` lists it. Junk and `*.part` follow section 8.
- **Devices.** The state's devices are the device records. If two device records name one device_id, the one with the lower record_id (bytewise) wins, so every reader agrees. A device is revoked if any revoke record names it; revocation is permanent.
- **Tombstones.** A tombstone says an object id was deleted (section 5.4). Readers skip a tombstoned object that is still present (a host or sync service that resurrected it) and warn; `get` refuses it; ingest refuses an inbox file whose ingest id is tombstoned (section 6.3).
- **Rollback is a non-goal.** A host that deletes record files can un-revoke a device or un-delete an object, as it can restore any old file (section 7).
- Commands: `ndes device add --label L` (writes a device record and prints the pairing payload, section 6.4), `ndes device list`, `ndes device revoke <device_id|label>` (writes a revoke record), `ndes rm <object id>` (section 5.4).

## 5. Object file (kind 0x01)

All integers big-endian.

### 5.1 Header

```
offset  size       field
0       4          magic    "NDES"
4       1          version  0x03
5       1          kind     0x01
6       16         file_id
22      12         wrap_nonce
34      48         wrapped_fk   (ct 32 + tag 16)
82      4          meta_len
86      meta_len   meta_blob    (nonce 12 | ct | tag 16)
86+meta_len  ...   chunks
```

- A reader checks magic, version and kind in that order: a wrong magic or kind is malformed, any version other than 0x03 is unsupported. (Versions 0x01 and 0x02 are unsupported by design; there is no reader for them.)
- `meta_len` must satisfy `540 <= meta_len <= 65564` and `(meta_len - 28) mod 512 == 0` (the padded metadata is 512 to 65536 bytes, plus 28 bytes of nonce and tag). Check this before allocating.

One AAD for the header, the 22-byte prefix `magic | version | kind | file_id` (bytes 0..22):
- wrapped_fk = ChaCha20-Poly1305(K_wrap, wrap_nonce random, FK, AAD = prefix).
- meta_blob = `nonce | ChaCha20-Poly1305(K_meta, nonce random, padded metadata, AAD = prefix)`. Use a fresh random nonce every time the metadata is rewritten. The kind is in the AAD, so a `meta_blob` cannot be moved between an inbox file and an object (ingest re-encrypts instead, section 6.3).

### 5.2 Metadata

Fields:

| Field | Type | Rule |
|---|---|---|
| `name` | string | Non-empty. Must not contain `/` or U+0000. Must not be `.` or `..`. |
| `dir` | string | `""` for the root, otherwise components joined by `/` with no leading or trailing `/`. Each component follows the `name` rules. |
| `mtime` | int64 | Unix time in nanoseconds. Any int64, including negative (pre-1970 dates). |
| `mime` | string | `""` if unknown. |
| `rev` | int64 | At least 1. 1 when a file is created (also by a sender and by ingest), incremented on every rewrite. Helps spot conflicts. |
| `size` | int64 | The plaintext length in bytes, 0 to 2^60. Content is stored padded (section 5.3); this is where its real length is kept. A rewrite of the metadata alone keeps it. |

Writers check that the input strings are valid UTF-8, normalize `name` and `dir` to NFC, then check the rules above.

Canonical serialization (byte-exact, produced by a hand-written serializer, never by JSONEncoder or encoding/json):
- `{"name":S,"dir":S,"mtime":I,"mime":S,"rev":I,"size":I}`: keys in this order, no whitespace, UTF-8.
- S is a string: `"`, the content, `"`. Escape only `"` as `\"`, `\` as `\\`, and U+0000 to U+001F as `\u00xx` with lowercase hex. Everything else, including `/` and non-ASCII characters, is written as literal UTF-8.
- I is an integer: plain decimal, `-` for negative values, no leading zeros, no `+`, no fraction, no exponent.
- Then append spaces (0x20) until the length is a multiple of 512 (nothing if it already is). The padded plaintext is at most 65536 bytes; a writer fails if it would be larger.

Readers accept only the canonical form:
1. Check `meta_len` (section 5.1) and decrypt.
2. Remove trailing spaces. Fewer than 512 may have been removed (padding is minimal), and the padded length must be a multiple of 512.
3. Reject invalid UTF-8.
4. Parse with a small hand-written strict parser for exactly this schema. Reject duplicate keys, unknown keys, missing keys, wrong key order, any escape the writer does not emit, any whitespace outside the trailing padding, floats, leading zeros, and int64 overflow. `mtime`, `rev` and `size` are parsed as int64, never as float.
5. Check the field rules above. Readers do not check or apply NFC: any valid UTF-8 is accepted, so a name written on another Unicode version stays readable. Tools may warn about a non-NFC `name` or `dir` (`verify` does), but must not reject it.
6. Re-serialize the parsed values; the result must equal the stripped plaintext byte for byte.

Names that differ only in Unicode normalization form can coexist as separate files: `get` by path reports the ambiguity and asks for an id, and `verify` warns about them.

Adding a field requires a format version bump.

### 5.3 Content chunks and padding

The plaintext is padded before it is chunked, so the host sees a padded length, not the real one.

- **Padded size.** For a file of `size` bytes (metadata field `size`, 0 to 2^60), `padded(size) = padme(max(size, 4096))`, where for `L >= 2`: `E = floor(log2 L)`, `S = floor(log2 E) + 1`, `z = E - S`, `mask = 2^z - 1`, `padme(L) = (L + mask) & ~mask` (Padme, Reble and Pretsch). Properties relied on: `padded(size) >= size`, `padded` is non-decreasing, the result is at most 12.5% above `max(size, 4096)`, and `padme(padded(size)) = padded(size)`. Examples: `padded(0) = padded(1) = padded(4096) = 4096`, `padded(4097) = 4352`, `padded(197842) = 200704`, `padded(131072) = 131072`.
- **Stored plaintext** = the `size` bytes of content followed by `padded(size) - size` zero bytes. Padding is never random, so the same input gives the same bytes.
- Plaintext chunk size is 65536 bytes. The stored plaintext is cut into chunks and each is stored as `ct | tag(16)`, so a stored chunk is at most 65552 bytes.
- All chunks are full size except the last, which is 1..65536 bytes. The stored plaintext is at least 4096 bytes, so there is no empty chunk. A length that is an exact multiple of 65536 ends in a full final chunk, with no extra empty chunk.
- **Structural check**, run before any decryption (including unwrapping FK). `ct_total` = file length minus header length (86 + `meta_len` for objects, 74 + `meta_len` for inbox files). Reject the file if any of these hold:
  - `ct_total < 16`
  - `ct_total mod 65552` is in [1, 15]
  - `ct_total mod 65552 == 16`

  After that check, the number of chunks is `n = ceil(ct_total / 65552)` and the stored plaintext length is `P = ct_total - 16 * n`. Also reject the file if `P < 4096`, `P > 2^61`, or `padme(P) != P`: a stored length that is not a padded size means the writer did not pad. Every chunk but the last is 65552 bytes by construction.
- **Size check**, after the metadata is decrypted and parsed (section 5.2): `padded(size) = P` must hold, or the file is malformed (class `malformed`). This ties the real length in the metadata to the stored length. The check holds for both kinds.
- **Zero padding.** Readers output only the first `size` bytes of the stored plaintext. Every later stored plaintext byte must be zero, otherwise the file is malformed. It is authenticated like all content, so this only enforces the canonical form. Ingest (section 6.3) applies the same check, as it authenticates each chunk.
- **Nonce (12 bytes)** = `u64 chunk_index (BE) | 0x00 0x00 0x00 | final_flag`, with final_flag 0x01 only on the last chunk. Safe because K_content is unique per file.
- **AAD** = file_id (16 bytes).
- Reader decides which chunk is last by the file length. A truncated file fails the structural or size check, or authentication: a new "last" chunk was encrypted with the final flag clear. Reordering fails via the index in the nonce.
- When a file's content changes, generate a new FK. Never reuse an FK for different content.
- A writer must know `size` before it writes the metadata, which comes before the content in the file. It checks that the content has exactly `size` bytes and fails, writing nothing usable, if it has more or fewer. `add` already re-checks its source (section 5.4); the same applies to a sender sealing an inbox file (section 6.2).
- Streaming encryption needs a one-chunk lookahead, because the writer must know whether a chunk is the last one before encrypting it. Never buffer a whole file in memory.
- Streaming decryption hands out plaintext before later chunks are checked. The output is valid only if the whole file authenticates; write it to a temp file and discard it on failure (section 5.4).

### 5.4 Adding and extracting files

Adding (`add`): after the source file has been read, check the open file again; if its size or modification time changed since reading started, fail and write nothing. This narrows, but cannot fully close, the window in which a concurrent writer can produce an object that mixes old and new content.

Extracting (`get`):
- Output never goes inside the vault directory. The output path is split into its directory part and final name without lexical cleaning, and the directory part is opened as the OS resolves it (symlinks, and `..` after a symlink, physically). From the opened directory handle, tools walk up through `..` to the file system root and refuse if any directory on the way is the vault directory (same device and inode). The check happens before the passphrase prompt and before any temp file is created, and is repeated on the same output-directory handle after decryption, immediately before the final rename; the write happens relative to that handle (section 8). A race between that final check and the rename remains in principle and is accepted. An output path whose final name is empty, `.` or `..`, or that resolves to an existing directory, is refused.
- Without an explicit output path, the output goes to the current directory under the stored `name`, but only if the name contains no control character (U+0000 to U+001F, U+007F, U+0080 to U+009F), no backslash, no bidi control (U+202A to U+202E, U+2066 to U+2069), does not start with `.`, has no leading or trailing space, is at most 200 bytes, and is not `vault.json`. Otherwise refuse and ask for an explicit output path. An explicit output path works for any name. This is extraction policy only; section 5.2's rules for writers are unchanged.
- Plaintext is written to a temp file (section 8) and renamed into place only after the whole object authenticates. An existing output is replaced only on request.
- Streaming to stdout emits plaintext before authentication finishes, so a truncated or damaged object can produce a valid-looking prefix. It is refused unless explicitly requested (`--unverified-stream`), and the exit status is then the only signal of failure.
- A tombstoned object (section 4.8) is refused.

Adding also opens its source with no-follow: a source path whose last component is a symlink is refused ("is a symlink; add the file it points to instead"), so a link planted in place of a file cannot pull in another file (L15c).

Deleting (`rm <object id>`, M3): the object must exist. The tombstone record (section 4.8) is written first, then the object file is removed, so an interruption leaves a tombstoned object that readers skip and a second `rm` finishes. The command warns that a sync service's trash, a provider's version history and backups still hold copies of the encrypted object (and the tombstone does not reach them); `--json` reports `tombstone_written` and `object_removed`. A tombstone is permanent: the same object id never comes back, by sync or by a replayed inbox file.

## 6. Inbox file (kind 0x02), sealed to the vault by a paired device

Senders are the vault owner's own devices (a phone, the Mac itself), each paired with the vault (section 6.4). A sender holds `inbox_pub`, its own `device_id` and its own K_auth_d, and nothing else: it cannot read the vault, other inbox files, or anything it sealed earlier. The inbox server stores and serves sealed files and holds no key at all (section 8).

### 6.1 Format

```
offset  size       field
0       4          magic    "NDES"
4       1          version  0x03
5       1          kind     0x02
6       16         file_id     (random, picked by the sender)
22      16         device_id   (the sender's)
38      32         eph_pub
70      4          meta_len
74      meta_len   meta_blob   (nonce 12 | ct | tag 16; K_meta from FK below, AAD = bytes 0..22)
74+meta_len ...    chunks      (section 5.3, AAD = file_id, K_content from FK below)
```

Magic, version, kind, `meta_len`, metadata and chunks follow sections 5.1 to 5.3, with header length 74 + meta_len in the structural check. The device_id is not in an AAD; it is bound through FK.

### 6.2 Sealing (on the sender)

1. Generate an ephemeral X25519 keypair. `DH = X25519(eph_priv, inbox_pub)`. Reject an all-zero result.
2. `FK = HKDF(ikm = DH | K_auth_d, salt = eph_pub | inbox_pub | device_id, info = "ndes/v4/inbox-fk")`.
3. Derive K_content and K_meta from FK (section 3). Build the metadata as any writer does (section 5.2, `rev` = 1, `size` = the content length, known before sealing), encrypt it with the 22-byte prefix as AAD, and stream-encrypt the padded content (section 5.3) with the inbox file_id.
4. Discard eph_priv and FK. The sender can no longer decrypt the file.
5. Upload it with `PUT /inbox/{file_id}` (section 8).

### 6.3 Ingest (holds VK)

Ingest turns an inbox file into an object. It runs on a file in a local directory (`ndes ingest --inbox DIR`) or, through `pull`, on a download in a private scratch directory (section 8). It needs the vault's state (section 4.8).

1. Check the name (`<32 lowercase hex>.inb`), magic, version, kind, `meta_len`, that the header file_id equals the name, and the structural check.
2. Look up the header's device_id in the state: a revoked device fails as `revoked_device`, one with no device record as `unknown_device` ("the vault does not know the device that sealed it"), before any key agreement.
3. `DH = X25519(inbox private key, eph_pub)` (reject an all-zero result, malformed); K_auth_d from VK and the header's device_id; FK as in section 6.2. Decrypt `meta_blob` and check it (section 5.2) and the size check (section 5.3). A file made without that device's key, or with a changed device_id or eph_pub, fails here; report it as "not authentic" (class `auth`).
4. `object_id = HKDF(ikm = VK, salt = file_id, info = "ndes/v4/ingest-id")[:16]`. If a tombstone names `object_id`, the file is a replay of a deleted file: refuse it as `tombstoned` and write nothing (M3). It has authenticated, so the caller may delete it (the CLI does, and `pull` deletes it on the server).
5. Re-encrypt (M2): generate a fresh random FK' and write a new object `object_id` to a temp file (section 8): FK' wrapped under K_wrap, the metadata re-encrypted under K_meta' with `dir` moved under the device's label at the vault root (`<label>` for a root file, `<label>/<dir>` otherwise) and `rev` = 1, and each chunk decrypted with K_content, authenticated, and encrypted under K_content' with the object_id as AAD and the same index and final flag. Nothing of the inbox file's key material survives in the object, so whoever sealed the inbox file (the sender, or a holder of its K_auth_d) cannot read the object. Re-encryption removes byte and ID linkage. Padded length and timing still link the object to its upload for an attacker with access to both A and D (section 7).
6. Only after every chunk has authenticated, move the object into place in `objects/` (no-replace).
7. Open the object again from its final path and authenticate its metadata and every chunk. Only then delete the inbox file. If this read-back fails, remove the object just written and keep the inbox file.

On any failure before that, discard the temp file, keep the inbox file, and report the error.

Already ingested: if `objects/.../<object_id>.obj` already exists, ingest first authenticates the inbox file in full (steps 1 to 4; failing that, it reports the error and keeps the inbox file). It then treats the inbox file as already ingested only if the existing object authenticates in full and holds the same content (the same `size` and the same stored plaintext); its metadata may differ (a rename). If so, the inbox file is deleted. Otherwise ingest reports a conflict (`conflict`) and deletes nothing. The object_id depends on VK, which no sender has, so a sender cannot aim an inbox file at an existing object; a conflict means the host altered or planted the object.

### 6.4 Pairing a sender (`ndes device add`)

`ndes device add --label L [--server https://host]` (unlocked) generates a random 16-byte device_id, writes a device record (section 4.8) with label L (which must match the label rule and must not be the label of an unrevoked device), and prints the pairing payload once. The payload carries the device's K_auth_d, a secret: redirect it to a file (the CLI makes a regular-file stdout mode 0600 before writing) and move it to the device, for example as a QR code. With `--json` it is a `payload` record with `payload`, `fp`, `device_id` and `label`, then `end`.

Payload: `ndes-sender3:` followed by unpadded base64url of the UTF-8 JSON object

```
{"v":3,"url":"<https URL or empty>","inbox_pub":"<b64, 32 bytes>","device_id":"<32 lowercase hex>","k_auth":"<b64, 32 bytes>","label":"<label>","fp":"<16 lowercase hex>"}
```

with keys in that order and no whitespace. `fp` is the first 8 bytes of

```
SHA-256( u16be len(url) | url | inbox_pub (32) | device_id (16) | k_auth (32) | u16be len(label) | label )
```

A sender recomputes `fp` and refuses a payload that does not match, or that has another prefix, version or key set; it shows `fp` so the user can compare it with what the Mac showed. `url` is empty or `https://host[:port]`, normalized to a lowercase DNS host name (no IP address, user info, path, query or fragment). Payloads `ndes-sender:` and `ndes-sender2:` are not accepted.

`ndes device list` prints every device (label, device_id, created, revoked). `ndes device revoke <device_id|label>` writes a revoke record: from then on ingest refuses every inbox file that device sealed, including ones already uploaded. Pair the device again (a new device_id) to let it send again.

The Mac checks the vault and the connected server for active phone labels before creating a QR code. An approval conflict requires revoking the old device or choosing a different label. The app revokes abandoned QR pairings by vault device ID unless the server lists the completed upload token for the exact label. Mac enrollment for send and pull uses a private or Tailscale address.

## 7. Threat model

Protects against: a cloud provider, sync service, or inbox server reading file contents, names, or folder structure. The inbox server holds no key. Any modification of a file is detected.

Inbox uploads:
- Only a holder of a paired device's K_auth_d can create inbox files that ingest accepts, and only as that device: the device_id is bound into FK, so changing it fails authentication. Everyone else (the host, the server, a holder of only an upload token) is refused as not authentic, unknown device or revoked device.
- A device's key is its own (M1). A stolen or compromised phone can seal files as that phone until it is revoked (`ndes device revoke`); revocation makes ingest refuse everything it sealed, past uploads included. It never exposes VK, other devices' keys, or any content.
- An ingested object is re-encrypted under a fresh FK (M2), so a sender, or whoever stole its K_auth_d and kept a copy of an upload, cannot read the object in the vault.
- Replay (M3): an inbox file always maps to the same object id. While the object exists the already-ingested rule absorbs a replay; after `rm` the tombstone makes ingest refuse it. A host that deletes the tombstone record can bring the file back (rollback, below).

Trust in uploads. Pairing a device is the owner's decision (section 6.4). A server checks the structure of an upload only and cannot tell an authentic file from junk. An attacker with only an upload token can fill the quota or upload junk that ingest rejects (it stays on the server until deleted); with a pull token they can list and delete inbox files before they are pulled (deletion is accepted, as for any host that can delete).

Leaks: object and record counts, the padded plaintext length of every file (section 5.3: at least 4096 bytes, within 12.5% above the real size), the padded metadata length (`meta_len - 28`, a multiple of 512), the device_id of each inbox file to the inbox server (a random 16-byte name per paired device, so the server can tell devices apart and count their uploads), and modification times and access patterns visible to the host. Records are all 114 bytes; their types are hidden, but their creation times and count are visible (for instance, a new record right after an object disappears suggests a deletion). Padme reveals only about log2(log2 size) bits of the real size.

An attacker observing both the synced vault (A) and the inbox server (D) can correlate an object with its upload by timing and padded size. The object’s fixed header is 12 bytes larger, and the padded content keeps the same size. This makes the object 12 bytes larger than its upload when the padded metadata length stays the same. If rewriting the metadata moves it to another padding bucket, the size difference also includes that change in 512-byte increments.

Does not protect against: malware on an unlocked device, a weak passphrase, losing the passphrase without the recovery key, or a host deleting or rolling back whole files (no freshness guarantee): an old valid vault.json or object, or the deletion of state records, which can un-revoke a device or un-delete an object. The same holds within a file: the host can put back an older `meta_blob` of the same object, and it still authenticates. A genuine file that the host renames to a name on the OS junk list (section 8), or to a name ending in `.part`, is skipped, which is indistinguishable from deleting it.

## 8. Storage backends and deployment

The vault needs only four operations from its storage: `put(path, bytes)`, `get(path)`, `list(prefix)`, `delete(path)`. A rename is a bonus, not a requirement. Do not assume rename is atomic (Google Drive's is not). Do not assume file names are unique (Drive allows duplicates).

Rules that make this safe on dumb storage:
- One vault handle per command: every command opens the vault directory exactly once, at its start and before any passphrase prompt, with no-follow (a vault path whose last component is a symlink is refused; give the real directory), and checks the directory rules below on that handle. Every later read and write for the rest of the command (vault.json, `objects/`, `state/`, `objects/xx/`, temp files, renames, read-back, cleanup) goes through that handle; the vault path is never resolved again. The same holds for an inbox directory given with `--inbox`, for `get`'s output directory, and for `init`, which opens the target directory, or its nearest existing parent, before prompting and creates everything relative to that handle.
- Temp files: writers open the destination directory once and do everything relative to that handle: create the temp file in it, named `.ndes-<16 random lowercase hex>.part`, with create-exclusive, no-follow and mode 0600 (`openat`); verify it by reopening it through the handle; and move it into place with `renameat`, or for a writer that must not replace an existing file, a no-replace move (`linkat`, then removing the temp name). The directory that was checked is the directory that is written; no path is resolved again in between. Inside the vault, `objects/` and `objects/xx/` are opened from the vault directory's handle without following symlinks. If the final name is an existing symlink or hard link, it is replaced, never followed. Temp files are removed on any error or interruption. Readers skip `*.part`.
- Signals: every command handles SIGINT, SIGTERM, SIGHUP and SIGQUIT the same way: remove its temp files (and, for `init`, the directories it created), restore the terminal if a passphrase prompt had changed it, and exit with 128 + the signal number (130, 143, 129, 131). SIGKILL cannot be handled; it can leave a temp file behind, which readers skip and `verify` reports as a note.
- Every vault file that is opened must be a regular file: no symlinks, FIFOs or devices.
- `objects/`, `state/` and each `objects/xx/` must be real directories. Before opening anything under the vault, tools check each of them without following symlinks; a symlinked directory is an error in `verify` and makes every other command refuse.
- OS junk: these names are notes, not failures, in the vault root, `objects/` (including `objects/xx/`) and `state/`, and in an `--inbox` directory: `.DS_Store`, any name starting with `._`, `.Spotlight-V100`, `.Trashes`, `.fseventsd`, `Thumbs.db`, `desktop.ini`, `.localized`. Matching is exact on the file name (plus the `._` prefix). Only regular files and directories with these names count; a junk-named symlink, FIFO or other special file still fails `verify`. A junk-named directory's contents are not scanned. Tools never open, modify or delete junk. `verify` lists it as notes and gives the number of ignored junk files in its summary line, so a sudden jump is visible; other commands ignore it.
- Readers treat any file that fails to parse or authenticate as "incomplete or corrupt": skip it, report it, retry later. Never delete it automatically.
- An unrecognized file in `objects/` or `state/` (e.g. "conflicted copy") must be surfaced to the user, not ignored or deleted.
- If duplicates of the same file_id appear, they are the same logical file. Delete a duplicate only if it is byte-identical to the one kept.

Deployment:
- The inbox server keeps uploads on its own disk and holds no storage credentials and no keys (no `inbox_pub`, no K_auth: it cannot seal, and refuses to start with them in its configuration). Senders seal on the device (section 6.2) and upload with `PUT /inbox/{id}`.
- Your Mac pulls from it (`ndes pull`), ingests, and writes the objects into the real vault (e.g. a Google Drive folder). `pull` downloads each inbox file into a private scratch directory outside the vault (mode 0700, on a local, non-synced path, unlinked as soon as it is open), authenticates every byte there (section 6.3, steps 1 to 3 and every chunk), and ingests straight from it into `objects/`. Nothing is ever staged in the vault: there is no `inbox/` in the vault and no `.inb` file is synced. A download that fails is reported (not authentic, unknown device, revoked device, conflict) and stays on the server. `DELETE /inbox/{id}` is sent only after a verified ingest, after an already-ingested match, or for a replay of a tombstoned object (it authenticated, so it is the owner's own file and already deleted once).
- The pull token: `--token-file FILE` (a 0600 file) or `--token-stdin` (one line on stdin, after the secrets that precede it, section 4.6), exactly one of them. The Mac app uses `--token-stdin` and writes no token file.
- Minimal server API (all authenticated):
  - `PUT /inbox/{id}`: sealed upload. The body is a complete inbox file (kind 0x02, section 6.1) made by a paired device; its file_id appears in the URL as 32 lowercase hex characters. The server never sees plaintext, names or folders, needs no key material, and carries no file name in the URL or headers (any `X-Ndes-*` header is refused). `Content-Length` is required (411 otherwise). Without decrypting anything the server checks: `{id}` is 32 lowercase hex and equals the header file_id; magic, version and kind; the `meta_len` bound; the structural check of the chunk region (section 5.3, header length 74 + `meta_len`); the total size against its limit; and its storage quotas. The body is streamed to a random-named temporary file in the inbox directory and moved into place without replacing an existing file; temporary files are removed on every failure and at startup. There is no `PUT /inbox` (ndesd answers 405). Codes: 201 stored; 200 an identical file with this id is already stored (a retry); 400 malformed; 401 no valid token; 403 the token's role does not allow it; 409 the id exists with different bytes; 411 no `Content-Length`; 413 too large; 429 too many failed attempts or too many concurrent uploads; 507 out of space or over a quota. After the inbox file has been pulled and deleted, a retry of the same upload stores it again; the client absorbs that replay (section 6.3).
  - `GET /inbox`: list ids.
  - `GET /v1/inbox/wait`: long poll (ndesd; optional for other servers, a client treats 404 as "not offered" and polls `GET /inbox` instead). Answers like `GET /inbox` as soon as an upload completes after the request arrived, with `X-Ndes-Arrived: 1`, or after at most 50 s with `X-Ndes-Arrived: 0`; 503 when the inbox closes meanwhile. An upload that completed just before the request does not wake it: the client compares the listed ids with what it saw before. Same roles as `GET /inbox`; a few waiters at once at most, and at most two per token (429 beyond either), and a waiting request does not count against the server's concurrent-request limit. When it wakes the server checks the token again: one revoked meanwhile gets 401, not the list.
  - `GET /inbox/{id}`: download the sealed file.
  - `DELETE /inbox/{id}`: called by the client after ingest (above).
  - `GET /v1/ping`: any valid token, 204 with no body.
- Device pairing with the server (optional, off unless the operator turns it on) hands a device a server token, not a vault key: the vault key of a device comes only from `ndes device add` (section 6.4).
  - `POST /v1/pair/request` (no token): body `{"label","role":"upload"|"both","secret_hash":"<sha256 hex of a secret only the device knows>"}`; answers 201 `{"id","code","expires_in"}` where `code` is six digits, or 403 while the pairing window is closed or is open for the other role, or for role `both` off the owner's networks (below), 429 when too many requests wait (at most 5, 2 per client), 400 for invalid input. A label matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$` and does not contain `..`. A request expires after 5 minutes.
  - `GET /v1/pair/status/{id}` (no token; header `X-Pair-Secret: <secret>`): `{"state":"pending"}`, then once approved `{"state":"approved","token","role","label"}` exactly one time (afterwards `done`), or `denied`/`expired`. A wrong secret or unknown id is 404. For a request of role `both` the status is an owner call: off the owner's networks it is 403 and releases nothing. The label in the reply is always the label that was approved: labels are never renamed. If that label was installed by someone else between approval and collection, the reply is 409 `{"error","state":"expired","label"}`, no token is released and none is installed.
  - With a token of role both: `GET /v1/pair/pending`, `POST /v1/pair/{id}/approve|deny`, `POST /v1/pair/open` (`{"minutes":1-60,"role":"upload"|"both"}`, role default `upload`: a window accepts requests for its role only) and `/v1/pair/close`, `GET /v1/devices`, `DELETE /v1/devices/{label}` (revoke the token). Approving a request whose label is already in the tokens file, or held by another approved request still waiting to be collected, is refused with 409 "label in use" (the admin page answers the same); the request stays pending, and the owner revokes the old device first or denies the request and pairs under another label. So a label names one token at a time and revoking by label removes the device the owner approved (R4-X-03).
  - The owner compares the six digits on the device with the ones on the server's page or the Mac app before approving. The server releases the token only to the holder of the secret, and writes its hash to the tokens file only then; a token that was approved but never fetched is never installed and is wiped from memory after 5 minutes.
  - Owner endpoints are served only on the owner's networks (M4, R4-X-01, R4-X-02). `GET /inbox`, `GET` and `DELETE /inbox/{id}`, `GET /v1/inbox/wait`, `/v1/devices*`, the owner's `/v1/pair/*` calls, and the pairing request and status of a request of role `both`, are refused with 403, before authentication, unless both hold: (1) the client is on the owner's networks, meaning the TCP peer, or, when the peer is one of the trusted proxies (`NDESD_TRUSTED_PROXIES`), the client it names, is a loopback, private (RFC 1918, fc00::/7), link-local or Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48) address; and (2) the request does not come through a public proxy: it carries no `Cf-Connecting-Ip` and no forwarding header that names a client outside those networks or cannot be read. The check fails closed: a direct connection from a public address is refused even without any header, and so is a peer address that cannot be read. `NDESD_OWNER_VIA_PROXY=1` drops the client and header checks for a request whose TCP peer is on the owner's networks or a trusted proxy (a tunnel behind an access policy); it does not open a direct public bind. `NDESD_OWNER_PUBLIC=1` accepts owner calls from any address; the bearer token is then their only guard. Upload, ping and the pairing request and status of role `upload` are not affected. The recommended deployment reaches the server over Tailscale only.
- Token roles. A server holds only SHA-256 hashes of its tokens, each with a role: `upload` (may call only `PUT /inbox/{id}` and `GET /v1/ping`), `pull` (list and long poll, `GET` and `DELETE` of inbox files, and ping) or `both`, and in storage mode vault also `read` and `upload+read` (section 8.1). A call outside the token's role gets 403. There is no shared legacy token. Tokens are random, at least 32 bytes. Failed authentication attempts are counted per client address and answered 429 when over a limit; a valid token is never blocked by that limiter.
- Inbox expiry. ndesd deletes a stored inbox file nobody fetched once it is older than a maximum age (default 30 days, set by the operator).
- Server tokens limit who can reach the server; they authenticate nothing about content. What makes an upload authentic is the sending device's K_auth_d (section 7).

### 8.1 Storage mode vault: a copy on the server for reader devices

ndesd has two storage modes. `inbox` (the default) is everything above: sealed uploads wait until the owner pulls them, then they are deleted. `vault` also keeps a copy of the owner's vault on the server, so that devices the owner allows can read it without the Mac. The mode is set by `NDESD_STORAGE` (or `--storage`), which wins and locks the setting, or else on the admin page; classic mode (`--inbox`, `--tokens-file`) needs `--vault-dir <dir>` with it. Managed mode keeps the copy in `<data>/vault`.

The copy is the vault's own files, byte for byte as they are in the Mac's vault, in the normal layout (`vault.json`, `objects/<xx>/<id>.obj`, `state/<id>.rec`). The server holds no key and decrypts nothing. Every other rule of this spec still holds for whoever reads it: each file is checked as it is read, and the server is as untrusted as any storage (section 7).

Roles. Two token roles are added: `read` (only reads the copy) and `upload+read` (a phone that sends and reads). The owner's `both` token may read too. Read access is given and taken back only by the owner: `POST /v1/devices/{label}/read {"allow":true|false}` (an owner call) or the admin page. It turns `upload` into `upload+read` and back. Pairing never asks for it (`/v1/pair/request` takes only `upload` or `both`), and the owner's own `both` token cannot be turned into a reader.

Routes (served only in mode vault; 404 otherwise). Every `/v1/vault/*` route is an owner route (the owner's networks, section 8), so a reader phone reads over Tailscale or the home network, not from the internet, unless the operator sets `NDESD_OWNER_VIA_PROXY` or `NDESD_OWNER_PUBLIC`.
- `GET /v1/vault/files` (reader or owner): every stored file with `path`, `size` and `sha256`.
- `GET /v1/vault/index` (reader or owner): what a reader needs to list the vault without fetching every object, all of it ciphertext: `config` (vault.json, base64), `records` (`path` and `data` of every state record), `objects` (`path`, `size` and `header`, the object's first 86 + `meta_len` bytes: wrapped FK and encrypted metadata) and `inbox` (the same for each inbox file still waiting for the owner, `path` `<id>.inb`, header 74 + `meta_len` bytes).
- `GET /inbox` and `GET /inbox/{id}` are open to readers too in this mode (never `DELETE`). A reader holds VK, so it opens a waiting inbox file as ingest does (section 6.3 steps 1 to 3: a known, unrevoked sender and an authentic header) and shows it where ingest will put it (`<label>/<dir>`), marked as waiting, until the owner's Mac brings it into the vault. One already in the vault copy (its ingest id is an object there) is shown once.
- `GET` and `HEAD /v1/vault/file/{path}` (reader or owner): the file, with `Range` support (206). A reader streams a file by asking for the stored chunks that cover the part it needs (section 5.3; chunk `i` starts at header length + i × 65552) and opening each one on its own.
- `PUT /v1/vault/file/{path}` (owner only): stores one file. `Content-Length` is required; `X-Ndes-Sha256`, when sent, must match, or nothing is stored. The path must be exactly `vault.json`, `objects/<xx>/<id>.obj` with `xx` the id's first two hex digits, or `state/<id>.rec`. Objects pass the same structural checks as an inbox upload (magic, version, kind, `meta_len` bound, chunk region, file id equal to the path); records must be 114 bytes with the right prefix; vault.json must be a JSON object with a `v` field of at most 64 KiB. Writes go to a temp file and are renamed into place. An object or vault.json may be replaced (a metadata or passphrase change rewrites them); a record never changes, so a different record under an existing id is refused with 409.
- `DELETE /v1/vault/file/{path}` (owner only).

Push. `ndes push --vault <dir> --server <url> (--token-stdin | --token-file <f>)` mirrors the vault to the copy. It needs no passphrase or key (it refuses one on stdin): it compares SHA-256 hashes with `GET /v1/vault/files`, uploads what is new or changed (objects, then records, then vault.json last) and deletes what the vault no longer has. Hashes of local files are cached outside the vault (`--cache`), keyed by size, mtime, inode and device. It stops before deleting more than 20 objects that are more than half of the server's objects, unless `--allow-mass-delete` is given, so a vault folder that is still syncing does not empty the copy. With `--json` it writes `started`, `plan`, `uploaded`, `deleted`, `error` and `end` records; its error codes include `not-offered` (the server is in mode inbox), `unauthorized`, `server-full`, `file-changed` and `mass-delete`. The Mac app pushes after every change it sees and after unlocking.

Giving a reader the vault key. Read access on the server is not enough to read: a reader also needs VK. The owner's Mac gives it once, over the screen-to-camera channel that pairing uses, without the server learning it:
- The Mac draws a random 32-byte transfer key T and shows the ticket as a QR code: `ndes-reader1:` + base64url-unpadded(`{"v":1,"label":"<label>","t":"<base64url-unpadded T>"}`), exactly these bytes (key order, no whitespace). `label` is the reader's label on the server.
- id = lowercase hex of the first 16 bytes of HKDF-SHA256(T, info `ndes/v4/handover-id`); key = HKDF-SHA256(T, info `ndes/v4/handover-key`).
- blob = nonce(12) | ChaCha20-Poly1305(key, nonce, VK, AAD = `ndes/v4/handover` | u16be len(label) | label), 60 bytes.
- `POST /v1/vault/handover {"id","label","blob"}` (owner only; the label must be a device that may read): the server keeps the blob in memory for 2 minutes at most (at most 8 at once), answers 201.
- `GET /v1/vault/handover/{id}` (only the token whose label is the one named; the owner's token is refused): returns `{"blob"}` once and forgets it. The device checks that the ticket's label is its own label, opens the blob with T and keeps VK.
The server sees the id and the ciphertext, never T or VK. The QR code alone is useless once the blob was fetched or has expired; the blob alone is useless without T.

What this does not protect against (in addition to section 7):
- The server sees the vault's file count, sizes and change times, which files a reader fetches, and which byte ranges it streams. Padding hides exact sizes only within the limits of section 5.
- Rollback and deletion are the server's to make: it can show a reader an older vault or omit files and tombstones (a deleted file can then reappear for a reader). The Mac's vault is the master copy; the server's copy is not a backup.
- A reader that holds VK can read the whole vault, including any copy of it taken earlier. Taking read access away stops the server from serving the device; it does not take back the key the device holds. Only replacing VK (a new vault) does that.
- A truncated object is detected only when its final chunk is read (section 5.3). A streaming reader can show the start of a damaged file before that.

## 9. Platform notes

- **iOS File Provider extensions have a tight memory limit.** Never run Argon2 inside the extension. Unlock in the main app, store VK in the Keychain via a shared access group, and let the extension read it from there.
- **Mac device binding (section 4.7).** The app stores the device secret with `biometryCurrentSet` and `WhenUnlockedThisDeviceOnly` in the data-protection keychain. The account is HMAC-SHA-256 of the kid under a random salt kept in the local Keychain. Builds without the access group require explicit confirmation before storing a binding key in the login keychain. The app passes a loaded device secret to the helper as the first stdin line and wipes its buffer after the job. Recovery preserves a binding when the current Mac can supply the existing key.
- **Mac sending and secrets.** Sending requires an unlocked vault and sealing keys bound to the server address. The Mac sends sealed uploads and clears the send queue on lock. The data-protection keychain stores the token and sealing keys with `WhenUnlockedThisDeviceOnly`. Optional Touch ID unlock stores the passphrase there with `biometryCurrentSet`.
- Mac: no virtual drive in v1. Start with a CLI, then a simple app (unlock, browse, add, open). Consider loopback WebDAV or a File Provider later.
- Keep the core as a library with no UI dependencies, so the CLI, the server, and the apps all reuse it.

## 10. Implementation rules (for the AI writing the code)

1. Use only the primitives in section 2. Do not add, swap, or "improve" any of them.
2. Do not invent nonce logic beyond section 5. Never reuse an FK. Never use random nonces for chunks.
3. Every AEAD call uses exactly the AAD defined above. Never skip the AAD.
4. Compare secrets in constant time, wipe key material where feasible, never log keys, passphrases, FKs, or plaintext.
5. Parse defensively: bounds-check meta_len (section 5.1), offsets, and chunk counts before allocating.
6. File names on storage never derive from plaintext names. file_id is always random.
7. Do not edit files in place. Write temp, then rename or replace.
8. When the spec is ambiguous, stop and ask. Do not guess. Section 15 says who decides.
9. Fixed keys, nonces and ids exist only in test code behind the `ndes_testvectors` build tag. Release builds contain no way to inject a random source or fixed values, and a test checks this.
10. For every input, accept/reject is normative and must be identical across all implementations; the error class is normative only for single-fault inputs, whereas error precedence when an input has multiple faults is not normative.

## 11. Build order

1. **Spec + test vectors.** A reference generator (Go), in test-only code behind the `ndes_testvectors` build tag, with fixed seeds (fixed VK, file_ids, FKs, nonces). Regenerating needs `-tags ndes_testvectors`; the verification and negative tests read the committed vector files and run without the tag. Vector files give every field in hex; vault.json is also committed as-is (base64 as the format requires) with a hex breakdown next to it.
   - Positive vectors (format `ndes-testvectors-v4`, see `testvectors/README.md`): vault.json (unbound, and bound with its device secret, kid, Argon2id output, KEK and `config_aad`), recovery keys (valid and invalid inputs), the K_auth_d of four devices, a passphrase given in NFD and in NFC that derive the same KEK, state records of every type (device, revoke, tombstone, a 32-byte label, a negative `created`), a tiny object, a multi-chunk object (3 full chunks plus a partial), an exact-multiple-of-chunk-size object, an empty file, an inbox file from a paired device with every step of its FK (DH, ikm, salt) and the re-encrypted object ingest makes of it (its ingest id, fresh FK, nonces and `<label>/` metadata), an object whose name is NFD (accepted; tools warn), and metadata encodings using å, ä, ö, é, a Hangul syllable, and one NFD input that must come out as NFC. At least one mtime is above 2^53.
   - Negative vectors: flipped bit, truncated final chunk, truncated at a chunk boundary, dropped middle chunk, swapped chunks, wrong passphrase, wrong file_id, tampered header; each of the three structural-check rejections (section 5.3); metadata with a duplicate key, invalid UTF-8, wrong key order, an extra key, an escaped `/`, a float mtime, a leading zero, non-space padding, rev 0; a renamed file, a wrong prefix directory, an uppercase hex name. vault.json: `inbox_pub` present, an `m_kib` below the floor (64 MiB, and 1048575), values that wrap at 32 bits, forged version 1, 2 and 3 files and the versions 0, 3 and 5, `bind` stripped or added, a tampered or short kid, a missing or wrong device secret. Inbox files: no K_auth, a wrong K_auth, the vault-wide v1-v3 style K_auth, another device's K_auth, a changed device_id, an unknown device, a revoked device, a tombstoned replay, a zero `eph_pub`, a version 0x02 file. Objects: an ingested object that was not re-encrypted (the inbox FK and `meta_blob` copied), one wrapping the inbox FK, a version 0x02 file. State records: a flipped bit, a renamed record, truncated, wrong version or kind, another vault's record, unknown type 0 and 4, non-zero padding, invalid labels (with `/`, `.`, empty, 33 bytes).
   - Round trips for 0, 1, 65535, 65536, 65537 bytes and 3 full chunks + 1 byte.
2. **Go core library + CLI** (macOS and Linux): `init`, `add`, `ls`, `get`, `rm`, `ingest`, `pull`, `verify`, `passwd`, `bind`, `unbind`, `recover` (section 4.5), `recovery-key`, `device add|list|revoke` (section 6.4).
3. **Swift core library**: must decrypt every Go vector and re-encrypt to identical bytes.
4. **Inbox server (Go)**: sealed upload, store, serve. API from section 8.
5. **Mac app.**
6. **iPhone app + File Provider extension.**

Do not start step N+1 until step N passes its tests. The owner has decided not to commission a human crypto review (D-NR1): the design is not claimed to be audited, and the owner accepts that.

## 12. Open questions

Deferred by the owner (D-DF1), with no code or format change planned.

- Conflict policy when two devices rewrite the same object (use `rev`; probably keep both, surface to the user). Today only the Mac writes objects; senders only create new ones.
- Whether the Mac app uses loopback WebDAV or a File Provider (iOS needs a File Provider regardless).

Resolved in v4: deletion semantics (tombstones, section 4.8) and K_auth rotation (per-device keys and revocation, sections 3 and 6.4).

## 13. Resolved decisions

A log of what was decided after the first draft and where each rule now lives. The rule itself is only in the section named.

| # | Decision | Section |
|---|---|---|
| 1 | Binary encoding of the KDF parameters in `config_aad` | 4.2 |
| 2 | Canonical metadata serialization, hand-written serializer | 5.2 |
| 3 | Metadata field types and rules, NFC on write | 5.2 |
| 4 | 64 KiB metadata cap applies after padding; `meta_len` bounds | 5.1, 5.2 |
| 5 | Base64: standard alphabet, padded | 4.2 |
| 6 | Empty HKDF salt for all derivations from VK and FK | 3 |
| 7 | Recovery key: RFC 4648 base32 only, grouped, lenient input | 3 |
| 8 | Ingest idempotency (refined by F) | 6.3 |
| 9 | Ingest authenticates every chunk; discard `.part` on failure | 6.3 |
| 10 | Reader length rules (refined by D) | 5.3 |
| 11 | Unlock checks `inbox_pub`; server gets it from its own config | 3, 4.3 |
| 12 | Strict KDF parameters and `v == 1` (superseded by K2 for version 2) | 4.2 |
| A | Old "exists and verifies" ingest rule removed | 6.3 |
| B | Inbox files are kept on any ingest failure | 6.3 |
| C | Word-list recovery key option removed | 3 |
| D | Structural length check on `ct_total` before decryption | 5.3 |
| E | NFC library as the one non-crypto dependency | 2 |
| F | Already-ingested means equal FK and identical chunks | 6.3 |
| G | `inbox_pub` bound into `config_aad`; recovery-key unlock procedure | 4.2, 4.3 |
| H | Unlock and `init` verify `inbox_pub` | 4.3 |
| I, K | Canonical-form-only metadata readers; new fields need a version bump | 5.2 |
| J | Non-empty names; same rules for `dir` components | 5.2 |
| L | Deterministic values only behind the `ndes_testvectors` build tag | 10, 11 |
| M | Fresh salt and wrap nonce on every passphrase change | 4.4 |
| N | Vector file format; an mtime above 2^53 | 11 |
| C1 | Byte-exact vault.json writer format; canonical-only readers | 4.2 |
| C2 | Minimal metadata padding | 5.2 |
| C3 | Recovery-key unlock fails on an altered vault.json; `recover` rebuilds it | 4.3, 4.5 |
| C4 | Wrong magic or kind is malformed, wrong version unsupported | 5.1 |
| C5 | Lowercase hex in paths; uppercase rejected | 4.1 |
| Q1 | Passphrase: valid UTF-8, NFC, no trimming or case folding | 3 |
| Q2 | `rev >= 1`; `mtime` any int64 | 5.2 |
| Q3 | Path must match the header file_id; expected file_id is a parameter | 4.1 |
| R-H1 | Already-ingested also requires the existing `meta_blob` to decrypt; ingest reads the object back before deleting the inbox file | 6.3 |
| R-H2 | K_auth: upload authentication in the inbox FK; server config; `server-config` | 3, 6.2, 6.3, 7, 8 |
| R-H3 | `get` never writes into the vault; default-name sanitization | 5.4 |
| R-H4 | Recovery key checksum (56 characters) | 3, 4.5 |
| R-M1 | `init` shows (and interactively confirms) the recovery key before writing vault.json | 4.3 |
| R-M2 | Temp-file naming and creation flags | 8 |
| R-M3 | Streaming to stdout needs `--unverified-stream` | 5.4 |
| R-M4 | `add` re-checks the source file after reading | 5.4 |
| R-M5 | vault.json replacement via verified temp file, no backup; `passwd` does not rotate VK | 4.4 |
| R-L1 | Recovery key check opens objects like any reader | 4.5 |
| R-L4 | Regular files only; 4 KiB cap on vault.json | 4.2, 8 |
| R-L5 | Minimum passphrase length 12 with an override | 3 |
| R-I3 | Rollback of an older `meta_blob` documented | 7 |
| R-S2 | Readers no longer check NFC; writers still normalize; `verify` warns | 5.2 |
| N1, N2 | SIGHUP and SIGQUIT handled like SIGINT/SIGTERM in every command; terminal restored; SIGKILL caveat | 8 |
| N3 | Temp-file directory checked against the vault; existing-directory outputs refused | 5.4 |
| N4, N7 | Recovery key verification order, inbox fallback, `--unverified-key` | 4.5 |
| N5 | `init` removes only directories it created, on error or signal | 4.3 |
| N6 | Default names: no leading `.`, no C1 controls; macOS, iOS, Linux only | 1, 5.4 |
| N8 | OS junk names are notes | 8 |
| N9 | Symlinked vault directories refused | 8 |
| N10 | Handling K_auth output from `server-config` | 3 |
| N11 | Names differing only in normalization coexist; `get` and `verify` behaviour | 5.2 |
| F1 | Physical resolution of output paths; outside-the-vault walk on the directory handle; writes relative to directory handles | 5.4, 8 |
| F2 | Recovery: four cases; nothing the host can plant blocks a correct key (replaces N4/N7's "wrong key" case) | 4.5 |
| F3 | Junk-renamed files equal deletion; junk count in `verify` | 7, 8 |
| R4-1 | `get` repeats the outside-the-vault check before the final rename | 5.4 |
| R4-2 | One vault handle per command, opened before any prompt | 8 |
| R4-3 | SIGKILL and power loss during `init`; interrupted-init hint | 4.3 |
| R4-W | Advice after an unverified recovery | 4.5 |
| P1 | Content padding with Padme (minimum 4096), real length in the metadata `size`, zero padding enforced, format version 0x02 (owner decision D-P1) | 5.2, 5.3 |
| Freeze | v1 format frozen; what may change and how | 15 |
| S-Q1, S-Q2 | `vault.json` Base64 and decoded-length errors in `salt`, `wrapped_vk`, `inbox_pub`, and invalid UTF-8 passphrases, are `malformed` (`unsupported` is only for `v`, `alg`, `t`, `m_kib`, `p`) | 3, 4.2 |
| S-Q3 | Recovery with unreadable objects and no authenticating inbox file is case 3 ("cannot be verified: 0 of 0 readable objects"); case 4 requires no object and no inbox files at all | 4.5 |
| S-Q4 | Ingest idempotency check runs only after the inbox file's `meta_blob` and chunks authenticate; unauthenticated inbox files are kept even if a matching object exists | 6.3 |
| S-Q5 | Object path is `objects/<xx>/<file_id>.obj` (3 components) and inbox path is `inbox/<file_id>.inb` (2 components) | 4.1 |
| S-Q6 | Accept/reject is normative for all inputs; error class is normative only for single-fault inputs | 10 |
| K2 | vault.json version 2: `t` in 3..10 and `m_kib` in 64 MiB..4 GiB read from the file, checked before the KDF; new vaults t=3, 1 GiB; `v` bound into `config_aad` through the label | 4.2 |
| K2-U | Upgrade only when confirmed (`ndes upgrade-kdf`, the app's sheet; owner decision D-K2): re-wrap only, verified atomic replace, lock and re-read before the rename; unlock reports `kdf_upgrade_available`; passwd keeps the cost | 4.3, 4.4, 4.6 |
| K2-S | Session unlock: KDF once, VK on stdin (`--vault-key-stdin`) for every later job; wiped on lock | 4.6 |
| B1 | vault.json version 3: optional binding to a device secret (KEK = HKDF of the Argon2id output with the secret as salt; `bind.kid` in the file and in `config_aad`, label `ndes-config-v3`); refused before the KDF without the secret (`device_bound`); recovery and session keys unaffected; owner decision D-B1 | 3, 4.2, 4.3, 4.7 |
| B1-W | `bind` needs the passphrase and the recovery key; `unbind`; `passwd` and `upgrade-kdf` keep the binding; `passwd --unbind` after a recovery-key unlock; `recover` writes version 2 | 4.4, 4.6, 4.7 |
| V4 | Format v4, one format only, no readers or migration for older files (owner decision D-V4) | 1, 4.2, 5.1, 15 |
| M8 | No `inbox_pub` in vault.json; `config_aad` binds every field; vault-key unlock verified by a state record or an object | 3, 4.2, 4.3 |
| M1 | Per-device sender keys K_auth_d, device_id in the inbox header and FK; unknown and revoked devices refused | 3, 6, 6.4 |
| M2 | Ingest re-encrypts under a fresh FK to a VK-derived object id; files go under `<label>/`; `pull` ingests from private scratch, nothing staged in the vault; mode A dropped. Padded length and timing still link uploads to objects for A+D | 6.3, 7, 8 |
| M3 | State records (device, revoke, tombstone); `rm` writes a tombstone; a tombstoned replay is refused | 4.8, 5.4, 6.3 |
| R3-01 | Session-key writers need `--expect-config-sha256`; `config_changed` | 4.4, 4.6 |
| R3-02 | `passwd --vault-key-stdin` keeps a binding when the device secret is supplied | 4.4, 4.7 |
| R3-18 | Refuse an `m_kib` above half the physical memory before the KDF (`kdf-memory`) | 4.3 |
| R4-X-01 | Owner endpoints fail closed: served only when the client (TCP peer, or the client a trusted proxy names) is loopback, private or Tailscale and no public proxy is in the way; `NDESD_OWNER_PUBLIC=1` opts into a public bind | 8 |
| R4-X-02 | Pairing of role `both` (request and status) is an owner path; `upload` pairing stays public | 8 |
| R4-X-03 | No label renaming: approval of a label in use is 409; a collision at collection is 409 with no token | 8 |
| L2 | `pull --token-stdin` | 4.6, 8 |
| L15c | `add` opens its source with no-follow | 5.4 |
| D-PAIR3 | Pairing payload `ndes-sender3:` with a 64-bit fingerprint over every field | 6.4 |

## 14. Changelog from the original draft

Format v4 (owner decision D-V4, 2026-12-12; second security audit, findings M1, M2, M3, M8, R3-01, R3-02, R3-18):
- One format. vault.json `"v": 4` only; object, inbox and state-record files at version byte 0x03. Readers for vault.json versions 1 to 3 and for version 0x02 files are removed, with no migration. `upgrade-kdf`, `server-config` and the sender payloads `ndes-sender:` and `ndes-sender2:` are removed.
- All HKDF labels are `ndes/v4/*`; `config_aad` label `ndes-config-v4`, a new 52/68-byte layout with the salt and a bound flag and without `inbox_pub`. The `m_kib` floor is 1 GiB (the new-vault cost).
- Section 3: per-device K_auth_d (salt = device_id), K_state, ingest id; `inbox_pub` leaves vault.json.
- Section 4.3: vault-key unlock is verified by a state record or an object; R3-18 memory check. Section 4.4/4.6: config pin (R3-01), binding kept under a session key (R3-02), stdin order. Section 4.8 added: state records.
- Section 5.1: the metadata AAD is the 22-byte prefix with the kind (it was 21 bytes without it, to let ingest copy `meta_blob`). Section 5.4: `rm` and tombstones; `add` no-follow.
- Section 6: inbox header gains the device_id (74-byte header); FK salt includes it; ingest checks the device, re-encrypts, refuses tombstoned replays; pairing payload `ndes-sender3:`.
- Sections 7 and 8: the server holds no key and cannot seal; mode A and server sealing removed; `pull` ingests from its scratch directory; `--token-stdin`.
- Vectors regenerated as `ndes-testvectors-v4` (section 11).

- Section 2: added the NFC normalization dependency; noted libsodium's p=1 support.
- Section 3: HKDF salt rule for all derivations; clamping spelled out; `inbox_pub` binding and server configuration; recovery key fixed to base32 (word list removed) with exact format and input rules.
- Section 4: split into 4.1 to 4.4. vault.json gained a byte-exact writer format, strict parameter and length rules, canonical-only readers, and `inbox_pub` in `config_aad` with an exact byte layout. New unlock, init, recovery-key and passphrase-change procedures.
- Section 5: `meta_len` bounds and version/kind handling (5.1). Metadata rewritten as 5.2: field rules, NFC, canonical serialization, minimal padding, canonical-only strict readers (replaces "pad to 512, max 64 KiB" and the implied "ignore unknown keys"). Chunks (5.3): structural check before decryption, "truncated file fails the structural check or authentication", note on streaming decryption output.
- Section 6: split into 6.1 to 6.3. Ingest now authenticates every chunk (was "at least the first and last"), keeps the inbox file on failure, and uses the FK-and-chunks idempotency rule (replaces "exists and verifies, just delete the inbox file"). Server takes `inbox_pub` from its config and writes `rev` = 1.
- Section 10: rule 5 points to the exact `meta_len` bounds; new rule 9 on test-only deterministic values.
- Section 11: step 1 lists the full positive and negative vector set, the vector file format, and the build tag.
- Sections 13 and 14 added.

Second revision (answers to the step 1 questions):
- Section 3: passphrase encoding (UTF-8, NFC) and the Unicode-version caveat.
- Section 4.1: path rules (lowercase hex, prefix directory, header file_id must match the name; expected file_id is a parameter).
- Section 4.3: failing on an altered vault.json is the default; points to 4.5.
- Section 4.5 added: rebuilding vault.json from the recovery key.
- Section 5.2: `rev >= 1`; `mtime` may be negative.
- Section 6.3: ingest checks the inbox file's path.
- Section 11: new vectors (passphrase normalization, rev 0, path mismatches); step 2 command list (`passwd` replaces `rekey-passphrase`, `verify` and `recover` added).
- Section 13: rows C1 to C5 and Q1 to Q3.

Third revision (independent review of step 2):
- Section 2: SHA-256 used directly only for the recovery-key checksum.
- Section 3: K_auth and the inbox epoch-0 note; inbox server configuration (`inbox_pub` and K_auth); recovery key now carries a 3-byte checksum (56 characters, 14 groups), ASCII-only case folding; minimum passphrase length.
- Section 4.1: temp files point to section 8.
- Section 4.2: 4 KiB cap on vault.json.
- Section 4.3: new `init` order (show and confirm the recovery key before writing vault.json).
- Section 4.4: verified temp-file replacement, no backup, non-atomic-rename fallback, no VK rotation.
- Section 4.5: checksum check; object checks use the normal open path; warning for empty vaults.
- Section 5.2: readers no longer check NFC.
- Section 5.4 added: adding and extracting files (re-check on add; output location, name sanitization, temp file, `--unverified-stream`).
- Section 6: K_auth in the inbox FK; "not authentic" on ingest; read-back before deleting the inbox file; idempotency also requires the existing `meta_blob` to decrypt. The "inbox is anonymous" paragraph is replaced by section 7's upload guarantees.
- Section 7: upload guarantees and limits (K_auth, rotation, replay); `meta_blob` rollback.
- Section 8: temp-file naming and flags; regular files only; K_auth versus transport authentication.
- Section 11: new vectors (recovery checksum, K_auth negatives, NFD name now positive); `server-config`.
- Section 12: K_auth rotation.
- Section 13: rows R-H1 to R-S2.

Fourth revision (re-review of the third revision):
- Section 1: macOS, iOS and Linux only.
- Section 3: how to handle K_auth from `server-config`; output file mode 0600.
- Section 4.3: `init` cleans up only what it created, on error or signal.
- Section 4.5: verification order with the inbox fallback, "cannot be verified" versus "wrong key", `--unverified-key`, retype for unverified keys.
- Section 5.2: names that differ only in normalization.
- Section 5.4: the temp-file directory is what is checked; existing directories refused; default names exclude a leading `.` and C1 controls.
- Section 8: signal handling (SIGHUP, SIGQUIT, SIGKILL caveat), real directories only, OS junk names.
- Section 11: step 2 targets macOS and Linux.
- Section 13: rows N1 to N11.

Fifth revision (round 3 re-verification):
- Section 4.5: four cases instead of five; readable objects that do not unwrap no longer refuse a key outright ("cannot be verified" with an override); note for partly unwrapping vaults; `ndes ls` hint after an unverified write.
- Section 5.4: output paths resolved physically; outside-the-vault check walks up from the opened directory handle; empty, `.` and `..` final names refused.
- Section 7: junk-renamed files are indistinguishable from deletion.
- Section 8: writes relative to directory handles (`openat`, `renameat`, `linkat`); junk count in `verify`'s summary.
- Section 13: rows F1 to F3.

Sixth revision (round 4 re-verification):
- Section 4.3: SIGKILL and power loss can leave a half-created `init` tree; interrupted-init hint; nothing deleted automatically.
- Section 4.5: new advice after an unverified recovery.
- Section 5.4: the outside-the-vault check is repeated before the final rename; the remaining race is accepted.
- Section 8: one vault handle per command, opened before any prompt, with no-follow; `--inbox`, output and `init` directories likewise.
- Section 13: rows R4-1 to R4-W.

Freeze:
- The v1 format is frozen at commit f5fb8e6. Documentation only: the status line now says the format is frozen, section 15 (freeze rules) is added, rule 10.8 points to it, and section 13 has a row for it. No behaviour, vector or code changed.

Post-freeze clarifications (audit follow-up, documentation only; each statement was checked against the Go and Swift implementations and no behaviour changed):
- Section 7: the host learns the exact plaintext length, not an approximate size (SP1); renaming an object to `*.part` or to a junk name hides it, equivalent to deletion (SP5).
- Section 8: where `ndes pull` stores downloads before authentication (SP2).
- Section 6.3: a file_id that matches an existing object with different content is a permanent conflict that is resolved by hand (SP3).
- Section 3: passphrase NFC depends on the platform's Unicode version, so the recovery key is the only fallback; the recovery-key checksum is 24 bits and detects typos only (SP4, SP6).
- Section 12: size padding listed as a possible v2 item.

Post-freeze clarifications (step 3 cross-implementation questions Q1–Q6, documentation only):
- Section 3: invalid UTF-8 passphrase error class (`malformed`).
- Section 4.1: object and inbox path components (`objects/<xx>/<file_id>.obj` and `inbox/<file_id>.inb`).
- Section 4.2: `vault.json` Base64 and decoded-length errors in `salt`, `wrapped_vk`, and `inbox_pub` are `malformed` (`unsupported` is only for `v`, `alg`, `t`, `m_kib`, and `p`).
- Section 4.5: unreadable objects with no authenticating inbox file fall under case 3 ("0 of 0 readable objects"); case 4 requires no object files and no inbox files at all.
- Section 6.3: ingest idempotency applies only after the inbox file's `meta_blob` and chunks authenticate.
- Section 10: rule 10 on normative accept/reject versus single-fault error classes.
- Section 13: rows S-Q1 to S-Q6.

Sealed-upload API clarification (no format change):
- Section 8: `PUT /inbox/{id}` described in full (checks, response codes, idempotency and concurrent uploads, replay after pull), `GET /v1/ping`, token roles and hashed tokens, server-side sealing opt-in. Section 7: trust in uploads (who can create inbox files, what a token-only attacker can do). No vector byte, derivation, label, layout or accept/reject rule of a file changes (section 15, clarifications).

Content padding (owner decision D-P1):
- Object and inbox files are format version 0x02. vault.json is unchanged (`"v": 1`, same bytes), so an existing vault, its passphrase, recovery key, `inbox_pub` and K_auth keep working; objects and inbox files written at version 0x01 are unsupported by design (re-baseline, as in R1).
- Section 5.2: new metadata field `size`, last in the canonical order.
- Section 5.3 rewritten: Padme padding to at least 4096 bytes, stricter structural check (stored length must be a padded size), size check against the metadata, zero padding enforced, writers must know the size first.
- Section 6.2: server-sealed uploads need a declared length; chunked uploads are refused.
- Section 7: the host learns a padded length, not the exact one. Section 12: padding removed from the open questions.

vault.json version 2 (configurable Argon2id cost, K2):
- Section 4.2: `"v": 2` reads `t` and `m_kib` from the file within bounds (t 3..10, m_kib 65536..4194304), `p` = 1; checked before the KDF. The `config_aad` label names the version (`ndes-config-v2`), so relabelling a file between versions fails unwrap; the layout is otherwise unchanged (83 bytes). Version 1 is read as before. New vaults: t = 3, m_kib = 1048576.
- Section 4.3: unlock uses the file's parameters and never writes. Section 4.4: passwd keeps the file's version and cost; flock and re-read before the rename. Section 4.5: recovery writes version 2. Section 4.6 added: the upgrade, only when the user confirms it (`ndes upgrade-kdf`, the Mac app's sheet; owner decision D-K2, 2026-12-12), and the once-per-session unlock with `--vault-key-stdin`.
- Sections 2 and 3: KDF cost from vault.json.
- Vectors: new positive `vault/vault_v2.json` (same VK, t = 4, m_kib = 98304) and negative cases for v2 (out of bounds, values that wrap at 32 bits, p, alg, tampered t and m_kib, relabelled versions in both directions, non-canonical). `negative/vault_version.json` now carries `"v": 3` (it was `"v": 2`, which is now a valid version; those bytes are kept as `vault_v1_relabelled_v2`, expected `wrong_passphrase`). Every other committed vector is byte-identical.

Device binding (B1, owner decision D-B1):
- Section 4.7 added: vault.json version 3 binds the KEK to a 32-byte device secret (`HKDF-SHA256(Argon2id output, salt = device secret, info = "ndes/v1/kek-device-bound")`), names it with `bind.kid` (`HKDF(secret, info = "ndes/v1/bind-kid")`, 16 bytes), and binds kid and the version into `config_aad` (`ndes-config-v3`, 99 bytes). `bind` (with the recovery key as proof), `unbind`, `passwd --unbind`, `--device-secret-stdin`. Versions 1 and 2 are unchanged and still read and written.
- Sections 3, 4.2, 4.3, 4.4, 4.6: pointers to section 4.7. New error class `device_bound`.
- Vectors: new positive `vault/vault_v3_bound.json` (same VK, t = 4, m_kib = 98304, with the device secret, kid, Argon2id output and KEK) and negatives for it (no secret, wrong secret, wrong passphrase, `bind` stripped with and without the secret, `bind` missing in v3, `bind` in v2, v2 relabelled v3, tampered kid, short kid, extra key in `bind`, t out of bounds). `negative/vault_version.json` now carries `"v": 4` (it was `"v": 3`, which is now a valid version; those bytes are kept as `vault_v1_relabelled_v3`, expected `malformed`). Negative vault cases may carry `device_secret`. Every other committed vector is byte-identical.

Pre-release re-baseline (owner decision R1):
- Pre-release re-baseline: Valv renamed to ndes, constants changed, version byte unchanged, old test vaults unreadable by design (owner decision R1). The freeze rules apply again from the new tag.
- Wire constants updated: magic "VALV" -> "NDES", HKDF labels "valv/v1/*" -> "ndes/v1/*", config AAD prefix "valv-config-v1" -> "ndes-config-v1", recovery checksum label "valv/v1/recovery-checksum" -> "ndes/v1/recovery-checksum". Temp file prefix `.valv-*.part` -> `.ndes-*.part`. Test vector build tag `valv_testvectors` -> `ndes_testvectors`.

## 15. Freeze rules

- **Pre-release re-baseline: Valv renamed to ndes, constants changed, version byte unchanged, old test vaults unreadable by design (owner decision R1).** The freeze rules apply again from the new tag.
- **Content padding (owner decision D-P1).** The padded format is version 0x02 for object and inbox files, with v1 object and inbox files unsupported by design (pre-release, so no compatibility reader). vault.json is untouched. The freeze rules apply again from the tag that carries it.
- **vault.json version 2 (K2; owner decision D-K2, approved 2026-12-12).** A format change by the rules below: new accepted inputs (version 2), a new `config_aad` label, and one negative vector whose bytes changed (`vault_version`). The owner approved it with one condition: no silent upgrade anywhere. Version 1 vault.json files keep working unchanged and are upgraded in place only when the user confirms it (section 4.6); new vaults are created at version 2 directly. Object and inbox files are unaffected. The freeze rules apply again from the tag that carries it.
- **Device binding, vault.json version 3 (B1; owner decision D-B1, approved 2026-12-12 as an opt-in setting).** A format change by the rules below: new accepted inputs (version 3 with `bind`), a new `config_aad` label and layout for that version, a new HKDF use with a non-empty salt, and one negative vector whose bytes changed (`vault_version`). Off by default; the user turns it on in the Mac app, which demands the recovery key first, and older tools refuse a bound file as unsupported instead of misreporting it. Versions 1 and 2, object and inbox files are unaffected. The freeze rules apply again from the tag that carries it.
- **Format v4 (owner decision D-V4, 2026-12-12).** A re-baseline after the second security audit: new vault.json version, new version byte 0x03, new labels and layouts, regenerated vectors. No backwards compatibility: there is one user and no production data, every reader of an older format was deleted, and the owner creates a fresh vault. The freeze rules apply again from the tag that carries it. The entries above it are history.
- **Format changes.** A format change is any change that alters the bytes of a committed vector, changes which inputs a reader accepts or rejects, or changes a derivation, label, AAD, field, or layout. Every format change requires a new format version (vault.json `v` and, for files, the version byte) and a spec section. A file of another version is rejected as unsupported, never silently reinterpreted.
- **Clarifications.** A clarification that changes no behaviour (wording, examples, an added vector that both implementations already agree on) is allowed. It must be listed in the changelog (section 14) and checked against every implementation.
- **Tool fixes.** Bugs in CLI plumbing (path handling, signals, messages, commands) are normal fixes. They must not touch `testvectors/`.
- **Ambiguities and flaws.** If an implementation (for example the Swift port) finds an ambiguity or flaw in the spec, nobody silently picks an interpretation. It is written down and decided by the project owner.
