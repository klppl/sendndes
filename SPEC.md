# Ndes: Format and Architecture Spec, v1 (DRAFT; object and inbox files at format version 2)

Personal, single-user, open-source encrypted vault. Own format, not compatible with anything else.
Status: object and inbox files are at format version 0x02 (content padding, section 5.3; owner decision D-P1). vault.json is at `"v": 2` (KDF cost read from the file within bounds, sections 4.2 and 4.6); `"v": 1` files are still read, and are upgraded only when the user confirms it (owner decision D-K2). `"v": 3` is a vault.json bound to one device by the user's choice (section 4.7, owner decision D-B1). v1 object and inbox files are not readable by design. The v1 format was re-baselined earlier (Valv renamed to ndes; owner decision R1). Freeze rules apply again from the new tag. Made by AI for one person: the design has had model-assisted review and three independent implementations that agree, and no human review, none planned (owner decision D-NR1). It exists to satisfy its creator. Keep plaintext backups of anything important; entropy wins in the end.

You (the AI implementing this) are building a tool for exactly one user. Prefer simple and correct over flexible. Anything not specified here is a question for the human, not a decision for you.

Each rule is stated once, in the section listed for it in section 13. Section 14 lists what changed from the original draft. Section 15 says what may still change.

## 1. Goals and non-goals

Goals
- File contents, filenames, and folder structure are unreadable to whoever hosts or syncs the vault (Google Drive, a NAS, a server).
- Works with dumb file sync: no central mutable index, no locking.
- A write-only server can add files to the vault without ever being able to read it (the "inbox").
- One spec, two implementations (Go for reference and server, Swift for Mac/iOS) that must agree byte for byte.
- The vault does not care where it is stored. Any storage that can put/get/list/delete files works (section 8).
- Platforms: macOS, iOS and Linux only. Windows is unsupported; the Go code refuses to build there.

Non-goals
- Multi-user, sharing, compatibility with other tools, hiding file count or approximate sizes, protecting against malware on an unlocked device, freshness/rollback protection (v1).

## 2. Primitives (fixed, no negotiation)

| Purpose | Choice |
|---|---|
| Password KDF | Argon2id, p=1; t and m from vault.json within bounds (section 4.2), new vaults t=3, m=1 GiB |
| AEAD | ChaCha20-Poly1305 (RFC 8439): 32-byte key, 12-byte nonce, 16-byte tag |
| Key derivation | HKDF-SHA256 (RFC 5869) |
| Inbox key agreement | X25519 (RFC 7748) |
| Randomness | OS CSPRNG only |

- Go: golang.org/x/crypto (argon2, chacha20poly1305, hkdf, curve25519).
- Swift: CryptoKit (ChaChaPoly, HKDF, Curve25519.KeyAgreement). CryptoKit has no Argon2, so use a vetted package (e.g. a libsodium wrapper; libsodium's Argon2id supports p=1, which is all v1 needs). Do not hand-roll Argon2.
- No other algorithms. No algorithm fields that let a file choose its cipher. The one direct use of SHA-256 outside HKDF is the recovery-key checksum (section 3).
- Non-crypto dependency: Unicode NFC normalization (section 5.2). Go: golang.org/x/text/unicode/norm. Swift: `String.precomposedStringWithCanonicalMapping`.

## 3. Keys

- **VK**: 32 random bytes, the vault master key. Generated once at `init`.
- **KEK** = Argon2id(passphrase, salt, t, m_kib KiB, p=1) -> 32 bytes, with `t` and `m_kib` from vault.json (section 4.2). Its only job is to wrap VK. A vault bound to a device (version 3) mixes a device secret into it with HKDF (section 4.7).
- **Passphrase encoding.** Reject a passphrase that is not valid UTF-8 as malformed, normalize it to NFC, and pass its UTF-8 bytes to Argon2. No trimming, no case folding. The core library takes the passphrase as a string and does this itself, so callers cannot skip it. Unicode normalization can differ between Unicode versions, so a passphrase with unusual characters could normalize differently on another platform or OS version. A mostly ASCII or word-based passphrase is safest. Both implementations normalize with the Unicode data of their platform (Go: the pinned `golang.org/x/text` version; Swift: the operating system's), so a passphrase that contains characters added or changed in a newer Unicode version can fail to unlock on a device with older data, with no way to tell it from a wrong passphrase. The recovery key (below) does not depend on normalization and is the only fallback in that case; for a vault you cannot afford to lose, use an ASCII or word-based passphrase and keep the recovery key.
- **New passphrases.** `init`, `passwd` and `recover` require at least 12 Unicode code points after NFC and a strength estimate of at least 60 bits. Go and Swift use the same common-password, EFF and Swedish dictionaries and discount predictable patterns, including product names, repetitions, sequences, dates and common letter substitutions. The estimator lowercases with shared Unicode 17 tables. Unfamiliar letters normally get three bits each. Unmatched characters in a run containing at least three of uppercase letters, lowercase letters, digits and symbols get four bits each. Four or more distinct EFF words separated by spaces, hyphens or underscores also qualify. Four independently sampled words give about 52 bits. The CLI's `--allow-weak-passphrase` override is intended for tests. The policy applies only when setting a passphrase, so existing vaults still unlock with their original passphrases.
- **Generated passphrases.** The Mac app defaults to generating a passphrase and the CLI offers `--generate-passphrase`. The generator samples six independent words uniformly from 7,772 EFF entries via the system CSPRNG and rejection sampling. ASCII hyphens separate the words. Four entries that contain hyphens are excluded so each phrase has exactly six word positions. This gives about 77.5 bits of entropy. The CLI displays the generated phrase once, before writing the new vault configuration.
- **HKDF salt.** Every HKDF derivation from VK or FK uses an empty salt. Per RFC 5869 an empty salt is the same as 32 zero bytes; both implementations must match the test vectors on this. The HKDF calls with a non-empty salt are the inbox FK derivation (section 6.2) and the KEK of a device-bound vault (section 4.7). Every derivation outputs L=32 bytes.
- **Subkeys from VK**: `HKDF-SHA256(ikm=VK, salt=empty, info=LABEL, L=32)`
  - `"ndes/v1/wrap"` -> K_wrap (wraps per-file keys)
  - `"ndes/v1/inbox-x25519"` -> inbox X25519 private key. Clamp per RFC 7748 (`b[0] &= 248; b[31] &= 127; b[31] |= 64`) and use the clamped bytes as the private key.
  - `"ndes/v1/inbox-auth"` -> K_auth, the upload-authentication secret (section 6.2). This label defines inbox epoch 0. A future version may add an epoch field to vault.json (bound in `config_aad`) and a rotate command; epoch-0 inbox files keep deriving their keys exactly as here.
- **inbox_pub** = X25519(inbox private key, base point 9). It is stored in vault.json and bound into the AAD of `wrapped_vk` (section 4.2).
- **Inbox server configuration**: the server holds `inbox_pub` and K_auth, both supplied by the user (the CLI's `server-config` prints them after unlocking). It never reads vault.json and never holds VK or the inbox private key. K_auth is a secret; `inbox_pub` is not. Move K_auth straight into the server's secret store; do not leave it in shell history or terminal scrollback. Prefer redirecting `server-config` to a file: when its stdout is a regular file, the CLI sets that file's mode to 0600 before writing; otherwise it just prints. It always warns on stderr.
- **FK**: per-file random 32-byte key. Subkeys: `HKDF(ikm=FK, salt=empty, info="ndes/v1/content")` -> K_content, `HKDF(ikm=FK, salt=empty, info="ndes/v1/meta")` -> K_meta.
- **Recovery key**: the 35 bytes `VK | checksum`, where checksum is the first 3 bytes of `SHA-256("ndes/v1/recovery-checksum" | VK)`, encoded as RFC 4648 base32 (alphabet `A-Z2-7`), uppercase, no padding: exactly 56 characters, written as 14 groups of 4 separated by `-`. Shown once at init, to be stored offline (section 4.3). On input, spaces and hyphens are ignored and ASCII letters are uppercased (no other case mapping); what remains must be exactly 56 base32 characters, and the checksum must match (compared in constant time). A wrong checksum is reported as "recovery key has a typo". The checksum is 24 bits and exists only to catch typing and transcription errors; it is not a MAC and gives no protection against tampering (anyone who can edit the key can recompute it). What vouches for a key is the check against the vault in section 4.5. If the passphrase is lost and there is no recovery key, the data is gone.
- Changing the passphrase only re-wraps VK (section 4.4).

## 4. Vault layout

### 4.1 Files

```
vault/
  vault.json
  objects/<first 2 hex of file_id>/<file_id hex>.obj
  inbox/<file_id hex>.inb
```

- `file_id`: 16 random bytes, written as 32 lowercase hex chars. File names reveal nothing about content.
- Readers derive the expected file_id from the path and reject any object or inbox file whose path does not match it:
  - the path must be `objects/<xx>/<32 lowercase hex>.obj` for an object, or `inbox/<32 lowercase hex>.inb` for an inbox file (checking all components, including `objects` and `inbox`); uppercase hex is rejected;
  - an object's directory `<xx>` under `objects/` must equal the first two hex chars of its file_id;
  - the file_id in the header must equal the one in the name.

  Every function that opens an object or inbox file takes the expected file_id as a parameter, so this check cannot be skipped.
- No directory objects. Folder structure lives in each file's encrypted metadata (`dir`).
- Temporary files follow section 8. Readers ignore `*.part`.
- Local-only scratch/cache (never in the synced vault): temp files, a SQLite listing cache. The cache is derived data and is rebuildable by scanning object headers.

### 4.2 vault.json (plaintext, public)

Writers produce exactly these bytes: LF line endings, two-space indent, the `kdf` object on one line with the spacing shown, and one trailing LF. Integers are written in decimal without leading zeros.

```json
{
  "v": 2,
  "kdf": { "alg": "argon2id", "salt": "<b64, 16 bytes>", "t": 3, "m_kib": 1048576, "p": 1 },
  "wrapped_vk": "<b64: nonce(12) | ct(32) | tag(16)>",
  "inbox_pub": "<b64, 32 bytes>"
}
```

- `v` must be 1, 2 or 3. Writers write 2, or 3 when the user binds the vault to a device (section 4.7: a `bind` object between `kdf` and `wrapped_vk`, required in version 3 and not allowed otherwise). Version 1 is still read, and is replaced by a version 2 file only when the user confirms the upgrade (section 4.6).
- In both versions `alg` must be `"argon2id"`, `p` must be 1, and `salt` must decode to exactly 16 bytes.
- Version 1: `t` must be exactly 3 and `m_kib` exactly 65536.
- Versions 2 and 3: `t` must be in 3..10 and `m_kib` in 65536..4194304 (64 MiB to 4 GiB), both inclusive. The bounds are checked on the integers as written, before any conversion to a 32-bit type, so no value can wrap into range. New vaults get `t` = 3, `m_kib` = 1048576 (1 GiB): about 2.5 s and 1 GiB of memory per passphrase unlock on an M1 Pro.
- Anything else is rejected as unsupported before the KDF runs. The floor keeps a host from cheapening a file (unwrap would fail anyway, but only after the KDF). The ceiling keeps a crafted vault.json from making a reader allocate more than 4 GiB or run for minutes.
- `wrapped_vk` decodes to exactly 60 bytes, `inbox_pub` to exactly 32.
- Base64 is RFC 4648 standard alphabet with padding, canonical (unused trailing bits zero). Any Base64 or decoded-length error in `salt`, `wrapped_vk`, or `inbox_pub` is rejected as malformed (`unsupported` is only for `v`, `alg`, `t`, `m_kib`, and `p`).
- Readers refuse a vault.json larger than 4096 bytes before parsing it.
- Readers parse the file, check the rules above, re-serialize the parsed values in the writer format, and reject the file unless the result is byte-identical. Unknown keys are therefore rejected.

`wrapped_vk` = ChaCha20-Poly1305 under KEK with a random nonce, plaintext VK, AAD = `config_aad`:

```
label               14 ASCII bytes: "ndes-config-v1" for v = 1, "ndes-config-v2" for v = 2
u8 len(alg)         = 8
alg                 "argon2id"
salt                16 raw bytes
u32 t               big-endian
u32 m_kib           big-endian
u32 p               big-endian
inbox_pub           32 raw bytes
```

Version 3 uses the label `"ndes-config-v3"` and appends `bind.kid` (16 raw bytes) after `inbox_pub` (section 4.7). That is 83 bytes in versions 1 and 2, 99 in version 3. Binding the parameters, the version and `inbox_pub` into the AAD means any change to them makes the unwrap fail.

Why `v` is in `config_aad` (through the label). A version 2 file at `t` = 3, `m_kib` = 65536 carries exactly the parameters a version 1 file must have. If both versions used the same label, a host could change its `"v": 2` to `"v": 1` and the file would still unwrap. That costs nothing in KDF strength (the parameters are the same), but it would let a host change which version's rules a reader applies without being noticed, and anything a later version adds could be stripped the same way. With the label, a file relabelled from either version to the other fails as "wrong passphrase or altered vault.json". A version 2 file cannot be turned into a cheaper version 1 file at all: version 1 accepts only 3 and 65536, and changing `t` or `m_kib` changes both `config_aad` and the KEK. What a host can still do is put back an older vault.json as a whole (rollback, section 7): an old version 1 file opens with the passphrase it was made with, and the next passphrase unlock upgrades it again. This is the same exposure as an old vault.json after a passphrase change (section 4.4).

### 4.3 Unlocking

Passphrase unlock:
1. Parse and check vault.json (section 4.2), including `v` and the bounds of the KDF parameters, before running the KDF. A version 3 file also needs this device's secret (section 4.7); without it, or with one whose kid does not match, unlock fails as "bound to another Mac" before the KDF.
2. Compute KEK with the file's `t` and `m_kib` and open `wrapped_vk` with `config_aad`. On failure report "wrong passphrase or altered vault.json".
3. Derive the inbox key pair from VK and compare the derived public key with `inbox_pub` in constant time. On mismatch, refuse to continue.
4. Nothing is written: an unlock never changes vault.json. If the file is version 1 or below the client's current cost, the client may tell the user that an upgrade is available (section 4.6).

`init`:
1. Generate VK, salt and nonce, and build vault.json in memory.
2. Show the recovery key and check that writing it out succeeded. Interactively, the user must retype it, and it must decode to the same VK. Non-interactively (`--passphrase-stdin`) there is no retype, but a failed write of the key is still an error.
3. Only then create the vault directories and write vault.json (section 8), read it back and run passphrase unlock on it. If any step fails, or `init` is interrupted by a handled signal (section 8) before vault.json is in place, it removes vault.json's temp file and the directories it created itself, and nothing that existed before. SIGKILL or a power loss can leave a half-created tree (empty `objects/` and `inbox/`, possibly a temp file): delete the directory by hand and run `init` again. `init` refuses a non-empty directory and never deletes anything itself; when the directory holds only empty `objects/` and `inbox/` directories and `.ndes-*.part` files, the error says it looks like an interrupted `init`.

Recovery-key unlock (no `wrapped_vk` involved):
1. Parse and check vault.json (section 4.2).
2. Decode the recovery key to VK (section 3).
3. Derive `inbox_pub` from VK. If it equals the one in vault.json, unlock succeeds.
4. Otherwise unlock fails. If the vault has at least one object, try to unwrap one object's `wrapped_fk` with K_wrap from this VK. If that works, report "vault.json has been altered". If it fails, or there are no objects, report "wrong recovery key or altered vault.json". Never guess beyond that.

Failing is the default. Rebuilding vault.json from the recovery key is a separate, explicit operation (section 4.5).

### 4.4 Changing the passphrase

The new passphrase follows the policy in section 3. The current passphrase is used to unlock the vault (a client holding a session key, section 4.6, may unlock with that instead after checking the current passphrase itself).

Every passphrase change generates a fresh random 16-byte salt and a fresh random wrap nonce. The new file keeps the old file's version, `t` and `m_kib`, and a version 3 file its binding (it needs the device secret; `--unbind` writes version 2 instead, section 4.7) (a version 1 vault stays version 1, so older tools still open it; raising the cost is section 4.6's separate, confirmed step). `config_aad` is recomputed (it includes the new salt). VK and all objects are unchanged.

Replacing vault.json (here, in section 4.5 and in section 4.6): write the new file to a temp file (section 8), read it back and unlock it with the new passphrase, then rename it over vault.json. No backup copy is kept: old wrapped keys would linger on the host. On storage whose rename is not atomic, a crash can leave vault.json missing; the recovery key and section 4.5 are the fallback. The CLI holds an advisory lock (`flock`) on the vault directory handle while it replaces vault.json, and just before the rename it reads vault.json again and gives up if it is no longer the file it unlocked, so a `passwd` and an upgrade on the same machine never undo each other (`passwd` then fails and changes nothing). Across machines that share the vault through a sync service there is no lock; see section 4.6.

Changing the passphrase does not rotate VK. It does not help if the old passphrase and an old copy of vault.json are both compromised. VK rotation is out of scope for v1.

### 4.5 Rebuilding vault.json from the recovery key

Objects need only VK, so the recovery key must work even when vault.json is missing, damaged or altered (the CLI's `recover`).

1. Decode the recovery key, including its checksum (section 3).
2. Check the key against the vault. An object is *readable* if it passes the path check (section 4.1), the `meta_len` bounds and the structural check (section 5.3); only its `wrapped_fk` unwrap with K_wrap can then fail. An inbox file *authenticates* if, with the inbox private key and K_auth derived from the recovered VK, its `meta_blob` and first chunk authenticate. A correct key must never be refusable by files the host can plant, so no failed check counts against the key on its own. The cases, in order:
   1. At least one readable object unwraps: verified. If other readable objects do not unwrap, say how many ("N of M objects do not unwrap with this key; run verify after recovery").
   2. No object unwraps, but an inbox file authenticates: verified.
   3. No object unwraps and no inbox file authenticates (wrong key, damaged objects, planted decoys, bit rot, planted inbox files; including when `objects/` contains files but none is readable, in which case M = 0): report "cannot be verified: 0 of M readable objects unwrap with this key; the key may be wrong or the objects damaged" and refuse, unless the user explicitly overrides (`--unverified-key`). With the override, vault.json is written and labelled "NOT verified", and the user is told: run `ndes ls`; if every file fails with an authentication error, the key was probably wrong, so run recovery again with the right key and `--force`; if only some files fail, those objects may be damaged, so run `ndes verify`.
   4. Nothing to check against (there are no object files and no inbox files at all): only the checksum vouches for the key; warn the user.

   In cases 3 (with the override) and 4, an interactive user must retype the recovery key, which must decode to the same VK, before anything is written.
3. Take a new passphrase and write a new vault.json (version 2 at the writer's current cost, like a new vault: there may be no old file to take the cost from): fresh random salt, fresh random wrap nonce, `inbox_pub` derived from VK, replaced as in section 4.4.

### 4.6 Raising the KDF cost, and unlocking once per session

Upgrade (owner decision D-K2: never silent). Raising the cost is a separate step that the user asks for: `ndes upgrade-kdf`, or "Upgrade" in the Mac app's "Upgrade vault protection" sheet. No unlock, `passwd` or other command raises it on its own, because a raised file cannot be opened by older tools (send n*des 0.1.5 and earlier, older `ndes` builds), and every Mac that opens the vault must be updated first. The writer takes the vault lock, reads vault.json, unlocks it with the passphrase (section 4.3, steps 1 to 3) and compares it with its current cost (`ndes`: `t` = 3, `m_kib` = 1048576). If the file is version 1, or its `t` or `m_kib` is lower, the writer re-wraps VK under the same passphrase as a version 2 file (a version 3 file stays version 3, bound to the same device secret, which the upgrade then needs, section 4.7) with each of `t` and `m_kib` raised to at least the current cost (never lowered), a fresh random salt and a fresh random wrap nonce, checks in memory that the new bytes open with the new KEK to the same VK and `inbox_pub`, and only then replaces vault.json as in section 4.4: temp file in the vault directory, fsync, read back through the directory handle and compare byte for byte with the checked bytes, re-read vault.json and check it is still the file that was unlocked, one rename, fsync of the directory. VK, `inbox_pub`, K_auth, the recovery key and every object stay as they are. Otherwise nothing is written; running it again is harmless.

- Telling the user. An interactive passphrase unlock in `ndes` of a file below the current cost prints one line on stderr that points at `ndes upgrade-kdf`. `ndes recovery-key --json` (the Mac app's unlock) reports `"kdf_upgrade_available": true` or `false`. The Mac app then offers the upgrade in a sheet ("Upgrade", "Not now", "Don't ask again for this vault", stored per vault path); Settings > Security shows the level and opens the same sheet.
- Failures: the command fails and vault.json is unchanged. A read-only vault (the temp file cannot be created) fails before any KDF runs, as `read-only`. A vault.json that changed between the read and the rename (another machine, through a sync service) fails as `changed`; run it again. Concurrent `upgrade-kdf` or `passwd` runs on one machine take turns on the lock; a later `upgrade-kdf` finds the file already raised.
- Interruption, including the Mac app locking (which stops the helper) during the upgrade: Argon2id runs before the temp file exists, so a kill during it (including an out-of-memory kill) leaves nothing. A handled signal later removes the temp file; SIGKILL or a power loss during the short write can leave one `.ndes-*.part` file, which readers skip and `verify` reports, and which the next `upgrade-kdf` or `passwd` removes once it is older than 10 minutes and nobody holds it open. vault.json is at every moment either the old file or the new one, and both open with the same passphrase to the same VK, so no interruption makes the vault unreadable (on storage with an atomic rename; otherwise section 4.4's caveat applies).
- Sync folders (iCloud Drive, Dropbox, Google Drive): the upgrade leaves nothing behind but the new vault.json; the temp file is in the vault root and is renamed, not copied. Two machines that upgrade the same vault at about the same time each write a valid file (same VK, same passphrase); whichever the sync service keeps works. A "conflicted copy" of vault.json that a sync service may add is harmless and can be deleted.
- Cost: the upgrade runs Argon2id twice (unlock at the old cost, wrap at the new one): about 3 s at 1 GiB on an M1 Pro. Afterwards every passphrase unlock costs about 2.5 to 3.5 s and needs about 1 GiB of free memory, on every machine that opens the vault with the passphrase. A machine without that much memory cannot open a 1 GiB vault with the passphrase (the recovery key still works, with no KDF); do not upgrade a vault that such a machine must open.

Unlocking once per session. A client that runs a separate process per job (the Mac app runs `ndes` for every listing, export, add and pull) must not pay the KDF per job. It unlocks once with the passphrase (`ndes recovery-key --json --passphrase-stdin`, which also reports `kdf_upgrade_available`) and gets VK back in recovery-key form. It keeps that string in memory only, never on disk, in arguments or in the environment, overwrites it when it locks, and passes it to every later job on stdin with `--vault-key-stdin`. That is the recovery-key unlock of section 4.3 (the derived `inbox_pub` must match vault.json, no KDF). Trade-offs:
- While unlocked, the client holds VK, and still the passphrase for its own checks (confirming the current passphrase, Touch ID). Anyone who can read the client's memory already got VK from the passphrase and the public vault.json, so this exposes nothing new. A leaked VK cannot be fixed with `passwd` (no VK rotation, section 4.4), but neither can a leaked passphrase once the host has a copy of the old vault.json.
- A passphrase change made on another device does not end a running session (VK has not changed). If vault.json is replaced by one for another VK, every later job fails until the next unlock.
- Per job: no Argon2id, no 1 GiB allocation, no 2.5 s wait.

### 4.7 Binding vault.json to a device (version 3)

Optional, off by default (owner decision D-B1). A user can mix a secret that never leaves one Mac into the key that wraps VK, so that a copy of the vault folder (a sync service, a backup, a stolen disk) cannot be attacked with passphrase guesses at all: the passphrase alone no longer opens `wrapped_vk`. The recovery key (VK itself) is not affected and still opens the vault anywhere.

- **Device secret**: 32 random bytes from the OS CSPRNG, generated by the client that binds. It is stored only on that device (the Mac app: section 9, Keychain) and never written to the vault, to arguments or to the environment.
- **kid** = the first 16 bytes of `HKDF-SHA256(ikm = device secret, salt = empty, info = "ndes/v1/bind-kid")`. It names the secret without revealing it (the secret has 256 bits; kid is a one-way function of it).
- **KEK of a bound vault** = `HKDF-SHA256(ikm = Argon2id(passphrase, salt, t, m_kib, p=1), salt = device secret, info = "ndes/v1/kek-device-bound", L=32)`. Argon2id runs exactly as in section 3; its 32-byte output is the HKDF input. This and the inbox FK (section 6.2) are the only HKDF calls with a non-empty salt.
- **vault.json version 3** is version 2 plus a `bind` object between `kdf` and `wrapped_vk`, written on one line exactly as shown:

  ```json
  {
    "v": 3,
    "kdf": { "alg": "argon2id", "salt": "<b64, 16 bytes>", "t": 3, "m_kib": 1048576, "p": 1 },
    "bind": { "kid": "<b64, 16 bytes>" },
    "wrapped_vk": "<b64: nonce(12) | ct(32) | tag(16)>",
    "inbox_pub": "<b64, 32 bytes>"
  }
  ```

  The KDF bounds are version 2's. `bind` is required in version 3 and not allowed in versions 1 and 2; `bind` must have exactly the key `kid`, which decodes to exactly 16 bytes; anything else is `malformed`. `config_aad` uses the label `ndes-config-v3` and appends the 16 raw kid bytes after `inbox_pub` (99 bytes).
- **Downgrade and relabelling.** Removing `bind` and writing `"v": 2` changes the label, drops kid from the AAD and changes the KEK (no device secret), so unwrap fails ("wrong passphrase or altered vault.json"); there is no way to turn a bound file into one the passphrase alone opens without VK. Keeping `"v": 3` without `bind`, or `bind` in a version 2 file, is malformed. A version 2 file relabelled `"v": 3` with a `bind` added fails unwrap (label, AAD and KEK differ). A tampered kid changes the AAD. Older readers (version 2 only) reject `"v": 3` as unsupported, before the KDF.
- **Unlocking with the passphrase** (section 4.3, between steps 1 and 2): if the file is version 3, the reader needs the device secret. If it has none, or the kid derived from the one it has is not `bind.kid` (constant-time compare), it fails with "this vault is bound to another Mac; unlock with the recovery key" (error class `device_bound`) before the KDF runs. Otherwise it derives the KEK above and continues with step 2. A reader given a device secret for an unbound vault ignores it.
- **The recovery key and the session key** (section 4.3 recovery-key unlock, `--vault-key-stdin` in section 4.6) need no device secret: they are VK, and the `inbox_pub` check does not involve the KEK.
- **Binding** (`ndes bind --device-secret-stdin`: stdin carries the device secret, the passphrase and the recovery key, one per line). The writer takes the vault lock, reads vault.json, unlocks it with the passphrase, decodes the recovery key and requires it to be this vault's VK (constant-time compare; "that recovery key does not belong to this vault" otherwise): nobody binds a vault without holding the one key that opens it elsewhere. It then re-wraps VK as version 3 under the same passphrase and the device secret, keeping `t` and `m_kib` (a version 1 file keeps 3 and 65536 as version 3), with a fresh salt and wrap nonce, and replaces vault.json exactly as section 4.6's upgrade does (Argon2id before the temp file exists, verified in memory, temp file read back and compared, re-read before the one rename). A file already bound to the same kid is left as it is; one bound to another kid is refused.
- **Unbinding** (`ndes unbind --device-secret-stdin`: device secret, passphrase) re-wraps VK as version 2 under the same passphrase at the same cost, replaced the same way.
- **Other writers keep the binding.** `passwd` and `upgrade-kdf` on a version 3 file need the device secret and write version 3 with the same kid. Without it, `passwd` refuses; `passwd --unbind` (normally with `--vault-key-stdin`, the recovery key) writes version 2 at the same cost. This is how a vault bound to a lost or reinstalled Mac gets a passphrase that works on its own again. `recover` (section 4.5) always writes version 2.
- **Order in the client (Mac app).** Binding: the user types the passphrase and the recovery key; the app checks both, creates the secret, stores it, reads it back, and only then runs `bind`. If vault.json does not end up bound to that kid (failure, lock, crash before the rename), the app deletes the stored secret; if it does (even after an error reported late), the secret is kept. Unbinding: `unbind`, then the stored secret is deleted only after vault.json is read back as version 2. After a recovery-key unlock the app offers a new passphrase (`passwd --unbind --vault-key-stdin`) and, optionally, to bind again on this Mac.
- **What it costs.** The vault opens with the passphrase only on the device that holds the secret. On another Mac, after reinstalling macOS, after the Keychain is reset or the item deleted, or (with the login-keychain fallback of section 9) after the login keychain is replaced, only the recovery key opens it. A user without the recovery key loses the vault when the secret is lost: this is why binding demands the recovery key first. Sync of vault.json across machines: two Macs cannot both hold the secret, so a bound vault is a one-Mac vault for passphrase unlocks; other Macs use the recovery key (and should then not re-wrap vault.json, or they unbind it for everyone).

## 5. Object file (kind 0x01)

All integers big-endian.

### 5.1 Header

```
offset  size       field
0       4          magic    "NDES"
4       1          version  0x02
5       1          kind     0x01
6       16         file_id
22      12         wrap_nonce
34      48         wrapped_fk   (ct 32 + tag 16)
82      4          meta_len
86      meta_len   meta_blob    (nonce 12 | ct | tag 16)
86+meta_len  ...   chunks
```

- A reader rejects a wrong magic or kind as malformed and any version other than 0x02 as unsupported. (Version 0x01 files, written before content padding, are unsupported by design.)
- `meta_len` must satisfy `540 <= meta_len <= 65564` and `(meta_len - 28) mod 512 == 0` (the padded metadata is 512 to 65536 bytes, plus 28 bytes of nonce and tag). Check this before allocating.

Two AADs, deliberately different:
- `wrap_aad` = bytes[0..22] (magic, version, kind, file_id).
- `meta_aad` = magic | version | file_id (21 bytes, kind is NOT included). This lets an inbox file's `meta_blob` be copied unchanged into an object file during ingest.

Encryption:
- wrapped_fk = ChaCha20-Poly1305(K_wrap, wrap_nonce random, wrap_aad) of FK.
- meta_blob = ChaCha20-Poly1305(K_meta, random 12-byte nonce, meta_aad) of the padded metadata (section 5.2). Use a fresh random nonce every time the metadata is rewritten.

### 5.2 Metadata

Fields:

| Field | Type | Rule |
|---|---|---|
| `name` | string | Non-empty. Must not contain `/` or U+0000. Must not be `.` or `..`. |
| `dir` | string | `""` for the root, otherwise components joined by `/` with no leading or trailing `/`. Each component follows the `name` rules. |
| `mtime` | int64 | Unix time in nanoseconds. Any int64, including negative (pre-1970 dates). |
| `mime` | string | `""` if unknown. |
| `rev` | int64 | At least 1. 1 when a file is created (also by the inbox server), incremented on every rewrite. Helps spot conflicts. |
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
- **Structural check**, run before any decryption (including unwrapping FK). `ct_total` = file length minus header length (86 + `meta_len` for objects, 58 + `meta_len` for inbox files). Reject the file if any of these hold:
  - `ct_total < 16`
  - `ct_total mod 65552` is in [1, 15]
  - `ct_total mod 65552 == 16`

  After that check, the number of chunks is `n = ceil(ct_total / 65552)` and the stored plaintext length is `P = ct_total - 16 * n`. Also reject the file if `P < 4096`, `P > 2^61`, or `padme(P) != P`: a stored length that is not a padded size means the writer did not pad. Every chunk but the last is 65552 bytes by construction.
- **Size check**, after the metadata is decrypted and parsed (section 5.2): `padded(size) = P` must hold, or the file is malformed (class `malformed`). This ties the real length in the metadata to the stored length. Because the metadata is copied unchanged from an inbox file into its object, the check holds for both kinds.
- **Zero padding.** Readers output only the first `size` bytes of the stored plaintext. Every later stored plaintext byte must be zero, otherwise the file is malformed. It is authenticated like all content, so this only enforces the canonical form. Ingest (section 6.3) applies the same check, as it authenticates each chunk.
- **Nonce (12 bytes)** = `u64 chunk_index (BE) | 0x00 0x00 0x00 | final_flag`, with final_flag 0x01 only on the last chunk. Safe because K_content is unique per file.
- **AAD** = file_id (16 bytes).
- Reader decides which chunk is last by the file length. A truncated file fails the structural or size check, or authentication: a new "last" chunk was encrypted with the final flag clear. Reordering fails via the index in the nonce.
- When a file's content changes, generate a new FK. Never reuse an FK for different content.
- A writer must know `size` before it writes the metadata, which comes before the content in the file. It checks that the content has exactly `size` bytes and fails, writing nothing usable, if it has more or fewer. `add` already re-checks its source (section 5.4); the same applies to an inbox server, which therefore needs the length up front (section 6.2).
- Streaming encryption needs a one-chunk lookahead, because the writer must know whether a chunk is the last one before encrypting it. Never buffer a whole file in memory.
- Streaming decryption hands out plaintext before later chunks are checked. The output is valid only if the whole file authenticates; write it to a temp file and discard it on failure (section 5.4).

### 5.4 Adding and extracting files

Adding (`add`): after the source file has been read, check the open file again; if its size or modification time changed since reading started, fail and write nothing. This narrows, but cannot fully close, the window in which a concurrent writer can produce an object that mixes old and new content.

Extracting (`get`):
- Output never goes inside the vault directory. The output path is split into its directory part and final name without lexical cleaning, and the directory part is opened as the OS resolves it (symlinks, and `..` after a symlink, physically). From the opened directory handle, tools walk up through `..` to the file system root and refuse if any directory on the way is the vault directory (same device and inode). The check happens before the passphrase prompt and before any temp file is created, and is repeated on the same output-directory handle after decryption, immediately before the final rename; the write happens relative to that handle (section 8). A race between that final check and the rename remains in principle and is accepted. An output path whose final name is empty, `.` or `..`, or that resolves to an existing directory, is refused.
- Without an explicit output path, the output goes to the current directory under the stored `name`, but only if the name contains no control character (U+0000 to U+001F, U+007F, U+0080 to U+009F), no backslash, no bidi control (U+202A to U+202E, U+2066 to U+2069), does not start with `.`, has no leading or trailing space, is at most 200 bytes, and is not `vault.json`. Otherwise refuse and ask for an explicit output path. An explicit output path works for any name. This is extraction policy only; section 5.2's rules for writers are unchanged.
- Plaintext is written to a temp file (section 8) and renamed into place only after the whole object authenticates. An existing output is replaced only on request.
- Streaming to stdout emits plaintext before authentication finishes, so a truncated or damaged object can produce a valid-looking prefix. It is refused unless explicitly requested (`--unverified-stream`), and the exit status is then the only signal of failure.

## 6. Inbox file (kind 0x02), sealed to the vault

### 6.1 Format

Written by the inbox server, which holds `inbox_pub` and K_auth (section 3).

```
offset  size       field
0       4          magic    "NDES"
4       1          version  0x02
5       1          kind     0x02
6       16         file_id  (server picks random)
22      32         eph_pub
54      4          meta_len
58      meta_len   meta_blob   (encrypted under K_meta from FK below, meta_aad)
...     ...        chunks      (identical format to objects)
```

Magic, version, `meta_len`, metadata and chunks follow sections 5.1 to 5.3, with header length 58 + meta_len in the structural check.

### 6.2 Server procedure per upload

1. Generate an ephemeral X25519 keypair. `DH = X25519(eph_priv, inbox_pub)`, with `inbox_pub` from the server's own configuration. Reject an all-zero result.
2. `FK = HKDF-SHA256(ikm = DH | K_auth, salt = eph_pub | inbox_pub, info = "ndes/v1/inbox-fk", L = 32)`, with K_auth from the server's own configuration.
3. Derive K_content and K_meta from FK as in section 3. Build the metadata as any writer does (section 5.2, `rev` = 1, `size` = the upload's length), encrypt it, and stream-encrypt the padded content as in section 5.3, with the inbox file_id. The server needs the plaintext length before it starts, so a server-sealed upload (mode B) must declare it (HTTP `Content-Length`, no chunked uploads) and is rejected if the body differs from it. A client-sealed upload (the client does steps 1 to 4) is structurally checked by the server (section 8), which can only see that the stored length is a padded size.
4. Discard eph_priv and FK. After the upload completes the server can no longer decrypt the file.

### 6.3 Client ingest (holds VK)

1. Check the inbox file's path (section 4.1) and run the structural check. Derive the inbox private key and K_auth from VK, compute DH with eph_pub (reject an all-zero result), derive FK as in section 6.2.
2. Decrypt meta_blob and check it (section 5.2). A file made without the right K_auth fails here; report it as "not authentic".
3. Write an object file to a temp file (section 8): same file_id, FK wrapped under K_wrap with a fresh random wrap_nonce, meta_blob copied verbatim, chunks copied byte for byte. The body is not re-encrypted. Every chunk is authenticated while streaming, before it is copied.
4. Only after every chunk has authenticated, move the object into place in `objects/` (rename or final put).
5. Open the object again from its final path and authenticate its metadata and every chunk. Only then delete the inbox file. If this read-back fails, remove the object just written and keep the inbox file.

On any ingest failure, discard our own temp file, keep the inbox file, and report the error. Nothing in `inbox/` is ever deleted except after a fully verified successful ingest, or by the idempotency rule below.

Idempotency: if `objects/.../<file_id>.obj` already exists, the already-ingested check applies only after the inbox file itself has been authenticated (its `meta_blob` in step 2 and its chunks during the comparison below); if authenticating the inbox file fails, ingest reports that error and keeps the inbox file even when a matching object already exists. Treat the inbox file as already ingested only if (1) the existing object's unwrapped FK equals the FK derived from the inbox file (constant-time compare), (2) the existing object's `meta_blob` decrypts under that FK and passes section 5.2, AND (3) its chunk bytes are byte-identical to the inbox file's, which are authenticated during the comparison. `meta_blob` may differ from the inbox file's (renames). If so, delete the inbox file. Otherwise report a conflict and delete nothing.

A conflict is permanent. A server (one that holds K_auth) or any host that can write the inbox may seal a file whose file_id equals the id of an object that already exists. If that object is not the ingest result of this inbox file (its FK differs, its chunks differ, or it cannot be read), every ingest of the file reports a conflict: neither the object nor the inbox file is overwritten or deleted, and nothing changes on a retry. The user resolves it by hand, after deciding which of the two is genuine (for example by inspecting both with a copy of the vault, then removing the inbox file). The same holds for any file_id chosen by the sender. Both implementations behave this way.

## 7. Threat model

Protects against: a cloud provider, sync service, or compromised server reading file contents, names, or folder structure. A compromised inbox server cannot read previously uploaded files. Any modification of a file is detected.

Inbox uploads:
- The host, and anyone else without K_auth, cannot create inbox files that ingest accepts; ingest rejects them as not authentic.
- A compromised inbox server holding K_auth can upload files that ingest accepts, but cannot read anything: not past or future uploads, not the vault. Leaking K_auth exposes no content.
- K_auth cannot be rotated in v1. After a server compromise, treat any inbox the attacker can write to as untrusted: do not run ingest on it blindly; review what is there first.
- An old valid inbox file can be replayed. While its object exists, the idempotency rule (section 6.3) absorbs it. After the object is deleted, a replay brings the file back; this is accepted in v1.

Trust in uploads. Anyone who holds `inbox_pub` and `K_auth` can create inbox files that ingest accepts; the vault owner decides who gets them. A server without `K_auth` checks the structure of an upload only and cannot tell an authentic file from junk. An attacker with only an upload token can fill the quota or upload junk that ingest rejects as not authentic (it stays in the inbox until someone deletes it); they cannot read anything and cannot make ingest accept a file. With a pull token they can list and delete inbox files before they are pulled (deletion is accepted, as for any host that can delete).

Leaks: object count, the padded plaintext length of every file (section 5.3: at least 4096 bytes, within 12.5% above the real size), and modification times and access patterns visible to the host. The padded length follows from the stored size: `ct_total` is the file length minus the header length (86 + `meta_len` for objects, both visible), and `P = ct_total - 16 * ceil(ct_total / 65552)` (section 5.3). Padme reveals only about log2(log2 size) bits of the real size: a file of 1 MiB to 1.125 MiB can look like any other in that bucket, but files of 100 bytes and 3 KB are indistinguishable, and a 10 GB file is still known to be about 10 GB. The real size is in the encrypted metadata. The padded size of the encrypted metadata (`meta_len - 28`, a multiple of 512) is also visible, so the combined length of name, folder and MIME type is known to within a 512-byte step. Names and folders are still visible by length to within 512 bytes, as above.

Does not protect against: malware on an unlocked device, a weak passphrase, losing the passphrase without the recovery key, or a host deleting or rolling back whole files (an old valid version can be restored, there is no freshness guarantee in v1). The same holds within a file: the host can put back an older `meta_blob` of the same file (undoing a rename), and it still authenticates. A genuine object or inbox file that the host renames to a name on the OS junk list (section 8), or to a name ending in `.part`, is treated as a note (junk or incomplete write) and skipped, which is indistinguishable from deleting it; deletion is already accepted (no freshness guarantee). The reader's rule "skip `*.part`" is a suffix test, so it applies to any name that ends in `.part`, not only to this tool's own temp files.

## 8. Storage backends and deployment

The vault needs only four operations from its storage: `put(path, bytes)`, `get(path)`, `list(prefix)`, `delete(path)`. A rename is a bonus, not a requirement. Do not assume rename is atomic (Google Drive's is not). Do not assume file names are unique (Drive allows duplicates).

Rules that make this safe on dumb storage:
- One vault handle per command: every command opens the vault directory exactly once, at its start and before any passphrase prompt, with no-follow (a vault path whose last component is a symlink is refused; give the real directory), and checks the directory rules below on that handle. Every later read and write for the rest of the command (vault.json, `objects/`, `inbox/`, `objects/xx/`, temp files, renames, read-back, cleanup) goes through that handle; the vault path is never resolved again. The same holds for an inbox directory given with `--inbox`, for `get`'s output directory, and for `init`, which opens the target directory, or its nearest existing parent, before prompting and creates everything relative to that handle.
- Temp files: writers open the destination directory once and do everything relative to that handle: create the temp file in it, named `.ndes-<16 random lowercase hex>.part`, with create-exclusive, no-follow and mode 0600 (`openat`); verify it by reopening it through the handle; and move it into place with `renameat`, or for a writer that must not replace an existing file, a no-replace move (`linkat`, then removing the temp name). The directory that was checked is the directory that is written; no path is resolved again in between. Inside the vault, `objects/` and `objects/xx/` are opened from the vault directory's handle without following symlinks. If the final name is an existing symlink or hard link, it is replaced, never followed. Temp files are removed on any error or interruption. Readers skip `*.part`.
- Signals: every command handles SIGINT, SIGTERM, SIGHUP and SIGQUIT the same way: remove its temp files (and, for `init`, the directories it created), restore the terminal if a passphrase prompt had changed it, and exit with 128 + the signal number (130, 143, 129, 131). SIGKILL cannot be handled; it can leave a temp file behind, which readers skip and `verify` reports as a note.
- Every vault file that is opened must be a regular file: no symlinks, FIFOs or devices.
- `objects/`, `inbox/` and each `objects/xx/` must be real directories. Before opening anything under the vault, tools check each of them without following symlinks; a symlinked directory is an error in `verify` and makes every other command refuse.
- OS junk: these names are notes, not failures, in the vault root, `objects/` (including `objects/xx/`) and `inbox/`: `.DS_Store`, any name starting with `._`, `.Spotlight-V100`, `.Trashes`, `.fseventsd`, `Thumbs.db`, `desktop.ini`, `.localized`. Matching is exact on the file name (plus the `._` prefix). Only regular files and directories with these names count; a junk-named symlink, FIFO or other special file still fails `verify`. A junk-named directory's contents are not scanned. Tools never open, modify or delete junk. `verify` lists it as notes and gives the number of ignored junk files in its summary line, so a sudden jump is visible; other commands ignore it.
- Readers treat any file that fails to parse or authenticate as "incomplete or corrupt": skip it, report it, retry later. Never delete it automatically.
- An unrecognized file in `objects/` or `inbox/` (e.g. "conflicted copy") must be surfaced to the user, not ignored or deleted.
- If duplicates of the same file_id appear, they are the same logical file. Delete a duplicate only if it is byte-identical to the one kept.

Deployment (v1, "mode B", chosen first):
- The server keeps the inbox on its own disk and holds no storage credentials.
- Your devices pull from it (over Tailscale or HTTPS), ingest, and write the objects into the real vault (e.g. a Google Drive folder). The CLI's `pull` downloads each inbox file into a private temporary directory outside the vault (mode 0700, on a local, non-synced path) and authenticates it there; only a file that authenticates is copied into the vault's `inbox/` and ingested. A download that fails authentication is reported as not authentic, removed from the temporary directory, and stays on the server; nothing unauthenticated is written into the vault or synced to the cloud. `DELETE /inbox/{id}` is sent only after a verified ingest (section 6.3). Files already in the vault's `inbox/` (put there by `pull` earlier, by hand or by mode A) are handled by `ingest` as section 6.3 says.
- Minimal server API (all authenticated). The server never seals: there is no `PUT /inbox` (ndesd answers 405), and it holds no `inbox_pub` and no `K_auth`.
  - `PUT /inbox/{id}`: sealed upload. The body is a complete inbox file (kind 0x02, section 6.1) made by the client with `inbox_pub` and `K_auth`; the sealer picks the file_id (random, 16 bytes) and it appears in the URL as 32 lowercase hex characters. The server never sees plaintext, names or folders, needs no key material, and carries no file name in the URL or headers (any `X-Ndes-*` header is refused). `Content-Length` is required (411 otherwise). Without decrypting anything the server checks: `{id}` is 32 lowercase hex and equals the header file_id; magic, version and kind; the `meta_len` bound; the structural check of the chunk region (section 5.3, including that the stored length is a padded size); the total size against its limit; and its storage quotas. The body is streamed to a random-named temporary file in the inbox directory and moved into place without replacing an existing file; temporary files are removed on every failure and at startup. Codes: 201 stored; 200 an identical file with this id is already stored (a retry); 400 malformed; 401 no valid token; 403 the token's role does not allow it; 409 the id exists with different bytes; 411 no `Content-Length`; 413 too large; 429 too many failed attempts or too many concurrent uploads; 507 out of space or over a quota (the body says which; "server out of space" is the disk). Two concurrent uploads of one id: one stores it, the other gets 200 if its bytes are identical and 409 if not. After the inbox file has been pulled and deleted, a retry of the same upload stores it again; the client absorbs that replay with the already-ingested rule (section 6.3).
  - `GET /inbox`: list ids.
  - `GET /v1/inbox/wait`: long poll (ndesd; optional for other servers, a client treats 404 as "not offered" and polls `GET /inbox` instead). Answers like `GET /inbox` as soon as an upload completes after the request arrived, with `X-Ndes-Arrived: 1`, or after at most 50 s with `X-Ndes-Arrived: 0`; 503 when the inbox closes meanwhile. An upload that completed just before the request does not wake it: the client compares the listed ids with what it saw before. Same roles as `GET /inbox`; a few waiters at once at most, and at most two per token (429 beyond either), and a waiting request does not count against the server's concurrent-request limit. When it wakes the server checks the token again: one revoked meanwhile gets 401, not the list.
  - `GET /inbox/{id}`: download the sealed file.
  - `DELETE /inbox/{id}`: called by the client after a successful ingest.
  - `GET /v1/ping`: any valid token, 204 with no body. It reveals nothing about the inbox; apps use it to test a pairing.
- Device pairing (optional, off unless the operator turns it on). A new device asks to be connected and the owner approves, so no token is ever typed or copied:
  - `POST /v1/pair/request` (no token): body `{"label","role":"upload"|"both","secret_hash":"<sha256 hex of a secret only the device knows>"}`; answers 201 `{"id","code","expires_in"}` where `code` is six digits, or 403 while the pairing window is closed or is open for the other role, 429 when too many requests wait (at most 5, 2 per client), 400 for invalid input. A label matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$` and does not contain `..` (the Mac uses it as a folder name). A request expires after 5 minutes.
  - `GET /v1/pair/status/{id}` (no token; header `X-Pair-Secret: <secret>`): `{"state":"pending"}`, then once approved `{"state":"approved","token","role","label"}` exactly one time (afterwards `done`), or `denied`/`expired`. A wrong secret or unknown id is 404.
  - With a token of role both: `GET /v1/pair/pending` (open/closed, the window's role, and the waiting requests with their codes and requested roles), `POST /v1/pair/{id}/approve|deny`, `POST /v1/pair/open` (`{"minutes":1-60,"role":"upload"|"both"}`, role default `upload`: a window accepts requests for its role only) and `/v1/pair/close`, `GET /v1/devices`, `DELETE /v1/devices/{label}` (revoke).
  - The owner compares the six digits on the device with the ones on the server's page or the Mac app before approving; that comparison is what authenticates the new device. The server releases the token only to the holder of the secret, and writes its hash to the tokens file only then; a token that was approved but never fetched is never installed and is wiped from memory after 5 minutes.
  - Owner endpoints through a proxy. `GET /inbox`, `GET` and `DELETE /inbox/{id}`, `GET /v1/inbox/wait`, `/v1/devices*` and the owner's `/v1/pair/*` calls are refused with 403, before authentication, when the request carries `Cf-Connecting-Ip` or a forwarding header that names a client outside loopback, private networks and Tailscale, unless the operator sets `NDESD_OWNER_VIA_PROXY=1`. Upload, ping and the device's two pairing calls are not affected. The recommended deployment reaches the server over Tailscale only.
- Token roles. A server holds only SHA-256 hashes of its tokens, each with a role: `upload` (may call only `PUT /inbox/{id}` and `GET /v1/ping`), `pull` (list and long poll, `GET` and `DELETE` of inbox files, and ping) or `both`. A call outside the token's role gets 403. A phone that only sends gets an `upload` token, so a stolen phone cannot read or delete anything; revoking it means removing its line and reloading the server. Tokens are random, at least 32 bytes. Failed authentication attempts are counted per client address and answered 429 when over a limit; a valid token is never blocked by that limiter.
- Inbox expiry. ndesd deletes a stored inbox file nobody fetched once it is older than a maximum age (default 30 days, set by the operator).
- Later ("mode A", optional): the server writes `.inb` files directly into `vault/inbox/` on the real storage. No format change is needed. If you do this, give the server only a limited credential (e.g. Drive `drive.file` scope or a separate account with access to the inbox folder), because a compromised server could delete or overwrite files even though it can't read them.
- In both modes the server's K_auth is what makes uploads authentic (section 7); transport authentication (Tailscale-only, bearer token, or mTLS) additionally limits who can reach the server. Since K_auth cannot be rotated in v1, a K_auth leak matters most in mode A, where the inbox lives on storage others can write to.

## 9. Platform notes

- **iOS File Provider extensions have a tight memory limit.** Never run Argon2 inside the extension. Unlock in the main app, store VK in the Keychain via a shared access group, and let the extension read it from there.
- **Mac: where the device secret of a bound vault lives (section 4.7).** One Keychain item per kid (service `se.klippel.sendndes.device-key`, account = kid in hex), never synchronizable. The app first offers it to the data-protection keychain as `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (not in iCloud Keychain, not in backups, not moved by Migration Assistant). A build without a keychain-access-group entitlement (today's ad-hoc signed app) is refused there and stores it in the login keychain instead: not synchronized, but inside Time Machine backups of the login keychain (encrypted with the Mac login password) and copied by Migration Assistant. The app reads the secret for one helper job, passes it as the first stdin line (`--device-secret-stdin`, base64), and overwrites its own buffer afterwards; it never holds it for the session.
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
   - Positive vectors: vault.json, recovery key (with checksum; valid and invalid inputs), K_auth, a passphrase given in NFD and in NFC that derive the same KEK, a tiny object, a multi-chunk object (3 full chunks plus a partial), an exact-multiple-of-chunk-size object, an empty file, an inbox file and the object produced by ingesting it, an object whose name is NFD (accepted; tools warn), and metadata encodings using å, ä, ö, é, a Hangul syllable, and one NFD input that must come out as NFC. At least one mtime is above 2^53.
   - Negative vectors: flipped bit, truncated final chunk, truncated at a chunk boundary, dropped middle chunk, swapped chunks, wrong passphrase, wrong file_id, tampered header; each of the three structural-check rejections (section 5.3); metadata with a duplicate key, invalid UTF-8, wrong key order, an extra key, an escaped `/`, a float mtime, a leading zero, non-space padding, rev 0; a renamed file (file_id mismatch), a wrong prefix directory, an uppercase hex name; an inbox file built without K_auth and one built with a wrong K_auth.
   - Round trips for 0, 1, 65535, 65536, 65537 bytes and 3 full chunks + 1 byte.
2. **Go core library + CLI** (macOS and Linux): `init`, `add`, `ls`, `get`, `ingest`, `verify`, `passwd` (change passphrase), `recover` (section 4.5), `server-config` (section 3).
3. **Swift core library**: must decrypt every Go vector and re-encrypt to identical bytes.
4. **Inbox server (Go)**: streaming upload, seal, store. API from section 8.
5. **Mac app.**
6. **iPhone app + File Provider extension.**

Do not start step N+1 until step N passes its tests. The owner has decided not to commission a human crypto review (D-NR1): the design is not claimed to be audited, and the owner accepts that.

## 12. Open questions

All four are deferred by the owner (D-DF1). None is needed for the current single-device Mac app plus VPS inbox. They stay open, with no code or format change planned.

- Deletion semantics: tombstones vs plain delete, and what happens when sync resurrects a deleted file. Revisit when a second device (the iPhone) can write to the vault.
- Conflict policy when two devices rewrite the same file_id (use `rev`; probably keep both, surface to the user). Revisit when a second device (the iPhone) can write to the vault.
- K_auth rotation (inbox epochs, section 3). Revisit after a suspected leak of K_auth. (The trigger "when client-sealed upload exists" has already been met: the Mac app now holds K_auth and seals on the device, section 8.)
- Whether the Mac app uses loopback WebDAV or a File Provider (iOS needs a File Provider regardless). Revisit only when the iPhone app starts; no Mac integration work before then.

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

## 14. Changelog from the original draft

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
- **Format changes.** A format change is any change that alters the bytes of a committed vector, changes which inputs a reader accepts or rejects, or changes a derivation, label, AAD, field, or layout. Every format change requires a new format version byte (0x02) and a new spec section. v1 readers must keep working. A v1 file is never silently reinterpreted.
- **Clarifications.** A clarification that changes no behaviour (wording, examples, an added vector that both implementations already agree on) is allowed. It must be listed in the changelog (section 14) and checked against every implementation.
- **Tool fixes.** Bugs in CLI plumbing (path handling, signals, messages, commands) are normal fixes. They must not touch `testvectors/`.
- **Ambiguities and flaws.** If an implementation (for example the Swift port) finds an ambiguity or flaw in the spec, nobody silently picks an interpretation. It is written down and decided by the project owner.
