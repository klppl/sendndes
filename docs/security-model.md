# Security model

What send n\*des protects, what it leaks, and what it doesn't protect at all. Read this before you trust it with anything. The normative version is [SPEC.md §7](../SPEC.md#7-threat-model), and [SECURITY.md](../SECURITY.md) has the fine print and how to report a problem.

[← Command line](cli.md) · [Docs index](index.md) · Next: [Architecture →](architecture.md)

## Who checked this

send n\*des was designed and written by AI, attacked by other AI reviewers in four rounds, and cross-checked by three independent implementations (Go, Swift and a clean-room Python decryptor) that agree byte for byte on shared test vectors and under differential fuzzing.

**No human cryptographer has audited it, and none is planned.** The audit reports are in [audit/](../audit/), and they are AI reviews. Keep a plaintext backup of anything you can't afford to lose.

## The short version

| | |
|---|---|
| **Encrypted** | File contents, file names and folder structure, against the storage host, the sync service and the inbox server. Any tampering with a file is detected. |
| **The host can see** | How many files there are, roughly how big they are (sizes are padded), and when they changed. |
| **Not protected** | Malware on an unlocked device, a weak passphrase, losing both the passphrase and the recovery key, or a host deleting files or rolling them back to an older version. |

## Who is in the picture

- **The storage host or sync service** (your NAS, Google Drive, Dropbox). It holds the vault folder and sees only ciphertext with random names.
- **The inbox server** (`ndesd`). It holds sealed uploads until your Mac collects them. It holds no key that can open them, and it can't create a file the vault would accept.
- **Your devices.** The Mac holds the vault key while unlocked. A paired phone holds a key that can only seal files for the vault, unless you also give it the vault key to read.

## What is encrypted

- **Contents.** Each file has its own random key and is encrypted in 64 KiB chunks. Each chunk is authenticated, and the chunk order and the end of the file are bound in, so a dropped, swapped or truncated chunk is detected.
- **Names and folders.** They are stored encrypted inside each file. On disk, every file is `objects/<xx>/<random id>.obj`.
- **Uploads from devices.** A phone or Mac seals each file on the device before it leaves. The server sees ciphertext and a random id, and never a name.

## What leaks anyway

- **The number of files**, and of the small state records that track devices and deletions.
- **Approximate sizes.** Contents are padded: every file is at least 4 KiB, and at most 12.5% larger than the real size.
- **Modification times and access patterns** visible to whoever hosts the files.
- **Which device sent an upload**, to the inbox server: each paired device has a random id, so the server can count uploads per device.
- **Timing correlation.** Someone who watches both the inbox server and the synced vault can match an upload to the file it became, by timing and padded size.

## What is not protected

- **Malware on an unlocked device.** While the vault is unlocked, the key is in memory.
- **A weak passphrase.** The passphrase is stretched with Argon2id at 1 GiB of memory, so guessing is slow, but a guessable passphrase is still guessable. The Mac app warns about weak passphrases and lets you choose. The CLI refuses them.
- **Losing both the passphrase and the recovery key.** There is no reset and no back door.
- **Rollback and deletion.** A host can delete files, or put back an older valid copy of a file or of `vault.json`. Deleting the state records can un-revoke a device or bring a deleted file back. There is no freshness guarantee.

## Devices and revocation

- **Each sender has its own key.** A stolen phone can seal files as that phone until you revoke it. It can't read the vault (unless it was given the vault key), and it exposes no other device's key.
- **Revoking a device** (Mac app: Settings → Devices, or `ndes device revoke`) makes the vault refuse everything it sealed, files already waiting on the server included. Also remove its server token so it can't fill the server.
- **Uploads are re-encrypted** when the Mac brings them into the vault. A sender, or someone who copied an upload, can't read the stored file.
- **Deleted files stay deleted.** `rm` records a tombstone, so a replayed upload of the same file is refused. Cloud trash and version history still hold encrypted copies.

More in [SECURITY.md → Senders, revocation and deletion](../SECURITY.md#senders-revocation-and-deletion).

## The server's own guards

- The server stores only hashes of device tokens. Phones get upload-only tokens.
- **Owner actions** (listing, fetching and deleting waiting files, approving devices, reading the vault copy) are served only to your own networks: loopback, private addresses and Tailscale. A request through a public tunnel is refused unless you deliberately allow it behind an access policy.
- Pairing a device needs your approval, after you compare a six-digit code on two screens.

## Opening a file in another app

**Open** (Space) shows a file in the app's own viewer. The plaintext stays in memory, the window closes when the vault locks, and nothing decrypted is written to disk.

**Open in Default App** writes a decrypted copy with a random name to a private temp folder and deletes it when the vault locks. Deleting it doesn't undo what macOS and the other app record while it's open: a Quick Look thumbnail of the contents, a recent-documents entry (random name, real extension), and anything the app saves on its own. Details and clean-up steps are in [SECURITY.md → Opening a file in another app](../SECURITY.md#opening-a-file-in-another-app-mac).

## Optional features and what they cost

### Bind the vault to this Mac

Off by default (Mac app: Settings → Security). It mixes a secret from this Mac's Keychain into the key that unlocks the vault. A copy of the vault folder (a sync service, a backup, a stolen disk) then can't be attacked by guessing passphrases at all.

The cost: the passphrase works only on that Mac. On another Mac, after reinstalling macOS, or if the Keychain is reset, you need the recovery key. Without the recovery key, losing the device secret loses the vault. See [SECURITY.md → Binding the vault to a Mac](../SECURITY.md#binding-the-vault-to-a-mac-optional) and [SPEC.md §4.7](../SPEC.md#47-binding-vaultjson-to-a-device).

### Vault copy on the server

Off by default. The server keeps the vault's own encrypted files so phones you allow can read them. The server still holds no key. But it, and anyone with its disk or backups, then sees the file count, padded sizes and change times, which files a phone opens, and which parts of a video it streams. It can also show a phone an older vault or hide files.

A phone given the vault key can read the whole vault, like the recovery key. Unticking its read access stops the server from serving it, but doesn't take the key back: only a new vault does. See [SECURITY.md → The vault copy on the server](../SECURITY.md#the-vault-copy-on-the-server-optional) and [SPEC.md §8.1](../SPEC.md#81-storage-mode-vault-a-copy-on-the-server-for-reader-devices).

### Touch ID unlock

The Mac can keep the passphrase in the data-protection Keychain behind Touch ID. It is tied to the current fingerprint enrollment and never leaves the Mac.

## The cryptography

Fixed primitives with no negotiation, and no field in a file that can choose its cipher ([SPEC.md §2](../SPEC.md#2-primitives-fixed-no-negotiation)):

| Purpose | Choice |
|---|---|
| Passphrase stretching | Argon2id, t=3, 1 GiB, p=1 for new vaults. A `vault.json` asking for less than 1 GiB is refused, so a host can't cheapen it. |
| Encryption | ChaCha20-Poly1305 (RFC 8439) |
| Key derivation | HKDF-SHA256 (RFC 5869) |
| Device uploads | X25519 (RFC 7748) key agreement, plus a per-device key |
| Randomness | The OS random generator only |

- **Recovery key:** the 32-byte vault key plus a 24-bit typo checksum, written as 56 base32 characters in 14 groups of four. Shown once.
- **Generated passphrases:** six words from the EFF large wordlist, about 77.5 bits.
- **The format is frozen.** Any change to the bytes is a new format version, and older versions are refused rather than reinterpreted ([SPEC.md §15](../SPEC.md#15-freeze-rules)). This release is format v4 and reads nothing older.

## Where to read more

- [SPEC.md](../SPEC.md): the format, every derivation and the full threat model
- [SECURITY.md](../SECURITY.md): reporting, the Mac session key, revocation details, what's in scope
- [audit/THREAT_MODEL.md](../audit/THREAT_MODEL.md) and the [audit reports](../audit/)

---

[← Command line](cli.md) · [Docs index](index.md) · Next: [Architecture →](architecture.md)
