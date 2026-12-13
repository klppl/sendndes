# Security

send n\*des was designed and written by AI and has not been audited by a human cryptographer. Read [Is it safe?](README.md#is-it-safe) in the README before trusting it with anything you can't lose. For a plain-language overview of what is and isn't protected, see [docs/security-model.md](docs/security-model.md). This file is the fine print.

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

**[Report a vulnerability](https://github.com/klppl/sendndes/security/advisories/new)** (GitHub private advisory)

Helpful to include:

- what is affected: the format ([SPEC.md](SPEC.md)), the Go core, the CLI (`ndes`), the inbox server (`ndesd`), the Mac app or the iPhone app
- the version or commit
- steps or a test vector that shows the problem

This is a one-person project, so replies are best effort. There is no bug bounty. Fixes go into the next release, and the advisory is published once a fixed version is out.

## Threat model and audits

The threat model is in [audit/THREAT_MODEL.md](audit/THREAT_MODEL.md). The December 2026 AI-run audits and their follow-ups are in [audit/](audit/). The latest is [AUDIT_2026-12-12-r4.md](audit/AUDIT_2026-12-12-r4.md). They are AI reviews, not a human cryptographer's audit.

## Supported versions

Only the [latest release](https://github.com/klppl/sendndes/releases/latest) gets fixes.

## Format v4

This release uses vault format v4 ([SPEC.md](SPEC.md)). It reads nothing older: a vault made by 0.1.6 or earlier is refused as unsupported, with no migration. Create a fresh vault, pair your devices again, and move your files over from the old app.

## Passphrase cost and the Mac app's session key

The passphrase is stretched with Argon2id at t=3 and 1 GiB of memory (about 2.5 s per unlock on an M1 Pro). `vault.json` records the cost within fixed bounds, and a file asking for less than 1 GiB is refused, so a host cannot cheapen it ([SPEC.md §4.2](SPEC.md)). A file asking for more than half of the machine's memory is refused before the KDF runs; the recovery key still opens it.

The Mac app runs that KDF once per unlock. It then keeps the vault key in memory and hands it to the `ndes` helper on stdin (`--vault-key-stdin`) for each job, and overwrites it when the app locks ([SPEC.md §4.6](SPEC.md)). The app already held the passphrase while unlocked, and the passphrase plus the public `vault.json` gives the same key, so this exposes nothing new to someone who can read the app's memory. A helper job that rewrites `vault.json` with only the session key (changing the passphrase, binding, unbinding) must also be given the SHA-256 of the exact `vault.json` the app unlocked; if the file changed since, it refuses (`config_changed`) and writes nothing, so a planted `vault.json` cannot be re-wrapped under your passphrase. Setting a new passphrase with a new binding after recovery replaces the wrapper once. The Mac remembers its local binding by a hash derived from VK and requires confirmation before writing an unbound wrapper when the current binding is missing.

## Senders, revocation and deletion

Each sender (a phone, the Mac itself) gets its own key from `ndes device add`, which prints a pairing payload once; treat it like a password. The inbox server holds no key and cannot read or create a file that the vault accepts. If a phone is lost, revoke it (`ndes device revoke <label>`): the vault then refuses everything it sealed, including files already waiting on the server. Ingested files are re-encrypted, so a sender cannot read them back from the vault.

The iPhone app keeps what a background upload needs readable after the first unlock (iOS class C) so it can send while the phone is locked: the locked files, and a queue of their random ids, padded sizes and retry state, with the server address in `pairing.json`. Someone who holds the phone after its first unlock can therefore match a file still waiting to send with the same file on the server. They cannot read it, and sent files leave no id on the phone. Pairing again or removing the configuration cancels running uploads and deletes the waiting files in the same step ([ios/README.md](ios/README.md)).

`ndes rm <id>` deletes a file and records a tombstone, so a replayed upload of it is refused. A sync service's trash, version history and backups still hold copies of the encrypted file, and a host that deletes the tombstone can bring it back (rollback is not protected, SPEC §7).

## Binding the vault to a Mac (optional)

Off by default. In the Mac app, Settings > Security > "Bind vault to this Mac" mixes a 32-byte secret kept in this Mac's Keychain into the key that wraps the vault key ([SPEC.md §4.7](SPEC.md)). A copy of the vault folder (a sync service, a backup, a stolen disk) then cannot be attacked by guessing passphrases at all: without the device secret, no passphrase opens `vault.json`. The recovery key still opens the vault anywhere, which is why turning binding on asks you to type it.

What it costs: the passphrase works only on that Mac. On another Mac, after reinstalling macOS, after the Keychain is reset or the "send n*des device key" item is deleted, you need the recovery key (then set a new passphrase, which removes the binding, and bind again if you want). Without the recovery key, losing the device secret loses the vault.

The Mac stores the device secret in the data-protection keychain with the current Touch ID enrollment and device-only, when-unlocked accessibility. Its account name is derived with HMAC-SHA-256 under a random local Keychain salt. A build without the access group asks for explicit consent before storing a binding key in the login keychain, which can be backed up by Time Machine. A passphrase saved for optional Touch ID unlock uses biometric protection in the data-protection keychain. Server tokens and sealing keys have device-only, when-unlocked accessibility. Legacy login-keychain passphrases are removed at launch.

## Opening a file in another app (Mac)

**Open** shows a file in the app's own viewer. The plaintext stays in memory, the window closes when the vault locks, and nothing decrypted is written to disk. Use it when you can.

**Open in Default App** (right-click) writes a decrypted copy to a private 0700 folder in your temp directory, `sendndes-<pid>-<random>/<random>.<ext>`, and deletes it when the vault locks or the app quits. Only the extension of the real name is kept, because the other app needs it. The app warns before every open. You can skip the warning until the vault locks, never permanently.

Deleting the copy does not undo what the other app and macOS record while it is open. These can stay after locking, readable by anyone who later gets into your Mac account or images its disk:

- **The file's contents as a thumbnail** in the QuickLook cache (`com.apple.QuickLook.thumbnailcache`), for images, PDFs and video.
- **An entry in the other app's recent list and in the system's recent documents**, with the temp path: the random name and the real extension, plus probably the size and dates. Not the real file name. The app opens with `addsToRecentItems = false`, but that only covers the launch. Preview, for one, still records the document itself (tested on macOS 26).
- **Anything the opening app saves on its own**: autosave, versions, caches, an "export" or "save as".

Copies opened by builds before 0.2.0 used the real file name, so older recents entries can contain it. To clear them, use the other app's File > Open Recent > Clear Menu, and the Apple menu > Recent Items > Clear Menu.

## The vault copy on the server (optional)

Off by default. With `NDESD_STORAGE=vault` (or Storage on the server's admin page) the server also keeps a copy of the vault that the owner's Mac uploads (`ndes push`), so phones you allow can read it ([SPEC.md §8.1](SPEC.md)). The copy is the vault's own encrypted files: the server never holds a key and can't read contents, names or folders.

What it does give the server, and anyone with its disk or backups: the number of files, their padded sizes and change times, which files a phone opens, and which parts of a video it streams. It can also show a phone an older vault, hide files, or make a deleted file reappear (rollback is not protected, SPEC §7). Your Mac's vault stays the master copy. Keep a backup of it somewhere other than the server.

A phone reads only after you allow it (Mac app: Settings > Devices > "Can read the vault"; or the admin page) and give it the vault key (Give vault key…, a one-time QR code that works for 2 minutes). The key travels through the server only encrypted under a key that is in the QR code. On the phone it stays in the Keychain, on that device only, and needs Face ID or the passcode each time the vault opens; it is dropped from memory when the app goes to the background. Files open in memory only and are never handed to another app.

**A phone with the vault key can read the whole vault**, like the recovery key. Someone who has the phone and its passcode can too. Unticking "Can read the vault" stops the server from serving the phone, but does not take back the key; "Forget the vault key" on the phone deletes it there. If a reader phone is lost, untick it, remove its server token, and treat the vault key as exposed: only a new vault replaces it.

A reader also sees files still waiting in the server's inbox, decrypted on the phone with the same key, so a photo sent from the phone shows up before the Mac has brought it into the vault. Readers can't delete inbox files.

By default reading works only over Tailscale or your own network (vault routes are owner routes, SPEC §8).

## In scope

Anything that breaks what [SPEC.md §7](SPEC.md) promises, for example:

- reading file contents, names or folder structure without the passphrase or recovery key
- tampering with a vault or an inbox upload without it being detected
- the inbox server, or anyone who only has an upload token, reading files or getting the vault to accept an upload
- a device without read access, or a reader with the wrong label, reading the vault copy or collecting another device's vault key
- the server learning the vault key from a key handover
- a revoked device, or a replay of a deleted file, getting an upload accepted
- pairing or token handling that lets an unapproved device connect

Things §7 already lists as not protected (malware on an unlocked device, weak passphrases, a host deleting or rolling back files, visible file counts, sizes and times) are not vulnerabilities, but ideas for improving them are welcome as normal issues.
