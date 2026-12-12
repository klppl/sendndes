# send n*des threat model (proposal)

Status: proposal from the 2026-12-11 audit (`audit/AUDIT_2026-12-11.md`). It is not yet part of SPEC.md. Once accepted, SPEC §1 and §7 should point here.

The user is a single owner who works in digital forensics. Assume the adversary is a skilled forensic examiner and reverse engineer, with commercial extraction tools, GPU cracking rigs and legal process against cloud providers and hosters.

## Assets

1. **File contents** in the vault.
2. **File metadata**: names, folders, original mtimes and exact sizes.
3. **Provenance and activity**: which device sent which file and when, when the vault was unlocked, and which files were opened.
4. **Key material**: the passphrase, VK, the recovery key, K_auth, the inbox private key, and the bearer tokens.
5. **Vault integrity**: a file in the vault was put there by the owner, and nobody else can plant one.

## Adversaries

| | Adversary | Has | Must not learn or do |
|---|---|---|---|
| **A** | Vault host: Drive or Dropbox, or anyone with a copy of the vault directory, including provider activity logs, revisions and trash | Ciphertext, `vault.json`, storage names, sizes, server-side timestamps, create/delete order over time | Contents, names, folders, exact sizes. Must not be able to link vault objects to inbox uploads or to a specific phone. Must not get an offline guessing attack cheaper than the KDF floor. |
| **B-off** | Seized Mac or iPhone, powered off (BFU) | Full disk image | Anything protected by FileVault or iOS Data Protection class A/B/C. |
| **B-AFU** | Seized device, unlocked once since boot and now locked (the normal state of a seized iPhone) | Everything readable in AFU: iOS class C files, keychain items with `AfterFirstUnlock`, and macOS system artifacts (FSEvents, QuickLook cache, recents, prefs) if the examiner also has the login password | File names, sizes, sent-file history, the vault passphrase, K_auth. |
| **C** | Full source and binaries (Kerckhoffs) | Everything about the format and code | Security rests only on keys. Nothing depends on obscurity. |
| **D** | Network path, Cloudflare edge (TLS terminator), VPS disk, process and backups | Request lines, headers, bearer tokens, sealed bodies, sizes, timing, client IPs | Plaintext, names, folders. Must not be able to inject authentic files or reuse captured traffic to change vault contents. |

**Combined adversaries matter.** The realistic case is A+B+D: a subpoenaed Drive export, a seized phone and the hoster's snapshots together. Every linkage finding in the audit comes from combining them.

**Evidence integrity** is in scope, given the user's profession. A file in the vault must not be plantable by someone who holds a phone, a captured token or a pairing QR.

## Explicitly out of scope (non-goals)

1. **Plausible deniability, hidden volumes and decoy vaults.** That the vault exists and that the app is used are not secret.
2. **Hiding the vault's existence or format.** The `NDES` magic, `vault.json` and the `objects/xx/` layout are recognizable.
3. **Hiding file count, padded sizes (Padmé buckets, 512-byte metadata buckets) and upload, pull and sync timing.** Their cost is measured and documented, not eliminated.
4. **Rollback, omission and freshness.** A host can restore old objects, old `vault.json` or old metadata, or drop objects, and nobody notices. Changing the passphrase is a rewrap: old `vault.json` copies still open with the old passphrase.
5. **Secure deletion.** It cannot be guaranteed on providers, in snapshots, in backups, or on SSD/APFS.
6. **A live attacker with code execution on an unlocked device** (malware, keyloggers, debuggers) and live RAM capture of an unlocked Mac. Hygiene is best effort.
7. **Weak passphrases.** The KDF raises the cost per guess but cannot rescue a low-entropy passphrase.
8. **Compelled disclosure** of the passphrase or biometrics.
9. **Hardware and microarchitectural side channels**, and zero-days in the OS, CryptoKit, libsodium or Go.
10. **Availability.** The VPS, Cloudflare or the vault host can deny service or delete data.
11. **Plaintext the user explicitly exports.** Once a file is handed to another app or saved outside the vault, the OS artifacts it creates are the user's informed choice. The app must say so.

## Trust assumptions

- The Mac and iPhone are the trusted computing base while unlocked.
- Cloudflare is **not** trusted with plaintext, names or long-lived credentials that grant more than upload. If that cannot hold, the deployment should be Tailscale-only.
- The VPS is trusted for availability only. It holds ciphertext and token hashes, and never K_auth or plaintext.

## Storage mode vault (SPEC 8.1, added December 2026)

With `NDESD_STORAGE=vault` the server also keeps a copy of the vault, and phones the owner allows can read it. This changes the model in four ways:

- **D becomes A as well.** The VPS (its disk, process and backups, the hoster's snapshots) now holds the vault's ciphertext, `vault.json` and the state records, not only sealed uploads. Everything adversary A can learn, D can now learn too, from one place: file count, padded sizes, change times. D also sees which files a reader opens and which byte ranges it streams. Contents, names and folders stay protected by VK, and `vault.json` by the passphrase KDF, as on any vault host.
- **D can roll back and omit for readers.** The server can show a reader an older vault, drop files, or drop tombstones so that a deleted file reappears on the phone. Non-goal 4 already covers this; the reader has no freshness check. The Mac's vault stays the master copy, and push never reads from the server.
- **A reader phone holds VK.** Without read access a phone only seals (it holds no key that reads anything). A reader keeps VK in a Keychain item that is this-device-only, requires a passcode to exist (`WhenPasscodeSetThisDeviceOnly`) and needs Face ID, Touch ID or the passcode for every read (`.userPresence`). In memory it lives only while the vault browser is open, and is dropped when the app goes to the background. Against **B-off** and **B-AFU** the key is protected by the Secure Enclave and the passcode. An examiner who has the passcode, or the unlocked phone in hand, can read the whole vault, and every older copy of it. Taking read access away on the server does not take back a key already on the phone; only a new vault does.
- **Decrypted files on the phone.** The viewer decrypts into memory only (images, PDFs, text) or streams through AVAssetResourceLoader (audio, video). Nothing is written to disk and nothing is handed to another app, so the phone has no recents, thumbnails or QuickLook cache from it. iOS can still keep parts of app memory in swap and in a crash log, and a screenshot or a screen recording made by the person is outside the app's control.

Reader routes are owner routes: by default a phone can read only over Tailscale or the home network, never from the public internet. The key handover (SPEC 8.1) sends VK through the server only encrypted under a transfer key that travels in a QR code from the Mac's screen to the phone's camera; the server never sees it.
