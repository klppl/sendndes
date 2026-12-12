# send n*des: independent security audit, round 1 (claude)

Date: 2026-12-11. Commit audited: `9847565` (branch `klppl/security-audit-2`). Auditor: Claude (Opus 5.5).
Scope: the whole repo (format, Go core, `ndes`, `ndesd`, NdesCore Swift, Mac app, iOS app and share extension, build scripts). No code was changed; throwaway work ran in a scratch directory outside the repo.

What I ran:
- `go test ./core/`: pass.
- NdesCore `scripts/test.sh` (with `--scratch-path` outside the repo): 59 tests in 7 suites pass, including the shared vectors.
- `govulncheck ./...`: no reachable vulnerabilities (details in F15).
- I built `ndes` and created a test vault, then added files and inspected them with `xxd` and `ls`.
- I wrote a small Go program against `core.SealInbox` to seal an inbox file, ran `ndes ingest`, then compared the inbox file with the resulting object byte for byte (F4).

I did not run anything on a real iPhone, run the Mac app UI, or capture any macOS/iOS forensic artifacts. Section 7 lists the commands for those.

---

## 1. Architecture, threat model, out of scope

### Architecture (10 lines)
1. **Vault** = a directory containing `vault.json` (plaintext: Argon2id salt and params, `wrapped_vk`, `inbox_pub`), `objects/<xx>/<id>.obj` and `inbox/<id>.inb`. It has no index; folder structure lives only in each file's encrypted metadata.
2. **Keys**: VK (random 32 bytes) is wrapped by a KEK = Argon2id(pass, m=64 MiB, t=3, p=1). HKDF(VK) gives K_wrap, the inbox X25519 key and K_auth. Each file has a random FK, and HKDF(FK) gives K_content and K_meta. The recovery key is VK itself plus a 24-bit checksum.
3. **Object**: header `NDES|02|01|file_id|wrap_nonce|wrapped_fk|meta_len|meta_blob`, then 64 KiB ChaCha20-Poly1305 chunks. Each chunk nonce is `index|0|final`, with AAD = file_id. Content is Padmé-padded to at least 4096 bytes; metadata is padded to 512-byte steps.
4. **Inbox file**: built by a sealer with `inbox_pub` and K_auth. FK = HKDF(DH‖K_auth, eph_pub‖inbox_pub). Ingest re-wraps FK under K_wrap and copies `meta_blob` and chunks verbatim into an object with the **same file_id**.
5. **`ndes`** (Go CLI) is the only code that touches VK on the Mac. The Mac app spawns it per operation with the passphrase on stdin, so Argon2 runs again on every call.
6. **Mac app** (SwiftUI): it keeps the passphrase in memory while unlocked, and optionally keeps it in the login keychain for Touch ID. It browses the vault, sends files, decrypts to a temp dir for Open/Quick Look, and auto-pulls the inbox with a long poll.
7. **iOS app + share extension**: send-only. They keep K_auth, `inbox_pub` and an upload token in the Keychain, seal on the device into an app-group outbox, and upload in the background.
8. **`ndesd`** (Go): a dumb store of sealed inbox files behind bearer tokens with roles (upload, pull, both). It has device pairing by a 6-digit code, a managed web GUI at `/admin`, and an optional legacy server-side sealing mode.
9. **Transport**: Tailscale, or HTTPS through a reverse proxy or Cloudflare Tunnel. With Cloudflare, TLS ends at Cloudflare's edge.
10. **Interop**: the Go reference, NdesCore (Swift with CryptoKit and libsodium Argon2) and a Python independent decryptor share `testvectors/`.

### Threat model (confirmed against SPEC §7 and the code)
| | Adversary | What they get |
|---|---|---|
| **A** | Holds the vault directory (Drive/Dropbox, or an image of it), including the provider's activity and revision logs | Ciphertext, `vault.json`, file names, sizes, mtimes, create/delete order |
| **B** | Seized Mac or iPhone. B-off: powered off (BFU). B-AFU: was unlocked at least once since boot, now locked. B-live: unlocked. | Disk, keychain (with or without the login password), app containers, OS artifacts, RAM if live |
| **C** | Full source and binaries (Kerckhoffs) | Everything about the format; secrecy rests only on keys |
| **D** | Network path, Cloudflare edge, the VPS (disk, backups, process) | Requests, bearer tokens, sealed bodies, sizes, timing, client IPs |

Explicitly **out of scope** (per SPEC §7 and the owner's earlier decisions, and I agree):
- malware or a live attacker on an unlocked device (B-live with code execution);
- a weak passphrase;
- rollback or deletion by the host (there is no freshness);
- side channels on the device CPU;
- compelled disclosure (rubber-hose);
- Cloudflare or Tailscale being actively malicious beyond what they see in transit (D covers the passive and logging view);
- denial of service by the VPS.

**One addition to the model.** The user is a forensic specialist, so **evidence integrity** matters: someone planting authentic-looking files in the vault is a real threat (F7). SPEC §7 treats it only as a "K_auth leak" footnote.

---

## 2. Findings

Severity is for this user and these adversaries. "VERIFIED" means I read the whole code path or ran it. "SUSPECTED" means the code is verified, but the OS behaviour it triggers needs the commands in section 7.

| ID | Sev | Threat | Location | Finding | Status |
|---|---|---|---|---|---|
| F1 | **High** | B | `app/Sources/AppCore/BiometricStore.swift:17-20, 47-53, 55-64` | The Touch ID passphrase is a plain login-keychain item with no access control. | VERIFIED code / SUSPECTED extraction |
| F2 | **High** | B | `app/Sources/AppCore/AppModel.swift:791-806`, `PrivateDir.swift:14-25`, `VaultView.swift:94, 358-367` | Open and Quick Look write plaintext, under its **real file name**, to `$TMPDIR` and hand it to other apps. | VERIFIED code / SUSPECTED artifacts |
| F3 | **High** | B | `ios/Sources/SenderCore/Outbox.swift:205-223`, `SealedItem.swift:27-29, 47-52`, `PairingStore.swift:118-127` | The iOS outbox and history keep plaintext file names, exact sizes and dates for 500 sends, readable on an AFU phone. | VERIFIED |
| F4 | **Medium** | A+D | `core/inbox.go` ingest (SPEC §6.3), `cmd/ndes/pull.go:437` | Ingested objects are byte-identical to the inbox upload (same id, `meta_blob` and chunks), and the `.inb` also passes through the synced vault. | VERIFIED (ran it) |
| F5 | **Medium** | D | `app/Sources/AppCore/ServerClient.swift:150-163`, `cmd/ndesd/server.go:268-283`, `cmd/ndesd/managed.go:575` | The plaintext "server-sealed" upload path still exists in both client and server. | VERIFIED |
| F6 | **Medium** | D | `cmd/ndesd/server.go:228-252, 384-399` | Static bearer tokens are visible to the TLS terminator (Cloudflare). A captured `both` token can delete uploads and approve new devices. | VERIFIED |
| F7 | **Medium** | B/C (evidence integrity) | `core/keys.go:53`, `cmd/ndes/senderconfig.go:116-195`, `ios/.../SecretStore.swift:29-31`, `AppModel.swift:1085` (auto-pull, commit `6e17cc2`) | A single, non-rotatable K_auth on every device, combined with auto-ingest, lets anyone who holds it plant authentic files that show up in the vault on their own. | VERIFIED |
| F8 | **Medium** | A/C | `core/vaultconfig.go:18-22, 128-134`; SPEC §2, §4.2 | Argon2id at m=64 MiB, t=3 is frozen into the format. That is the floor, not a margin, against a GPU-equipped examiner. | VERIFIED |
| F9 | Low | A/C | `core/object.go:14-22, 40-49`; `core/vaultconfig.go:94-103` | Every file starts with the plaintext `NDES\x02\x01`; `vault.json` says `argon2id`; the layout is fixed. The vault is identifiable at a glance. | VERIFIED (`xxd`) |
| F10 | Low | D | `cmd/ndesd/server.go:836-866`, `app/Sources/AppCore/AppModel.swift:1085-` | The long poll `/v1/inbox/wait` acts as an "unlocked now" beacon, and it links the phone's IP to the Mac's IP in time. | VERIFIED |
| F11 | Low | B | `app/Sources/sendndes/AddDevice.swift:147-149` | "Copy pairing code" puts the upload token and K_auth on the general pasteboard with no concealed marker and no expiry. | VERIFIED |
| F12 | Low | B | `ios/Sources/SenderUI/Screens.swift:7, 23` | There is no app-switcher privacy cover, so a snapshot of the history list (file names) is written by the OS. | SUSPECTED |
| F13 | Low | B | `app/Sources/sendndes/Views.swift:48-60`, `BiometricStore.swift:30-35`, `TokenFile.swift:26-40` | The vault location is recorded in plaintext prefs. The keychain account is a truncated hash of the path. The bearer token is written to `$TMPDIR` for each pull. | VERIFIED |
| F14 | Low | D | `cmd/ndesd/server.go:920-957`, inbox dir on the VPS | Inbox ciphertext sits on the VPS with upload-time mtimes. Deleting it is an `unlink`, and provider snapshots keep it. Combined with F4, it is linkable. | VERIFIED code |
| F15 | Info | C | `go.mod`, `Dockerfile`, `.github/workflows/docker.yml`, `docker-compose.yml` | Supply chain: the reachable code is clean. Docker images and GitHub Actions are pinned by tag, not digest, and compose uses `:latest`. | VERIFIED (`govulncheck`) |
| F16 | Info | B-live | `app/Sources/AppCore/AppModel.swift:4-11`, `HelperRunner.swift:158-178`, `core/chunks.go:136` | The passphrase is a Swift `String` for the whole session. Go buffers are partly unwiped, and nothing uses mlock. | VERIFIED |
| F17 | Low | D | `cmd/ndesd/server.go:347-369`, `cmd/ndesd/pairing.go:345-355` | Behind cloudflared, every client shares one rate-limit and pairing bucket unless `NDESD_CLIENT_IP_HEADER` is set, so pairing can be blocked. | VERIFIED |

Count: **3 high, 5 medium, 7 low, 2 info.** I found **no critical issue and no flaw in the cryptographic core** (section 3).

### Details

**F1: Touch ID passphrase is protected only by the macOS login keychain (High, B).**
`KeychainBiometricStore.save` stores the vault passphrase with `SecItemAdd` as a generic password. It sets no `kSecAttrAccessControl` and no `kSecUseDataProtectionKeychain`. The Touch ID check is `LAContext.evaluatePolicy` in the app (`:55-58`), which is a UI gate, not a cryptographic binding. The comment at `:17-19` says so, and still says the build is "ad-hoc signed". That is stale: `scripts/build-app.sh:33,64` now signs with Developer ID and hardened runtime.
- *Inference scenario:* the examiner images the powered-off Mac. They get the login password: it is often weaker than the vault passphrase, or comes from an interview, or is shared with another account. They decrypt `login.keychain-db` offline with chainbreaker or similar and read `se.klippel.sendndes.vault-passphrase` → the vault passphrase. **Argon2 never comes into play.** On a live, unlocked Mac, `security find-generic-password -s se.klippel.sendndes.vault-passphrase -w` releases it after one login-password prompt, not Touch ID.
- *Fix:* move the item to the data-protection keychain with `SecAccessControlCreateWithFlags(kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet)`. Then the Secure Enclave releases it only after a biometric match, and it cannot be decrypted offline. That needs a `keychain-access-groups` entitlement, which for a Developer ID app means embedding a provisioning profile (SUSPECTED; check it against Apple's current docs when you implement). Better still, wrap a random secret with a Secure Enclave P-256 key (`SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: .biometryCurrentSet)`) and store only the wrapped blob. Until then, the Settings text should say plainly that Touch ID makes the vault only as strong as the Mac login password. *Effort:* M.

**F2: decrypted plaintext with its real name in `$TMPDIR`, opened by other apps (High, B).**
`prepareOpen` builds `<DARWIN_USER_TEMP_DIR>/sendndes-<pid>-<hex>/<real file name>` (`AppModel.swift:794-803`) and runs `ndes get` into it. The result goes to `.quickLookPreview` (`VaultView.swift:94, 358`) or `NSWorkspace.open` (`:367`). Cleanup is `unlink` on lock or quit (`PrivateDir.swift:30-41`). `.metadata_never_index` (`:20-21`) stops Spotlight, which is good, but nothing else:
- **FSEvents** (`/.fseventsd`) logs the full path, including the plaintext file name and folder-free name, at create and delete. These logs outlive the file for weeks to months.
- **Opening in another app** (Preview, QuickTime, TextEdit) adds the file to Recent Items (`~/Library/Application Support/com.apple.sharedfilelist/...RecentDocuments.sfl3`) and to the app's own recents and saved state. Preview and TextEdit autosave/Versions can keep copies in `/.DocumentRevisions-V100`. The QuickLook thumbnail cache (`com.apple.QuickLook.thumbnailcache`) may hold a thumbnail of the content.
- APFS on an SSD: `unlink` does not overwrite the file. TRIM makes recovery of the content unlikely but not guaranteed; the metadata artifacts above are certain.
- *Scenario:* the examiner parses FSEvents and the sfl3 files on the image, and gets a list of names of vault files that were ever opened, with timestamps, plus thumbnails.
- *Fix:* the quick win is to write the temp copy under a neutral random name with only the extension, e.g. `<hex>.pdf`. The UI can still show the real name, since Quick Look accepts a title. Only allow in-app Quick Look (`QLPreviewPanel`/`.quickLookPreview`), not `NSWorkspace.open`, or warn every time. Never let other apps open the file. The real fix is to render in process from memory (PDFKit, AVPlayer with an `AVAssetResourceLoader` that decrypts, `NSImage(data:)`) so no plaintext file ever exists. Document clearly that "Export" leaves forensic traces by design. *Effort:* S for the neutral names, L for in-memory viewing.

**F3: the iOS outbox and history keep plaintext names (High, B).**
`appendHistory` (`Outbox.swift:215-223`) writes `history.json` with `{id, name, size, status, date}` for up to **500** sends, with no expiry. Each pending item's `<id>.json` holds `displayName`, the exact `size`, `sealedSize`, `createdAt` and `updatedAt` (`SealedItem.swift:27-41`). Their protection class is `completeUntilFirstUserAuthentication` (`PairingStore.swift:126`), i.e. class C, which is readable in **AFU**. AFU is the normal state of a seized phone and what full-file-system extraction tools target. `isExcludedFromBackup` (`:123`) is set, which is good.
- *Scenario:* a full-file-system extraction of the AFU phone yields the app-group container. `history.json` gives the names of every file sent through the share sheet, with timestamps and exact sizes. The `id` links each one to the VPS and to the vault object (F4).
- *Fix:* don't store names at all; show "photo, 2.3 MB" from the UTI and size class. If a name is kept, encrypt the history with a key held only in the Keychain under `WhenUnlockedThisDeviceOnly`. Cap the history at around 20 entries or 7 days. Delete `<id>.json` once the item is stored. Use `FileProtectionType.complete` for history and item JSON, since the share extension and the app run in the foreground when they write them. Background upload reads only the `.inb`, which may stay class C. *Effort:* S.

**F4: inbox uploads are linkable to vault objects (Medium, A+D).**
SPEC §6.3 makes ingest copy `meta_blob` and chunks verbatim under the same `file_id`. I ran it, and both are byte-identical to the inbox file:
```
file_id equal True / meta_blob equal True / chunks equal True
object size = inbox size + 28 (86-58)
```
`pull` also copies each authenticated `.inb` into `<vault>/inbox/` before ingesting it (`pull.go:437`). So the sync provider sees `inbox/<id>.inb` created, then `objects/<xx>/<id>.obj` with the same id, then the `.inb` deleted. Drive's activity log and trash keep that sequence.
- *Scenario:* the examiner has a Drive export (A) and the Cloudflare/VPS view or a VPS snapshot (D). For each object they learn: it came from the phone, at time T, from IP X, using token label L. They also know which objects were added locally (no matching inbox id). That reveals provenance, the device and location for each file, which is usually what an examiner wants.
- *Fix (format-breaking, do it now):* on ingest, **re-encrypt**. Draw a new FK, re-encrypt the metadata and chunks, and write under `new_id = HKDF(VK, "ndes/v1/ingest-id", inbox_id)[:16]`. That id is deterministic, so idempotency still works without storing anything, but it is unlinkable without VK. Ingest already authenticates and streams every chunk, so the extra cost is one more ChaCha20 pass. Also stop staging `.inb` in the synced `inbox/` when pulling: ingest straight from the private scratch dir into `objects/`. Keep `inbox/` only for mode A. *Effort:* M (spec, vectors, Go, Swift).

**F5: the plaintext server-sealing path is still shipped (Medium, D).**
If the Mac has no ServerKeys, `ServerClient.upload` falls through to `PUT /inbox` with the plaintext body and the name and dir in `X-Ndes-*-B64` headers (`ServerClient.swift:150-163`). The settings UI offers "Encrypted by the server" (`SendView.swift:76-82`, `SealMode.byServer :119`). The server enables it whenever K_auth was pasted into the GUI (`managed.go:575`). Behind Cloudflare Tunnel that sends names, folders and contents through Cloudflare's TLS terminator and onto the VPS. It is off by default and the UI warns about it, so this is not high. But it is a footgun: one paste in the GUI plus one radio button, and it remains attack surface.
- *Fix:* remove `PUT /inbox` (server sealing), the `X-Ndes-*` metadata path and `SealMode.byServer` before release. The server should then never accept or store K_auth (`parseServerConfig` with keys → refuse). *Effort:* S.

**F6: static bearer tokens are exposed to Cloudflare (Medium, D).**
Auth is `Authorization: Bearer <static token>` (`server.go:384-399`). With Cloudflare Tunnel, Cloudflare sees every request in plaintext. A captured token never expires and has no binding to a request. A `both` token, which is the Mac's, can:
- list, download and **delete** inbox files: an upload can be suppressed before ingest, and the user only notices if they compare against the phone's history;
- call `/v1/pair/open`, then `POST /v1/pair/request` and `/v1/pair/{id}/approve` itself (`server.go:245-252`), granting itself any number of new tokens.

It cannot forge authentic files without K_auth, and it cannot read content.
- *Fix:* the strongest is to prefer Tailscale-only (`tailscale serve`) and drop Cloudflare from the recommended path, or put Cloudflare Access with service tokens or mTLS in front. In-app, sign each request with an HMAC over method, path, body hash and a timestamp, keyed by a per-device secret that never crosses the wire. Reject requests outside ±60 s and keep a nonce cache. At minimum, make the pair-owner endpoints (`/v1/pair/*`, `/v1/devices`) reachable only from the admin origin or Tailscale, never through the public tunnel. *Effort:* M.

**F7: one shared, non-rotatable K_auth plus auto-ingest lets a holder plant authentic files (Medium, evidence integrity).**
K_auth = HKDF(VK, "ndes/v1/inbox-auth") (`keys.go:53`). It is identical on every phone (QR payload, `senderconfig.go:116-195`), in the Mac keychain (`SecretStore.swift:84-94`), on the clipboard (F11), and optionally on the server. It cannot be rotated without a new VK (SPEC §12). Since `6e17cc2`, the Mac auto-pulls and ingests while unlocked.

So anyone holding K_auth plus any upload token (both live on the phone; the token is `AfterFirstUnlock`) can create files that ingest accepts as authentic. Those files arrive automatically in the vault, with an attacker-chosen `name`, `dir` and `mtime`, indistinguishable from the owner's own. Revoking a phone's token does not revoke its K_auth: any other valid upload token, or the Mac's token captured per F6, still works.

For a forensic specialist, "a file is in my encrypted vault" is the kind of fact that gets cited, so this deserves more than SPEC §7's one line.
- *Fix (format-breaking):* use a per-device K_auth: `K_auth_d = HKDF(VK, "ndes/v1/inbox-auth/" || device_id)`, with `device_id` (16 bytes) in the inbox header and bound into the FK derivation's salt. Ingest then knows which device sent each file, a stolen phone can be revoked in the vault (a deny-list of device ids in the vault, encrypted under VK), and the device id can be shown in the UI. Ingest into a fixed `Inbox/<device label>/` folder so injected files cannot masquerade under an existing folder or name. *Effort:* M.

**F8: the KDF is at the floor for this adversary (Medium, A/C).**
The format fixes m=64 MiB, t=3, p=1 (`vaultconfig.go:18-22`) and rejects anything else (`:65`), so it cannot be raised without a new version. That matches the second RFC 9106 option for memory-constrained use. But `vault.json` is public to adversary A, and a forensic lab runs offline GPU or ASIC attacks without limit. The 12-character minimum (SPEC §3) is all that stands between them and the vault. The phone never runs Argon2; only the Mac (and Linux) do, so memory is cheap here. NdesCore is limited to p=1 by libsodium (`Crypto.swift:98`).
- *Fix (format-breaking, free now):* raise to m=512 MiB–1 GiB, t=3, p=1. Remove per-operation re-derivation: today every `ndes` invocation from the app runs Argon2 again, so cost multiplies. Either keep one long-lived helper holding VK, or pass a short-lived wrapped VK. Move the params into a version table so the next bump does not need a format change. Strengthen the passphrase guidance: at least 5 diceware words. *Effort:* S (format), M (helper architecture).

**F9: the format identifies itself (Low, A/C).**
`xxd` of an object shows `4e44 4553 0201` = `NDES\x02\x01` in the clear (`object.go:14-22`). `vault.json` names the KDF, and the tree is `objects/xx/<32hex>.obj` plus `inbox/`. Under Kerckhoffs, the layout alone identifies it anyway; a uniformly random header only matters if you want hidden files or volumes. Removing magic, version and kind is cheap now: put the version in the AAD and try decrypting, and the file_id is already in the path. But it buys nothing unless the directory layout is also disguised. **Recommendation: document "the vault is recognizable as an ndes vault" as a non-goal**, and don't chase uniform randomness (section 5).

**F10: long poll as an unlocked-state beacon (Low, D).**
The Mac long-polls only while unlocked (`AppModel.swift:1085-`). The wait ends the moment an upload completes (`server.go:852-856`), and the Mac pulls right away. Cloudflare and the VPS therefore learn (a) the exact intervals when the vault is unlocked, with the Mac's IP, and (b) phone-upload→Mac-download pairs milliseconds apart, which links the two devices' IPs.
- *Fix:* listing needs only the token, not the passphrase, so poll on a fixed, jittered schedule (every 5–15 minutes) whether locked or not, and pull later. Or accept this and document it. Don't add fake polls; a steady schedule does the job.

**F11: the pairing payload goes on the clipboard (Low, B).**
`AddDevice.swift:147-149` puts the `ndes-sender*` payload, which holds K_auth and maybe an upload token, on `NSPasteboard.general`. It sets no `org.nspasteboard.ConcealedType` and has no clear timer. `SettingsView.swift:100-110` does both for the server keys. With Universal Clipboard the payload also syncs to nearby Apple devices, and clipboard managers keep it.
- *Fix:* copy what `SettingsView` does (concealed type plus clear after 60 s), or drop the button and rely on QR only. *Effort:* XS.

**F12: iOS app-switcher snapshot (Low, B, SUSPECTED).**
`Screens.swift:23` reacts only to `.active`. There is no cover on `.inactive`/`.background`, so iOS saves a snapshot of the history screen (file names, F3) under `Library/SplashBoard/Snapshots`. *Fix:* overlay a blank view when `scenePhase != .active`. *Effort:* XS.

**F13: the Mac leaves small traces of the vault (Low, B).**
- `recentVaults` in `~/Library/Preferences/se.klippel.sendndes.plist` holds full vault paths (`Views.swift:48-60`).
- The Touch ID item's account is the first 8 bytes of SHA-256(vault path) (`BiometricStore.swift:30-35`), which is trivially brute-forced from candidate paths.
- `TokenFile` writes the bearer token to `$TMPDIR/sendndes-<pid>-<hex>/tok` for every pull (`TokenFile.swift:26-40`).

None of these is a key, but together they tell an examiner where the vault is and that it was used. *Fix:* pass the token on stdin to `ndes pull` instead of a file; make recent vaults optional. *Effort:* S.

**F14: VPS retention (Low, D).**
Inbox files keep their upload-time mtime. Deletion is `unlink` (`server.go:943`). VPS provider snapshots and backups keep deleted ciphertext and its timing for their retention window, and with F4 it links to vault objects. *Fix:* after F4 the linkage goes away. Otherwise, document it, and consider normalizing stored mtimes to 0 and keeping the inbox dir out of provider backups.

**F15: supply chain (Info).**
`govulncheck ./...` reports no reachable vulnerabilities. The only module-level advisory is GO-2026-5932, in `golang.org/x/crypto/openpgp`, which this code does not import; bump `x/crypto` anyway. `swift-sodium` is pinned to a commit and bundles libsodium 1.0.22 (`swift/NdesCore/Package.swift:24-26`), which is good. The Mac app is Developer ID-signed with hardened runtime, timestamped and notarized (`build-app.sh:33,64`, `release-mac.sh:20-31`). The app verifies its bundled helper's SHA-256 and ancestor permissions before every run (`HelperRunner.swift:96-130`), which is good. There is no auto-update channel, which leaves nothing for an attacker to hijack.

Weaker points:
- `Dockerfile` uses `golang:1.27` and `distroless/static-debian12` by tag, the workflow pins Actions by major tag, and `docker-compose.yml` pulls `ghcr.io/klppl/sendndes:latest` with no signature or attestation.
- Reproducibility is not verified for the Mac bundle.

*Fix:* pin images by digest, pin Actions by SHA, publish SLSA provenance with cosign, and document `docker build` locally as the preferred deploy.

**F16: memory hygiene (Info, B-live).**
The passphrase sits in `PassphraseBox` as a Swift `String` until lock (`AppModel.swift:4-11`; the code admits it cannot be wiped). The way it is passed is right: stdin, never argv or env (`HelperRunner.swift:158-178`; `p.environment = ["PATH": …]` at `:158`), and the stdin buffer is zeroed (`:176`). Go wipes keys with `clear` where it owns arrays (`keys.go:66-71`, `vaultconfig.go:155-165`). But the `bufio.Reader` plaintext buffer in `encryptChunks` (`chunks.go:136`), the AEAD output buffers, the HKDF internal state and `[]byte(norm.NFC.String(pass))` copies are left to the GC. No `mlock`. This only matters to an attacker with a live RAM capture (B-live) or a crash dump. Apple-silicon swap is encrypted. It is acceptable for this threat model, so document it rather than chase it. Cheap improvement: auto-lock aggressively; this is already done on sleep and screen lock (`AppModel.swift:836`).

**F17: shared rate-limit bucket behind a tunnel (Low, D).**
Without `NDESD_CLIENT_IP_HEADER`, `clientKey` is the TCP peer, which is cloudflared on loopback for everyone (`server.go:347-369`). The failed-auth limiter and the pairing limits (5 pending, 2 per client: `pairing.go:345-355`) are then global, so anyone on the internet can keep pairing at "busy". Valid tokens are not affected (`server.go:231`), which is good. *Fix:* when the managed GUI is set to "behind a tunnel", default `NDESD_CLIENT_IP_HEADER=Cf-Connecting-Ip`, as the admin side already does (`admin.go:201-205`).

---

## 3. What it already does well (don't touch)

Cryptographic core: no issues found.
- Key separation is clean: VK is used only as HKDF IKM, with distinct labels (`core/keys.go:21-29, 49-63`). KEK only wraps VK (`vaultconfig.go:136-147`). FK is per file, and K_content and K_meta are separate (`keys.go:86-91`).
- Chunk nonces are `u64 index | 0 0 0 | final` under a per-file key (`chunks.go:74-81`). Reordering fails on the index, truncation fails on the final flag plus the structural check (`chunks.go:47-62`), and cross-file chunk swaps fail because the key and AAD (file_id) differ per file. I found no nonce reuse: random nonces are used only for single-use wraps and the metadata (`object.go:324-336`), and `Encrypt` refuses to run twice (`object.go:347-353`).
- `wrapped_vk`'s AAD binds the KDF params, salt and `inbox_pub` (`vaultconfig.go:106-117`). `vault.json` is canonical-only and rejects unknown keys and fields (`:78`), and `inbox_pub` is re-derived and compared in constant time on unlock (`:169-180`). That closes downgrade and swap attacks on the config.
- Structural length checks run before any decryption or allocation (`chunks.go:47-62`, `object.go:67-78`), the metadata parser accepts only canonical input (SPEC §5.2), and padding is enforced to be zero (`chunks.go:203-217`).
- X25519 rejects low-order points (all-zero output) (`keys.go:112-118`). The inbox FK binds `eph_pub` and `inbox_pub` in the HKDF salt (`keys.go:100-109`).
- Padmé content padding with a 4096-byte floor, plus 512-byte metadata padding, is a good, cheap trade-off. I confirmed the sizes: a 5-byte file is stored as 4738 bytes, and a 100000-byte file as 101010.
- Go and Swift agree: Go core tests pass, the 59 NdesCore tests pass, and there is a third independent Python decryptor and differential fuzzer (`tools/`).
- Test-only determinism sits behind a build tag (SPEC §10.9, `core/buildtag_test.go`).

Server:
- No request logging at all: `ErrorLog` goes to `io.Discard` (`ndesd/main.go:373`), with no IPs or ids in the logs.
- Tokens are stored as SHA-256 only, with roles (SPEC §8). A valid token is never rate-limited.
- File ids are strictly parsed, so there is no path traversal.
- Uploads go to a temp file, then a no-replace move, with per-token and global concurrency caps and minimum-rate deadlines (`server.go:959-`).
- The admin GUI is refused from public addresses, and a strict CSP, a custom-header CSRF check and SameSite=Strict cookies are in place (`admin.go:151-245, 415-418`).
- Pairing uses a CSPRNG 6-digit code (`pairing.go:308-318`), a secret-hash-bound one-time release of the token (`:371-390`), and a 5-minute TTL.

Clients:
- Client-side sealing is the default. The Mac uses one ephemeral `URLSession` per transfer with no cache, cookies or redirects (`ServerClient.swift:44, 323-334`). iOS uses `urlCache=nil` (`BackgroundUploader.swift:28`).
- iOS keychain classes are right: keys `WhenUnlockedThisDeviceOnly`, token `AfterFirstUnlockThisDeviceOnly`, nothing synchronizable (`ios/.../SecretStore.swift:29-38`). The outbox is excluded from backup.
- The Mac locks on sleep, screen lock and user switch. It runs the helper with a hash check, and spawns it with an empty environment and the passphrase on stdin.
- No `os_log`, `print` or `NSLog` anywhere in app, iOS or extension sources (grep).

---

## 4. Prioritized fix plan (top 10)

**Quick wins (no format change):**
1. **F2**: open decrypted files under random names, in-app Quick Look only, and stop calling `NSWorkspace.open` (or warn every time).
2. **F3 / F12**: iOS: drop or encrypt names in `history.json` and `<id>.json`, cap history, use `.complete` protection, and add an app-switcher cover.
3. **F1**: put the Touch ID passphrase behind a Secure Enclave or biometry-bound access control. Until then, reword the toggle to say it makes the vault only as strong as the Mac login password.
4. **F5**: delete server-side sealing (`PUT /inbox`, `X-Ndes-*`, `SealMode.byServer`, keys in the server config).
5. **F6 / F17**: keep pair-owner endpoints off the public tunnel, default the client-IP header behind tunnels, and recommend Tailscale-only or Cloudflare Access with mTLS in the guide.
6. **F11 / F13**: conceal the pairing-payload clipboard and clear it after 60 s; pass the pull token on stdin instead of a temp file.

**Format-breaking (do now, while there is no production data):**
7. **F4**: re-encrypt on ingest under a VK-keyed derived id, and ingest from the private scratch dir without staging in the synced `inbox/`.
8. **F7**: per-device K_auth with the device id in the inbox header or salt, a revocation list inside the vault, and ingest into a per-device inbox folder.
9. **F8**: raise Argon2id to 512 MiB–1 GiB (t=3, p=1), and stop re-running Argon2 per helper call.

**Document as non-goals:**
10. **F9, F10, F14, F16**: the vault is recognizable as ndes; access timing, file count and padded sizes are visible to the host; the server or edge learns when uploads and pulls happen; there is no protection against RAM capture of an unlocked Mac. Also add deniability (section 5) as an explicit non-goal in SPEC §1.

---

## 5. Deniability and decoys: honest recommendation

**Recommendation: skip. Write "no plausible deniability, no hidden volumes" into SPEC §1 non-goals.**

Why it doesn't fit this design:
- **Undeniable existence.** The vault announces itself: magic bytes (F9), `vault.json`, the fixed layout. So do the host artifacts: the installed app, `recentVaults`, the keychain item, FSEvents, the iOS outbox. The question can only ever be "what is inside", never "is there a vault".
- **A hidden set inside the same vault is technically feasible.** Objects under a second VK would look like any other object, since the post-header bytes are uniform and the ids are random. But the tools contradict it:
  - SPEC §4.5 and `verify` report "N of M objects do not unwrap", and the Mac listing reports per-file failures. A decoy unlock would visibly show undecryptable objects.
  - The host sees the total object count and padded sizes over time (A), and an examiner compares what the decoy shows with the bytes on disk.
  - Every host artifact would have to match the decoy story: Touch ID item, FSEvents names from F2, iOS history from F3, VPS timing from F10 and F14. Today they don't, and keeping them consistent is an ongoing burden that one slip breaks.
- **The adversary knows the playbook.** Against a forensic examiner who knows VeraCrypt hidden-volume tradecraft, a half-implemented decoy is worse than none: it turns "I won't disclose" into "I disclosed falsely". That is a legal and credibility risk this user in particular should not take.

**What would contradict a deniability claim today:** the `verify` and recovery "do not unwrap" counts; per-file auth failures in the Mac listing; FSEvents and Recent Items names (F2); iOS `history.json` (F3); the one-to-one inbox↔object linkage (F4); and `vault.json` being one wrapped key with no slot structure.

If deniability ever becomes a goal, it needs its own design: fixed-size slot table in `vault.json`, uniform-random headers, whole-vault fixed-size padding or constant object count, all tooling silent about undecryptable objects, no host artifacts at all. That is a different product.

## 6. Fabricated noise traces: recommendation

Default position confirmed: **minimize real traces; don't fabricate fake ones.** Fake FSEvents or fake history entries are detectable, because they don't have the statistical texture of real activity, and fabricating them is itself an incriminating artifact.

Noise worth having is only the kind that is indistinguishable by construction:
- **Padding:** Padmé is already in. If file count by size class matters to you, an optional coarser bucket (power-of-two above 1 MiB) is the next step; the cost is up to 2× storage. I don't recommend it by default.
- **Upload timing:** if F10 matters, schedule the Mac's inbox checks on a fixed timer independent of lock state. That is constant-rate behaviour, not fake traffic.
- I do **not** recommend dummy objects, cover uploads or fake polls: they cost storage and bandwidth and leak through every other channel (provider logs, battery, timing).

## 7. Commands to verify the SUSPECTED host artifacts

Run these on a test Mac or iPhone, not your real one.

**macOS (F1, F2, F13)**
```sh
# F1: is the passphrase extractable without Touch ID? (prompts for the login password, not Touch ID, if F1 holds)
security find-generic-password -s se.klippel.sendndes.vault-passphrase -w
security dump-keychain -a ~/Library/Keychains/login.keychain-db | grep -A5 sendndes   # check the ACL

# F2: watch what Open/Quick Look writes
sudo fs_usage -w -f filesys | grep -i sendndes     # in another terminal, open a file in the app
# afterwards:
ls -la "$(getconf DARWIN_USER_TEMP_DIR)" | grep sendndes
mdfind -name "<a vault file name>"                   # should find nothing
sudo strings /.fseventsd/* 2>/dev/null | grep -i "<a vault file name>"   # or parse with FSEventsParser
plutil -p ~/Library/Application\ Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.apple.preview.sfl3 2>/dev/null | grep -i "<name>"
qlmanage -r cache; find "$(getconf DARWIN_USER_CACHE_DIR)/com.apple.QuickLook.thumbnailcache" -newer /tmp/marker
sudo ls /.DocumentRevisions-V100/PerUID/$(id -u)/ 2>/dev/null
log show --last 10m --predicate 'process == "sendndes" OR process == "ndes"' --info --debug   # expect nothing sensitive
defaults read se.klippel.sendndes recentVaults
```

**iOS (F3, F12):** on a development device, use Xcode → Devices → download the app container for the app group, or `xcrun devicectl device copy from --domain-type appGroupDataContainer ...`. Then:
```sh
plutil -p history.json || cat history.json        # expect names, sizes, dates if F3 holds
find . -name "*.ktx" -path "*SplashBoard*"          # app-switcher snapshots (F12)
xattr -l <file>; # check protection class via: NSFileProtectionKey attribute in Xcode container view
```

**VPS (F14):** `stat -c '%y %s %n' /data/inbox/*.inb` shows upload times and sizes. Compare a pulled object's size with `inbox size + 28`.

## 8. Open questions for the user

1. Is Cloudflare Tunnel actually in use for `ndesd`, or Tailscale only? F6, F10 and F17 drop to Info if it is Tailscale only.
2. Is "Encrypted by the server" (mode B) ever used? If not, F5 is a pure deletion.
3. Do you use Touch ID unlock? If yes, how does your Mac login password compare in strength with the vault passphrase? (F1)
4. Do you open vault files from the Mac app, or only export them? (F2)
5. Is provenance ("this file came from my phone at time T") sensitive for you, or acceptable? That decides whether F4 is worth a format change.
6. Do you want ingested phone files to be distinguishable from local adds inside the vault, e.g. a per-device inbox folder (F7)?
7. What Argon2 unlock delay will you accept on the Mac: 1 s, or 3 s? That sets the F8 parameters.
8. Is the VPS covered by provider snapshots or backups (F14)?
