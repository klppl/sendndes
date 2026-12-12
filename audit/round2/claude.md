# Round 2 cross-review (claude)

Commit `9847565`. I reviewed `audit/round1/codex.md` (C01–C15) and `audit/round1/antigravity.md` (AGY-01–AGY-24). For each finding I reopened the cited code myself. I did not edit any code or change git state.

Verdict counts over the 39 findings: **CONFIRMED 18 · PARTLY 21 · REJECTED 0 · UNVERIFIABLE 0**.
- No finding is rejected outright. A few sub-claims inside findings are rejected; they are noted in the rows.
- Parts that need a device are listed under "UNVERIFIABLE parts", with commands.
- PARTLY almost always means the severity is wrong, not that the bug is wrong.

Threat letters: A = vault only, B = seized device, C = source and binaries, D = network, VPS or Cloudflare.

---

## 1. codex findings

| ID | Verdict | Severity: theirs → mine | Evidence and comment |
|---|---|---|---|
| C01 plaintext Mac send without keys | **CONFIRMED** | High → **High** | `ServerClient.swift:150-163`: with `keys == nil` the request is `PUT /inbox` carrying the plaintext body and `X-Ndes-Name-B64`/`-Dir-B64`/`-Mtime`. `SendQueue` and `sendCredentials()` (`AppModel.swift:188-192`) never check `lockState`, so sending works while the vault is locked. Keys are filled in only after an unlock (`AppModel.swift:960-966`). **codex is right that the origin's setting does not matter.** Behind Cloudflare the edge terminates TLS and sees the headers, and normally the buffered body, before the origin answers 404 (sealing off, `server.go:268-271`). **This corrects my F5**: see section 4. |
| C02 Touch ID in the login keychain | CONFIRMED | High → High | `BiometricStore.swift:47-53`: no `kSecAttrAccessControl`, no `kSecUseDataProtectionKeychain`. Same as my F1 and AGY-01. |
| C03 Open writes a named plaintext file | PARTLY | Medium → **High** | Code confirmed (`AppModel.swift:791-806`, `PrivateDir.swift:14-41`). Under-rated: the real file name goes into FSEvents and Recent Items. Those are durable, certain artifacts on a powered-off image, not just "an image captured before cleanup". |
| C04 iOS outbox/history names | PARTLY | Medium → **High** | `Outbox.swift:215-223` (500 entries: name, size, date), `PairingStore.swift:126` (class C). An AFU extraction is the normal state of a seized iPhone, and the `id` joins each entry to vault objects (C05). High, as AGY-02 also rates it. |
| C05 ingest keeps id, meta and chunks | CONFIRMED | Medium → Medium | I reproduced it in round 1: all three are byte-identical, and object size = inbox size + 28. codex missed that `pull.go:437` also stages the `.inb` in the synced `inbox/`. |
| C06 rewrap keeps VK; no freshness | PARTLY | Medium → **Low/Info** | True (`vaultconfig.go:211-217`), but SPEC §4.4 and §7 document it as a non-goal. It belongs in the docs, not the bug list. |
| C07 the QR holds the vault-wide K_auth | CONFIRMED | Medium → Medium | `senderconfig.go:116-195`, `SenderPayload.swift:63`. Same as my F7 and AGY-23. |
| C08 the edge sees tokens and inventory; wait slots | PARTLY | Medium → **Low-Medium** | The token half duplicates my F6 (Medium). The "monopolize the waits" half needs a pull-capable token, and waiting uses its own semaphore (`server.go:839-845`), so it is a Low DoS. |
| C09 iOS text/link plaintext temp file | PARTLY | Medium → **Low** | Confirmed: `ShareFlow.swift:181-189` writes `share-<uuid>/item` with no protection attribute and deletes it in a `defer`. The sweep (`ShareFlow.swift:59-65`) removes only leftovers older than 1 h, and only in whichever process runs it. The exposure needs a crash or jetsam kill in a window of milliseconds, and only affects shared text or URLs. |
| C10 memory lifetime | PARTLY | Medium → **Low** | The code is accurate. It needs a live RAM capture (B-live), which is out of scope for B-off and B-AFU. Same as my F16 (Info). |
| C11 format fingerprint, size leak | CONFIRMED | Low → Low | `xxd` shows `NDES 02 01`. |
| C12 recents, clipboard, iOS snapshot | CONFIRMED | Low → Low | `AddDevice.swift:147-149` (no concealed type, no clear) versus `SettingsView.swift:100-110`. The snapshot part is unverifiable without a device. |
| C13 VPS retention; setup code on stderr | CONFIRMED | Low → Low | `managed_run.go:107`. The code is 10 characters from a 32-symbol alphabet, about 50 bits (`managed.go:880-891`), and it is deleted after setup (`admin.go:462`). So the exposure ends at setup. Docker `json-file` logs keep it. |
| C14 RNG status ignored in PairClient | CONFIRMED | Low → Low | `app/.../PairClient.swift:75` and `ios/.../PairClient.swift:65`: `_ = SecRandomCopyBytes(...)`. A failure is practically impossible, but the fix is one line. |
| C15 supply chain | CONFIRMED | Info → Info | Tag-pinned images (`Dockerfile:1,10`). |

## 2. antigravity findings

| ID | Verdict | Severity: theirs → mine | Evidence and comment |
|---|---|---|---|
| AGY-01 Touch ID and `SecretStore` in the login keychain | CONFIRMED | High → High | As C02. The extra point is valid: the bearer token and K_auth also sit in the legacy login keychain (`SecretStore.swift:84-94`, no accessibility class). |
| AGY-02 iOS AFU history | CONFIRMED | High → High | As C04. It adds `settings.json` (target folder) and `pairing.json` (`fp`, URL), which I had missed. |
| AGY-03 Quick Look/Open temp files | CONFIRMED | High → High | As my F2. The QuickLook cache SQL query is a useful test. |
| **AGY-04** Mac `PairClient` skips `RouteGuard` | **PARTLY** | High → **Medium** | Confirmed: `PairClient.call` (`app/.../PairClient.swift:80-95`) never calls `routeGuard.allows`. Only `ServerClient` (`:61,259`) and `runPull` (`AppModel.swift:1006`) do. **But** the guard applies only to `http://100.64/10` URLs (`RouteGuard.swift:34-35`), and HTTPS is unaffected. The scenario needs three things at once: a plain-http Tailscale configuration, Tailscale down, and an observer on the local network. Then the `both` token leaks in cleartext. That is real for the users who choose plain http, which the URL policy offers (`URLPolicy.swift:3`). The README recommends `tailscale serve` HTTPS. |
| **AGY-05** pairing payload on the clipboard | **PARTLY** | High → **Medium** | Confirmed (`AddDevice.swift:147-149`, no `ConcealedType`, no timer). The `ios/README.md:32` Universal Clipboard advice makes it worse. Not High: K_auth alone cannot read anything. Forging also needs an upload token, and nothing leaves the device unless a clipboard manager or Universal Clipboard is in use. It is Medium only because K_auth cannot be rotated (F7). My Low was too low. |
| AGY-06 fingerprint; `inbox_pub` links devices; clamp mtime | PARTLY | Medium → **Medium** (with corrections) | **The `inbox_pub` linkage is a good catch that I missed.** The same 32 bytes sit in `vault.json`, the Mac keychain, the server config and the phone's `pairing.json` (and as `fp`). That proves on its own that a seized phone belongs to a given cloud vault. **Rejected sub-claim:** clamping the local `.obj` mtime does not help against A. Drive and Dropbox record their own server-side times. |
| AGY-07 admin rate limit bypassed with XFF | PARTLY | Medium → **Low** | The code is as described (`admin.go:191-199`: `ips[0]` from a client-supplied `X-Forwarded-For` when the peer is private). But the attacker must be a LAN or tailnet peer. The setup code is about 50 bits (`managed.go:880-891`), so no online brute force succeeds. The login password costs 64 MiB of Argon2 per guess under the global request semaphore. Behind Cloudflare, the last XFF entry is set by the proxy, so internet clients cannot spoof it. Fix it anyway with a global limiter. |
| AGY-08 `gcLocked` not on a timer | PARTLY | Medium → **Low** | Confirmed lazy (`pairing.go:288`, called only from request/status/pending/decide). But `status()` runs `gcLocked()` before releasing the token (`pairing.go:379`), so a token approved and never fetched can never be fetched after 5 minutes. It only stays in the tokens file as a dead line, and in server RAM. That is a spec deviation, not an exploit. |
| AGY-09 any `utun*` counts as Tailscale | PARTLY | Medium → **Low-Medium** | Confirmed in both `RouteGuard.swift:39-41` and `cmd/ndes/route.go:59-61`. It matters only in the plain-http case of AGY-04, with another full-tunnel VPN on `utun` and Tailscale down. Then the token goes to the VPN provider. Fix: check the interface's address is in 100.64/10. |
| AGY-10 role hidden in the pairing UI; 32-bit `fp` | PARTLY | Medium → **Low** | (1) Confirmed: `AddDevice.swift:165-175` shows only code and label, and the server accepts `role:"both"` from unauthenticated requesters (`pairing.go:331-333`). Abuse needs the owner to approve a request whose 6-digit code does not match their phone. (2) `fp` = SHA-256(inbox_pub)[:4] (`senderconfig.go:163-164`). It covers neither `url` nor `k_auth`. Grinding it needs an attacker who can replace the QR shown on the Mac's screen. Cheap to fix (show the role, accept only `upload` from the phone window, 64-bit fp over all fields), but Low. |
| AGY-11 no iOS snapshot cover; share-extension temp files | PARTLY | Medium → **Low** | The temp half equals C09 (Low). The snapshot half is UNVERIFIABLE without a device (`Screens.swift:23` reacts only to `.active`). |
| AGY-12 Argon2id 64 MiB | CONFIRMED | Medium → Medium | As my F8. Correct that iOS never runs Argon2, so `p=1`/64 MiB buys nothing on the phone. |
| AGY-13 wait recheck; instant wake; managed `minFreeBytes` | PARTLY | Medium → **Low** | (1) A token revoked while a wait is in progress gets one list of ids: Info. (2) Equals my F10 (Low). (3) **Confirmed and new to me:** the managed `serverOpts` literal (`managed.go:565-577`) leaves out `minFreeBytes`, so it is 0, and `server.go:157` only defaults negative values. Also `room := free - bq.minFree` (`dirhandle.go:345`) ignores `bq.reserved`. The 2 GiB inbox quota still bounds it. Availability only. |
| AGY-14 memory and zeroing loops | PARTLY | Medium → **Low** | The `TokenFile` part equals my F13. Dead-store elimination of `for i in bytes.indices { bytes[i]=0 }` (`HelperRunner.swift:176`) is plausible but unverified; it needs disassembly. `memset_s` is the right fix either way. RAM capture is B-live only. |
| AGY-15 keys nil → plaintext; send queue after lock | PARTLY | Medium → **High** for part 1, Info for part 2 | Part 1 equals C01: under-rated. AGY's precondition that the server must have sealing enabled is wrong; the edge sees it either way. Part 2 (sent file names stay in the Send list after lock) is Info. Those are local source names, already on that Mac. |
| AGY-16 plaintext prefs (`vaultPath`, `serverURLByVault`) | CONFIRMED | Low → Low | `AppModel.swift:136`. |
| AGY-17 `SecRandomCopyBytes` unchecked | CONFIRMED | Low → Low | As C14. |
| AGY-18 iOS proxy/TLS 1.2/challenge | PARTLY | Low → **Info** | `BackgroundUploader.swift:30` sets `.TLSv12`, and TLS 1.2 with ECDHE is fine. A system proxy still cannot read TLS, and the body is sealed. There is no concrete exploit. |
| AGY-19 Docker/Actions pinning, compose hardening | CONFIRMED | Low → Low | — |
| AGY-20 Go/Swift edge cases | PARTLY | Low → **Info** | (1) `constantTimeEqual` in pure Swift: a hardening note only. (2) Ordering in `CheckAlreadyIngested`: the inbox `meta_blob` is already authenticated (`core/inbox.go:193`), so a reported conflict is about a genuine FK. No impact. (3) **Rejected:** a `chunkCount` overflow needs a file of about 2^63 bytes, which cannot exist. (4) and (5) are behavioural drift with no security impact. |
| AGY-21 no `RLIMIT_CORE`/mlock | PARTLY | Low → **Info** | macOS disables core dumps by default (`ulimit -c 0`). The systemd unit sets `LimitCORE=0`. It only matters on a custom Linux host. |
| AGY-22 Padmé; stale `DEPLOY.md:469` | CONFIRMED | Info → Info | `DEPLOY.md:469` still says "there is no size padding in v1". That is wrong since D-P1. |
| AGY-23 K_auth not rotatable | PARTLY | Info → **Medium** | Under-rated. With auto-ingest (`6e17cc2`) and K_auth on every phone, the Mac and possibly the clipboard, it is an evidence-planting path (my F7, C07). |
| AGY-24 no freshness or rollback protection | CONFIRMED | Info → Info | A documented non-goal. |

### UNVERIFIABLE parts (need a device) and the commands to check them
- iOS app-switcher snapshot (AGY-11, C12, my F12): open History, press Home, then on a dev device run `xcrun devicectl device copy from --device <udid> --domain-type appDataContainer --domain-identifier se.klippel.sendndes --source Library/SplashBoard --destination /tmp/sb` and look at the `.ktx` files.
- Dead-store elimination (AGY-14): `xcrun swift build -c release --package-path app && otool -tV .build/release/sendndes | grep -A40 spawnAndCollect` and check whether the zeroing loop survives.
- Edge visibility of the C01 headers: send one file from a Mac with no keys through a test Cloudflare tunnel with a Logpush or Workers trace on request headers, and look for `X-Ndes-Name-B64`.

---

## 3. What all three reports missed

| ID | Sev | Threat | Location | Finding | Scenario | Fix | Status |
|---|---|---|---|---|---|---|---|
| N1 | **Medium** | D | `cmd/ndesd/server.go:657-784` (no replay state), SPEC §7 "replay accepted", `AppModel.swift:1085` auto-pull | **The edge can replay captured uploads, and auto-ingest brings deleted files back.** Cloudflare sees every sealed `.inb` body and the phone's upload token (F6/C08). SPEC accepts replay after deletion. With auto-pull, a replayed `.inb` is ingested without any user action. | The owner deletes a sensitive object by hand. There is no delete command in `ndes` or the app (only `init/add/ls/get/ingest/pull/verify/...`, `main.go:96-108`). Weeks later anyone with the captured bytes and any valid upload token `PUT`s it again, and the file silently reappears in the vault. | Keep an ingested-id set encrypted under VK in the vault and refuse any id seen before. Or include a time and sequence in the sealed metadata and reject anything older than the last ingest. F4's derived-id idea also gives a natural tombstone. | VERIFIED (code path) |
| N2 | Low | B/C (integrity) | `app/Sources/AppCore/SendQueue.swift`, `AppModel.swift:188-192` | **Uploads work while the vault is locked**, using the keychain token and K_auth with no user presence. A locked vault does not gate injection. | Someone at a logged-in Mac with the vault locked drops files on Send. They are sealed with the real K_auth and auto-ingested at the next unlock as authentic (worse with F7). | Require the vault to be unlocked, or Touch ID, to send. Or store K_auth behind user-presence access control (fixed together with F1). | VERIFIED |
| N3 | Low | D | `cmd/ndesd/managed.go:393-408, 446-456`, `cmd/ndesd/config.go:31,156` | In managed mode, pasting the keys **generates and stores a plaintext role-`both` token** in the server config, and `/api/token` returns it. That contradicts "the server keeps only token hashes" (SPEC §8). | A VPS backup or snapshot yields a working `both` token, plus K_auth if pasted. With F6 that means deleting uploads, approving devices and forging. | Drop the legacy shared token in managed mode (pairing exists), or store only its hash. Remove `/api/token`. | VERIFIED |
| N4 | Info | — | no delete in `cmd/ndes/main.go:96-108` or the app | **There is no supported way to delete a vault file.** The user has to find the id and delete it by hand. Drive keeps trash and revisions, and N1 can bring it back. | A forensic user who needs a file gone gets no tooling and no warning about provider retention. | Add `ndes rm` with an explicit warning about provider versions and trash, and record the tombstone (N1). | VERIFIED |

---

## 4. Where my round-1 report was wrong

1. **F5 was under-rated and wrongly framed.** I said plaintext is exposed when the server has K_auth pasted. In fact, whenever the Mac has no ServerKeys (connected while locked, or the key lookup failed), `PUT /inbox` with the name, dir, mtime and plaintext body goes out regardless of the server's setting. A TLS-terminating edge sees it before the origin's 404. It is **High**, as in C01.
2. **I under-rated the clipboard payload (F11 → Medium).** Because K_auth cannot be rotated, one leak through a clipboard manager or Universal Clipboard is permanent (AGY-05), and `ios/README.md:32` actively suggests Universal Clipboard.
3. **I missed:**
   - `PairClient` sending the `both` token without the route guard (AGY-04);
   - the `utun*` heuristic (AGY-09);
   - `inbox_pub` as a static cross-device linker (AGY-06);
   - the iOS text/link temp file (C09);
   - managed `minFreeBytes`=0 (AGY-13.3);
   - the stale `DEPLOY.md:469`;
   - the unchecked RNG (C14);
   - the pairing UI hiding the requested role (AGY-10).
4. **F13** should also have listed `serverURLByVault` (AGY-16) and the iOS `settings.json`/`pairing.json` (AGY-02).
5. I stand by High for F2 and F3 against codex's Medium, and Medium for F7/K_auth against AGY's Info.

---

## 5. Consolidated top-10 fix plan

**Quick wins (no format change):**
1. **Fail closed on Mac sends without keys** (C01, AGY-15, my F5). Delete `PUT /inbox` server sealing, the `X-Ndes-*` path and `SealMode.byServer`, and refuse K_auth in the server config. Also require an unlocked vault (or user presence) to send (N2).
2. **Touch ID and keychain**: data-protection keychain with `.biometryCurrentSet`, or Secure Enclave wrapping, for the passphrase, token and K_auth. Until then, warn that Touch ID makes the vault only as strong as the login password (F1, C02, AGY-01).
3. **No named plaintext on the Mac**: use random temp names, Quick Look in-process only, and treat external Open as an explicit export (F2, C03, AGY-03).
4. **iOS**: no names or exact sizes in history or item JSON, history capped, `.complete` protection, a snapshot cover, and seal text or URLs from memory (F3, C04, C09, AGY-02, AGY-11).
5. **Transport and pairing**:
   - route guard in `PairClient`;
   - an address-based Tailscale check;
   - keep pair-owner endpoints off the public tunnel;
   - show the role, and accept only `upload` from the phone window;
   - check `SecRandomCopyBytes`;
   - remove the managed plaintext `both` token;
   - recommend Tailscale-only or Cloudflare Access with mTLS.

   (F6, AGY-04, -09, -10, C14, N3.)
6. **Small server and app fixes**:
   - concealed, auto-cleared clipboard, and remove the Universal Clipboard advice;
   - token over stdin instead of `TokenFile`;
   - managed `minFreeBytes` and `reserved`;
   - a global admin limiter;
   - default `NDESD_CLIENT_IP_HEADER` behind a tunnel;
   - a timer for `gcLocked`;
   - fix `DEPLOY.md:469`;
   - pin images and Actions.

   (F11, F13, F17, AGY-05, -07, -08, -13, -19, -22.)

**Format-breaking (now, while there is no production data):**
7. **Per-device, epoch-based K_auth** with the device id bound in the inbox FK salt, a revocation list and replay/ingested-id state stored encrypted in the vault, and a per-device inbox folder (F7, C07, AGY-23, N1).
8. **Re-encrypt on ingest** under `HKDF(VK, inbox_id)`-derived ids, and don't stage `.inb` in the synced vault (F4, C05).
9. **Argon2id at 512 MiB–1 GiB, t=3**, with a parameter table bound in `config_aad`, and stop re-deriving per helper call (F8, AGY-12). Consider moving `inbox_pub` out of plaintext `vault.json`, e.g. derive it after unlock and keep only an AAD-bound hash (AGY-06's linkage point). Drop the magic only if the layout is also changed; otherwise it is not worth it.

**Document as non-goals:**
10. List these as non-goals:
    - the vault is recognizable;
    - object count, padded sizes and sync/upload timing are visible (F9, F10, C11, AGY-22);
    - no rollback or freshness protection (C06, AGY-24);
    - no protection against RAM capture of an unlocked Mac (F16, C10, AGY-14, AGY-21);
    - no secure deletion from providers or snapshots (C13, F14);
    - **no plausible deniability.**

## 6. Deniability

All three reports agree: **skip it and document it as a non-goal.** I add two points that make a decoy actively harmful here:
- N1/F4: provider and edge records tie each object to an upload, so any decoy that omits objects is contradicted by records the examiner can subpoena;
- AGY-06: `inbox_pub` ties the phone to this one vault.

There is no difference from the other recommendations.
