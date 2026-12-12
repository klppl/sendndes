# Security hardening plan (from the Dec 2026 self-attack)

Source: a local "hack the vault" run. The crypto held up against guessing (~60 guesses/s on 8 cores at the
current Argon2id t=3, 64 MiB). The leaks were around it: plaintext copies in `$TMPDIR` from Open, Preview's
recent-documents list, and full EXIF/GPS in sent photos.

Already in place (not part of this plan): lock on sleep, screen sleep, screen lock, screensaver, user switch and
inactivity (`app/Sources/AppCore/AutoLock.swift`); `lock()` removes all `PrivateDir` copies.

All work is done by Orca workers (claude, codex, antigravity), each on its own child branch of
`klppl/security-audit`. Workers commit on their branch and never push. The coordinator merges into
`klppl/security-audit` after review. Nothing is pushed or released without Alex's go-ahead.

## Status (2026-12-12)
Phases 1, 2 and 3 are done, reviewed and merged into `klppl/security-audit` (not pushed). Owner decisions: D-K2 (vault.json v2, confirmed upgrade only), D-B1 (device binding, opt-in). Accepted tradeoff: the passphrase check passes 4 common EFF words and repeated phrases. Open: Phase 4, plus the release-build Keychain entitlement (data-protection keychain, Touch ID via .userPresence); real-device and GUI click-through tests.

## Phase 1 (now, in parallel)

### 1A. In-app viewer on the Mac: no plaintext on disk (worker: claude)
- "Open" decrypts into memory and shows the file in the app's own viewer window:
  images `NSImage`, PDF `PDFKit`, text/RTF/CSV a read-only text view, audio/video `AVPlayer` fed from memory via
  `AVAssetResourceLoaderDelegate` (custom URL scheme, no file).
- Helper: `ndes get <id> -o - --unverified-stream`. The app buffers all of stdout and shows nothing until the
  helper exits 0 (the whole file is then authenticated). Any failure: discard the buffer.
- Size cap for in-memory viewing (proposal 512 MiB, checked against the listing size before decrypting). Over the
  cap: say so and offer Export.
- Buffers are dropped (and zeroed where practical) on window close and on `lock()`; viewer windows close on lock.
- "Open in default app" (the current temp-file path) stays only as an explicit secondary action with a short
  warning, and its `PrivateDir` copy is deleted when that action's file is no longer needed (at latest on lock).
- Side fix: tests must not leave `sendndes-test-*.plist` in `~/Library/Preferences` (remove their defaults suites).

### 1B. Strip metadata on the iPhone before sending (worker: codex)
- Images: re-encode/copy with `CGImageSource`/`CGImageDestination` without GPS, maker notes, TIFF make/model/software,
  EXIF serial/lens/user comments, IPTC/XMP location; keep orientation (or bake it in) and the image itself
  (no recompression when the format allows lossless metadata copy, e.g. `CGImageDestinationCopyImageSource`).
- Videos: remove QuickTime/ISO location and device metadata (`AVAssetExportSession` passthrough with
  `metadata = []` or equivalent), keep streams unchanged.
- Default ON. A setting "Keep original metadata (location, camera)" turns it off. Unknown/unsupported types are
  sent unchanged and the UI says metadata was not removed.
- Logic in `SenderCore` with unit tests on macOS (fixture JPEG/HEIC with GPS → no GPS after; pixels/orientation kept).

### 1C. Review (worker: antigravity)
Starts when 1A and 1B report done. Reviews both branches adversarially (leaks left, race on lock, memory caps,
metadata still present, regressions). Findings go back to the author worker to fix.

## Phase 2: guessing cost (after Phase 1 is merged)

### 2A. Stronger passphrases (worker: codex)
- Onboarding offers a generated 6-word passphrase (Swedish-free English wordlist, ~77 bits) by default.
- Replace the 12-code-point minimum with a strength estimate (zxcvbn-style); refuse weak ones with a clear reason.
  Same rule in the CLI `ndes init`.

### 2B. Configurable Argon2id cost (worker: claude, spec change)
- SPEC: `t` and `m_kib` are read from `vault.json` within bounds (floor t=3/64 MiB, ceiling t=10/4 GiB, p=1).
  AAD already covers them. Go (`core/vaultconfig.go`) and Swift (`swift/NdesCore/.../VaultConfig.swift`) in step,
  new test vectors.
- New vaults: t=3, m=1 GiB (~2.4 s unlock). Existing vaults are upgraded on the next successful unlock by
  re-wrapping `wrapped_vk` only (atomic write of `vault.json`). Check the CLI still fits on small machines.
- Review by antigravity.

## Phase 3: "Bind vault to this Mac" (user-chosen extra layer in Settings)

Off by default. Settings → Security → "Bind vault to this Mac", explained in plain words:
"A copy of the vault folder (iCloud, backup, stolen disk) can't be unlocked with the passphrase alone. On another
Mac, or after reinstalling, you need your recovery key."

- Design (worker: claude, spec change; review: antigravity, codex):
  - 32-byte random device secret in the Keychain, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (not synced,
    not in backups). Optional sub-switch: require Touch ID to use it (existing `BiometricStore`).
  - KEK = HKDF(Argon2id(passphrase), salt = device secret, info = "ndes kek device-bound v1").
  - `vault.json` records that the vault is device-bound plus a key id (covered by AAD), so other clients can say
    "this vault is bound to another Mac: use the recovery key" instead of "wrong passphrase".
  - The app passes the device secret to the helper over stdin next to the passphrase; the CLI alone can't unlock a
    bound vault except with the recovery key.
  - Turning it on: re-enter passphrase **and** type the recovery key (proves the user has it), then re-wrap
    `wrapped_vk`. Turning it off: re-wrap without the device secret.
  - Recovery on a new Mac: unlock with the recovery key, then choose a passphrase and optionally bind again.

## Phase 4: sandbox the Mac app (worker: codex, later)
Embedded helper with sandbox inheritance, security-scoped bookmarks for the vault and export folders, check
Keychain and pairing still work. Lower priority once Phase 1 removes plaintext from disk.

## Done means (every task)
`scripts/test-app.sh` (Mac), `scripts/build-ios.sh test` (iOS), Go: `gofmt`, `go build ./... && go vet ./... &&
go test -race ./...` when Go changes. Spec and test vectors updated together for any format change.
