# Round 4 verification audit: Claude

- **Commit:** `8a7db78` (branch fast-forwarded from `c8daa87`).
- **Scope:** read-only audit. No tracked file was changed. New files are only this report and throwaway PoCs in `audit/round4/poc-claude/`.
- **Focus:** format v4 crypto and state: `core/`, `cmd/ndes`, NdesCore parity, the Python decryptor. App and server items were checked for status only; Codex attacks those.
- **Owner decisions respected and not re-flagged:**
  - no backwards compatibility;
  - the passphrase check warns and never blocks (4 EFF words accepted);
  - binding is opt-in;
  - deniability is a non-goal;
  - L1 is a documented limitation.

## Tests run

| Check | Result |
|---|---|
| `go build ./... && go vet ./... && go test ./...` | **Pass**, all packages |
| Targeted Go tests, re-run with `-count=1`: `TestR301ConfigPin`, `TestR302SessionPasswdKeepsTheBinding`, `TestM1PerDeviceSenders`, `TestM2IngestReencrypts`, `TestM3RmAndReplay`, `TestPullTokenStdin`, `TestL15cAddRefusesSymlink`, `TestKDFMemoryCap`, `TestIngestRefusesTombstoned`, `TestIngestRefusesDevices`, `TestBindStrippedOrAdded` | **Pass** |
| `swift test --package-path swift/NdesCore --traits NDES_TESTVECTORS` (scratch under `$TMPDIR`) | **76 tests in 10 suites pass** |
| `tools/independent-decryptor/test_vectors.py`, run in a venv under `$TMPDIR` with argon2-cffi | **ALL VECTORS VERIFIED**, 119/119 negatives rejected |
| PoC `poc-claude/sizelink` (`go run`) | Reproduces R4-C-02 |
| PoC `poc-claude/recovery_unbound.sh` (CLI built with `-tags ndes_testkdf`) | Reproduces R4-C-01 |
| App and iOS suites | Not run (the coordinator runs them). Test names below are cited from source. |

## 1. Status of all previous findings

**Notes on the table:**
- "Test" names the regression test that fails without the fix.
- `G:` is a Go test, `A:` an AppCore test (`app/Tests`) and `I:` an iOS test (`ios/Tests`).
- Every Go test listed was run and passes. A/I tests were not run by me.

| ID | Status | Evidence at 8a7db78 | Test |
|---|---|---|---|
| H1 keyless Mac send is plaintext | **FIXED** | `ServerClient.swift:63` returns `.sealingNeeded` without a sealer and never falls back. `server.go:291-293` has no `PUT /inbox`. `SealMode.byServer` and `X-Ndes-*` are gone from `app/`, `ios/` and `cmd/ndesd`. | G: `TestNoServerSideSealing`; A: IntegrationTests (`sealingNeeded`) |
| H2 Touch ID passphrase in login keychain | **FIXED (code); hardware check open** | `BiometricStore.swift:18,31,75`: data-protection keychain plus `SecAccessControl(.biometryCurrentSet)`. It needs the profile and entitlements from `scripts/build-app.sh:72-75` (`NDES_PROVISIONING_PROFILE`); without them the feature is unavailable. | none found for the access-control path; must be checked on hardware (§4) |
| H3 plaintext temp files | **FIXED** | Open and Quick Look render in memory. "Open in Default App" writes `<randomHex>.<ext>` (`AppModel.swift:1442-1443`), behind a warning (`VaultView.swift:354`). | A: `testViewerKinds` (in-memory path) |
| H4 iOS history under AFU | **FIXED** | `Outbox.swift:6-9`: history in class A, with kind and size class only. | I: `historyNeverHoldsSecretsNamesExactSizesOrFileIDsAndIsCappedAt20EntriesAnd7Days` |
| M1 shared K_auth | **FIXED** | `keys.go:93-95`: `K_auth_d = HKDF(VK, salt=device_id)`. `inbox.go:128` checks the device before DH. `state.go:217-225` refuses unknown or revoked devices. Ingest goes to `Inbox/<label>/` (`inbox.go:161-169`). | G: `TestM1PerDeviceSenders`, `TestIngestRefusesDevices` |
| M2 ingest keeps bytes; `.inb` staged in synced dir | **FIXED** as designed. Residual: R4-C-02 | `inbox.go:205-251` re-encrypts under a fresh FK with id `IngestID` (`keys.go:102-108`). `pull.go:157-160` uses a private scratch dir; the vault has no `inbox/`. | G: `TestM2IngestReencrypts`, `TestIngestReencrypts` |
| M3 replay after deletion; no `rm` | **FIXED** (host rollback of a tombstone is a documented non-goal) | `rm.go:67-76` writes the tombstone before the unlink. `commands.go:847-855` and `inbox.go:212` refuse tombstoned ids. `pull.go:238-241` deletes the replay from the server. | G: `TestM3RmAndReplay`, `TestIngestRefusesTombstoned`, `TestRmFinishesInterruptedDelete` |
| M4 static bearer tokens; owner endpoints on the tunnel | **PARTLY** | Owner endpoints return 403 through a proxy unless `NDESD_OWNER_VIA_PROXY=1`, and the server holds no K_auth. Upload and pull tokens are still static bearer tokens across Cloudflare (no request signing). That is acceptable now that a token can no longer plant files (M1). | G: `TestOwnerEndpointsRefusedThroughAPublicProxy`, `TestOwnerViaProxyFlag` |
| M5 K_auth on the pasteboard | **FIXED** in the app. Doc nit: R4-C-05 | The app has no "Copy pairing code" anymore (no match in `app/Sources`). `ios/README.md:32` still tells users to use it. | none |
| M6 route guard | **FIXED** | `PairClient.swift:86` runs the guard. `RouteGuard.swift:81` requires a CGNAT or Tailscale source address *and* an interface that owns it. The Go side does the same (`route.go:40-57`). | A: `testRouteViaDefaultGatewayWithTailscaleAddressIsRefused`, `testPairingRejectsNonHexIDAndUntrustedRoute` |
| M7 Argon2id 64 MiB | **FIXED** | `vaultconfig.go:27-30`: floor = default = 1 GiB; the 64 MiB test floor exists only in test builds (`kdffloor.go`, `testkdf.go`). | vectors `vault_m_kib_64mib`, `vault_m_kib_below` |
| M8 `inbox_pub` in vault.json | **FIXED** | `vaultconfig.go:130-146` uses `DisallowUnknownFields`; v4 has no field for it. | vector `vault_with_inbox_pub` |
| M9 recovery key survives lock | **FIXED** | `lock()` calls `acknowledgeRecoveryKey()` (`AppModel.swift:458-462`). `sharingType = .none` is set (`Views.swift:282`). The key is no longer in accessibility values. | A: `testLockDuringRecoveryRevealShowsNothing` |
| L1 long-poll beacon | **WONTFIX** (owner decision) | Documented | n/a |
| L2 prefs paths; token file | **FIXED** | `pull --token-stdin` (`pull.go:44,97-121`). The app no longer has a `TokenFile`. Recent vaults are opt-in. | G: `TestPullTokenStdin`; A: `testVaultPathsAreOptInAndPurgedWhenDisabled` |
| L3 iOS snapshot; extension temp files | **FIXED** | `Screens.swift:21-31` adds a `PrivacyCover`. Text is sealed from source (`ios/README.md:54`). | none named; check on device |
| L4 managed plaintext `both` token | **FIXED** | `managed.go:35`: no plaintext token. An old `server.conf` is refused. | G: `TestManagedRefusesAnOldServerConf`, `TestAdminKeylessServerPairsADevice` |
| L5 `minFreeBytes = 0` | **FIXED** | `managed.go:458`; reservations are counted. | G: `TestManagedKeepsAFreeSpaceMargin`, `TestFreeSpaceCountsUploadsInFlight` |
| L6 admin limiter on XFF | **FIXED** | Trusted proxies (`config.go:137-170`); global limiter. | G: `TestAdminGlobalAuthLimit`, `TestFailedAuthLimiterAndClientKey` |
| L7 role hidden; 32-bit fp | **FIXED** | 64-bit fp over all fields (`device.go` `senderFingerprint`; `Pairing.swift` verifies it). Elevated roles need explicit confirmation. | A: `testElevatedPairingRequiresExplicitRoleConfirmation`; G: `TestPairingWindowRole` |
| L8 one bucket behind tunnel | **FIXED** | `--trusted-proxies` | G: `TestLimiterBucketsPerClientBehindProxy`, `TestParseProxySet` |
| L9 SecRandom unchecked | **FIXED** | `PairClient.swift:79` (Mac), `:90` (iOS); capped while receiving. | I: `pairClientFailsClosedWhenSecRandomFails`, `pairClientCapsOversizedResponseWhileReceiving` |
| L10 retention; setup code in URL | **FIXED** | `server.go:200` runs the expiry loop. The setup code is only available through the subcommand. | G: `TestInboxFilesExpire`, `TestSetupCodeOnlyThroughTheSubcommand` |
| L11 send while locked | **FIXED** | `AppModel.swift:269` (`canQueue`), `:310` (`sendCredentials` requires unlocked) | A: `testLockedJobDoesNotRun` (helper jobs); none named for sends |
| L12 labels with `/` `..` | **FIXED** | Server label rule; revoke encodes the label as one path segment. | G: `TestTokenLabelRule`; A: `testRevokeEncodesTheDeviceLabelAsOnePathSegment` |
| L13 lazy expiry | **FIXED** | `pairing.go:30,239-245` uses a timer; the token is installed only when collected. | G: `TestPairingUncollectedTokenIsNeverInstalledAndTimesOut` |
| L14 tag pinning | **FIXED** | Actions are pinned by SHA (`docker.yml:27-47`), base images by digest (`Dockerfile:11,22`). Compose has `cap_drop` / `no-new-privileges` / `read_only` (`docker-compose.yml:24-26`). Provenance is on (`docker.yml:55`). | n/a |
| L15 identity across awaits / pair id / O_NOFOLLOW | **FIXED** | (a) paths and generation are captured before awaits; (b) hex id check; (c) `commands.go:325` | G: `TestL15cAddRefusesSymlink`; A: `testPairingRejectsNonHexIDAndUntrustedRoute`; I: `pairClientRejectsNonHexPairID` |
| I1 recognizable format | **PARTLY** | SPEC §1 lists the non-goals, but `audit/THREAT_MODEL.md` is not in the tree, so SPEC cannot link to it. | n/a |
| I2 memory hygiene | **PARTLY** | Go: `NewObject.Wipe` clears `metaPlain` (`object.go:359-362`). The passphrase is still a Swift `String` in the app (accepted). | G: `TestNewObjectWipe` |
| I3 stale DEPLOY "no size padding" | **FIXED** | The text is gone. | n/a |
| I4 rewrap keeps VK | **WONTFIX** (documented) | SPEC 4.4; `SettingsView.swift:112` | n/a |
| I5 iOS TLS 1.2 | **FIXED** | `BackgroundUploader.swift:6,20,68`: TLS 1.3 minimum | none named |
| R3-01 passwd rewrites forged vault.json | **FIXED** | `secrets.go:259-276`: pin required for writers under `--vault-key-stdin`. It is checked on the same bytes that are parsed, and again before the rename (`configwrite.go:49-60`, `commands.go:1036-1045`). Every writer of vault.json is covered: passwd, bind, unbind, recover, init. | G: `TestR301ConfigPin`; A: `testSessionWritersRefuseAConfigReplacedAfterUnlock`, `testPassphraseWriterChecksPinAfterItStarts` |
| R3-02 recovery path always unbinds and keeps forged cost | **FIXED** as stated: the binding is kept when this Mac holds the kid's secret (`commands.go:1015-1023`, `AppModel.swift:741-756`), and a forged file can no longer go below 1 GiB. **The strip-bind variant is still open: R4-C-01.** | | G: `TestR302SessionPasswdKeepsTheBinding`; A: `testRecoveryPreservesBindingOnThisMac` |
| R3-03 device secret in login keychain | **FIXED (code); hardware check open** | Data-protection keychain when entitled. The login keychain is used only with explicit consent and a warning shown *before* binding (`DeviceKeyStore.swift:148-150`, `BindViews.swift:61-63`). | A: `testBindingRequiresConsentBeforeUsingLoginKeychain` |
| R3-04 binding only protects future copies | **PARTLY** | The UI now says "a new copy" (`BindViews.swift:12`), and a fresh v4 vault starts at 1 GiB, so there is no 64 MiB history. There is no VK rotation (deferred, L). R4-C-01 is a new instance of this problem. | n/a |
| R3-05 vault switch deletes device key | **FIXED** | `let path = vaultPath` captured (`AppModel.swift:626,671`); the key is deleted only after reading back that path. | A: `testSwitchingVaultsWhileUnbindingKeepsTheOriginalKey` |
| R3-06 video SEI survives | **FIXED** | SEI stripped from sample bytes | I: `stripSEIFromSampleBytesHandlesH264AndHEVCAndRejectsMalformed` |
| R3-07 generic extension unscrubbed | **FIXED** | Unconditional sniffing | I: `videoWithGenericBinExtensionIsUnconditionallySniffedAndScrubbed` |
| R3-08 custom ICC passthrough | **FIXED** | ICC rebuilt | I: `fullResolutionHEICStripsCustomICCAndRejectsSmuggledColrBytes`, `iccSanitizerRejects…` |
| R3-09 full-size JPEG thumbnail | **FIXED** | | I: `large48MPJPEGScrubsWithoutFullSizeThumbnailDecode` |
| R3-10 viewer pasteboard / sharing | **FIXED** | `Viewer.swift:31` (`sharingType = .none`); a single protected write, `currentHostOnly`, concealed and transient types (`Viewer.swift:187-196`, `:223,238`) | none named |
| R3-11 recovery key in TextField | **FIXED** | `SecureField` (`BindViews.swift:66`); `RecoveryWindowProtection` | none named |
| R3-12 viewer budgets | **FIXED** | 4096 px thumbnail cap and 1..128 pages (`ViewerPreview.swift:21,26`) | A: `testTextViewerHasItsOwnInputLimit` |
| R3-13 kid as keychain account | **FIXED** | `DeviceKeyStore.swift:128-141`: account = HMAC(local salt, kid) | none named |
| R3-14 share staging; no `session: "share"` | **FIXED** | `ShareFlow.swift:137` | I: `needsScrubbingClassifiesNonMediaWithoutStaging` |
| R3-15 Python decryptor v1 only | **FIXED** | It is v4 now; I ran it: all vectors pass. | `test_vectors.py` |
| R3-16 flaky `TestUpgradeInterrupted/KILL` | **FIXED** (removed with `upgrade-kdf`) | | n/a |
| R3-17 SPEC re-upgrade wording | **FIXED** (removed) | | n/a |
| R3-18 4 GiB KDF on any machine | **FIXED** | `vaultconfig.go:270-283`. It runs before the KDF on both unlock and write; the message points to the recovery key. | G: `TestKDFMemoryCap` |

**Counts (51 IDs):**

| Status | Count | IDs |
|---|---|---|
| FIXED | 43 | All others, with H2 and R3-03 needing a hardware check |
| PARTLY | 5 | M4, I1, I2, R3-04, R3-02 (the strip variant → R4-C-01) |
| WONTFIX | 2 | L1, I4 |
| NOT FIXED / REGRESSED | 0 | |

R3-02 is counted as fixed for what it claimed. Its open variant is new finding R4-C-01.

## 2. Attack on the v4 format and state (what held)

I tried each of the following, and it held.

**Domain separation**
- Every HKDF use has its own `ndes/v4/*` label (`keys.go:24-33`). The salted ones (`inbox-auth`/device_id, `inbox-fk`, `ingest-id`/inbox_id, `kek-device-bound`/secret) never share an info label with an unsalted one.
- `config_aad` binds the label, alg, t, m, p, salt and the bound flag plus kid (`vaultconfig.go:209-225`).
- Record AAD is the 22-byte prefix, which includes the kind. Inbox and object metadata AAD is the prefix too. Chunk AAD is the file_id under per-file keys.
- No cross-kind or cross-name transplant works without the key.

**Forging device_id or using an unknown or revoked device**
- device_id is not in an AAD, but it sits in both the FK salt and K_auth_d, so swapping it fails authentication.
- The state lookup runs before DH, in both Go (`inbox.go:128`) and Swift (`Inbox.swift:87`).
- A legitimate device cannot aim at another object: the ingest id needs VK.
- It cannot meaningfully hijack another device's inbox id either. The worst outcome is a conflict that stays on the server, or a "replay" deletion of its own file.

**Replaying a tombstoned file**
- A tombstoned file is refused before anything is written. The server copy is deleted only after the whole file authenticates (`commands.go:847-855`).
- The file_id is in the meta and chunk AAD, so a replay under a new id fails.
- The only way through is the host deleting the tombstone record, which is a documented non-goal (SPEC 4.8, §7).

**Rollback beyond the non-goal**
- The state is a union of records under K_state. Merging does not depend on order, and the lowest record_id wins for duplicate device records, identically in Go and Swift (`state.go:191-212`, `State.swift:108-118`).
- Without VK the host can only delete records. That is the documented rollback non-goal; it does not let the host add or change records.

**Config pin bypass and TOCTOU**
- The pin is compared with the same bytes that are parsed and used (single read in `unlock`).
- Under the `flock`, the file is re-read immediately before the `renameat` (`configwrite.go:111`, `commands.go:1072`).
- The residual window against a sync client is documented (SPEC 4.4).
- No writer skips the pin: `recover` writes a fresh file at the default cost from the recovery key, and `init` refuses a non-empty directory.

**Downgrade**
- Only `v: 4` is accepted, along with version byte 0x03 on every file. The m_kib floor equals the default.
- Every v1/v2/v3 relabelling is a negative vector, rejected by Go, Swift and Python.

**Nonce reuse in re-encryption**
- Each ingest gets a fresh random FK (`inbox.go:197`) and a counter nonce with the final flag.
- Two ingests of the same inbox file (two Macs, or a crash) produce two different FKs, so no (key, nonce) pair repeats.

**Record forgery**
- Phones hold only K_auth_d and inbox_pub, never K_state.
- Records have a fixed size of 114 bytes. Decoding is strict (zero padding, label rule), with identical Go and Swift decoders.

**What `state/` leaks to threat A**
- The record count, and each record's creation time.
- The type is hidden by the fixed size, but a delete shows as a record appearing next to an object vanishing, and a device add as a record appearing alone.
- This is documented in SPEC §7, line 409, and is acceptable. Ingest writes no record, so ingest times show only as object creation times.

**Parity with Swift and Python**
- Merge rule, sender check order, label rule, ingest metadata, chunk re-encryption and the pairing payload (exact writer form, fp verified in constant time) all match Go.
- The Python decryptor independently passes all vectors.

## 3. New findings

| ID | Sev | Threat | Location | Finding and scenario | Fix | Effort | Status |
|---|---|---|---|---|---|---|---|
| **R4-C-01** | **Medium** | A (host with revision history), C | `app/Sources/AppCore/AppModel.swift:754-756` (`passwd … --unbind` when the vault is bound but this Mac lacks the secret), `:784-786` (`bindToThisMac` afterwards); `cmd/ndes/commands.go:1017-1029` (passwd can only keep the existing binding or write unbound); `BindViews.swift:170` (`bindAgain = true` by default) | **The recovery-key flow writes the new passphrase into an unbound vault.json, then binds in a second rewrite.** On a Mac without the old secret, "Set a new passphrase" with "Bind the vault to this Mac afterwards" (the default) first runs `passwd --unbind`. That writes a v4 file wrapped under the new passphrase with no device secret. Only then does `bind` re-wrap it with a fresh secret. The sync host stores the intermediate file as a revision. The user sees a bound vault, but the host holds a copy that opens with the new passphrase alone, so offline guessing is possible at 1 GiB, which binding exists to prevent. The same happens on the same Mac when a host strips `bind` and breaks `wrapped_vk` (the R3-02 strip variant): with no `bind` in the file the app does not see the local key, so `oldKID == nil` and it writes unbound. Binding then makes a new secret, and the old key is orphaned in the Keychain. **The PoC shows the host's revision opens with the new passphrase and no device key.** | Let `passwd` bind to a new secret in the same write: add `passwd --bind-new --device-secret-stdin`, or let the existing `--device-secret-stdin` bind an unbound or other-kid file when `--vault-key-stdin` proves VK. The app then generates and stores the secret first and runs a single rewrite. Until then: no default `bindAgain`, and say in the sheet that a copy without the binding is written first. Separately, note in SPEC 4.7 that every unbound file ever written stays in provider history. | S | **VERIFIED** (PoC `poc-claude/recovery_unbound.sh`, the exact helper sequence of the app) |
| **R4-C-02** | Low (doc) | A+D | `core/inbox.go:233-245`; SPEC §7 line 409 | **An ingested object is always exactly 12 bytes larger than its upload.** Re-encryption keeps the padded chunk layout, and the object header is 12 bytes larger than the inbox header. D logs upload sizes and times; A sees object sizes and creation times right after an auto-pull. Together they still attribute each object to its upload, device_id, time and IP, which is the M2 scenario, through size and timing instead of bytes. Padmé buckets (about 32 KiB granularity at 1 MiB) and the immediate long-poll pull make the match near-certain. SPEC lists the padded length and timing as leaks, but never says that re-encryption leaves the upload-to-object link intact. | Document it explicitly in SPEC §7 and the M2 rationale: "re-encryption removes byte and id linkage; padded length and timing still link an object to its upload for A+D". Real fixes (random extra padding chunks at ingest, batching) are format or UX changes and are not recommended now. | XS | **VERIFIED** (PoC `poc-claude/sizelink`: a diff of −12 at 1 B, 5 kB, 100 kB, 1.2 MB and 3 MB) |
| **R4-C-03** | Low | B (screen) / D, integrity | `app/Sources/AppCore/AppModel.swift:1082-1124` (`createPairing`), `:1118-1122` (`clearPairing`); `cmd/ndes/device.go:207` (device record written before the payload is shown) | **An abandoned pairing leaves an active sender key.** `device add` writes an unrevoked device record, then the app shows the QR holding that device's K_auth_d. If the phone never completes (closed, expired after 60 s, locked, wrong phone), `clearPairing` drops only the payload, and the device stays active forever. A QR captured during those seconds (camera, shoulder surfer, or a phone that scanned but was then lost) plus any upload token lets its holder plant files that are auto-ingested into `Inbox/<label>/`. The user sees an extra device in the list only if they look. | When a pairing ends without the server reporting a completed pairing for that label, run `device revoke <id>`. Or mark records written by the app as "pending" in the device list, with a one-click revoke. | S | **VERIFIED** (code path) |
| R4-C-04 | Info | availability | `cmd/ndes/state.go:59-69` (`vaultSamples`), used by every `--vault-key-stdin` job (`secrets.go:231-232`) | Every session job (ls, add, get, rm, pull, device …) reads every state record and the first 86 bytes of **every object** before `CheckVaultKey`. That check usually stops at the first record. On a large vault in a "stream" cloud folder this is O(N) opens per job, and it can make the sync client fetch every object. | Read samples lazily: records first, stopping at the first that authenticates; objects only if no record does. | XS | PLAUSIBLE (the O(N) read is VERIFIED; the sync-client cost was not measured) |
| R4-C-05 | Info | doc | `ios/README.md:32`; `docs/` | (a) The iOS README still says to paste the code from **Copy pairing code** in the Mac's QR window, but that button was removed (M5). The iOS "Paste pairing code instead" path remains. (b) `audit/THREAT_MODEL.md` is not in this tree, so SPEC §1 and §7 cannot link it (I1). | Update the README; commit the threat model and link it. | XS | VERIFIED |

0 critical · 0 high · 1 medium · 2 low · 2 info.

## 4. Verdict

**What still blocks calling the High and Medium findings closed:**
- **R4-C-01** undoes the purpose of binding after any recovery-key unlock with "bind again", and in the host's strip-bind variant of R3-02. Until `passwd` can write the new passphrase *bound* in one step, R3-02 and R3-04 are not fully closed for a host that keeps revision history. The fix is small (S).
- **H2 and R3-03** are fixed in code, but only work when the app is built with the provisioning profile (`NDES_PROVISIONING_PROFILE`). Without it, Touch ID is unavailable, and binding needs consent to use the login keychain. Whether the shipped build carries the entitlement is a build fact, not a code fact.
- **M4** remains PARTLY by design (static bearer tokens across Cloudflare). This is acceptable because tokens can no longer plant files, read content or reach owner endpoints through a proxy. Codex is checking the proxy guard.

Every other High and Medium finding (H1, H3, H4, M1-M3, M5-M9, R3-01, R3-05, R3-06) is fixed, with regression tests. The v4 crypto and state design held against every attack in §2.

**To check on real hardware:**
1. **Shipped build entitlements:** `codesign -d --entitlements :- /Applications/sendndes.app` should list `keychain-access-groups` and the embedded profile.
2. **Nothing in the login keychain after bind and Touch ID:** both `security find-generic-password -s se.klippel.sendndes.vault-passphrase` and `security find-generic-password -s se.klippel.sendndes.device-key` should find nothing. Then confirm the Touch ID prompt actually gates the read.
3. **iOS:** history and settings are class A; check with `devicectl` copy-from while the device is locked (AFU). The `PrivacyCover` should appear in the app-switcher snapshot (`Library/SplashBoard`).
4. **R4-C-01 against a real Drive folder:** after the recovery and bind-again flow, Drive's version history of `vault.json` should show the unbound intermediate revision. That revision opens with the new passphrase and no device key.
5. **Unlock time** at the 1 GiB floor on the oldest supported Mac. Also, on an 8 GB Mac, the R3-18 cap (`ram/2`) must not refuse the default 1 GiB.
