# send n*des for iPhone

Share anything from the iPhone share sheet to "send n*des". The phone locks it on the device and uploads the locked file to your own `ndesd`. By default the phone has no vault key and no File Provider, cannot browse or decrypt anything, and does not talk to anyone but your server. It can read the vault only if you allow it (see [Read the vault](#read-the-vault-optional)). Larger files than 90 MiB go through the Mac app.

Code: `ios/` (SwiftPM package `SendndesIOS`: `SenderCore` = all logic, tested on macOS; `SenderUI` = SwiftUI screens in the Mac app's look; `App/` and `ShareExtension/` = thin entry points). Spec of the upload API: `SPEC.md` section 8. Server setup: [cmd/ndesd/DEPLOY.md](../cmd/ndesd/DEPLOY.md) (sealed-only mode) and, if you use Cloudflare, [cmd/ndesd/CLOUDFLARE.md](../cmd/ndesd/CLOUDFLARE.md).

## Build and install on your iPhone

You need a Mac with Xcode, signed in to a paid Apple Developer account (Xcode > Settings > Accounts; a free Personal Team cannot register the App Group and shared Keychain group the app uses), and the iPhone plugged in, unlocked, trusting the Mac and with Developer Mode on (Settings > Privacy & Security > Developer Mode). Then:

```
scripts/build-ios.sh install
```

It offers to install XcodeGen (`brew install xcodegen`) if it is missing, finds your signing team, writes `ios/Local.xcconfig` (not committed), generates the Xcode project, builds and signs it for the connected iPhone and installs it. When something is missing (no phone, Developer Mode off, phone does not trust the Mac, no team) it stops and says what to do. Choose explicitly with `TEAM=ABCDE12345` or `DEVICE=<name>` in front of the command. The first time, iOS may say "Untrusted Developer": Settings > General > VPN & Device Management > your Apple ID > Trust.

All identifiers come from one setting, `APP_ID_PREFIX` (default `se.klippel.sendndes` in `ios/Base.xcconfig`, overridden in `ios/Local.xcconfig`): bundle ids `<prefix>.ios` and `<prefix>.ios.share`, App Group `group.<prefix>`, keychain group `$(AppIdentifierPrefix)<prefix>.shared`. The install script picks `local.<your team id>.sendndes` for any team but the owner's, so you never edit source files.

Tests (need Go as well, since they run a real `ndesd` on loopback):

```
scripts/build-ios.sh test   # SenderCore tests on macOS + unsigned builds for the iOS Simulator and a generic device
```

## Pair

1. Server: `ndesd` with pairing on (the Docker image has it), reachable from the phone at an https address with a DNS name. Any way works: for example `tailscale serve` gives `https://<host>.<tailnet>.ts.net`, or a Cloudflare tunnel ([cmd/ndesd/CLOUDFLARE.md](../cmd/ndesd/CLOUDFLARE.md)). The app only talks https.
2. Mac: Settings > Server > type the address > Connect, and approve the code on the server's web page (once, for the Mac).
3. Mac: Settings > Devices > name the device > Show QR code (`ndes device add`: a new device record in the vault; the server's pairing window opens by itself, for role upload).
4. iPhone: open send n*des > scan the QR code from your Mac > compare the 16-character check value with the Mac > Pair. The phone shows a code; your Mac's QR window shows the same code: press Approve there. Then Test connection.

If the camera cannot read the screen, tap "Paste pairing code instead" under the camera and paste an `ndes-sender3:` code you got another way (for example the payload `ndes device add` prints). The Mac app has no copy button for it, since the code holds the phone's sender key. The check value and approval steps are the same.

The QR code is an `ndes-sender3:` code (SPEC 6.4): the server address, the vault's inbox key, this phone's own `device_id` and its own sender key K_auth_d, the name, and a check value (64 bits of SHA-256 over all of them). It holds no server token: the phone gets an upload-only token from the server once you approve. Every file the phone seals carries its `device_id`, and the Mac files it under `<device name>/` at the vault root. Only `ndes-sender3:` codes are accepted; older codes are refused.

When the server approves, it tells the phone the name it gave the phone's token: the name from the code, or that name with `-2`, `-3` and so on if the server already had a device by that name. Settings shows it as "Name on server"; that is the name to remove on the server to cut the phone off.

What the phone stores: the token, the `device_id`, K_auth_d and the inbox key in the Keychain (this device only, never synced; only the token is readable before the first unlock), and the address, the name, the name on the server, the check value and a random local pairing generation in `pairing.json`. Pairing again replaces all of it (the old token, `device_id` and key are deleted first). Pairing again or removing the configuration first cancels every running background upload and deletes every file still waiting to send (each gets a "discarded" history entry), in the same locked step that writes or deletes the pairing, so new keys never sit next to the old queue. A file a share extension was still locking under the old pairing carries the old generation and is deleted, not sent. A pairing saved by an older version of the app is not migrated: it is deleted when the app starts, and you pair again.

No token is typed, copied or saved anywhere by you.

## Send

Open a photo, PDF, note or web page, tap Share, choose send n*des. Items are locked and queued; the system uploads them in the background. The app lists what is waiting, what failed (with Retry and Discard), and a history ("Stored on server" means the server has the locked file, nothing more). Up to 20 items per share, 90 MiB per file. Failed items are kept 7 days.

What the phone keeps about a file:
- The queue and the history show a kind (Photo, Video, Text, ...) and a size class (such as "1 – 10 MB"), never the file name or the exact size. The history keeps at most 20 entries and nothing older than 7 days.
- `history.json`, `settings.json` and each waiting item's `<id>.json` are protected with `FileProtectionType.complete` (readable only while the phone is unlocked); an item's `<id>.json` is deleted as soon as the server has the file.
- Only what a background upload needs while the phone is locked is "until first unlock" (class C): the locked `<id>.inb` files, `queue.json`, the outbox lock file, and the server address in `pairing.json`. Each is justified in a comment where it is written. `queue.json` holds, per waiting file, its random id, its padded size, a random local history id, the random pairing generation, the retry state and the time of its last change; no name, kind, exact size, creation time, pairing check value or anything derived from a key.
- What that still links, after the first unlock: someone holding the phone (or a forensic image of it) while files wait can match a waiting file's id and padded size with the same file on the server, and `pairing.json` names the server. Sent files leave no id behind (the history holds none). The link lasts only while files wait; pairing again or removing the configuration deletes it.
- When the app is not in front, a cover hides it, so the app switcher's snapshot shows nothing.

Metadata removal (on by default; Settings can keep the original):
- Photos (HEIC, JPEG, PNG, TIFF, ...): location, dates, camera, lens and software tags, thumbnails, depth and other auxiliary images are removed. A custom colour profile is rebuilt with only its colour data (its name, copyright and header fields are replaced); standard profiles such as Display P3 and sRGB stay as they are.
- Videos and `.m4a` audio: remuxed without re-encoding. Container and track metadata, timed metadata and timecode tracks are dropped, and H.264/HEVC SEI units (where drones and action cameras put GPS and device data) are stripped from every frame; the result is checked and the share fails if anything is left. Other metadata inside the compressed stream itself is not inspected.
- Files are recognised by their content, not their name: a video renamed to `.bin`, or one that starts with `free`/`skip`/`wide`/`pnot` atoms, is still scrubbed. Media that cannot be scrubbed (WebP, AVI, Matroska, RAW, ...) is refused rather than sent with its metadata.
- Other files and shared text are sealed straight from the source, with no plaintext copy on the phone.

Network: TLS 1.3 minimum, no redirects, no cookies or cache, and any authentication challenge other than the normal server-certificate check is refused.

## Read the vault (optional)

Only when the server keeps a vault copy (storage mode vault) and the owner allows this phone ([SPEC.md §8.1](../SPEC.md)):
- On the Mac, Settings > Devices: tick **Can read the vault** for the phone, press **Give vault key…**, and scan that code with the phone (Pair again / Scan vault key). The phone fetches the key once from the server, encrypted under a key that only the QR code holds, and checks that the code names this phone.
- The key is kept in a Keychain item that never leaves the phone, exists only while a passcode is set, and needs Face ID or the passcode each time the vault opens (`.userPresence`, `WhenPasscodeSetThisDeviceOnly`). Open, it is in memory only, and it is dropped when the app goes to the background.
- **Your vault** on the home screen opens a folder browser. It also shows files still waiting in the server's inbox (marked "Waiting for your Mac"), decrypted on the phone, so what you sent shows up before the Mac is next unlocked. Images, PDFs and text decrypt into memory; audio and video stream chunk by chunk through `AVAssetResourceLoader`. Nothing decrypted is written to disk or handed to another app (no share or export).
- Reading uses the server's owner routes, so it works over Tailscale or your own network, not over a public tunnel (unless the server allows owner calls there).
- Settings > **Forget the vault key** deletes it from the phone. Pairing again and Remove configuration delete it too. A phone with the key can read the whole vault: if it is lost, untick it on the Mac, remove its server token, and treat the vault key as exposed.

## Remove or revoke

- On the phone: Settings > Remove configuration deletes the token, the `device_id`, the keys, the saved address, waiting files and the history.
- A lost phone: on the Mac, revoke the device (Settings > Devices, or `ndes device revoke <name>`): from then on ingest refuses every file that phone sealed, including ones already uploaded. Also revoke its server token (the Mac's device list, or delete its line from the tokens file and reload) so it cannot fill the server.

## Status, honestly

- Made by AI for one person. Model-reviewed only (two fresh AI reviewers on the server and the app, not human); no human security audit, none planned.
- If a Cloudflare tunnel is in front, Cloudflare terminates TLS and sees the upload token, file ids, sizes and timing, never names or contents (everything is locked on the phone first).
- Each phone has its own sender key (format v4). A stolen phone = revoke the device in the vault and its token on the server.
- Run on the iOS Simulator (iOS 27.1, 2026-10-23): pairing against a real `ndesd`, the share extension (a link from Safari), the background upload and `ndes pull` reading the file back in the vault. The simulator has no camera, so pairing there used the paste field (now in every build, under the camera). On a real iPhone (same day): QR scan, approval and the token check were done, and the owner then tried the share sheet and the background upload there and they worked (which item types were shared was not recorded). Everything that can run on macOS also did: the payload parser (incl. a 20,000-case fuzz), URL and name rules, sealing of 0 to 90 MiB files (memory flat), the outbox state machine with a fake transport, and real uploads to a real `ndesd` that `ndes pull` then reads back byte for byte.

## What the second review changed

A fresh AI reviewer attacked the app and found 3 High and 7 Medium problems; all are fixed and covered by tests:
- Background sessions follow redirects on their own, so a login page or gateway in front of the server could answer 200 and make a file look stored. Now a file counts as stored only if the answer is exactly ndesd's `{"id":"<this id>"}` and the request was not redirected; anything else keeps the file and shows a clear message.
- Results of the share extension's session are recorded by whichever process hears them; the app no longer resets the extension's uploads and sends them twice.
- Uploading works while the phone is locked (it needs only the address and the token); a locked Keychain is no longer mistaken for "not paired".
- Wi-Fi only now applies at once; files are only sent to the server they were locked for; Remove configuration cancels running uploads; the app and the extension share one lock file for the outbox; text and links are not copied twice; Cancel in the share sheet really cancels; retries back off (30 s, 60 s, ... up to an hour).

The check value shown on both screens is now 16 hex characters (64 bits over every field of the code, format v4), shown on the phone in groups of four.

Also yours to decide: export-compliance (`ITSAppUsesNonExemptEncryption` is now `true` in `project.yml`, since the app's job is encryption; App Store Connect will ask the follow-up export questions at upload, and the answers are yours to give), and what the phone keeps about files (see Send: no names, no exact sizes).

## Not tested

- On a real iPhone, not recorded as checked: each kind of item (photos, movies, PDFs, text, links), large and slow background uploads, `handleEventsForBackgroundURLSession` with two session identifiers, file protection and Keychain access groups on device, extension memory in Xcode's gauge.
- A real Cloudflare tunnel, WAF rules, 524 responses, a 90 MiB upload through Cloudflare.
- Real Keychain attributes (tests use a fake store; the attribute choice is unit-tested only).
- The vault reader on a real iPhone: Face ID on the key item, the browser, PDF and image views, and streaming audio and video through `AVAssetResourceLoader` (built for iOS, never run; its core is tested on macOS against a real `ndesd`).
- Dark mode, Dynamic Type and VoiceOver on the phone screens.
