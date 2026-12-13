<h1 align="center">send n*des</h1>

<p align="center">
  <b>Send n*des. Nobody in between can look.</b><br>
  A private vault for your files that's just a folder, plus an inbox your phone can drop things into.<br>
  Everything is locked on your own device, so your cloud, your NAS and your server only ever store noise.
</p>

<p align="center">
  <a href="https://github.com/klppl/sendndes/releases/latest"><img src="https://img.shields.io/github/v/release/klppl/sendndes?label=Download%20for%20Mac&style=for-the-badge&logo=apple&color=FF5C8A&labelColor=241B2F" alt="Download the latest release for Mac"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS%2014%2B-Apple%20silicon-444" alt="macOS 14 or later, Apple silicon">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Lagom-8a7bd8" alt="License: The Lagom License"></a>
</p>

<p align="center">
  <img src="docs/screenshots/mac-vault.png" alt="The send n*des Mac app showing an unlocked vault with five files" width="760">
</p>

<p align="center">
  <a href="https://klppl.github.io/sendndes/">Website</a> ·
  <a href="docs/getting-started.md">Get started</a> ·
  <a href="docs/index.md">Docs</a> ·
  <a href="docs/security-model.md">Is it safe?</a>
</p>

## What is it

A place for the files you'd rather nobody saw: passport scans, medical letters, the photos you took for one person only.

The **vault** is a normal folder you keep wherever you like: on your Mac, a NAS, Google Drive or Dropbox. The Mac app locks every file, its name and the folder it's in before anything is written, so whoever stores the folder sees only random names. You open the vault with a passphrase or Touch ID and look at your files in the app.

The optional **inbox** is a small server you run yourself. Your iPhone or Mac locks a file and drops it there, and the server holds it without being able to open it. Next time you unlock the vault, the file is there, by name.

## Why you'd want it

- **Your cloud stores noise.** Keep the vault on Google Drive or a NAS. They get random names and padded sizes, not your passport.
- **Send from your phone now, file it later.** Share a photo from any app. It's locked on the phone and waits on your server until your Mac picks it up, with location and camera details removed.
- **Nobody else in the middle.** No account, no subscription, no company server, no analytics. You run the server, and it can't read what it holds.
- **Nothing decrypted left lying around.** Files open in the app's own viewer, from memory. The vault locks itself when your Mac sleeps or you walk away.
- **Your files outlive the app.** The format is a public spec, with an independent decryptor, so you're not locked in to this code.

## How it works

<p align="center">
  <img src="docs/img/how-it-works.svg" alt="Step 1: your iPhone or Mac locks the file before it leaves. Step 2: your own inbox server holds it and can't read it. Step 3: your Mac files it in your vault, a folder kept anywhere." width="860">
</p>

1. **Lock it.** Your iPhone or Mac encrypts the file, name and all, before it leaves the device.
2. **Drop it.** Your inbox server keeps the locked file. It has no key that can open it.
3. **Keep it.** Unlock the vault on your Mac and the file moves in. The vault folder syncs wherever you want.

Just want an encrypted folder on your Mac? Skip steps 1 and 2. The vault works on its own.

## What you need

| | |
|---|---|
| **Mac** (required) | Apple silicon, macOS 14 or later. The download is signed and notarized by Apple. |
| **Inbox server** (optional) | Any always-on Linux machine with Docker. Best reached over [Tailscale](https://tailscale.com), so nothing is on the public internet. |
| **iPhone** (optional) | iOS 17 or later. It's not on the App Store yet: you build it with Xcode and a paid Apple Developer account. |

[Get started →](docs/getting-started.md)

## Is it safe?

It's built to be, and it's honest about where it stops.

- **Locked:** file contents, names and folders. That's true on your Mac's disk, in your cloud and on the inbox server. If anyone tampers with a file, the app notices.
- **Still visible to whoever stores it:** how many files you have, roughly how big they are, and when they changed.
- **Not covered:** malware on your Mac while the vault is unlocked, a guessable passphrase, or losing both the passphrase and the recovery key. There's no reset and no back door.

> [!WARNING]
> **Made by machines, for one person.** send n\*des was designed and written by AI, attacked by other AI reviewers, and cross-checked by three independent implementations that agree byte for byte. No human cryptographer has audited it, and none is planned. It's good enough for its owner's nudes. Whether it's good enough for yours is your call. Keep a plaintext backup of anything you can't afford to lose.

The full story, in plain words: [Security model](docs/security-model.md). Found a hole? [SECURITY.md](SECURITY.md).

## Status

- **Made for one person**, shared in case it suits you too. The Mac app is a signed, notarized download. The server runs from a prebuilt Docker image.
- **The iPhone app** is built from source for now. An App Store listing is drafted, not submitted.
- **The file format (v4) is frozen.** Vaults made by 0.1.6 or earlier don't open in current versions, and there's no migration.
- **Not planned:** Windows, Android, shared vaults.

What changed in each version: [releases](https://github.com/klppl/sendndes/releases).

## Learn more

- [Docs](docs/index.md): setup, the server, the iPhone app, the command line, the FAQ
- [Website](https://klppl.github.io/sendndes/) and its illustrated [guide](https://klppl.github.io/sendndes/guide/)
- [SPEC.md](SPEC.md): the file format, for the curious and the suspicious
- [Contributing](CONTRIBUTING.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

## License

[The Lagom License](LICENSE) ([klppl.github.io/lagom-license](https://klppl.github.io/lagom-license/)): use it, change it, share it, keep the notice. Copyright (c) 2026 klppl.
