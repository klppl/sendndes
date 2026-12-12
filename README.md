<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Lagom-8a7bd8" alt="License: The Lagom License"></a>
  <img src="https://img.shields.io/badge/macOS%2014%2B-Apple%20silicon-444" alt="macOS 14 or later, Apple silicon">
</p>

<h1 align="center">send n*des</h1>

<p align="center">
  <b>A private vault for your files, and an inbox your devices can drop them into.</b><br>
  Contents, names and folders stay encrypted, wherever the vault is stored or synced.
</p>

<h2 align="center">
  <a href="https://klppl.github.io/sendndes/">Visit the website &rarr;</a>
</h2>

<p align="center">
  <img src="docs/screenshots/mac-vault.png" alt="The send n*des Mac app showing an unlocked vault with five files" width="760">
</p>

<p align="center">
  <a href="https://github.com/klppl/sendndes/releases/latest"><b>Download for Mac</b></a> ·
  <a href="https://klppl.github.io/sendndes/guide/">Guide</a> ·
  <a href="SPEC.md">Format spec</a>
</p>

> **Made by machines, for one person.** Designed and written by AI, attacked by other AI reviewers, and cross-checked by three independent implementations (Go, Swift, Python) that agree byte for byte. No human cryptographer has audited it, and none is planned. There are no promises here about anyone else's data. Keep a plaintext backup of anything you can't lose.

## How it works

A **vault** is a folder of encrypted files. Keep it anywhere: your Mac, a NAS, Google Drive, Dropbox. Whoever stores or syncs it sees only ciphertext.

An optional **inbox server** lets your other devices send files into the vault. Each device seals files with its own key; the server holds no key and can never read anything. A lost device can be revoked.

```
 Mac / iPhone ──encrypt on the device──> inbox server
                                              │
 Mac app ──pull, decrypt, file by name────────┘──> vault folder
```

| Piece | What it does |
|---|---|
| **Mac app** | Create, unlock and browse the vault. In-memory viewer, auto-lock and optional Touch ID on provisioned builds. Seals uploads while unlocked and pulls in what the inbox received. |
| **iPhone app** | Share photos and files from any app; they are encrypted on the phone. Optionally reads the vault from the server, if you allow it. |
| **Inbox server** (`ndesd`) | The drop box. Runs in Docker or as a Linux binary. Optionally keeps an encrypted copy of the vault for phones you allow to read (`NDESD_STORAGE=vault`). |
| **CLI** (`ndes`) | Everything the Mac app does, plus verify, recover, change passphrase, and pair, list and revoke sender devices (`ndes device`). |

## Get started

1. **Install the Mac app.** [Download the latest release](https://github.com/klppl/sendndes/releases/latest), open the disk image and drag send n*des to Applications. It is signed and notarized by Apple (Apple silicon, macOS 14+).
2. **Create a vault.** Open the app, choose *Create a vault* and pick a folder. Write down the recovery key; it is shown once. A vault on its own is a complete setup.
3. **Add an inbox (optional).** On any always-on Linux machine with Docker and [Tailscale](https://tailscale.com):

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/klppl/sendndes/main/docker-compose.yml
   docker compose up -d
   tailscale serve --bg --https=443 http://127.0.0.1:8485
   docker compose exec ndesd /ndesd setup-code   # the one-time setup code
   ```

   Open `https://<host>.<tailnet>.ts.net/admin` from any device on your tailnet (the admin page shares the server's one port), type the setup code, choose a password and enter `https://<host>.<tailnet>.ts.net` as the address your devices use. Then in the Mac app: *Settings → Server*, paste that address, *Connect*, check that the six-digit code matches, and press *Approve* on the setup page.
4. **Add your iPhone (optional).** It is not on the App Store yet; build it with `scripts/build-ios.sh install` (Xcode and a paid Apple developer account). Then *Settings → Devices → Show QR code* on the Mac, scan it with the phone and approve. The phone must be on Tailscale too.

The [guide](https://klppl.github.io/sendndes/guide/) covers each step with screenshots, troubleshooting, and other ways to run the server (Cloudflare Tunnel, a reverse proxy, the plain Linux binary).

## What it protects

- **Encrypted:** file contents, names and folder structure, against the storage host, the sync service and the inbox server. Any tampering is detected.
- **Visible to the host:** how many files there are, roughly how big (sizes are padded), and modification times.
- **Format v4:** vaults made by 0.1.6 or earlier are not readable by this version; create a fresh vault.
- **Not protected:** malware on an unlocked device, a weak passphrase, losing both passphrase and recovery key, or a host deleting files or rolling them back.

- **Optional:** *A vault copy on the server* (`NDESD_STORAGE=vault`, or Storage on the admin page). The Mac uploads the vault, still encrypted, and phones you allow (Settings → Devices → *Can read the vault*, then *Give vault key…*) can browse and stream it. The server still holds no key, but it then sees the vault's file count, sizes and which files a phone opens, and a phone with the key can read everything. See [SECURITY.md](SECURITY.md#the-vault-copy-on-the-server-optional).
- **Optional:** *Bind vault to this Mac* (Settings → Security) adds a secret from this Mac's Keychain to the passphrase, so a copy of the vault folder can't be attacked by guessing passphrases. Elsewhere, only the recovery key opens it. When setting a new passphrase after recovery, you can bind it to this Mac in the same write. See [SECURITY.md](SECURITY.md).

Argon2id for the passphrase, ChaCha20-Poly1305 for content, X25519 for inbox uploads. Full threat model: [SPEC.md §7](SPEC.md).

## Development

You need Go 1.27.3+ and Swift (Xcode or the Command Line Tools).

```bash
go build -o ndes ./cmd/ndes     # CLI
scripts/build-app.sh            # Mac app -> build/sendndes.app
scripts/build-linux.sh          # server and CLI binaries -> dist/
docker build -t ndesd .         # server image
go test ./...                   # core, CLI, server
scripts/test-app.sh             # Mac app core tests
```

`core/` Go reference implementation · `cmd/` CLI and server · `app/` Mac app · `ios/` iPhone app · `swift/NdesCore` Swift implementation · `testvectors/` shared vectors. Server reference (flags, systemd, limits): [cmd/ndesd/DEPLOY.md](cmd/ndesd/DEPLOY.md). Mac app notes: [app/README.md](app/README.md).

## Passphrase wordlists

- [EFF's large wordlist](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases) by Joseph Bonneau for the Electronic Frontier Foundation, licensed under [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). The bundled list removes the dice-roll columns and four hyphenated entries, and keeps the remaining words in their original order.
- [XATO 10,000 most frequent passwords from SecLists](https://github.com/danielmiessler/SecLists/blob/2e3e92569043d24297ca6c35070078e5cf41651e/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt), derived from Mark Burnett's 2015 public-domain dataset.
- The estimator uses a curated Swedish word list and shared Unicode 17 simple lowercase mappings and letter categories. See the [Unicode data license](swift/NdesCore/Sources/NdesCore/PassphraseData/LICENSE-Unicode).

## License

[The Lagom License](LICENSE) ([klppl.github.io/lagom-license](https://klppl.github.io/lagom-license/)). Copyright (c) 2026 klppl.
