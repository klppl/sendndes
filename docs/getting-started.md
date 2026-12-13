# Getting started

How to install the Mac app, make a vault, and get your first file in and out. It takes about five minutes, and you don't need a server.

[← Docs index](index.md) · Next: [Server setup →](server-setup.md)

## What you need

- A Mac with Apple silicon, on macOS 14 or later.
- A folder for the vault. It can be on this Mac, a NAS, Google Drive or Dropbox: whoever stores or syncs it sees only ciphertext.

The inbox server and the iPhone app are optional. A vault on its own is a complete setup.

## Install the Mac app

1. Download the `.dmg` from the [latest release](https://github.com/klppl/sendndes/releases/latest).
2. Open it and drag **send n\*des** to Applications.

The release is signed and notarized by Apple, so it opens without warnings. Each release lists the SHA-256 of the disk image if you want to check it:

```bash
shasum -a 256 ~/Downloads/sendndes-*.dmg
```

To build the app yourself instead, see [Development](development.md#build).

## Make a vault

1. Open the app and choose **Create a vault**.
2. Pick a folder. If it already has files in it, the app makes a new subfolder for the vault.
3. Type a passphrase, or let the app generate one. The app warns you if the passphrase looks weak, but it won't stop you: it's your call. Aim for at least 12 characters, or four or more unrelated words.
4. **Write down the recovery key.** It is shown once, and the app makes you confirm three random groups of it before you continue.

> [!WARNING]
> There is no reset. If you lose both the passphrase and the recovery key, the data is gone. Nobody can get it back for you, this project included.

New vaults use the costly setting for the passphrase on purpose: unlocking takes a couple of seconds (about 2.5 s on an M1 Pro) and 1 GiB of memory. That is what makes guessing slow for anyone else.

## Put a file in

- Drag files onto the vault window, or press **⌘O**.
- Folders inside the vault work like folders anywhere: browse them with the breadcrumbs, and search looks in every folder.

The vault folder now holds `vault.json` and an `objects/` folder full of random names. That's all your sync service ever sees.

## Get a file out

| You want to | Do this | What lands on disk |
|---|---|---|
| Look at it | Select it and press **Space** (Open) | Nothing. It's decrypted into memory and shown in the app's own viewer. |
| Use it in another app | **Export** | A decrypted copy where you choose. It's yours to look after. |
| Open it in Preview or another app | Right-click → **Open in Default App** | A temporary decrypted copy with a random name, deleted when the vault locks. |

The built-in viewer handles images, PDFs, text, audio and video. Use it when you can. **Open in Default App** asks you to confirm every time, because macOS and the other app can keep traces after the copy is gone: a thumbnail in the Quick Look cache, a "recent documents" entry, or the app's own autosave. [Security model](security-model.md#opening-a-file-in-another-app) has the details.

## Locking

The vault locks itself after 10 minutes without input (change it in Settings, 1 to 120 minutes). It also locks at once when the Mac sleeps, the screen locks, the screensaver starts or you switch user. Press **⌘L** to lock it yourself. Viewer windows close when it locks.

## Useful settings

- **Touch ID unlock** (Settings): unlock with your fingerprint instead of typing the passphrase.
- **Verify vault** (**⇧⌘V**): reads every file once and tells you how many are intact and authentic.
- **Change passphrase** (Settings → Security): the vault key and the recovery key stay the same.
- **Bind vault to this Mac** (Settings → Security, off by default): a copied vault folder can't be opened with the passphrase alone. Read what it costs in [Security model](security-model.md#bind-the-vault-to-this-mac) before you turn it on.
- **Recent vaults** (Settings → General): the app remembers the vaults you've opened, so you can switch between them from the lock screen.

## Keyboard shortcuts

| Keys | Does |
|---|---|
| **Space** | Open the selected file in the viewer |
| **⌘O** | Add files |
| **⌘R** | Refresh |
| **⇧⌘I** | Check the inbox |
| **⇧⌘V** | Verify the vault |
| **⌘L** | Lock |

## Vaults in cloud folders

With Google Drive "stream" or Dropbox online-only folders, listing the vault opens every file, and that can make the sync client download all of them. Mark the vault folder as available offline.

## Back up

- **The vault folder.** It's ciphertext, so any backup or sync service is fine.
- **The recovery key and the passphrase**, kept somewhere separate from the vault.
- **A plaintext copy of anything you can't afford to lose.** send n\*des has not had a human security audit (see [Security model](security-model.md#who-checked-this)).

## Next

- Want your phone and other devices to drop files into the vault? [Set up the inbox server](server-setup.md).
- Rather use the terminal? See the [command line](cli.md).

---

[← Docs index](index.md) · Next: [Server setup →](server-setup.md)
