# FAQ

Short answers to the questions people actually ask, with links to the long ones.

[← Development](development.md) · [Docs index](index.md)

## The basics

### Is the name a joke?

Yes. It's also accurate: the project exists so you can send private photos, passport scans and the like from your phone to a vault that nobody in between can read.

### Do I need the server?

No. A vault on your Mac is a complete setup. The [inbox server](server-setup.md) is for when you want other devices, like your iPhone, to drop files into the vault.

### Does it work on Windows, Linux or Android?

There's a Mac app and an iPhone app. The command-line tool `ndes` runs on macOS and Linux, and the server runs on Linux. There is no Windows or Android support, and none is planned.

### Is the iPhone app on the App Store?

Not yet. You build it and install it yourself with Xcode and a paid Apple Developer account. A script does most of the work: see [iPhone](iphone.md#build-and-install).

### Does it cost anything?

No. It's open source under [The Lagom License](../LICENSE), and there's no account or subscription. You host everything yourself.

### Can I share a vault with someone else?

No. One vault has one owner. Multi-user and sharing are left out on purpose.

## Storage and sync

### Where can the vault live?

Anywhere a folder can: your Mac, an external disk, a NAS, Google Drive, Dropbox. Whoever stores or syncs it sees only random file names and padded sizes.

### Can I use iCloud Drive / Google Drive / Dropbox?

Yes, any sync service that syncs plain files. With Google Drive "stream" or Dropbox online-only folders, mark the vault folder as available offline: listing the vault reads every file, and that can make the sync client download them all.

### What does Google (or whoever) actually see?

`vault.json`, a set of files like `objects/77/7755bb95…7e0f.obj`, how many there are, their sizes (padded) and when they changed. No names, no folders, no contents. See [Security model](security-model.md#what-leaks-anyway).

### Can I open my vault on two Macs?

Yes. Point the app on the second Mac at the same synced folder and use your passphrase, unless you turned on [Bind vault to this Mac](security-model.md#bind-the-vault-to-this-mac). A bound vault needs the recovery key on any other Mac.

## Keys and passwords

### I forgot my passphrase.

Use the recovery key: the lock screen has **Use Recovery Key…**, and the app then lets you set a new passphrase. On the command line, it's `ndes recover`.

### I lost the passphrase and the recovery key.

Then the data is gone. There is no reset and no back door, for you or for anyone else.

### Can I change my passphrase?

Yes: Settings → Security → **Change passphrase**, or `ndes passwd`. The recovery key stays the same.

### Why does unlocking take a couple of seconds?

On purpose. The passphrase is stretched with Argon2id using 1 GiB of memory, so every guess costs an attacker the same couple of seconds. Touch ID skips the typing, not the security.

## Safety

### Is it safe?

It's designed to be: standard, well-studied cryptography, a frozen open format, AI security reviews, and three independent implementations that agree byte for byte. But **no human cryptographer has audited it**. Keep a plaintext backup of anything you can't afford to lose. The honest list of what it does and doesn't protect is in the [security model](security-model.md).

### Can the server read my files?

No. Devices encrypt each file before uploading it, and the server holds no key that can open anything. It does see sizes, timing and which device sent what.

### What if my phone is stolen?

Remove the device on the server page or in the Mac app (**Settings → Devices**). Its token stops working at once, and the vault refuses anything it sealed. If you had given that phone the vault key to read, treat the key as exposed. See [iPhone → A lost phone](iphone.md#a-lost-phone).

### What if my Mac has malware?

While the vault is unlocked, malware on the Mac can read what you can. Nothing protects against that, and send n\*des doesn't pretend to.

### Do photos and videos sent from the phone keep their location?

No. The iPhone app removes location and camera details before sending, unless you turn on **Keep original metadata** in its settings.

### Does the app phone home?

No. There's no account, no analytics and no tracking. The apps talk only to your own server. See the [privacy policy](https://klppl.github.io/sendndes/privacy/).

## Compared with other tools

### How is this different from Cryptomator?

Both encrypt a folder you can sync anywhere. send n\*des adds a self-hosted inbox your phone can send to while the vault stays locked, and it opens files in its own viewer rather than mounting a drive. Cryptomator is far more mature, cross-platform and widely used. If you need Windows, Android, or a tool with a published third-party audit, use that.

### Why its own format instead of something standard?

So the whole design fits in one [spec](../SPEC.md): fixed primitives, no negotiation, and one job. The cost is that no other tool reads it. The [independent Python decryptor](../tools/independent-decryptor/) means you aren't locked in to this code to get your files back.

## Updates

### My old vault won't open after updating.

Vaults made by version 0.1.6 or earlier use an older format that this version doesn't read, and there's no migration. Create a fresh vault, pair your devices again, and move your files over with the old app.

### How do I update the server?

Change the image tag in `docker-compose.yml`, then `docker compose pull && docker compose up -d`. See [Server setup → Update](server-setup.md#update).

---

[← Development](development.md) · [Docs index](index.md)
