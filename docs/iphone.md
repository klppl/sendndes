# iPhone

How to build the iPhone app, pair it with your Mac by QR code, send from the share sheet, and, if you want, read the vault on the phone.

[← Server setup](server-setup.md) · [Docs index](index.md) · Next: [Command line →](cli.md)

## What the app does

The iPhone app is for sending first. Share a photo, PDF, note or link from any app, and it's encrypted on the phone and uploaded to your inbox server. With an upload-only key the phone can send files, but it can't read or delete anything.

If you allow it, the phone can also read the vault from an encrypted copy on the server. That's optional and off by default: see [Read the vault on the phone](#read-the-vault-on-the-phone-optional).

## What you need

- An iPhone on iOS 17 or later.
- A [running inbox server](server-setup.md), with your Mac already connected to it.
- The phone on the same Tailscale network as the server (or a public `https://` address, see [Cloudflare Tunnel](server-setup.md#cloudflare-tunnel-instead-of-tailscale)).
- To build the app: a Mac with Xcode and a paid Apple Developer account. The app uses an App Group and a shared Keychain group.

> [!NOTE]
> The app isn't on the App Store. For now you build it and install it yourself, with your own signing team. A script does most of the work.

## Build and install

1. **Prepare the phone.** Connect it by cable, unlock it and tap **Trust This Computer**. Turn on Developer Mode in **Settings → Privacy & Security** (the phone restarts).
2. **Run the script** from a clone of the repo, on a Mac with Xcode signed in to your developer account:

   ```bash
   git clone https://github.com/klppl/sendndes && cd sendndes
   scripts/build-ios.sh install
   ```

The script finds your signing team and writes it to `ios/Local.xcconfig` (git-ignored) with app IDs of your own (`local.<team>.sendndes`). It offers to install [XcodeGen](https://github.com/yonaskolb/XcodeGen) if it's missing, then builds the app and installs it on the connected phone. If you have more than one team, pick one with `TEAM=<id>`. The first time, iOS may say "Untrusted Developer": go to **Settings → General → VPN & Device Management**, pick your Apple ID and tap **Trust**.

## Pair it with your Mac

The phone pairs by scanning a QR code on your Mac, so nobody has to type the server's address or keys.

1. **Show the code on the Mac.** In the Mac app, go to **Settings → Devices**. Name the device, check the server's `https://` address, and press **Show QR code**. The server's pairing window opens by itself.
2. **Scan it with the phone.** Open send n\*des, tap **Scan the QR code from your Mac** and allow the camera. The phone shows the server, a device name and a check value. If the camera can't be used, **Paste pairing code instead** takes the same code as text (for example the one `ndes device add` prints).
3. **Compare, then pair.** The check value must match the one on your Mac's screen. If it doesn't, press **Cancel**. Otherwise press **Pair**.
4. **Approve the code.** The phone shows a six-digit code, and your Mac's QR window shows the same one. Press **Approve** there (or on the server's Devices page). Then tap **Test connection** on the phone. It should say that the server accepts this phone's token.

> [!IMPORTANT]
> The pairing code holds the phone's own key, so treat it like a password. That's why the Mac app has no copy button for it.

## Send something

Open a photo, PDF, note or web page, tap the share button and choose **send n\*des**. The file is encrypted on the phone and queued, and iOS uploads it in the background, even while the phone is locked.

- **Up to 20 items per share, and 90 MiB per file.** Use the Mac app for larger files.
- Open the app to see what's waiting, what failed (with **Retry** and **Discard**) and a history. Failed items are kept for 7 days.
- "Stored on server" means the server has the encrypted file. It doesn't mean your Mac has collected it yet.
- Photos and videos lose their location and camera details before they're sent, unless you turn on **Keep original metadata** in the app's settings. If that can't be done safely for a file, it isn't sent and the app says why.

## Read the vault on the phone (optional)

This needs the server to keep an encrypted copy of the vault ([Server setup → vault copy](server-setup.md#keep-a-vault-copy-on-the-server-optional)).

1. In the Mac app, go to **Settings → Devices**, tick **Can read the vault** for the phone, then press **Give vault key…**.
2. On the phone, tap **Scan vault key** on the home screen and scan the code within 2 minutes. The phone keeps the key behind Face ID (or the passcode).
3. **Your vault** on the home screen now opens a folder browser.

What to expect:

- Photos, PDFs and text open in the app, decrypted only in memory. Video and audio stream piece by piece. Nothing is saved on the phone or handed to another app.
- Files you just sent show up right away, marked **Waiting for your Mac**, and move into the vault the next time your Mac is unlocked.
- Reading works over Tailscale or your home network, like the Mac's own connection to the server.

> [!WARNING]
> A phone with the vault key can read every file in the vault, like the recovery key can. Unticking **Can read the vault** stops the server from serving the phone, but it can't take back a key the phone already has. **Forget the vault key** in the phone's settings deletes it from the phone.

## A lost phone

1. **Remove its device** on the server page, or in the Mac app under **Settings → Devices**. That revokes its token at once and is the step that matters.
2. If it could read the vault, **treat the vault key as exposed**. Only a new vault replaces it.
3. If you get the phone back, **Remove configuration** in the app deletes the keys, the address, waiting files and the history.

## Troubleshooting

| You see | Why, and what to do |
|---|---|
| "The server address must start with https://" | The phone accepts only `https://` with a real DNS name. Use the `https://<host>.<tailnet>.ts.net` address. |
| The check values differ | Cancel and don't pair. A mismatch means the code didn't come from your Mac. Make a new code on the Mac. |
| "The server isn't accepting new devices right now" | The pairing window closed. Reopen the QR window on the Mac. |
| Camera won't start on the scan screen | Allow the camera under **Settings → send n\*des**. It's used only to read the QR code. |
| Build fails with "Device isn't registered in your developer account" or "No profiles for …" | Xcode is still using a free Personal Team. In **Xcode → Settings → Accounts**, sign in with your paid account (sign out and back in if it only lists "Personal Team"), then run the script again. |
| Xcode: "Manual pairing of this device is already in progress" | Unlock the phone, tap **Trust**, turn on Developer Mode, then unplug and replug the cable. |
| "revoked sender" after pairing with 0.3.0 | A bug in 0.3.0 revoked phones paired while you approved in the browser. Pair again with 0.3.1. |

For what has and hasn't been tested on a real phone, see [ios/README.md](../ios/README.md#not-tested).

---

[← Server setup](server-setup.md) · [Docs index](index.md) · Next: [Command line →](cli.md)
