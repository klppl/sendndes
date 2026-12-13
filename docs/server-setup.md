# Server setup

How to run the inbox server (`ndesd`) with Docker and Tailscale, connect your Mac to it, keep it updated, and fix it when it misbehaves.

[← Getting started](getting-started.md) · [Docs index](index.md) · Next: [iPhone →](iphone.md)

## What the server is for

The inbox server is a drop box. Your devices encrypt each file before they upload it, using a key that can only lock files, not unlock them. The server stores the locked file until your Mac collects it. It holds no key that can open anything.

You need it only if you want devices (your iPhone, or the Mac while the vault is locked) to send files into the vault. A vault works fine without one.

## What you need

- A Linux machine that stays on (amd64 or arm64) with Docker Compose.
- [Tailscale](https://tailscale.com) on that machine and on every device that talks to it. This is the recommended setup: nothing is exposed to the public internet. For a public address instead, see [Cloudflare Tunnel](#cloudflare-tunnel-instead-of-tailscale).

## Run it

On the machine that will receive files, in an empty folder:

```bash
curl -fsSLO https://raw.githubusercontent.com/klppl/sendndes/main/docker-compose.yml
docker compose up -d
tailscale serve --bg --https=443 http://127.0.0.1:8485
docker compose exec ndesd /ndesd setup-code
```

What each line does:

1. Downloads the compose file. It runs the prebuilt image `ghcr.io/klppl/sendndes` (amd64 and arm64) at the release tag the file names, as an unprivileged user with a read-only root file system.
2. Starts the server on one port, `127.0.0.1:8485`, reachable from this machine only. Devices connect to it, and the admin page is at `/admin` on the same address.
3. Publishes that port to your tailnet over HTTPS, with a real certificate, as `https://<host>.<tailnet>.ts.net`. That is the address your Mac and iPhone use. If Tailscale says HTTPS certificates are off, turn them on in its admin console under DNS. If it says access denied, run it with `sudo`.
4. Prints the one-time setup code. The code is never written to the log or put in a link. It is also in `setup-code` (mode 0600) in the data volume.

> [!TIP]
> Prefer to choose the admin password yourself? Uncomment `NDESD_ADMIN_PASSWORD` (10+ characters) in `docker-compose.yml` before step 2. There is no setup code then, and you sign in with that password. Anyone who can run `docker inspect` on the host can read it.

## First-time setup

Open `https://<host>.<tailnet>.ts.net/admin` from any device on your tailnet.

1. **Claim the server.** Type the setup code and choose an admin password.
2. **Enter the address your devices use**: the `https://<host>.<tailnet>.ts.net` address from `tailscale serve`. The page checks that both the Mac and the iPhone will accept it.
3. **Ready for a device.** The page opens the pairing window by itself and waits for your Mac. Leave it open.

No Tailscale on the device you're using? Open an SSH tunnel from your Mac, then open `http://127.0.0.1:8485/admin` in your Mac's browser:

```bash
ssh -L 8485:127.0.0.1:8485 your-server
```

The admin page only answers this machine, private networks and your tailnet. Public clients get a 403.

## Connect the Mac app

You don't copy any tokens. You compare a six-digit code on two screens and approve it.

1. In the Mac app, go to **Settings → Server**, paste the `https://` address and press **Connect**. The app shows a code like `742 913`. If the pairing window isn't open yet, the app waits for it.
2. The same code appears on the server's page next to the Mac's name. If it matches, press **Approve**.

The Mac now has its own access, kept in its Keychain. To send files, unlock the vault: the Mac encrypts each file before upload, and clears the send queue when the vault locks.

To connect another device later, press **Add a device** under Devices on the server page. That opens the pairing window for ten minutes. For the iPhone, see [iPhone](iphone.md).

## Getting files into the vault

Files wait on the server until your Mac collects them. The Mac needs the passphrase for that; the server doesn't.

- Unlocking the vault checks the inbox and brings new files in by itself (you can turn that off in Settings). They carry a **new** tag.
- Press **⇧⌘I** to check at any time.
- Once the Mac has pulled a file, the server deletes it. Files nobody collects are deleted after 30 days (`NDESD_MAX_INBOX_AGE_DAYS`, 1 to 3650).

## Keep a vault copy on the server (optional)

Off by default. The server can keep an encrypted copy of your vault, so phones you allow can browse and stream it without the Mac.

1. Turn it on: **Settings → Storage → Keep an encrypted copy of the vault** on the server page, or set `NDESD_STORAGE: "vault"` in `docker-compose.yml` (that also locks the setting).
2. Unlock the vault on your Mac. It uploads the vault (still encrypted) and keeps it current after every change. **Settings → Server** shows how it's going.
3. Allow a phone to read it: see [iPhone → Read the vault](iphone.md#read-the-vault-on-the-phone-optional).

The server still can't read anything, but it does see how many files there are, their sizes, and which ones a phone opens. It can also delete the copy or show the phone an older version. Your Mac's vault stays the master copy: keep backing it up somewhere else. See [Security model](security-model.md#vault-copy-on-the-server).

## Devices

- **Remove a device:** **Devices → Remove** on the server page, or **Settings → Devices** in the Mac app. It stops working at once. For a lost phone, this is the step that matters.
- **Device names are unique.** Approving a device whose name is already paired is refused ("label in use"). Remove the old one first, or pair the new one under another name.

## Update

```bash
docker compose pull && docker compose up -d
```

The compose file pins a release tag, never `:latest`. To move to a new release, change the `image:` tag in `docker-compose.yml` (or download the file again), then run the command above. Your settings, device tokens and waiting files live in the `ndesd-data` volume and survive the update. The `tailscale serve` setting survives too.

Update the Mac app and the server together when the release notes say so.

## Back up

- **The vault folder** (on your Mac or wherever it lives). The server is not where your files live.
- The inbox is a relay, not a store. Losing the server loses only files that hadn't been collected yet.
- A vault copy on the server is for reading, not a backup.

## Start over

After signing in, **Settings → Start over** on the server page removes what you tick (devices, reachability settings, waiting files, the vault copy) and runs the guided setup again. Your admin password stays.

## Troubleshooting

| You see | Why, and what to do |
|---|---|
| "The server isn't accepting new devices right now" | The ten-minute pairing window is closed. Press **Add a device** on the server page (or reopen the QR window on the Mac), then try again. |
| "The server address must start with https://" | The phone accepts only `https://` with a real DNS name: no IP address, no plain `http`. Use the `https://<host>.<tailnet>.ts.net` address. |
| The Mac or phone can't reach the `ts.net` address | That device isn't on Tailscale, or is signed in to another tailnet. Connect it. On the server, `tailscale serve status` should list port 443 pointing at `http://127.0.0.1:8485`. |
| Mac: "The route to this address does not go through Tailscale" | You entered a plain-`http` Tailscale IP, and the app checks that the route really goes through Tailscale. Connect Tailscale, or better, use the `https://` address. |
| The phone says it sent, but files never show up in the vault | The server has them and your Mac hasn't collected them yet. Unlock the Mac app or press **⇧⌘I**. |
| An upload is refused as too large (413) | The phone's limit is 90 MiB per file. Behind Cloudflare, the Free and Pro plans cap a request near 100 MB. |
| The admin page answers 403 | You're coming from a public address or through a public proxy. Use Tailscale or the SSH tunnel above. |
| "label in use" when approving | A device with that name is already paired. Remove it first, or pair under another name. |

## Other setups

Everything above is the supported path. These are for people who are comfortable reading server docs.

### Cloudflare Tunnel instead of Tailscale

Possible, but untested on a real tunnel. The short version:

- Point the tunnel at `http://127.0.0.1:8485` (or `http://ndesd:8485` from a container on the same Compose network). Enter the public `https://` address on the setup page.
- Tick **public tunnel** under **Settings → Reachability** (or set `NDESD_TRUSTED_PROXIES`) so rate limits count each phone, not the tunnel.
- Bot protection can block the apps. Add a WAF rule that skips it for the upload and pairing paths.
- Phones can pair and upload through the tunnel. Pulling, approving devices and the admin page are refused through it, so keep the Mac on Tailscale. To open them anyway, put Cloudflare Access in front first.
- Cloudflare terminates TLS, so it sees the upload token, file ids, sizes and timing. It never sees names or contents.

The full walkthrough, with the exact WAF rule and Cloudflare's limits, is in [cmd/ndesd/CLOUDFLARE.md](../cmd/ndesd/CLOUDFLARE.md).

### Caddy or another HTTPS reverse proxy

Point it at `127.0.0.1:8485` and enter its `https://` address on the setup page. Set `NDESD_TRUSTED_PROXIES` to the proxy's address so rate limits see real clients. See the [server reference](../cmd/ndesd/DEPLOY.md#reaching-the-server-tailscale-first).

### The Linux binary with systemd, no Docker

Build it with `scripts/build-linux.sh` (see [Development](development.md#build)), then use the hardened unit in the [server reference](../cmd/ndesd/DEPLOY.md).

### Build the image yourself

In a clone of the repo:

```bash
docker build -t ndesd .
```

Then set `image: ndesd` in `docker-compose.yml`.

### Every flag and environment variable

The [server reference](../cmd/ndesd/DEPLOY.md) covers classic mode (flags and a tokens file, no web page), the separate admin port, the disk budget and upload limits, and every `NDESD_*` variable.

---

[← Getting started](getting-started.md) · [Docs index](index.md) · Next: [iPhone →](iphone.md)
