# ndesd server reference

For a normal setup (Docker and `tailscale serve`), follow the [guide](https://klppl.github.io/sendndes/guide/#server). This file is the reference for everything else: flags, environment variables, the plain Linux binary with systemd, the tokens file, proxies and the limits.

`ndesd` runs in one of two modes:

- **Managed mode** (no `--tokens-file`/`--inbox`): the web page does the setup, and devices connect by approval. This is what the Docker image runs.
- **Classic mode** (`--tokens-file` and `--inbox`): flags only, no web page. You manage the tokens file yourself, or add `--pairing` to approve devices.

In both modes devices seal each file themselves (`PUT /inbox/{id}`). The server holds no vault key and no `K_auth`, never sees a name or a byte of content, and cannot seal anything: there is no `PUT /inbox`, and no setting brings it back.

(Not to be confused with "mode A" in SPEC section 8, where a server writes into the vault's inbox on cloud storage. `ndesd` is mode B.)

---

## Reaching the server: Tailscale first

The recommended setup is **Tailscale only**: `ndesd` on `127.0.0.1:8485` with `tailscale serve --bg --https=443 http://127.0.0.1:8485` in front. Phones, the Mac and the admin page all use `https://<machine>.<tailnet>.ts.net`. Nothing is on the public internet.

ndesd splits its endpoints in two:

- **Device endpoints**, which a phone needs wherever it is: upload (`PUT /inbox/{id}`), `GET /v1/ping`, and the phone's half of pairing (`POST /v1/pair/request`, `GET /v1/pair/status/{id}`) for role `upload`.
- **Owner endpoints**, which list, fetch and delete waiting files or decide who may connect: `GET /inbox`, `GET`/`DELETE /inbox/{id}`, `GET /v1/inbox/wait`, `/v1/devices*`, `/v1/pair/open|close|pending|{id}/approve|{id}/deny`, and pairing the Mac itself (the pairing request and status of role `both`, which hand out an owner token).

**Owner endpoints are served only on your own networks** (403 otherwise, before the token is checked). The client must be on loopback, a private network (192.168/16, 10/8, 172.16/12, fc00::/7), link-local or Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48): that is the TCP peer, or, when the peer is one of `NDESD_TRUSTED_PROXIES`, the client it names. On top of that, a request that came through a public proxy or tunnel is refused: one that carries `Cf-Connecting-Ip`, or a forwarding header (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`) naming a client outside those networks or that cannot be read. So `cloudflared` on loopback is refused even though its TCP peer is 127.0.0.1, while `tailscale serve` (which reports the caller's tailnet address) passes. The check fails closed: a direct public connection (ndesd bound to a public address with TLS) gets 403 on every owner path, header or no header.

What this buys: a stolen Mac token gets nothing from an address outside your networks, whether it is sent straight to a public bind or through a tunnel. It does not help against someone already on your LAN or tailnet, and it relies on the proxies in front being set up as described (a proxy on a private address that forwards public clients without any forwarding header looks like a local client: don't run one, or list it in `NDESD_TRUSTED_PROXIES`).

If you must reach the owner endpoints through a public hostname (a Mac away from Tailscale), put **Cloudflare Access** with mTLS or a service token in front of those paths first, then set `NDESD_OWNER_VIA_PROXY=1` (`--owner-via-proxy`). That accepts owner calls a proxy forwards, as long as the proxy itself connects from your networks or is a trusted proxy; it does not open a direct public bind. For owner calls straight from the internet to a public bind there is `NDESD_OWNER_PUBLIC=1` (`--owner-public`): the bearer token is then the only guard. ndesd prints a warning at every start while either is on. See [CLOUDFLARE.md](CLOUDFLARE.md).

**Device labels are unique.** Approving a device whose label is already paired is refused (409 "label in use"): revoke the old device first, or deny the request and pair again under another name. The server never renames a label, so revoking by label always removes the device you approved.

**Client addresses for the rate limits.** ndesd counts failed logins, failed tokens and pairing requests per client. By default it counts the TCP peer and ignores every forwarding header. Behind a proxy that peer is the proxy, so all clients share one bucket. To give each client its own, list the proxies in `NDESD_TRUSTED_PROXIES` (`--trusted-proxies`), comma-separated addresses or CIDRs, for example `127.0.0.1, ::1` for `tailscale serve` or `cloudflared` on the same host, or `172.16.0.0/12` for a proxy in another Docker container. Only a request whose TCP peer is in that list has its `X-Forwarded-For` read (right to left, skipping the listed proxies), or else its `Cf-Connecting-Ip` or `X-Real-IP`. `0.0.0.0/0` and `::/0` are refused. In managed mode the admin page sets this when you tick "public tunnel" (Settings > Reachability); the variable overrides the page.

---

## Managed mode (web page)

```bash
ndesd --data /var/lib/ndesd
```

- **One port**, `127.0.0.1:8485` (`--sync-listen`). Devices connect to it; the **admin page** is at `/admin` on the same address (`http://127.0.0.1:8485/admin`). Opening and closing the inbox on the admin page does not close the port: while the inbox is closed devices get 503. The port speaks plain HTTP; devices need an HTTPS proxy in front (`tailscale serve`, Caddy, a tunnel).
- **Who reaches `/admin`:** it is for the owner only and needs a password. The connection must come from this machine, a private network or Tailscale (public sources get 403). If the request came through a proxy (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `Cf-Connecting-Ip` or `X-Forwarded-Host` present), the client the proxy reports must be private or Tailscale too. So `tailscale serve` works with no setting (`https://<machine>.<tailnet>.ts.net/admin`), while a public client through Cloudflare or another public proxy is refused. From another machine without Tailscale use an SSH tunnel: `ssh -L 8485:127.0.0.1:8485 server`, then open `http://127.0.0.1:8485/admin`. `--admin-allow-public` lifts the address check (not recommended).
- **First run:** ndesd writes a one-time setup code to `<data>/setup-code` (mode 0600). It never prints it and never puts it in a link. Read it with `ndesd setup-code --data <dir>` (Docker: `docker exec ndesd /ndesd setup-code`), and type it on the page with a new password to claim it. The setup then asks for the address devices use and opens the pairing window for your Mac.
- **Connecting devices:** under **Devices**, **Add a phone** opens a 10 minute window for upload-only devices; **Add a Mac** opens one for a device that may also list, fetch and delete. A request for the other kind is refused while the window is open, and the page shows each request's kind next to its code. The Mac app (Settings > Server > Connect) shows a six-digit code, the page shows the same code, you press **Approve**. A phone pairs from the Mac app (Settings > Devices > Show QR code) and is approved in the same way. Nothing can connect while the window is closed. An approved device's token is written to the tokens file only when the device collects it; one never collected is wiped from memory after five minutes.
- **Removing a device:** Devices > Remove on the page, or Settings > Devices in the Mac app. It stops working at once, including a long poll it has open.
- **Storage (optional):** Settings > Storage picks what the server keeps. **Inbox only** (default): files wait until your Mac pulls them. **Keep an encrypted copy of the vault**: your Mac app also uploads the vault here and keeps it current, and phones you allow can read it ([SPEC.md §8.1](../../SPEC.md)). The page shows the copy's size and can delete it. `NDESD_STORAGE` overrides the setting and locks it. In vault mode each phone under Devices gets a **Can read the vault** checkbox; the phone then still needs the vault key, which only the Mac app can give it (Settings > Devices > Give vault key…). Reading uses owner routes, so phones read over Tailscale or your own network. The copy is not a backup: whoever controls the server can delete it or show phones an older version.
- **Start over:** Settings > Start over removes what you tick (devices, settings, waiting files, the vault copy) and runs the setup again. The admin password stays.
- **`/admin` through a public tunnel or proxy (Cloudflare):** refused unless you set `NDESD_ADMIN_BEHIND_PROXY=1` (`--admin-behind-proxy`), which lets in any client the proxy forwards. Only do that with an access policy on `<host>/admin` first (a Cloudflare Access application for that path): Access plus the admin password are then your two locks. The proxy must still connect from this machine or a private network. This does not open the owner endpoints of the sync API; that is `NDESD_OWNER_VIA_PROXY` above.
- **Separate admin port (advanced):** `NDESD_ADMIN_LISTEN` (`--admin-listen`), for example `0.0.0.0:8080` in a container, serves the admin page only there, at `/`; `/admin` on the sync port is then not found. In this layout the sync address, port and HTTPS certificate are set on the admin page (`--sync-listen` is the first-run default) and the inbox's port really closes when you close the inbox. The separate admin port refuses every request with proxy headers unless `NDESD_ADMIN_BEHIND_PROXY=1`.
- **Logins** are limited per client and, for setup and login together, globally (20 attempts, then one more every 3 seconds), so many addresses do not buy more guesses.

Everything lives in `--data`:

| File | What it holds |
|---|---|
| `admin.json` | Admin password hash and sync settings (mode 0600). |
| `tokens` | One `<role> <label> <sha256-hex>` line per approved device (mode 0600). You may add lines by hand; reloaded on SIGHUP. |
| `setup-code` | The one-time setup code, until the server is claimed (mode 0600). |
| `inbox/` | The sealed `.inb` files waiting for your Mac. |
| `vault/` | Storage mode vault only: the encrypted copy of your vault (`vault.json`, `objects/`, `state/`). |

A `server.conf` from an older version (vault keys or a shared token) stops managed mode from starting. Delete it: nothing in it is used, and the keys in it should not sit on a server.

Environment variables (mainly for containers):

| Variable | Same as | Notes |
|---|---|---|
| `NDESD_DATA` | `--data` | Default `./ndesd-data`. The image sets `/data`. |
| `NDESD_SYNC_LISTEN` | `--sync-listen` | The server's address, `127.0.0.1:8485`; the admin page is at `/admin` on it. The image sets `0.0.0.0:8485`; publish it on `127.0.0.1` only. |
| `NDESD_TRUSTED_PROXIES` | `--trusted-proxies` | Proxies whose forwarding headers name the client for the rate limits (see above). Overrides the admin page's setting. Unset: none. |
| `NDESD_OWNER_VIA_PROXY` | `--owner-via-proxy` | `1` accepts owner calls through a public proxy whose TCP peer is on your networks or a trusted proxy. Only behind Cloudflare Access or an equal policy. `0` or unset: refused. Any other value stops ndesd. |
| `NDESD_OWNER_PUBLIC` | `--owner-public` | `1` accepts owner calls from any address, a direct public connection included; the bearer token is their only guard. `0` or unset: owner calls only from loopback, private and Tailscale addresses. Any other value stops ndesd. |
| `NDESD_STORAGE` | `--storage` | `inbox` or `vault` (above). Overrides and locks the admin page's setting. Unset: the page's setting, inbox at first. Any other value stops ndesd. |
| `NDESD_MAX_INBOX_AGE_DAYS` | `--max-inbox-age-days` | Days a file may wait before it is deleted, 1 to 3650. Default 30. Overrides the admin page's setting. |
| `NDESD_ADMIN_BEHIND_PROXY` | `--admin-behind-proxy` | `1` lets public clients reach the admin page through a proxy on this machine or network. Protect `/admin` with an access policy first. |
| `NDESD_ADMIN_LISTEN` | `--admin-listen` | Advanced: a separate admin port (for example `0.0.0.0:8080`, then publish `127.0.0.1:8080:8080`). Unset by default. |
| `NDESD_ADMIN_PASSWORD` | none | The admin password, 10 to 256 characters. There is no setup code then, it replaces a password saved earlier, and the page cannot change it: change the variable and restart. ndesd keeps only a salted hash in memory and removes the variable from its own environment at startup. Anyone who can run `docker inspect` on the host can read it. |
| `NDESD_RUN_AS` | none | `uid:gid`. When ndesd starts as root it makes the data folder belong to that user, then switches to it before serving. Not needed with the compose file, which runs the container as `65532:65532` from the start. |

---

## Classic mode (flags, tokens file)

The server reads a tokens file, one line per device:

```
# /etc/ndesd/tokens   (mode 0600, owner ndesd)       <role> <label> <sha256 of the token>
upload iphone-1 3f2c...64 hex characters...9a
both   mac      b71e...64 hex characters...04
```

- Roles: `upload` may only upload (and ping); `pull` may list, download and delete (and ping); `both` may do everything. A phone gets `upload`; the Mac gets `both`. With `--storage vault` there are also `read` (reads the vault copy only) and `upload+read` (a phone that sends and reads).
- Labels: 1 to 32 characters, letters, digits, `.`, `_` and `-`, starting with a letter or digit, never `..`. The Mac uses the label as a folder name.
- **By approval:** add `--pairing` and the Mac app and phone connect as in managed mode. The pairing window opens from the Mac app, or at start with `--pairing-open-minutes <n>`, for upload-only devices unless `--pairing-open-role both`. ndesd writes approved devices into the tokens file, so its folder must be writable by `ndesd` (for example `/var/lib/ndesd/tokens`, not `/etc`).
- **A phone's vault identity** always comes from the Mac: `ndes device add --label iphone-1 --server https://inbox.example.com` (vault unlocked) prints the `ndes-sender3:` payload for the QR code. It holds no server token: the phone gets its token by approval (above). Without `--pairing`, make an `upload` token by hand the same way as for the Mac below and enter it on the phone.
- **By hand, the Mac:** `umask 077; openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > mac.token`, then `printf 'both mac %s\n' "$(printf %s "$(cat mac.token)" | sha256sum | cut -d' ' -f1)"`. Keep `mac.token` for `ndes pull --token-file`. Tokens must be random and at least 32 bytes.
- Start it with `ndesd --tokens-file /etc/ndesd/tokens --inbox /var/lib/ndesd/inbox --listen 127.0.0.1:8485`, plus `--trusted-proxies 127.0.0.1,::1` behind `tailscale serve` or `cloudflared` on the same host.
- **Add or remove a device by hand:** edit the tokens file, then `sudo systemctl reload ndesd` (SIGHUP). A broken file is rejected and the old tokens stay in force, with the error in `journalctl -u ndesd`; an empty file is valid and revokes everything in it. **After every revocation check `journalctl -u ndesd -n 5` for "tokens reloaded"**: if it says "reload failed" instead, the stolen token still works.
- **Vault copy:** `--storage vault --vault-dir /var/lib/ndesd/vault` keeps the encrypted vault copy there (SPEC §8.1). The Mac app keeps it current; by hand: `ndes push --vault /path/to/vault --server <url> --token-file mac.token` (no passphrase). To let a phone read, change its line from `upload` to `upload+read` and reload, or tick it in the Mac app, then give it the key from the Mac app.
- The size limit for one sealed upload is `--max-sealed-bytes` (default 95,420,416: the phone's 90 MiB per-file limit plus a MiB for padding and headers).
- `GET /v1/ping` (any valid token, 204) is what the phone's "Test connection" calls.
- `GET /v1/inbox/wait` (a pulling token) holds the request until a file arrives or 50 s pass. A token may hold two at once; a third gets 429. A token revoked while it waits gets 401, not the list.

---

The sections below set up classic mode on Linux with systemd and Tailscale, then show a pull with `ndes pull`.

---

## 1. Build & Install `ndesd`

On your build machine (macOS or Linux), build the static Linux binary for your server's architecture (`amd64` or `arm64`):

```bash
# For x86_64 Linux:
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ndesd ./cmd/ndesd

# For ARM64 (aarch64) Linux:
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o ndesd ./cmd/ndesd
```

Or run `scripts/build-linux.sh` from the repo root: it builds `dist/ndesd-linux-amd64`, `dist/ndesd-linux-arm64` and `dist/ndes-darwin-arm64` with `-trimpath` and the installed toolchain, and writes `dist/SHA256SUMS`. After copying, check the hash on the server with `sha256sum ndesd` against that file.

Copy `ndesd` to the Linux server and install it owned by `root:root` with mode `0755`:

```bash
sudo install -o root -g root -m 0755 ndesd /usr/local/bin/ndesd
```

---

## 2. Create Dedicated User and Storage

On the Linux server, create an unprivileged system user and group (`ndesd`) with no login shell, and the inbox directory (`/var/lib/ndesd/inbox`):

```bash
sudo groupadd --system ndesd
sudo useradd --system --gid ndesd --home-dir /var/lib/ndesd --no-create-home --shell /usr/sbin/nologin ndesd

sudo install -d -o root  -g ndesd -m 0750 /etc/ndesd
sudo install -d -o ndesd -g ndesd -m 0700 /var/lib/ndesd
sudo install -d -o ndesd -g ndesd -m 0700 /var/lib/ndesd/inbox
```

`ndesd` refuses to start if the inbox directory is writable by group or others (mode `0700` owned by the service user, as above, is the intended setup) and warns if it is readable by them. The tokens file must be a regular file (no symlink) with mode `0600` or `0400`:

```bash
sudo install -o ndesd -g ndesd -m 0600 /dev/null /etc/ndesd/tokens   # then add the lines from "Classic mode"
```

> [!IMPORTANT]
> `/var/lib/ndesd/inbox` must be an empty directory dedicated to `.inb` files. Never point `ndesd --inbox` at a full vault directory containing `vault.json` or `objects/` (`ndesd` will refuse to start).

---

## 4. Bind to Tailscale IP & Configure `systemd` Unit

### 4.1 Determine the Server's Tailscale IPv4 Address
Never bind `ndesd` to `0.0.0.0`. Bind it specifically to the server's Tailscale interface IPv4 address (`100.x.y.z`):

```bash
tailscale ip -4
# Example output: 100.101.102.103
```

Because `100.x.y.z` is a non-loopback address and Tailscale already authenticates and encrypts traffic end-to-end with WireGuard, pass `--listen 100.x.y.z:8485 --allow-insecure-http`.

> [!NOTE]
> `ndesd` keys its failed-authentication limiter on the TCP peer and ignores forwarding headers unless the peer is listed in `--trusted-proxies`. Bound directly to the Tailscale IP, each peer connects from its own `100.x.y.z` address and gets its own bucket.

### 4.1b Recommended: https through `tailscale serve` (ndesd on 127.0.0.1)
Plain http to a `100.x` address is only safe while the traffic really goes through Tailscale. The Mac app and `ndes pull` check this (§6), but https needs no such assumption and is the better setup:

1. Run `ndesd` on loopback: `--listen 127.0.0.1:8485 --trusted-proxies 127.0.0.1,::1` (no `--allow-insecure-http` needed for loopback).
2. Let Tailscale terminate TLS on the tailnet name: `sudo tailscale serve --bg --https=443 http://127.0.0.1:8485` (enable HTTPS certificates for your tailnet first in the Tailscale admin console).
3. Use `https://<machine>.<tailnet>.ts.net` as the server address in the app and in `ndes pull --server`.

> [!NOTE]
> Behind `tailscale serve` every request reaches `ndesd` from `127.0.0.1`. With `--trusted-proxies 127.0.0.1,::1` ndesd reads the tailnet address `tailscale serve` puts in `X-Forwarded-For`, so each device keeps its own rate-limit bucket. Without it, all devices share one.

If you keep the plain-http setup below, `ndesd` binds to the Tailscale IP directly. With `tailscale serve`, use `--listen 127.0.0.1:8485` and drop `--allow-insecure-http`.

### 4.2 Hardened `systemd` Service (`/etc/systemd/system/ndesd.service`)
Create `/etc/systemd/system/ndesd.service` (replacing `100.101.102.103` with your server's `tailscale ip -4` output):

```ini
[Unit]
Description=ndesd inbox server
After=network-online.target tailscaled.service
Wants=network-online.target
Requires=tailscaled.service

[Service]
Type=simple
User=ndesd
Group=ndesd
WorkingDirectory=/var/lib/ndesd

# Bind exclusively to the Tailscale IPv4 address.
# Quota & timeout flags can be tuned as needed:
#   --max-sealed-bytes 95420416     (largest sealed upload)
#   --io-timeout 30s                (abort uploads/downloads stalling > 30s per 64 KiB chunk)
#   --max-concurrent-uploads 4      (max parallel PUT /inbox/{id} streams)
#   --max-inbox-files 10000         (max .inb + .part files on disk before HTTP 507)
#   --max-inbox-bytes 2147483648    (max total size of stored inbox files, see §4.3)
#   --min-free-bytes 268435456      (free space to leave on the disk, see §4.3)
#   --min-upload-rate 65536         (slowest accepted upload, bytes/s, see §4.3)
#   --max-inbox-age-days 30         (delete files nobody fetched, see §4.3)
# For pairing by approval add --pairing and keep the tokens file in /var/lib/ndesd
# (ReadWritePaths below must then include it).
ExecStart=/usr/local/bin/ndesd \
    --tokens-file /etc/ndesd/tokens \
    --inbox /var/lib/ndesd/inbox \
    --listen 100.101.102.103:8485 \
    --allow-insecure-http \
    --io-timeout 30s \
    --max-concurrent-uploads 4 \
    --max-inbox-files 10000

ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s

# Clean signal handling: ndesd traps SIGTERM, unlinks any in-flight .part files and exits cleanly.
KillSignal=SIGTERM
TimeoutStopSec=15s

# Disable core dumps (ndesd holds no vault key, but a dump could hold a token being issued).
LimitCORE=0

# Filesystem & privilege hardening:
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/ndesd
ReadOnlyPaths=/etc/ndesd
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
RemoveIPC=yes
UMask=0077

# Go's runtime on Linux amd64/arm64 does not use JIT or W+X pages, so
# MemoryDenyWriteExecute=yes is fully supported.
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6

# Audit L8 additions (running on a Linux VPS since 2026-10-22, see the note below the unit):
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
LimitNOFILE=4096
MemoryMax=512M
TasksMax=256
PrivateUsers=true
ProtectProc=invisible
ProcSubset=pid

[Install]
WantedBy=multi-user.target
```

> [!WARNING]
> **Validated on one Linux VPS (2026-10-22).** The owner reports the unit with all the "Audit L8 additions" and the new limits flags runs correctly there. A full Linux test pass has not been done, and the distro and systemd version are not recorded. The lines most likely to need adjusting on other hosts are:
> - `SystemCallFilter=~@privileged @resources`: Go's runtime reads `RLIMIT_NOFILE` with `prlimit64`, which is in `@resources`. `SystemCallErrorNumber=EPERM` makes a blocked call fail with an error instead of killing the process with SIGSYS, and the Go runtime tolerates that failure, but this is untested. If `ndesd` does not start, remove the two `SystemCallFilter=` lines first.
> - `PrivateUsers=true` (the service sees only root and its own user; the inbox must be owned by `ndesd`, as in §2) and `ProtectProc=invisible` / `ProcSubset=pid` (needs systemd 247 or newer).
> - `CapabilityBoundingSet=` (empty) is fine for a port above 1023; a port below 1024 would need `CAP_NET_BIND_SERVICE`.
> - `MemoryMax=512M` and `TasksMax=256` are generous for streaming uploads (memory is flat, see below) but are guesses. `LimitNOFILE=4096` allows 32 concurrent requests with plenty of room.
>
> After installing, run `systemd-analyze security ndesd.service`, start the service, pair a phone, upload a file and pull it with §6 before relying on it.

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ndesd.service
sudo systemctl status ndesd.service
```

---

## 4.3 Upload Size Limit and Disk Budget (set these on a small VPS)

`ndesd` limits what the inbox may hold, how long a file may wait, and how long an upload may take:

| Flag | Default | What it limits |
|---|---|---|
| `--max-sealed-bytes` | `95420416` (91 MiB) | Size of one sealed `PUT /inbox/{id}` body. A larger `Content-Length` gets 413 at once; an upload without one gets 411. |
| `--max-inbox-age-days` | `30` | A file nobody fetched is deleted once it is older than this (checked every 10 minutes). Unfinished uploads are not touched. `NDESD_MAX_INBOX_AGE_DAYS`, or Settings > Limits on the admin page. |
| `--max-inbox-files` | `10000` | Number of `.inb` + in-flight `.part` files in the inbox directory. When reached, uploads get 507 `inbox file limit reached`. |
| `--max-inbox-bytes` | `2147483648` (2 GiB) | Sum of the sizes of the stored `.inb` files plus what uploads in flight may still add. Checked together with the file count under one lock, so concurrent uploads cannot overshoot it. An upload whose declared `Content-Length` (plus up to 70 KiB of header and 16 bytes per 64 KiB chunk) does not fit in what remains gets 507 `inbox byte limit reached` before any body is read. The Mac app and `curl --data-binary @file` always send `Content-Length`. |
| `--min-free-bytes` | `268435456` (256 MiB) | Free space on the inbox file system that uploads must leave alone, also in managed mode. An upload that would eat into it (by its declared length, counting what uploads in flight have reserved) gets 507 `server out of space`. `0` turns the margin off. |
| `--min-upload-rate` | `65536` (64 KiB/s) | Slowest accepted upload. The whole upload must finish within **60 s + Content-Length / rate** (a 100 MiB file: 60 s + 1600 s). This is in addition to `--io-timeout`, which only bounds a single stalled read, so a client that sends one byte every few seconds can no longer hold an upload slot indefinitely: it gets 408 `upload too slow` and the slot is freed. |

The three 507 answers have different bodies so clients can tell them apart: `inbox file limit reached`, `inbox byte limit reached`, `server out of space`. The Mac app shows "Server inbox full; pull first." for the first two and "The server is out of space." for the third. A disk that fills up *during* an upload (ENOSPC or a quota error from the file system) is mapped to 507 `server out of space` as well, and the `.part` file is removed.

The worst-case disk use of the inbox is therefore about:

```
min(max-inbox-bytes, max-inbox-files x max-sealed-bytes)
```

With the defaults the byte quota (`--max-inbox-bytes`, 2 GiB) and the free-space margin (`--min-free-bytes`, 256 MiB) are what actually bound the inbox, so the defaults are safe for a small disk. Tune them to the space you are willing to give the inbox, and use the file/size flags to shape what is accepted:

0. The byte quota is the simple knob: `--max-inbox-bytes` = the budget below. The steps that follow tune the per-file flags.
1. On the VPS, check free space on the filesystem that holds `/var/lib/ndesd`: `df -h /var/lib/ndesd`.
2. Choose a budget, e.g. half of the free space, leaving the rest for the OS, logs and journald.
3. Set `--max-sealed-bytes` to the largest single file you expect to send, and `--max-inbox-files` to `budget / max-sealed-bytes`, rounded down.

Examples:

| Free disk | Budget | `--max-sealed-bytes` | `--max-inbox-files` | Worst case |
|---|---|---|---|---|
| 20 GB | 10 GiB | `1073741824` (1 GiB) | `10` | ~10 GiB |
| 20 GB | 10 GiB | `268435456` (256 MiB) | `40` | ~10 GiB |
| 50 GB | 20 GiB | `2147483648` (2 GiB) | `10` | ~20 GiB |

A low `--max-inbox-files` also caps the number of small files waiting on the server, so pull regularly. If you need many small files *and* some large ones, the formula is still the bound: there is no mixed rule.

Put the values you chose into the `ExecStart=` line in §4.2 (`--max-inbox-bytes` as well as the two above). For a hard guarantee independent of these flags, put `/var/lib/ndesd` on its own small filesystem (a separate partition or volume); then a full inbox cannot fill the root filesystem.

Tested: the byte quota (including concurrent uploads), the free-space margin and the error-to-status mapping, with unit tests. Not tested: a real file system that actually runs out of space in the middle of an upload (the mapping of ENOSPC to 507 is tested with a synthetic error; an earlier manual run on a tiny disk image showed the `.part` file being removed and the server surviving).

Devices send one sealed file at a time (`PUT /inbox/{id}`), so each file must be at most `--max-sealed-bytes` once sealed; a larger one fails with 413 and the app shows that it is too large for the server.

---

## 5. Looking at the Inbox with `curl`

ndesd stores only files a device sealed itself; there is no plain-file upload. With a pulling token you can list what waits (over Tailscale; through a public proxy this is refused, see "Reaching the server"). **Do not put the token on the command line**: build a header file once and let curl read it with `-H @file` (curl 7.55 or newer):

```bash
(umask 077 && sed 's/^/Authorization: Bearer /' /path/to/mac.token > /path/to/auth.hdr)
curl --fail-with-body -sS -H @/path/to/auth.hdr https://<machine>.<tailnet>.ts.net/inbox
```
Response (`200 OK`):
```json
{"ids":["4f8a9c1e2b3d4e5f60718293a4b5c6d7","9b1d2e3f4a5b6c7d8e9f001122334455"]}
```

---

## 6. Pulling & Ingesting into the Vault from Your Mac (`ndes pull`)

From your Mac (connected to the same Tailscale tailnet):

```bash
# 1. Pull, authenticate, ingest, verify object read-back, and delete from server:
ndes pull \
  --vault /path/to/vault \
  --server http://100.101.102.103:8485 \
  --token-file /path/to/mac.token

# Output:
# Passphrase:
# ingested 2, already ingested 0, failed 0
```

*(Note: `ndes pull` allows plain `http://` only for an IPv4 loopback (`127.0.0.0/8`) or Tailscale (`100.64.0.0/10`) address written as an IP literal without leading zeros, or `[::1]` (not `localhost`; same rules as the Mac app, tested against one shared list). For a Tailscale address it also checks the route first: it asks the OS which local interface would carry packets to that address (a connected UDP socket, nothing is sent) and requires a Tailscale interface (`utun*` on macOS, `tailscale*` on Linux). If the route goes elsewhere, for example because Tailscale is off or just woke from sleep, it stops with "the route to this address does not go through Tailscale; is Tailscale connected?" and never falls back to another route. The check runs at the start and again before every file. For an unusual setup, name extra interfaces with `--tailscale-interfaces=wg0,...`. https is not checked.)*

Verify and inspect the newly ingested files in the vault:

```bash
# 2. List vault contents:
ndes ls --vault /path/to/vault

# 3. Run full vault verification:
ndes verify --vault /path/to/vault
```

### Safety Guarantees During `ndes pull` (`SPEC.md` §§ 6.3, 8)
- Each `.inb` file is downloaded into a private temporary directory **outside the vault** (mode `0700`, unpredictable name, file `0600`, created exclusively), authenticated there and ingested from there; nothing unauthenticated is written to the vault. A file that fails authentication stays on the server. The temporary directory is removed on every exit path and on SIGINT/SIGTERM/SIGHUP/SIGQUIT.
- Downloads are bounded by `--max-download-bytes` (default `4294967296`, 4 GiB per file), `--max-total-bytes` (default 16 GiB per pull run) and a per-read progress watchdog `--io-timeout` (default `30s`); if a server sends an oversized or stalling stream, `ndes pull` aborts that download.
- `ndes pull` authenticates the sending device, the metadata and every 64 KiB chunk, writes the object into the vault and re-opens it to verify its metadata and every chunk (SPEC section 8).
- **`DELETE /inbox/{id}` is sent to `ndesd` ONLY after local ingest and read-back verification succeed** (or after `CheckAlreadyIngested` verifies that an identical authenticated object already exists). If any authentication or I/O error occurs, the file stays on `ndesd`.

---

## 7. Scope & Explicit Non-Goals (What Is NOT Covered)

1. **No TLS Termination Beyond Tailscale WireGuard by Default**:
   - The configuration above relies on Tailscale for transport encryption and network access control. If you expose `ndesd` outside Tailscale or want application-layer HTTPS without `tailscale serve`, pass `--tls-cert /etc/ndesd/tls.crt --tls-key /etc/ndesd/tls.key` (TLS 1.3 minimum) and remove `--allow-insecure-http`.
2. **No Backup of the Server's Inbox Directory**:
   - `/var/lib/ndesd/inbox` holds sealed `.inb` files until `ndes pull` ingests and deletes them, and for at most `--max-inbox-age-days` (default 30). If the server's disk is lost before you pull, those files are lost.
3. **A Device Key Cannot Be Rotated, Only Revoked**:
   - Each sending device has its own `K_auth`, given to it at pairing and never held by ndesd. If a phone is lost, remove it on the admin page (its token stops working) and revoke it in the vault from the Mac app, so files sealed with its key are refused at ingest. A compromised `ndesd` cannot open any upload and cannot forge one.
4. **The Vault Copy Is Not a Backup** (storage mode vault):
   - The server holds the vault's ciphertext but no key. It sees file count, padded sizes and change times, and which files phones read. It can delete the copy or serve an older one. Keep your Mac's vault and a separate backup; push only ever sends from the Mac to the server.
5. **Approximate Size & Upload Timing Visibility**:
   - As stated in `SPEC.md` section 7, `ndesd` and the server's host see the number of `.inb` files, their stored sizes and upload times. The content is padded with Padme (at least 4096 bytes, at most 12.5% above the real size), so the stored size gives the real size only to within that bucket; the encrypted metadata is padded to a multiple of 512 bytes, so the combined length of name, folder and MIME type is known only to within 512 bytes. Names, folders, MIME types and contents are encrypted.
