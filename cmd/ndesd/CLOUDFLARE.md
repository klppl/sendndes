# ndesd behind a Cloudflare tunnel (phone uploads over https)

**The recommended setup is Tailscale only** (`tailscale serve`, see [DEPLOY.md](DEPLOY.md#reaching-the-server-tailscale-first)): nothing is on the public internet. Use a tunnel only if phones must upload from outside the tailnet. Even then, ndesd refuses the owner endpoints (list, fetch, delete, wait, pairing approval, pairing the Mac, devices) to anything that comes through the tunnel, so your Mac keeps using Tailscale. Those paths open through the tunnel only with `NDESD_OWNER_VIA_PROXY=1`, and only do that behind Cloudflare Access with mTLS or a service token on them.

Status: written 2026-10-22 from the code and from Cloudflare's published limits. **Not tested on a real tunnel, a real WAF or a real phone.** Everything marked "check" is something to confirm the first time you set it up.

The picture: the phone seals a file on the device and uploads the ciphertext with `PUT https://inbox.example.com/inbox/<id>`. Cloudflare terminates TLS and forwards the request through `cloudflared` to `ndesd`, which listens only on loopback.

## 1. What Cloudflare can and cannot see

- Can see: the bearer token (it is in the `Authorization` header and TLS ends at Cloudflare), the file id in the URL, sizes, timing, and the phone's IP address.
- Cannot see: names, folders, types or contents. Every upload is sealed on the device, so the body is ciphertext; the metadata is inside it. ndesd has no endpoint that takes a plain file.
- Consequence: treat **every token that crosses Cloudflare as observable by Cloudflare**. That is why phones get `upload`-only tokens (they cannot read or delete anything), why the Mac's `both` token is refused through the tunnel by default, and why revoking a token is one click (or a one-line delete plus `systemctl reload ndesd`).
- A phone's own `k_auth` (in its QR payload, never on the server) lets anyone who also has a token upload files that ingest accepts as from that phone. Revoke the device in the vault (Mac app) and on the server; see `SPEC.md` section 7.

## 2. Set it up

1. Run `ndesd` bound to loopback (no key material on the server, see [DEPLOY.md](DEPLOY.md)):

   ```
   ndesd --tokens-file /etc/ndesd/tokens --inbox /var/lib/ndesd/inbox \
         --listen 127.0.0.1:8485 --trusted-proxies 127.0.0.1,::1
   ```

   `--trusted-proxies` (`NDESD_TRUSTED_PROXIES`) names the proxies whose forwarding headers ndesd believes: for a request from one of them it reads `X-Forwarded-For` right to left, skipping the listed proxies, or else `Cf-Connecting-Ip`, to find the client for the rate limits. List exactly the address `cloudflared` connects from: loopback on the same host, the Docker network (`172.16.0.0/12`) for a container, or its host's address. Without it every request counts as coming from the proxy, so all wrong-token attempts share one bucket (a valid token is never blocked by it, but you lose per-client limiting). A header from any other peer is ignored.
2. Point a tunnel at it, in `cloudflared`'s config: `ingress: - hostname: inbox.example.com, service: http://127.0.0.1:8485` and a final `service: http_status:404`. Do not expose `ndesd` on a public port; the tunnel is the only way in.
3. Pair a phone from the Mac app (Settings > Devices), or by hand with `ndes device add --label iphone-1 --server https://inbox.example.com`. The phone gets its server token by approval (`--pairing`), or you add an `upload` line for a token you made to `/etc/ndesd/tokens` and run `sudo systemctl reload ndesd` (see DEPLOY.md).
4. Tokens must be random and at least 32 bytes. Never reuse one token on two devices: you could not revoke one without the other.
5. Pulling, listing, deleting, device management and pairing the Mac (role `both`) are refused through the tunnel (403) unless you set `NDESD_OWNER_VIA_PROXY=1`. Phone pairing (role `upload`) works through it. The Mac should reach the server over Tailscale; the tunnel is for phones uploading.

### Docker variant

With the Docker image (managed mode, the `docker-compose.yml` from the guide) you skip the tokens file: devices connect by approval.

- Point the tunnel at the sync port: `service: http://127.0.0.1:8485` if `cloudflared` runs on the host, or `service: http://ndesd:8485` if it runs as a container on the same Compose network.
- On the setup page enter `https://inbox.example.com` as the address your devices use. The WAF rule in section 4 must cover `/v1/pair/` or pairing is blocked.
- The container sees the connection come from a Docker address. Tick "public tunnel" under Settings > Reachability on the admin page (or set `NDESD_TRUSTED_PROXIES=172.16.0.0/12`) so the rate limits count each phone, not the tunnel.
- Pair the Mac over Tailscale or the local network: approving devices and pulling are refused through the tunnel.
- The admin page is at `/admin` on the same port, so the tunnel reaches it too, but ndesd refuses it to public clients: Cloudflare reports their address, and only private and Tailscale clients get in. To use the admin page through the tunnel, first add a Cloudflare Access application for the path `inbox.example.com/admin`, then set `NDESD_ADMIN_BEHIND_PROXY=1`. Otherwise open it over Tailscale or an SSH tunnel.

## 3. Cloudflare limits that matter (checked against Cloudflare's documentation on 2026-10-22)

- **Request body limit: 100 MB on the Free and Pro plans** (200 MB Business; Enterprise can raise it, check the current figure); a larger request gets a 413 from Cloudflare before it reaches you. The phone's per-file limit is 90 MiB (94,371,840 bytes). A sealed file is a little bigger than its plaintext, but not by much at that size: the padded length of a 90 MiB file is exactly 90 MiB (Padme rounds up to a multiple of 2 MiB there, and 90 MiB is one), plus 16 bytes of tag per 64 KiB chunk (about 23 KB) and a header of about 600 bytes, so at most about 94.4 MB on the wire. That is under the 100 MB (100,000,000 bytes) Free and Pro cap, with about 5.6 MB to spare. Smaller files pad less than that. A sealed upload larger than `--max-sealed-bytes` (95,420,416 by default) is refused by `ndesd` with 413. On a Free or Pro zone do not raise the phone limit above about 94 MiB of plaintext. This arithmetic is from the padding rule, not from a real upload: check it with a real 90 MiB file.
- **Proxy timeouts:** Cloudflare documents a proxy read timeout of 125 seconds (error 524: the origin took too long to answer) and a proxy write timeout of 30 seconds. `ndesd` itself also drops an upload whose body stalls for 30 seconds (`--io-timeout`). A slow cellular upload is fine as long as bytes keep flowing. The app retries with the same bytes and the same id; `ndesd` answers 200 "already stored" if the first try actually arrived (idempotent).
- Cloudflare may answer 524, 520 or 52x when the origin is down or slow; the app treats any non-2xx other than the documented codes as "retry later".

## 4. WAF, bot protection and other pitfalls (the phone is not a browser)

- **Bot Fight Mode, Super Bot Fight Mode, "I'm Under Attack", Managed Challenge rules and Browser Integrity Check can block or challenge the app** (it is a non-browser client that cannot solve a challenge). A challenged request shows up in the app as an unexpected non-2xx and the item stays "failed, retry later". Add a WAF custom rule that skips these for the upload paths only:
  - If: hostname equals `inbox.example.com` and ((method equals `PUT` and URI path starts with `/inbox/`) or (method equals `GET` and URI path equals `/v1/ping`) or (URI path starts with `/v1/pair/`))
  - Then: Skip, the managed rules, Super Bot Fight Mode and Browser Integrity Check.
  `GET /inbox`, `GET /inbox/{id}`, `DELETE` and the owner's `/v1/` paths stay under all your normal protections; ndesd refuses them through the tunnel anyway unless `NDESD_OWNER_VIA_PROXY=1`.
- **Cloudflare Access** in front of the whole hostname would block the phone unless you use an Access **service token** (two headers the app does not send). Put Access on `/admin`, and, if you set `NDESD_OWNER_VIA_PROXY=1`, on the owner paths (`/inbox` for GET and DELETE, `/v1/inbox/wait`, `/v1/devices`, `/v1/pair/open`, `/v1/pair/close`, `/v1/pair/pending`, `/v1/pair/*/approve`, `/v1/pair/*/deny`) with mTLS or a service token.
- **Caching:** set a rule to bypass cache for the hostname. `ndesd` sends no cache headers on upload responses, and nothing here should ever be cached.
- **Rate limiting at Cloudflare** is optional. If you add it, count by `CF-Connecting-IP` and leave generous room: a share of 20 files is 20 uploads.
- **Do not turn on "Rocket Loader", "Auto Minify", HTML rewriting or "Email Obfuscation"** for this hostname; they rewrite responses. Response bodies here are tiny JSON.
- **Do not rely on Cloudflare for authentication.** The bearer token is checked by `ndesd` in constant time, and failed attempts are limited per client address. A valid token is never blocked by that limiter.
- **The admin web GUI (managed mode)** is at `/admin` on the sync port. Through the tunnel it answers only with `NDESD_ADMIN_BEHIND_PROXY=1`; set that only with an Access application on `<host>/admin`. With a separate admin port (`NDESD_ADMIN_LISTEN`) expose that, if at all, on its own hostname behind Access instead.

## 5. Day-to-day

- Add a phone: pair it, add its line, reload. Remove one: delete its line, reload. `journalctl -u ndesd` shows "tokens reloaded" or "reload failed, keeping the previous tokens: ..." (the message never contains a token or hash).
- `curl -fsS -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://inbox.example.com/v1/ping` prints 204 for a valid token (any role) and 401 otherwise. The phone's "Test connection" does the same.
- Pull on the Mac over Tailscale (`ndes pull`, or Check inbox in the app) with a token that has the role `pull` or `both`. Through the tunnel the pull gets 403 by design.
- A file nobody pulls is deleted after 30 days (`NDESD_MAX_INBOX_AGE_DAYS`).
- The inbox directory should only ever hold `.inb` files. `ndesd` writes nothing else besides `.ndes-*.part` files while an upload is in flight.

## 6. Not tested

- A real `cloudflared` tunnel, a real WAF skip rule, a challenge page, a 524, a real 90 MiB upload through Cloudflare, and the behaviour of `CF-Connecting-IP` and the owner-endpoint refusal with a real tunnel (the code paths are tested with synthetic requests only).
- The 100 MB cap against a real sealed 90 MiB file (the numbers above come from reading the documentation and the padding rule, not from an upload).
