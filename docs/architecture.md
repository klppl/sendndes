# Architecture

The pieces of send n\*des, how they talk to each other, and where one file goes on its way into the vault. Byte layouts and derivations are in [SPEC.md](../SPEC.md).

[← Security model](security-model.md) · [Docs index](index.md) · Next: [Development →](development.md)

## The pieces

| Piece | Code | Runs on | Holds |
|---|---|---|---|
| **Vault** | (a folder) | Any storage: local disk, NAS, Google Drive, Dropbox | `vault.json`, `objects/`, `state/`. All ciphertext. |
| **Go core** | [`core/`](../core/) | Library | The reference implementation of the format |
| **CLI** (`ndes`) | [`cmd/ndes/`](../cmd/ndes/) | macOS, Linux | Opens the vault with the passphrase or a session key |
| **Inbox server** (`ndesd`) | [`cmd/ndesd/`](../cmd/ndesd/) | Linux (Docker or systemd) | Sealed uploads, token hashes, optionally an encrypted vault copy. No vault key. |
| **Mac app** | [`app/`](../app/) | macOS 14+, Apple silicon | The vault key while unlocked. Runs `ndes` as a helper for every vault job. |
| **iPhone app** | [`ios/`](../ios/) | iOS 17+ | Its own sender key. Optionally the vault key, behind Face ID. |
| **Swift core** (`NdesCore`) | [`swift/NdesCore/`](../swift/NdesCore/) | Library for the apps | An independent implementation of the same format |

The Mac app runs the bundled `ndes` binary for vault jobs (add, pull, export, change passphrase and so on) and passes secrets to it on stdin, never in arguments or files. Both apps also link the Swift core: the iPhone app uses it to seal uploads and to read the vault copy.

## How they connect

```mermaid
flowchart LR
    subgraph devices["Your devices"]
        phone["iPhone app<br/>seals on the phone"]
        mac["Mac app + ndes<br/>holds the vault key while unlocked"]
    end
    server["Inbox server (ndesd)<br/>stores sealed files<br/>holds no key"]
    vault[("Vault folder<br/>NAS / Drive / Dropbox<br/>ciphertext only")]

    phone -- "PUT /inbox/{id}<br/>sealed upload" --> server
    mac -- "PUT /inbox/{id}<br/>sealed upload" --> server
    mac -- "pull: GET + DELETE<br/>(owner networks only)" --> server
    mac -- "read / write objects" --> vault
    mac -. "push vault copy<br/>(optional)" .-> server
    server -. "read vault copy<br/>(optional, allowed phones)" .-> phone
```

Everything between the devices and the server goes over HTTPS, normally through `tailscale serve` on a private tailnet.

## One file's trip

1. **Seal on the device.** The phone (or the Mac, when sending to the inbox) derives a one-off key from an X25519 exchange with the vault's inbox public key plus its own per-device key, encrypts the name, folder and contents, and uploads the result with a random id. The phone can't open what it just sealed. ([SPEC.md §6.2](../SPEC.md#62-sealing-on-the-sender))
2. **Wait on the server.** `ndesd` checks the structure only (size, header, chunk layout), never the contents, and stores the file. It holds no key that could open it. ([SPEC.md §8](../SPEC.md#8-storage-backends-and-deployment))
3. **Pull and ingest.** When the vault is unlocked, the Mac downloads each sealed file into a private scratch folder outside the vault, checks that it came from a paired, unrevoked device, authenticates every byte, and re-encrypts it under a fresh key as a normal vault object. Only then does it ask the server to delete it. ([SPEC.md §6.3](../SPEC.md#63-ingest-holds-vk))
4. **Live in the vault.** The object sits in `objects/<xx>/<id>.obj` in whatever folder you sync. The sync service sees a random name and a padded size.
5. **Read on the Mac.** Opening a file decrypts it into memory for the built-in viewer. Exporting writes a decrypted copy only after the whole file has been authenticated.

## Inside the vault folder

```text
MyVault/
├── vault.json                  public settings + the wrapped vault key
├── objects/
│   ├── 77/7755bb958c3308d5496a9f4e191b7e0f.obj
│   └── dd/dd81b69357d1e5bbfd092f5dd3add66f.obj
└── state/
    └── <id>.rec                device, revoke and tombstone records (114 bytes each)
```

- **`vault.json`** holds the Argon2id settings, a salt and the vault key wrapped by the passphrase-derived key. It's safe to be public, but it's what a guessing attack starts from (unless the vault is [bound to a Mac](security-model.md#bind-the-vault-to-this-mac)).
- **Objects** each carry their own random key, wrapped by a key derived from the vault key, plus the encrypted name and folder.
- **State records** are append-only and never conflict, so the vault works on dumb file sync with no locking and no central index. ([SPEC.md §4.8](../SPEC.md#48-state-records))

## Keys at a glance

```text
passphrase ──Argon2id──▶ KEK ──unwraps──▶ VK (vault key, 32 random bytes)
                                           │
              ┌────────────────────────────┼──────────────────────────────┐
              ▼                            ▼                              ▼
        K_wrap (per-file keys)    inbox X25519 key pair          K_auth per device
                                  (public half goes to           (given to each sender
                                   senders when pairing)           when pairing)
```

The recovery key is VK itself, plus a checksum. Changing the passphrase re-wraps VK, and VK never changes. The full table is in [SPEC.md §3](../SPEC.md#3-keys).

## Pairing

- **The Mac with the server:** the Mac requests access, both screens show the same six-digit code, and you approve it on the server page. The Mac gets an owner token.
- **A phone with the vault:** the Mac writes a device record into the vault (`ndes device add`) and shows a QR code holding the server address, the inbox public key and the phone's own sender key. The phone then requests an upload-only server token, which you approve the same way. ([SPEC.md §6.4](../SPEC.md#64-pairing-a-sender-ndes-device-add))
- **Giving a phone the vault key** (optional): the Mac shows a one-time QR code with a transfer key. It uploads the vault key to the server encrypted under that transfer key, and the phone fetches it once. The server never sees the transfer key. ([SPEC.md §8.1](../SPEC.md#81-storage-mode-vault-a-copy-on-the-server-for-reader-devices))

## Three implementations

The Go core is the reference. The Swift core was written independently from the spec and the test vectors, and a clean-room Python decryptor ([`tools/independent-decryptor/`](../tools/independent-decryptor/)) checks both from the outside. All three must agree byte for byte on [`testvectors/`](../testvectors/), and a differential fuzzer compares Go and Swift on mutated inputs. See [Development](development.md#test-vectors-fuzzing-and-the-independent-decryptor).

---

[← Security model](security-model.md) · [Docs index](index.md) · Next: [Development →](development.md)
