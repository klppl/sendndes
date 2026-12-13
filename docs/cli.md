# Command line

A reference for `ndes`, the command-line tool. It does everything the Mac app does, and adds verify, recover, change passphrase, and pairing and revoking devices. It runs on macOS and Linux.

[← iPhone](iphone.md) · [Docs index](index.md) · Next: [Security model →](security-model.md)

## Get it

There is no separate download. Build it from a clone of the repo (you need Go 1.27.3 or newer):

```bash
git clone https://github.com/klppl/sendndes && cd sendndes
go build -o ndes ./cmd/ndes
```

`scripts/build-linux.sh` builds Linux binaries of `ndes` and `ndesd` into `dist/`. The Mac app ships its own copy of `ndes` as a helper.

## Everyday commands

| Command | What it does |
|---|---|
| `ndes init <vault-dir>` | Create a vault and print the recovery key. |
| `ndes add <file>` | Encrypt a file into the vault. `--dir` and `--name` choose where it goes and what it's called. A symlink is refused. |
| `ndes ls` | List files. `--dir` picks a folder. |
| `ndes get <id-or-path> -o <out>` | Decrypt a file. It's written to a temp file and moved into place only once the whole file is authenticated, never inside the vault. |
| `ndes rm <id>` | Delete a file and record a tombstone, so a replayed upload of it is refused. Cloud trash and version history keep copies of the encrypted file. |
| `ndes verify` | Read and authenticate every file and state record. |

## Inbox and server

| Command | What it does |
|---|---|
| `ndes pull --server <url> --token-stdin` | Download sealed files from an `ndesd` server, authenticate and ingest them, then delete them from the server. `--token-file <f>` reads the token from a 0600 file instead. |
| `ndes ingest --inbox <dir>` | Ingest sealed inbox files (`.inb`) from a folder. |
| `ndes push --server <url> --token-stdin` | Mirror the vault, still encrypted, to a server in storage mode vault. It needs no passphrase. `--dry-run` shows the plan. It stops before deleting most of the server's copy unless `--allow-mass-delete` is given. |

## Devices

| Command | What it does |
|---|---|
| `ndes device add --label <name> --server <https-url>` | Pair a sender: write its device record and print its pairing payload once. Treat the payload like a password. |
| `ndes device list` | List sender devices. |
| `ndes device revoke <id-or-label>` | Revoke a sender. The vault then refuses everything it sealed, including files already waiting on the server. |

## Keys and recovery

| Command | What it does |
|---|---|
| `ndes passwd` | Change the passphrase. The vault key and the recovery key stay the same. |
| `ndes recovery-key` | Print the recovery key (needs the passphrase). |
| `ndes recover <vault-dir>` | Rebuild `vault.json` from the recovery key, with a new passphrase. |
| `ndes bind` / `ndes unbind` | Bind `vault.json` to a device key, or remove the binding. Normally done by the Mac app (Settings → Security). |

## Common flags

| Flag | Meaning |
|---|---|
| `--vault <dir>` | The vault directory. Default: `$NDES_VAULT`, then the current directory. |
| `--passphrase-stdin` | Read passphrases from stdin, one per line, instead of prompting. |
| `--generate-passphrase` | Generate a new passphrase and show it once (`init`, `passwd`, `recover`). |
| `--json` | Machine-readable output, where a command offers it. |

New passphrases must pass a strength check: at least 12 characters and an estimated 60 bits, or four or more distinct words from the EFF list. Generated passphrases are six EFF words, about 77 bits.

Run `ndes --help` for the rest, including the flags the Mac app uses to hand its helper a session key.

## Examples

Create a vault and add a file:

```bash
ndes init ~/Vault
ndes add --vault ~/Vault ~/Downloads/passport.pdf --dir Documents
ndes ls --vault ~/Vault --dir Documents
```

Pull from the inbox server with a token kept in a file:

```bash
export NDES_VAULT=~/Vault
ndes pull --server https://inbox.example.ts.net --token-file ~/.config/ndes/token
ndes verify
```

---

[← iPhone](iphone.md) · [Docs index](index.md) · Next: [Security model →](security-model.md)
