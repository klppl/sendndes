# Security

send n\*des was designed and written by AI and has not been audited by a human cryptographer. Read the note at the top of the [README](README.md) before trusting it with anything you can't lose.

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

**[Report a vulnerability](https://github.com/klppl/sendndes/security/advisories/new)** (GitHub private advisory)

Helpful to include:

- what is affected: the format ([SPEC.md](SPEC.md)), the Go core, the CLI (`ndes`), the inbox server (`ndesd`), the Mac app or the iPhone app
- the version or commit
- steps or a test vector that shows the problem

This is a one-person project, so replies are best effort. There is no bug bounty. Fixes go into the next release, and the advisory is published once a fixed version is out.

## Supported versions

Only the [latest release](https://github.com/klppl/sendndes/releases/latest) gets fixes.

## Passphrase cost and the Mac app's session key

The passphrase is stretched with Argon2id. New vaults use t=3 and 1 GiB of memory (about 2.5 s per unlock on an M1 Pro); older vaults (64 MiB) keep working as they are and are raised only when you confirm it (`ndes upgrade-kdf`, or "Upgrade vault protection" in the Mac app, which asks after an unlock). Older versions of send n*des (0.1.5 and earlier) and older `ndes` builds cannot open a raised vault, so update every Mac first. `vault.json` records the cost (within fixed bounds, [SPEC.md §4.2](SPEC.md)). Unlocking with the passphrase needs about 1 GiB of free memory on each machine that does it.

The Mac app runs that KDF once per unlock. It then keeps the vault key in memory and hands it to the `ndes` helper on stdin (`--vault-key-stdin`) for each job, and overwrites it when the app locks ([SPEC.md §4.6](SPEC.md)). The app already held the passphrase while unlocked, and the passphrase plus the public `vault.json` gives the same key, so this exposes nothing new to someone who can read the app's memory. Unlike a passphrase, the vault key cannot be changed with `passwd`, but a leaked passphrase cannot be fixed that way either once the host has an old copy of `vault.json`.

## Binding the vault to a Mac (optional)

Off by default. In the Mac app, Settings > Security > "Bind vault to this Mac" mixes a 32-byte secret kept in this Mac's Keychain into the key that wraps the vault key ([SPEC.md §4.7](SPEC.md)). A copy of the vault folder (a sync service, a backup, a stolen disk) then cannot be attacked by guessing passphrases at all: without the device secret, no passphrase opens `vault.json`. The recovery key still opens the vault anywhere, which is why turning binding on asks you to type it.

What it costs: the passphrase works only on that Mac. On another Mac, after reinstalling macOS, after the Keychain is reset or the "send n*des device key" item is deleted, you need the recovery key (then set a new passphrase, which removes the binding, and bind again if you want). Without the recovery key, losing the device secret loses the vault. Bound vaults are refused by older send n*des and `ndes` versions ("unsupported vault.json version 3").

Where the secret lives: the app offers it to the data-protection keychain as "this device only" (not in iCloud Keychain, backups or Migration Assistant). Today's ad-hoc signed build has no keychain entitlement, so the secret goes to the login keychain like the app's other items: never synchronized, but included in Time Machine backups of the login keychain (encrypted with your Mac login password) and moved by Migration Assistant. Malware running as you on an unlocked Mac can read it, as it can read anything else of yours (SPEC §7).

## In scope

Anything that breaks what [SPEC.md §7](SPEC.md) promises, for example:

- reading file contents, names or folder structure without the passphrase or recovery key
- tampering with a vault or an inbox upload without it being detected
- the inbox server, or anyone who only has an upload token, reading or deleting files
- pairing or token handling that lets an unapproved device connect

Things §7 already lists as not protected (malware on an unlocked device, weak passphrases, a host deleting or rolling back files, visible file counts, sizes and times) are not vulnerabilities, but ideas for improving them are welcome as normal issues.
