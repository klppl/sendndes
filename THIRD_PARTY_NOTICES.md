# Third-party notices

send n\*des itself is under [The Lagom License](LICENSE). It bundles data from other sources, used under these licences. The data lives in [`swift/NdesCore/Sources/NdesCore/PassphraseData/`](swift/NdesCore/Sources/NdesCore/PassphraseData/) and is shared by the Go and Swift passphrase checks.

## Passphrase wordlists

- **EFF large wordlist** (`eff-large.txt`). [EFF's large wordlist](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases) by Joseph Bonneau for the Electronic Frontier Foundation, licensed under [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). The bundled list removes the dice-roll columns and four hyphenated entries, and keeps the remaining words in their original order. It is used to generate passphrases and to estimate the strength of typed ones.
- **Common passwords** (`common-passwords.txt`). The [XATO 10,000 most frequent passwords from SecLists](https://github.com/danielmiessler/SecLists/blob/2e3e92569043d24297ca6c35070078e5cf41651e/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt), derived from Mark Burnett's 2015 public-domain dataset.
- **Swedish words** (`swedish-words.txt`). A curated Swedish word list used by the strength estimate.

## Unicode data

The strength estimate lowercases and classifies letters with shared Unicode 17 simple lowercase mappings and letter categories (`unicode-letters.txt`). Unicode data is used under the [Unicode License v3](swift/NdesCore/Sources/NdesCore/PassphraseData/LICENSE-Unicode). Copyright © 1991-2026 Unicode, Inc.

## Libraries

The Go and Swift dependencies keep their own licences. See [`go.mod`](go.mod), [`swift/NdesCore/README.md`](swift/NdesCore/README.md#dependencies) and each package's own `LICENSE`.
