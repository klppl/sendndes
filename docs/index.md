# send n\*des docs

Everything about installing, running, trusting and building send n\*des. The [README](../README.md) is the short pitch, and the [website](https://klppl.github.io/sendndes/) has the illustrated tour and [guide](https://klppl.github.io/sendndes/guide/).

## Use it

| Doc | Read it when you want to… |
|---|---|
| [Getting started](getting-started.md) | install the Mac app, make a vault, and get your first file in and out |
| [Server setup](server-setup.md) | run the inbox server with Docker and Tailscale (or a Cloudflare Tunnel), update it, and fix it |
| [iPhone](iphone.md) | build the iPhone app, pair it by QR code, send from the share sheet, and optionally read the vault |
| [Command line](cli.md) | use `ndes` for everything the app does, plus verify, recover and manage devices |
| [FAQ](faq.md) | get a quick answer |

## Understand it

| Doc | What it covers |
|---|---|
| [Security model](security-model.md) | what is encrypted, what the host can see, what is not protected, the optional features and their cost |
| [Architecture](architecture.md) | the pieces, how they talk, and where a file goes |
| [SPEC.md](../SPEC.md) | the file format, key derivation, server API and threat model. This is the normative reference. |
| [SECURITY.md](../SECURITY.md) | how to report a vulnerability, plus details on the Mac session key, revocation and opening files in other apps |

## Work on it

| Doc | What it covers |
|---|---|
| [Development](development.md) | build, test, repo layout, test vectors, the fuzzer and the independent decryptor |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | how to file issues and pull requests |
| [Third-party notices](../THIRD_PARTY_NOTICES.md) | wordlist and Unicode data licences |

## Component references

These live next to the code they describe:

- [cmd/ndesd/DEPLOY.md](../cmd/ndesd/DEPLOY.md): the server reference (every flag and environment variable, systemd, the tokens file, limits)
- [cmd/ndesd/CLOUDFLARE.md](../cmd/ndesd/CLOUDFLARE.md): the server behind a Cloudflare Tunnel
- [app/README.md](../app/README.md): Mac app internals
- [ios/README.md](../ios/README.md): iPhone app internals and test status
- [swift/NdesCore/README.md](../swift/NdesCore/README.md): the Swift core library
- [testvectors/README.md](../testvectors/README.md): the shared test vectors

[Internal notes](internal/README.md) (product brief, design system, old plans) are for whoever builds the project.
