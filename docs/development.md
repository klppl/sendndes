# Development

How to build and test every piece of send n\*des, what lives where in the repo, and how the three implementations keep each other honest.

[← Architecture](architecture.md) · [Docs index](index.md) · Next: [FAQ →](faq.md)

## Requirements

- **Go 1.27.3** or newer, for the core, the CLI and the server.
- **Swift** (Xcode or the Command Line Tools), for the Mac app and the Swift core.
- **Xcode and a paid Apple Developer account**, for the iPhone app on a device.
- **Docker**, if you want to build the server image.
- **Python 3.9+** with `cryptography` and `argon2-cffi`, for the independent decryptor (optional).

Windows is not supported, and the Go code refuses to build there.

## Build

```bash
go build -o ndes ./cmd/ndes     # CLI
scripts/build-app.sh            # Mac app -> build/sendndes.app
scripts/build-linux.sh          # ndesd for linux amd64/arm64 + ndes for macOS -> dist/ (with SHA256SUMS)
docker build -t ndesd .         # server image
scripts/build-ios.sh install    # iPhone app, onto a connected phone (see docs/iphone.md)
```

- The default Mac build is ad-hoc signed, so its signature changes with every build and macOS may ask for Keychain access again. To keep it stable, sign with your own certificate:

  ```bash
  SIGN_IDENTITY="Apple Development: Your Name (TEAMID)" scripts/build-app.sh
  ```

- Touch ID unlock and the protected Keychain need a build with the keychain access group: set both `SIGN_IDENTITY` and `NDES_PROVISIONING_PROFILE`. Releases are built with `scripts/release-mac.sh` (Developer ID, notarized). See [app/README.md](../app/README.md).
- Release binaries are built with `CGO_ENABLED=0` and `-trimpath`. `build-linux.sh` refuses a binary that carries the test-only `ndes_testkdf` tag.

## Test

```bash
go test ./...                    # core, CLI, server
go test -race ./...              # the same with the race detector
scripts/test-app.sh              # Mac app core tests (builds a real ndes and a loopback ndesd first; a few minutes)
scripts/build-ios.sh test        # iPhone SenderCore tests on macOS + unsigned simulator and device builds
(cd swift/NdesCore && ./scripts/test.sh)   # Swift core against the test vectors
```

The vault test vectors use the production Argon2id cost, so some suites need about 1 GiB of memory per run and take a while.

Before calling Go work done:

```bash
gofmt -l . && go build ./... && go vet ./... && go test -race ./...
```

## Repo layout

```text
.
├── core/                    Go reference implementation of the format (library)
├── cmd/
│   ├── ndes/                CLI
│   └── ndesd/               inbox server, its admin page (web/), DEPLOY.md, CLOUDFLARE.md
├── app/                     Mac app (SwiftPM): AppCore logic, sendndes UI, tests
├── ios/                     iPhone app: SenderCore logic, SenderUI screens, App and ShareExtension entry points
├── swift/
│   ├── NdesCore/            Swift implementation of the format, used by both apps
│   └── interop/             Go ↔ Swift interop results
├── testvectors/             shared positive and negative vectors (generated, never hand-edited)
├── tools/
│   ├── independent-decryptor/   clean-room Python decoder and validator
│   └── fuzz/                differential fuzzer, Go core vs Swift NdesCore
├── scripts/                 build, release, test and icon scripts
├── audit/                   AI security audit reports and the threat model
├── docs/                    the website (HTML) and these docs (Markdown)
│   └── internal/            product brief, design system, old plans
├── Dockerfile               server image (distroless, pinned by digest)
├── docker-compose.yml       the supported way to run the server
└── SPEC.md                  the format and architecture spec
```

## Test vectors, fuzzing and the independent decryptor

The format is checked three ways, by three implementations written separately.

### Test vectors

[`testvectors/`](../testvectors/) holds positive vectors (every key, nonce and byte of a vault, objects, an inbox file, state records) and negative vectors that must be rejected with a given error class. They are generated deterministically by Go test code behind a build tag:

```bash
go test -tags ndes_testvectors -run TestGenerateVectors ./core
```

Don't edit them by hand. Regenerating them changes committed bytes, which is a format change ([SPEC.md §15](../SPEC.md#15-freeze-rules)). Details: [testvectors/README.md](../testvectors/README.md).

### Independent decryptor (Python)

A clean-room decoder written from `SPEC.md` alone, to check Go and Swift from the outside:

```bash
python3 -m venv "$TMPDIR/ndes-pyvenv"
"$TMPDIR/ndes-pyvenv/bin/pip" install cryptography argon2-cffi
"$TMPDIR/ndes-pyvenv/bin/python" tools/independent-decryptor/test_vectors.py
```

See [tools/independent-decryptor/README.md](../tools/independent-decryptor/README.md).

### Differential fuzzer (Go vs Swift)

Mutates inputs and checks that the Go core and the Swift core accept the same ones, produce the same output and report the same error class:

```bash
swift build -c release --package-path tools/fuzz/swift-harness --scratch-path "$TMPDIR/ndes-fuzz/swift"
(cd tools/fuzz/go-fuzzer && go build -o "$TMPDIR/ndes-fuzz/fuzzer" .)
(cd tools/fuzz/go-fuzzer && "$TMPDIR/ndes-fuzz/fuzzer" -worker "$TMPDIR/ndes-fuzz/swift/release/SwiftHarness")
```

The expected end is `Total mismatches: 0`. `tools/fuzz/go-fuzzer` is its own Go module, so `go test ./...` at the root doesn't include it. See [tools/fuzz/README.md](../tools/fuzz/README.md).

## Rules for changing things

- **The format is frozen.** Anything that changes a vector's bytes, or which inputs are accepted or rejected, needs a new format version and the owner's decision ([SPEC.md §15](../SPEC.md#15-freeze-rules)).
- **Use only the primitives in SPEC §2.** No new algorithms, no hand-rolled nonce logic, no skipped AAD ([SPEC.md §10](../SPEC.md#10-implementation-rules-for-the-ai-writing-the-code)).
- **When the spec is ambiguous, stop and ask.** Don't pick an interpretation silently.
- **Docs claim only what the code does.** The site, the README and these docs must not promise more than [SPEC.md §7](../SPEC.md#7-threat-model).

Contributing: [CONTRIBUTING.md](../CONTRIBUTING.md).

## The website

The site is plain HTML and CSS in `docs/` (`index.html`, `guide/`, `privacy/`), with no build step. [`.github/workflows/pages.yml`](../.github/workflows/pages.yml) publishes it to GitHub Pages when `docs/` changes on `main`. The Markdown files in `docs/` are left out of the published site; GitHub renders them in the repo instead. To check every link and anchor in the README, these docs and the site (relative links, `blob/main` links checked against your working tree, and external URLs):

```bash
python3 scripts/check-links.py .
```

To preview the site locally:

```bash
python3 -m http.server -d docs 8000
```

---

[← Architecture](architecture.md) · [Docs index](index.md) · Next: [FAQ →](faq.md)
