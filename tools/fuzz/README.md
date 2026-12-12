# Differential fuzzer (Go core vs Swift NdesCore)

Mutates the files in `testvectors/` and checks that the Go library and the Swift library accept and reject exactly the same inputs (SPEC §10 rule 10, D-Q6). When both accept, it also checks that both produce the same output.

## Provenance (read this first)

This is the REVIEWER's library-mode harness as it was on disk in `/tmp/valv-reviewer/` on 2026-10-19. The files there were last modified at 17:09–17:19, which is **before** the F1 commits (`60de820`, `7be08af`, 20:53–20:54). So this is most likely the round-1 harness, not the F1 version:

- It still contains the helpers TASKS.md F1 says were removed: `metaSummary` (metadata compared as a SHA-256 over `name|dir|mtime|mime|rev|size`), `fileIDFromBytes` and `hexDecode` in the Swift worker. Outputs are compared as SHA-256 digests, not byte for byte.
- The **CLI mode** reported in F1 (2,000 cases running the real `ndes` CLI and `ndes-swift-tool` as subprocesses) is not here. It was not found anywhere under `/tmp`. It is lost and would have to be rewritten.

Changes made when committing: the hard-coded paths (`/Users/...`, `/tmp/valv-reviewer/...`) were replaced with relative paths and two flags (`-worker`, `-repo`). Nothing else changed. A one-off debug file (`test-idemp.go`) and build outputs were not committed.

No secrets: the only key in the code is the test-vector VK, which is public in `testvectors/vectors.json`.

## How it calls each implementation

Format v4 (ported in December 2026):

- **Go:** in-process calls to `github.com/klppl/sendndes/core` (via a `replace` to this repo): `ParseConfig`, metadata decoding, `DecryptObject`, `IngestInbox` (then `DecryptObject` of the result under its ingest id), `DecodeRecoveryKey`, `ParseObjectPath`, `ParseInboxName`, `CheckAlreadyIngested`, `OpenRecord`.
- **Swift:** one long-running `SwiftHarness` process linked against `swift/NdesCore`, started as `SwiftHarness <vk hex> <testvectors dir>`. The Go side writes `[cmd byte][u32 big-endian length][payload]` to its stdin and reads `[status byte][u32 length][data]` from its stdout. Commands: 1 `VaultConfig.parse`, 2 `Metadata.parse`, 3 `vault.decryptObject`, 4 `vault.ingest` (then decrypt), 6 `Vault(recoveryKey:)`, 7 `FileID(objectPath:)`, 8 `FileID(inboxPath:)` (a bare `<id>.inb`), 9 `vault.compareIngested`, 10 `vault.openRecord`. On a rejection the harness returns the error's vector class; the Go side compares it with its own (`-classes=false` turns that off).
- Both sides use the VK from `testvectors/vectors.json` and the vault state of `testvectors/state/`, so there is no Argon2id in the loop. Inbox cases also mutate `device_id` and draw from the inbox and record negatives (unknown, revoked, tombstoned). The RNG seed is `-seed` (default `0x5EED`), so runs are repeatable.

## Run

From the repo root (needs Go and Swift; Swift fetches `swift-sodium`, the existing NdesCore dependency, if it is not cached):

```bash
swift build -c release --package-path tools/fuzz/swift-harness --scratch-path "$TMPDIR/ndes-fuzz/swift"
(cd tools/fuzz/go-fuzzer && go build -o "$TMPDIR/ndes-fuzz/fuzzer" .)
(cd tools/fuzz/go-fuzzer && "$TMPDIR/ndes-fuzz/fuzzer" -worker "$TMPDIR/ndes-fuzz/swift/release/SwiftHarness")
```

`-repo` defaults to `../../..` (the repo root, seen from `go-fuzzer/`). Expected end: `Total mismatches: 0`. Last run on 2026-12-12 (format v4): seeds 1–12, 27,000 inputs each (324,000 in all), 0 mismatches in acceptance, output and error class.

`tools/fuzz/go-fuzzer` is its own Go module, so `go test ./...` at the repo root does not include it.
