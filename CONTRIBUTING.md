# Contributing

send n\*des is a one-person project, built by AI for its owner. Issues and pull requests are welcome, but replies are best effort and there is no roadmap you can book a slot on.

## Before you open something

- **Security problem?** Don't open a public issue. Use a [private advisory](https://github.com/klppl/sendndes/security/advisories/new); see [SECURITY.md](SECURITY.md).
- **Bug or confusing docs?** [Open an issue](https://github.com/klppl/sendndes/issues/new/choose). Say which piece (Mac app, iPhone app, server, CLI, format), the version, and what you saw.
- **Idea?** Open an issue first, before writing code. Many "obvious" features are left out on purpose (multi-user, sharing, Windows). See [SPEC.md §1](SPEC.md#1-goals-and-non-goals).

## Pull requests

- Keep them small and about one thing.
- **The file format is frozen.** Anything that changes the bytes of a test vector, or which inputs are accepted or rejected, is a format change. It needs the owner's decision and a new format version ([SPEC.md §15](SPEC.md#15-freeze-rules)). Don't edit `testvectors/` by hand.
- Run the checks for what you touched. [docs/development.md](docs/development.md) has the commands. The minimum for Go is:

  ```bash
  gofmt -l . && go build ./... && go vet ./... && go test -race ./...
  ```

- Write docs the way the existing ones are written: plain words, short sentences, and no claim the code doesn't back up.

By contributing you agree that your work is released under [The Lagom License](LICENSE).
