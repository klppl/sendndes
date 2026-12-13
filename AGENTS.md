# Notes for coding agents

send n\*des is an end-to-end encrypted file vault: Go core, CLI and server, a Swift core, a Mac app and an iPhone app. It is made by AI for one person.

## Where things are

- **Product brief and design system:** [docs/internal/PRODUCT.md](docs/internal/PRODUCT.md) and [docs/internal/DESIGN.md](docs/internal/DESIGN.md). Design tooling (`.impeccable/`) that looks for `PRODUCT.md` and `DESIGN.md` should read them there. They are not in the repo root.
- **The format and threat model:** [SPEC.md](SPEC.md). It is normative.
- **User docs:** [docs/index.md](docs/index.md). **Build and test:** [docs/development.md](docs/development.md).
- **The website:** plain HTML in `docs/` (`index.html`, `guide/`, `privacy/`). Markdown in `docs/` is not published.

## Rules

- The file format is frozen. Don't change a test vector's bytes or which inputs are accepted ([SPEC.md §15](SPEC.md#15-freeze-rules)).
- When the spec is ambiguous, stop and ask the owner.
- Docs, the README and the site claim only what the code does, and never more than [SPEC.md §7](SPEC.md#7-threat-model).
- After touching docs or the site, run `python3 scripts/check-links.py .`.
