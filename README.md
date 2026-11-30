# C1

**Be useful.** A fast, native, local-first, malleable AI OS built with [Exact](https://github.com/expo/exact), a pure-Rust Core (`c1-cored`) powered by `rpi-*` (`rpi-durable`, `rpi-ai`, `rpi-codemode` — our Rust port of [`@earendil-works/pi-*`](https://github.com/earendil-works/pi)), and a detached Rust Executor (`c1-execd`).

## Architecture at a glance

- **Client** (`client/`, `client/data/`): Native Exact UI (macOS first; Linux, Windows, iOS, Android, and Web later). Pure observer and commander; closing or reloading a Client never interrupts running work.
- **Core** (`crates/c1-cored/`, `crates/rpi-*`): Headless per-project durable Rust coordinator (`c1-cored`, `#![forbid(unsafe_code)]`) built on `rpi-durable`, `rpi-ai`, and deterministic `wasmi`/QuickJS Code Mode (`rpi-codemode`). Owns `project.sqlite`, single-writer epochs, project moves, and mandatory policy gates.
- **Executor** (`crates/c1-execd/`): Detached local and remote Rust daemon (`#![forbid(unsafe_code)]`) that persists running jobs on disk so builds, tests, and tools keep running across Client closes and Core relocations.

## Documents

- [Vision](docs/VISION.md) — living product direction
- [Architecture](docs/ARCHITECTURE.md) — clean-slate Path A technical specification (Client · Core · Executor)
- [Design](docs/DESIGN.md) — interaction, clarity, and accessibility principles
- [Security](docs/SECURITY.md) — security, credential, and authorization boundaries
- [Development](docs/DEVELOPMENT.md) — verification, fault-injection rules, and enforced lints
- [Ideas](docs/IDEAS.md) — future capabilities, orchestration, and hooks
- [Exact platform notes](docs/EXACT_PLATFORM_NOTES.md) & [Exact dev diary](docs/EXACT_DEV_DIARY.md) — preserved macOS/Exact/keyring lessons

Brand assets (`c1.svg`, `c1.png`, `c1.icns`) live in [assets/](assets/).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices and attributions live in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
