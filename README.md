# C1

**Be useful.** A fast, native, local-first, malleable AI OS built with [Exact](https://github.com/expo/exact), [`@earendil-works/pi-durable`](https://github.com/earendil-works/pi/tree/main/packages/durable) + `@earendil-works/pi-ai` + `@earendil-works/pi-codemode` on Node 26 Active LTS, and a detached Rust Executor (`c1-execd`).

## Architecture at a glance

- **Client** (`app/`, `crates/c1-client/`): Native Exact UI (macOS first; Linux, Windows, iOS, Android, and Web later). Pure observer and commander; closing or reloading a Client never interrupts running work.
- **Core** (`core/`): Headless per-project durable coordinator (`c1-cored`) on Node 26 using `pi-durable`, `pi-ai`, and deterministic QuickJS Code Mode. Owns `project.sqlite`, single-writer epochs, project moves, and mandatory policy gates.
- **Executor** (`crates/c1-execd/`): Detached local and remote Rust daemon (`#![forbid(unsafe_code)]`) that persists running jobs on disk so builds, tests, and tools keep running across Client closes and Core relocations.

## Documents

- [Vision](docs/VISION.md) — living product direction
- [Architecture](docs/ARCHITECTURE.md) — clean-slate Path A technical specification (Client · Core · Executor)
- [Design](docs/DESIGN.md) — interaction, clarity, and accessibility principles
- [Security](docs/SECURITY.md) — security, credential, and authorization boundaries
- [Development](docs/DEVELOPMENT.md) — verification, fault-injection rules, and enforced lints
- [Ideas](docs/IDEAS.md) — future capabilities, orchestration, and hooks
- [Exact platform notes](docs/EXACT_PLATFORM_NOTES.md) & [Exact dev diary](docs/EXACT_DEV_DIARY.md) — preserved macOS/Exact/keyring lessons

Brand assets (`c1.svg`, `c1.png`, `c1.icns`) and licensed Geist / Geist Mono fonts live in [assets/](assets/).
