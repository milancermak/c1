# C1

A fast, native, local-first, malleable AI OS.

## Architecture

C1 is split into three decoupled components:

- **Client** — the UI layer, currently supporting macOS, Web, and Linux for now. iOS & Android coming soon.
- **Core** (`c1-cored`) — the durable project coordinator that owns state, sessions, approvals, and model orchestration.
- **Executor** (`c1-execd`) — the detached tool daemon that runs workspace and command operations locally or remotely.

Core and Executor are standalone Rust binaries and can run nearly anywhere — on your laptop, a remote server, or in a container.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices and attributions live in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
