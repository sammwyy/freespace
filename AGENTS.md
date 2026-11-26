# freespace

Rust disk cleaner (Linux + Windows). `src/lib.rs` is the reusable engine (for a future GUI); `src/main.rs` + `src/ui/` are the clap CLI and the ratatui TUI.

## Commands
- Build: `cargo build --offline` (limited bandwidth: prefer crates already in `~/.cargo/registry`)
- Test: `cargo test --offline`
- Format: `cargo fmt` (`rustfmt.toml`: max_width 140)
- Lint: `cargo clippy --offline --all-targets -- -D warnings`
- Windows check: `cargo clippy --offline --target x86_64-pc-windows-gnu --all-targets -- -D warnings`
- CI (`.github/workflows/ci.yml`) runs fmt, clippy and tests on Linux and Windows; pushing a `v*` tag builds the static Linux (musl) and Windows binaries, creates the GitHub release with `SHA256SUMS`, and publishes to crates.io when the `CARGO_REGISTRY_TOKEN` secret is set.
- Releasing: bump `version` in `Cargo.toml`, commit, `git tag -a vX.Y.Z -m ...`, `git push --follow-tags`.
- Read-only smoke test: `cargo run --offline -- scan --details`

## Layout
- `detectors/`: one `Detector` per rule family; `catalog.rs` holds the declarative path rules.
- `engine.rs`: parallel scan, dedupe (generic rules lose to specific ones), in-use marking.
- `clean.rs`: executes steps; every delete goes through `safety::Guard::vet`.
- `tree.rs`: category > group > finding selection model shared by UIs.

## Rules
- Scanning must never modify anything. Cleaning tests must use throwaway fixtures (e.g. `--roots /tmp/fixture`), never real user data.
- No comments in code.
- Never leave a TUI test session running in the confirm screen; quit it explicitly. `Esc` followed by a key arrives as `Alt+key`.
