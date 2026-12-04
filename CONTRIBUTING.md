# Contributing to BinStudio

Thanks for wanting to help. This document covers how to set up a local development environment, architectural boundaries you must preserve, verification gates, and how pull requests are merged.

By participating you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Bug report**: open an issue with the bug report template, or comment on an existing report.
- **Feature proposal**: open an issue with the feature request template or start a topic in [GitHub Discussions](https://github.com/JungHoonGhae/binstudio/discussions) before writing a large change so we can align on design first.
- **Small fixes** (typos, broken links, targeted bug fixes) can go straight to a pull request without a prior issue.
- Check issues labeled `good first issue` if you are looking for an entry point.

## Development setup

- **Toolchain**: Rust `1.95.0` (pinned by `rust-toolchain.toml` with `rustfmt` and `clippy`).
- **Linux system packages** (for building `binstudio-app` on Ubuntu/Debian):
  `pkg-config`, `clang`, `libxkbcommon-dev`, `libwayland-dev`, `libxcb-shape0-dev`, `libxcb-xfixes0-dev`, `libxcb-render0-dev`, `libfontconfig1-dev`, `fonts-dejavu-core`.
- **Optional oracle & benchmark tools**: `clang` (used by `binstudio-oracle` for syntax verification and Mach-O/COFF builds), `x86_64-linux-gnu-gcc` or Docker `rust:1.95` for ELF cross-targets.

```sh
cargo test --workspace --locked
cargo run --release -p binstudio-cli -- --help
cargo run --release -p binstudio-app -- /path/to/binary
```

## Workspace layout and architectural boundaries

Nine Cargo crates live under `crates/`:

```
crates/binstudio-loader      Read-only Mach-O/ELF/PE parsing, function seeding, strings, xrefs (headless)
crates/binstudio-ir          ARM64/x86_64 lifting, callgraph SCC, Braun SSA, ABI/flag folding (headless)
crates/binstudio-decompile   TIE types, control-flow structuring, C AST & line-to-RVA map (headless)
crates/binstudio-db          BinDb reactive snapshots, .bst JSONL WAL, undo/redo, cache (headless)
crates/binstudio-cfg-layout  Sugiyama orthogonal CFG layout and LOD metrics (headless)
crates/binstudio-mcp         rmcp 3.12 server (stdio + loopback HTTP), 14 tools, security checks (headless)
crates/binstudio-cli         CLI executable (`binstudio`) with 1:1 MCP tool parity (headless)
crates/binstudio-oracle      Multi-arch C corpus builder and regression scorer (`binstudio-oracle`, headless)
crates/binstudio-app          GPU studio (`binstudio-app`) built with eframe/egui 0.38 and wgpu 30
```

Read `AGENTS.md`, `GLOSSARY.md`, and `docs/adr/` before modifying loader, IR, UI, or MCP interfaces. Keep `spikes/` untouched and excluded from workspace members.

### Non-negotiable dependency and licensing rules

1. **Headless isolation**: the 8 non-UI crates (`binstudio-loader`, `binstudio-ir`, `binstudio-decompile`, `binstudio-db`, `binstudio-cfg-layout`, `binstudio-mcp`, `binstudio-cli`, `binstudio-oracle`) must have zero dependency edges to `wgpu`, `eframe`, `egui`, or `winit`.
2. **System fonts only**: `epaint_default_fonts` must never appear in `Cargo.lock` (`egui_system_font_provider` handles OS fonts cleanly without bundled fonts).
3. **MSRV & `parlance` lock**: preserve `parlance = "=0.1.1"` in `Cargo.lock` so the workspace continues building cleanly on Rust `1.95.0`.
4. **License compatibility (`MIT OR Apache-2.0`)**: every direct and transitive runtime dependency must satisfy [deny.toml](deny.toml) with zero mandatory copyleft (`GPL`, `AGPL`, `LGPL`, `MPL-2.0`) dependencies.

## Checks and oracle verification

Run the full CI-parity gate before pushing:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

If your changes touch `binstudio-loader`, `binstudio-ir`, or `binstudio-decompile`, also run the automated regression oracle to confirm zero metric regressions or placeholder failures:

```sh
cargo build --release -p binstudio-oracle -p binstudio-cli --locked
./target/release/binstudio-oracle build --corpus bench/oracle/corpus --out target/oracle-bin
./target/release/binstudio-oracle run --manifest target/oracle-bin/corpus-manifest.json --out target/oracle-bin/oracle-report.v1.json
./target/release/binstudio-oracle compare benchmarks/oracle-report.v1.json target/oracle-bin/oracle-report.v1.json --max-drop 0.002
```

## Pull requests

1. Branch off `main` (`git checkout -b feat/short-description` or `fix/short-description`).
2. Keep pull requests focused on one logical change.
3. Format the pull request title using [Conventional Commits](https://www.conventionalcommits.org/) with a lowercase subject (`feat(ir): ...`, `fix(loader): ...`, `improvement(ui): ...`, `docs: ...`, `refactor: ...`, `perf: ...`, `test: ...`, `ci: ...`, `chore: ...`). This is enforced by `.github/workflows/pr-title.yml`.
4. Fill out `.github/PULL_REQUEST_TEMPLATE.md` (`What`, `Why`, `How to test`, and checklist), link the tracking issue (`Refs #...` or `Closes #...`), and wait for all CI jobs (`verify`, `licenses`, and `pr-title`) to pass.

## Licensing

BinStudio is dual-licensed under `MIT OR Apache-2.0`. By submitting a contribution, you agree that your contribution is licensed under both the [MIT License](LICENSE-MIT) and the [Apache License, Version 2.0](LICENSE-APACHE) (inbound = outbound) with no separate CLA or ICLA required.
