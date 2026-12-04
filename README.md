<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg" />
  <img alt="hexveil: Zero-Java GPU reverse engineering studio for humans and AI" src="assets/banner-light.svg" width="100%" />
</picture>

# Zero-Java GPU reverse engineering studio<br>where humans and AI read binaries live

Turn compiled Mach-O, ELF, and PE binaries without source code into readable C in under a second.
Explore them in a free (`MIT OR Apache-2.0`) 60fps desktop studio, or connect Claude Code, Codex,
or Cursor over MCP so you and an AI agent work on the exact same screen live in one frame.

> Private v0.1 release candidate (`rust-toolchain.toml` = `1.95.0`). Repository stays private until owner sign-off.

</div>

## What you can do with hexveil

- **Audit an unknown binary or third-party SDK in seconds.** Drop in a vendor library, CLI tool, or unfamiliar executable on macOS, Linux, or Windows and inspect its functions, strings, cross-references, and readable C immediately without waiting minutes for a JVM startup or buying a commercial seat.
- **Let AI coding agents read compiled binaries live.** Connect Claude Code, Codex, or Cursor over MCP so an agent can trace call graphs, explain logic, rename variables, and write comments while the 60fps desktop window updates live in one frame.
- **Debug crashes and legacy native binaries when source code is gone.** Inspect stripped production executables, C/C++/Rust extensions, or archived vendor deliverables using structured C pseudocode alongside synchronized disassembly and an interactive control-flow graph.
- **Automate binary inspection in CI or over SSH.** Run the exact same engine as a single headless, zero-GPU binary (`hexveil ... --json` or `export-c`) inside Docker containers, CI checks, or remote shells.

## Why hexveil

- **Zero-Java, pure Rust speed.** No JVM heap tuning or C++ decompiler daemon: indexes a `134.82 MiB` single-arch `clang-arm64` binary (`142,371` functions) in `220.20 ms` on 16 threads (`700.87 ms` single-threaded).
- **60fps GPU-native 3-panel desktop studio.** Built on `eframe`/`egui 0.38` and `wgpu 30` with OS system fonts (Unicode, CJK, and IME text input), smooth orthogonal CFG navigation, and virtualized `f64` code views kept synchronized to a single cursor.
- **Human + AI collaboration backed by `.hxv` WAL.** Source binaries open strictly read-only; renames, types, comments, and atomic undo history append to `.hxv` JSONL logs over wait-free snapshots (`14` bounded MCP tools).
- **Honest v0.1 scope.** Clean-room ARM64/x86_64 C decompilation is verified by an automated `42`-binary (`366`-function) C regression oracle across `-O0` and `-O2`; v0.1 does not claim feature parity with 20-year mature decompilers on complex C++ class hierarchies or heavy obfuscation.

## Performance at a glance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/benchmarks-light.svg" />
  <img alt="hexveil vs Ghidra 12.2 and radare2 6.1.6 benchmark multipliers on Apple M4 Max" src="assets/benchmarks-light.svg" width="100%" />
</picture>

Measured on an Apple M4 Max (`16` logical CPUs, `64.0 GiB` RAM, ARM64 Mach-O targets) across `1` warmup + `5` timed trials with 20 ms PGID RSS sampling including child processes:

| Workload | `hexveil` | Baseline | Measured gain |
| :--- | :--- | :--- | :--- |
| Cold parse (`clang-arm64`, `134.8 MiB`) | `66.1 ms` (`221 MiB`) | `Ghidra 12.2`: `18.85 s` (`r2`: `9.27 s`) | **`285.3x` faster** (`140.2x` vs `r2`) |
| Full index (`cargo-clippy`, `1.08 MiB`) | `32.2 ms · 6.8 MiB` (`16T`) | `Ghidra 12.2 (2G)`: `6.31 s · 874 MiB` | **`196.1x` faster · `128.9x` less RAM** |
| Full index (`cargo`, `29.8 MiB`) | `67.0 ms · 125 MiB` (`16T`) | `r2 aaa`: `114.85 s · 1.51 GiB` (`Ghidra`: `>180s` timeout, `17.2 GiB`) | **`1,713.6x` faster · `12.1x` less RAM** (`137.5x` vs `Ghidra`) |
| Full index (`mise`, `81.0 MiB`) | `172.8 ms · 325 MiB` (`16T`) | `r2 aaa`: `296.35 s · 3.90 GiB` (`Ghidra`: `>300s` timeout, `20.4 GiB`) | **`1,714.7x` faster · `12.0x` less RAM** (`62.7x` vs `Ghidra`) |
| Full index (`clang-arm64`, `134.8 MiB`) | `220.2 ms · 436 MiB` (`16T`) | `Ghidra 12.2` / `r2`: `>300s` timeout (`17.0` / `4.7 GiB`) | **`>1,362.4x` faster · `39.1x` less RAM** (vs `Ghidra 2G`) |
| Top-50 decompile (`cargo-clippy`, `1.08 MiB`) | `416.5 ms · 90.4 MiB` (`16T`) | `Ghidra 12.2 (2G)`: `7.69 s · 1,113 MiB` | **`18.5x` faster · `12.3x` less RAM** |

<details>
<summary><b>Full 3-tier macOS, Linux cgroup v2, and C quality oracle tables</b></summary>

### Host macOS raw medians ([benchmarks/bench-manifest.json](benchmarks/bench-manifest.json))

| Target (ARM64 Mach-O) | Tool / Config | B1: Parse Only | B2: Full Analysis | B3: Top-50 Decompile | Peak PGID RSS (Max) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`cargo-clippy`** (`1.08 MiB`, 163 fns) | `hexveil` (16T) | 33.45 ms | 32.19 ms | 416.46 ms | 90.39 MiB (B2: 6.78 MiB) |
| | `hexveil` (1T) | 33.45 ms | 37.13 ms | 1,570.30 ms | 51.38 MiB (B2: 6.30 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 2,808.60 / 2,851.54 ms | 6,310.97 / 6,420.98 ms | 7,689.55 / 7,772.59 ms | 1,112.78 / 1,252.14 MiB |
| | `radare2 6.1.6` | 115.40 ms | `aa` 348.20 ms / `aaa` 723.01 ms | `pdc` 672.27 ms | 38.56 MiB |
| **`cargo`** (`29.79 MiB`, 35,440 fns) | `hexveil` (16T) | 26.59 ms | 67.02 ms | 1,740.33 ms | 436.98 MiB (B2: 125.28 MiB) |
| | `hexveil` (1T) | 26.59 ms | 220.52 ms | 12,638.23 ms | 325.22 MiB (B2: 122.42 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 5,934.78 / 5,865.18 ms | timeout (>180s) | skipped | 17,231.36 / 14,623.00 MiB |
| | `radare2 6.1.6` | 849.67 ms | `aa` 75.44s / `aaa` 114.85s | `pdc` 82.07s | 1,514.08 MiB |
| **`mise`** (`81.04 MiB`, 99,637 fns) | `hexveil` (16T) | 33.94 ms | 172.83 ms | 2,028.45 ms | 785.36 MiB (B2: 325.31 MiB) |
| | `hexveil` (1T) | 33.94 ms | 544.17 ms | 16,361.34 ms | 701.48 MiB (B2: 318.17 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 8,043.52 / 8,100.27 ms | timeout (>300s) | skipped | 20,400.86 / 20,177.84 MiB |
| | `radare2 6.1.6` | 7,057.56 ms | `aa` 188.01s / `aaa` 296.35s | `pdc` 208.83s | 3,904.50 MiB |
| **`clang-arm64`** (`134.82 MiB`, 142,371 fns) | `hexveil` (16T) | 66.08 ms | 220.20 ms | 7,635.49 ms | 1,981.52 MiB (B2: 435.66 MiB) |
| | `hexveil` (1T) | 66.08 ms | 700.87 ms | 36,872.96 ms | 1,579.80 MiB (B2: 429.80 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 18,851.92 / 19,108.16 ms | timeout (>300s) | skipped | 17,033.95 / 18,745.23 MiB |
| | `radare2 6.1.6` | 9,265.57 ms | `aa`/`aaa` timeout (>300s) | `pdc` timeout (>300s) | 4,727.69 MiB |

Methodology notes:
- `Ghidra 12.2` ran via `analyzeHeadless` with OpenJDK `25.0.5.0.3` and stock default analyzers (no selective analyzer pruning). Universal `clang` was thin-sliced with `lipo -thin arm64`.
- `radare2 6.1.6` `B3` runs `aa` plus `af; pdc`; `pdc` produces non-SSA pseudo-disassembly rather than SSA C pseudocode.
- `hexveil` B3 peak RSS on `clang-arm64` reflects materializing `176.67 MiB` (`185,256,846 B`) of C output across its 50 largest functions. See [benchmarks/README.md](benchmarks/README.md) to reproduce locally.

### Linux ARM64 ELF `cgroup v2` Peak Memory (`rust:1.95` Docker)

Measured via `/sys/fs/cgroup/memory.peak` across 1 warmup + 3 timed trials:

| ELF Target | B1 Parse (`internal` / `memory.peak`) | B2 Index 16T (`internal` / `memory.peak`) | B2 Index 1T (`internal` / `memory.peak`) | B3 Top-50 16T (`internal` / `memory.peak`) | B3 Top-50 1T (`internal` / `memory.peak`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `rustc` (`2.23 MiB`, 648 fns) | 1.42 ms / 10.16 MiB | 4.13 ms / 13.14 MiB | 4.20 ms / 13.02 MiB | 102.22 ms / 49.39 MiB | 924.97 ms / 20.59 MiB |
| `cargo` (`38.73 MiB`, 39,577 fns) | 15.22 ms / 28.76 MiB | 76.51 ms / 99.93 MiB | 280.77 ms / 76.53 MiB | 1,977.91 ms / 491.66 MiB | 16,778.73 ms / 242.73 MiB |
| `librustc_driver-*.so` (`106.50 MiB`, 77,455 fns) | 39.56 ms / 62.15 MiB | 172.42 ms / 195.06 MiB | 493.85 ms / 170.74 MiB | 22,025.07 ms / 2,889.29 MiB | 140,824.28 ms / 1,533.46 MiB |

### Automated Decompiler Quality Oracle ([benchmarks/oracle-report.v1.json](benchmarks/oracle-report.v1.json))

Scored by `hexveil-oracle` against `42` stripped binaries (`366` functions across `arm64-macho`, `x86_64-elf`, `x86_64-pe` in [bench/oracle/corpus/](bench/oracle/corpus/)) against DWARF (`gimli`), PDB (`pdb2`), `clang -Xclang -ast-dump=json`, and `clang -fsyntax-only`:

| Metric | `-O0` Gate | `-O0` Measured | `-O2` Gate | `-O2` Measured |
| :--- | ---: | ---: | ---: | ---: |
| `func_boundary_f1` | >= 0.99 | **1.0000** | >= 0.96 | **0.9945** |
| `cfg_block_recall` | >= 0.99 | **0.9913** | >= 0.95 | **0.9872** |
| `cfg_edge_recall` | >= 0.98 | **0.9880** | >= 0.94 | **0.9703** |
| `callgraph_edge_f1` | >= 0.99 | **1.0000** | >= 0.96 | **0.9888** |
| `abi_arity_accuracy` | >= 0.97 | **0.9945** | >= 0.92 | **0.9945** |
| `branch_cond_accuracy` | >= 0.95 | **0.9799** | >= 0.90 | **0.9597** |
| `spurious_goto_per_fn` | <= 0.05 | **0.0328** | <= 0.35 | **0.1436** |
| `cyclomatic_ratio_median` | 0.95..1.15 | **1.0000** | <= 1.35 | **1.0000** |
| `c_syntax_validity_rate` | 1.00 | **1.0000** | 1.00 | **1.0000** |
| `placeholder_failures` | 0 | **0** | 0 | **0** |

```sh
cargo build --release -p hexveil-oracle -p hexveil-cli --locked
./target/release/hexveil-oracle build --out target/oracle-bin --manifest target/oracle-bin/corpus-manifest.json
./target/release/hexveil-oracle run --manifest target/oracle-bin/corpus-manifest.json --out target/oracle-bin/oracle-report.v1.json
./target/release/hexveil-oracle compare benchmarks/oracle-report.v1.json target/oracle-bin/oracle-report.v1.json --max-drop 0.002
```

</details>

## Getting started

Requirements: Rust `1.95.0` (managed by `rust-toolchain.toml`).

```sh
cargo build --release --workspace --locked
```

### Launch the GPU desktop studio

```sh
cargo run --release -p hexveil-ui -- /path/to/binary --wal sample.hxv
```

By default, `hexveil-studio` starts an embedded authenticated loopback MCP server and writes a `0600` discovery file under `~/.hexveil/sessions/<pid>.json` so any AI coding agent can attach to the open session live. Pass `--no-mcp` to disable the listener.

### Run the headless CLI or connect an MCP agent

```sh
# Inspect functions, search strings, or decompile into C
./target/release/hexveil funcs /path/to/binary --sort size --limit 25
./target/release/hexveil strings /path/to/binary --query "http" --limit 25
./target/release/hexveil decompile /path/to/binary 0x100001000 --project sample.hxv

# Annotate functions and export clean C + types header
./target/release/hexveil --project sample.hxv overlay rename-fn /path/to/binary 0x100001000 parse_header
./target/release/hexveil --project sample.hxv export-c /path/to/binary -o ./out_c

# Connect Claude Code, Codex, or Cursor over stdio MCP (or bridge to a running studio window)
./target/release/hexveil mcp /path/to/binary --workspace-root /allowed/dir --stdio
./target/release/hexveil mcp-bridge --latest
./target/release/hexveil attach --latest --list-tools
```

<details>
<summary><b>Workspace architecture, compiler internals, and 14 MCP tools</b></summary>

### 9-crate architecture

`hexveil-ui` is the sole crate permitted to depend on `wgpu`, `eframe`, `egui`, or `winit`; the other eight crates stay 100% headless (`spikes/` holds archived prototypes excluded from builds):

| Crate | Kind | Responsibility |
| :--- | :--- | :--- |
| `crates/hexveil-loader` | Headless lib | Read-only mmap/file loading, Mach-O/ELF/PE parsing, `.eh_frame`/compact-unwind/SEH function seeding, string & parallel xref indexing |
| `crates/hexveil-ir` | Headless lib | ARM64 & x86_64 lifting, iterative Tarjan SCC `noreturn` propagation, jump tables, Braun SSA, stack slot promotion, ABI & flag folding |
| `crates/hexveil-decompile` | Headless lib | TIE/Union-Find type inference, SAILR-style CFG structuring, C complexity budgets, C pseudocode & line-to-RVA provenance |
| `crates/hexveil-db` | Headless lib | `HexDb` reactive store, wait-free `ArcSwap<OverlaySnapshot>`, `.hxv` JSONL WAL undo/redo/compaction, SHA-256 identity guard |
| `crates/hexveil-cfg-layout` | Headless lib | Pure-Rust deterministic Sugiyama orthogonal CFG node/edge routing and LOD metrics |
| `crates/hexveil-mcp` | Headless lib | `rmcp 3.12.1` server (`stdio` + loopback Streamable HTTP), 14 bounded tools, 256-bit Bearer auth, `Origin`/`Host` & symlink-safe path guards |
| `crates/hexveil-cli` | Headless bin (`hexveil`) | Subcommands with 1:1 MCP tool parity, `--json` mode, batch parallel decompile, `mcp`, `mcp-bridge`, `attach`, and `bench-load` |
| `crates/hexveil-oracle` | Headless bin (`hexveil-oracle`) | Multi-arch `-O0`/`-O2` corpus builder, DWARF/PDB/AST ground-truth extractor, regression scorer, and `clang -fsyntax-only` validator |
| `crates/hexveil-ui` | GPU bin (`hexveil-studio`) | Native `wgpu` 3-panel UI with OS system fonts, IME/CJK support, live `.hxv` reactivity, and embedded authenticated MCP HTTP server |

### 14 bounded MCP tools (`32 KiB` response cap, cursor paginated)

- **Read**: `open_binary`, `list_functions`, `search_strings`, `get_xrefs`, `get_disasm`, `decompile_function`, `get_callgraph`, `get_overlay_status`
- **Write (atomic `.hxv` WAL)**: `rename_function`, `rename_variable`, `set_variable_type`, `set_comment`, `apply_patch_plan`, `export_c_project`

</details>

## Built with

| Layer | Technology |
| :--- | :--- |
| Language & Parallelism | Rust `1.95.0` (Edition `2024`) · `rayon` · `memmap2` |
| Binary Parsing & Disassembly | `object` · `gimli` · `pdb2` · `macho-unwind-info` · `exarmo-aarch64` · `iced-x86` |
| Reactive State & Overlay | `arc-swap` · `parking_lot` · `serde_json` (`.hxv` JSONL WAL) |
| GPU Studio Desktop UI | `eframe` / `egui 0.38` · `wgpu 30` · `egui_tiles` · `egui_system_font_provider` |
| AI Protocol & HTTP | `rmcp 3.12` · `axum 0.8` · `tokio` · `schemars` |

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before starting (covers Rust `1.95.0`, the headless/GPU separation invariant, `hexveil-oracle` parity checks, and Conventional Commits PR titles). Participation follows the [Code of Conduct](CODE_OF_CONDUCT.md).

Browse [`good first issue`](https://github.com/JungHoonGhae/hexveil/labels/good%20first%20issue) or join [GitHub Discussions](https://github.com/JungHoonGhae/hexveil/discussions) to propose larger changes first.

<a href="https://github.com/JungHoonGhae/hexveil/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=JungHoonGhae/hexveil&columns=20" alt="Contributors" />
</a>

## Security

Source executables open read-only (`memmap2` / `std::fs::read`) and never get patched on disk. Embedded MCP HTTP binds strictly to `127.0.0.1`, enforces a 256-bit constant-time `Authorization: Bearer` header, validates `Origin`/`Host` headers against DNS rebinding, restricts paths with symlink-safe `--workspace-root`, and writes session discovery files with `0600` permissions on Unix.

Found a vulnerability? Report it privately through [GitHub Security Advisories](https://github.com/JungHoonGhae/hexveil/security/advisories/new) instead of opening a public issue. See [SECURITY.md](SECURITY.md) for scope and untrusted-binary guidance.

## License

Dual-licensed under either [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE) (`MIT OR Apache-2.0`), with inbound contributions licensed outbound under the same terms (no CLA required). Third-party crates (`518` external dependencies in `Cargo.lock`, `0` copyleft crates, `0` bundled font crates) are audited in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and enforced in CI via [deny.toml](deny.toml).
