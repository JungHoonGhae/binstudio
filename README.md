# hexveil

Zero-Java, pure-Rust binary loader, SSA decompiler, AI-first MCP server, and 3-panel GPU reverse engineering studio targeting ARM64 Mach-O (macOS), x86_64/ARM64 ELF (Linux), and x86_64 PE (Windows).

> Status: Private v0.1 release candidate (`rust-toolchain.toml` = `1.95.0`). Repository visibility remains private until final owner sign-off.

## Overview

- **Pure Rust, single native binary**: Parses Mach-O, ELF, and PE/COFF with `object`, `memmap2`, `gimli`, `pdb2`, and `macho-unwind-info`, disassembles ARM64 (`exarmo-aarch64`) and x86_64 (`iced-x86`), and lifts into SSA C without a JVM or C++ daemon.
- **Parallel 4-stage indexing**: Indexes `134.82 MiB` stripped-scale thin `clang-arm64` (`142,371` functions) in `220.20 ms` wall-clock (`187.73 ms` internal) on 16 threads and `700.87 ms` on 1 thread.
- **Measured C pseudocode quality**: Automated `hexveil-oracle` gate over `42` stripped binaries (`366` functions across `arm64-macho`, `x86_64-elf`, `x86_64-pe` at `-O0` and `-O2`) passes every v0.1 accuracy, control-flow, syntax, and zero-placeholder gate ([benchmarks/oracle-report.v1.json](benchmarks/oracle-report.v1.json)).
- **AI-first `rmcp 3.12` workflow**: Exposes 14 bounded read/write tools (`32 KiB` response cap, atomic batches of up to 100 operations) backed by wait-free `ArcSwap` snapshots and `.hxv` JSONL WAL overlays over `stdio` or authenticated `127.0.0.1` HTTP, with live GUI studio attach.
- **60fps 3-panel GPU studio (`hexveil-studio`)**: Built on `eframe`/`egui 0.38`, `wgpu 30`, `egui_tiles 0.19`, and OS system fonts (`egui_system_font_provider`, zero bundled fonts) with synchronized CFG graph (`hexveil-cfg-layout`), virtualized `f64` disassembly, and C views.

## Architecture

Nine workspace crates enforce a strict headless vs. GPU dependency split (`hexveil-ui` is the sole crate permitted to depend on `wgpu`, `eframe`, `egui`, or `winit`):

| Crate | Kind | Responsibility |
| :--- | :--- | :--- |
| `crates/hexveil-loader` | Headless lib | Read-only mmap/byte loading, Mach-O/ELF/PE parsing, `.eh_frame`/compact-unwind/SEH function seeding, string indexing, parallel xrefs |
| `crates/hexveil-ir` | Headless lib | ARM64 & x86_64 low-IR lifting, iterative Tarjan SCC `noreturn` propagation, jump tables, Braun SSA, stack promotion, ABI & flag folding |
| `crates/hexveil-decompile` | Headless lib | TIE/Union-Find type inference, SAILR-style control-flow structuring, C AST complexity budgets, C pseudocode & line-to-RVA provenance |
| `crates/hexveil-db` | Headless lib | `HexDb` reactive state, `ArcSwap<OverlaySnapshot>`, `.hxv` JSONL WAL undo/redo/compaction, SHA-256 identity guard, per-function cache |
| `crates/hexveil-cfg-layout` | Headless lib | Pure-Rust deterministic Sugiyama orthogonal CFG node/edge routing and LOD metrics |
| `crates/hexveil-mcp` | Headless lib | `rmcp 3.12.1` server (`stdio` + loopback Streamable HTTP), 14 bounded tools, 256-bit Bearer auth, `Origin`/`Host` & symlink-safe path checks |
| `crates/hexveil-cli` | Headless bin (`hexveil`) | Subcommands with 1:1 MCP tool parity, `--json` mode, batch parallel decompile, `mcp`, `mcp-bridge`, `attach`, and `bench-load` |
| `crates/hexveil-oracle` | Headless bin (`hexveil-oracle`) | Multi-arch `-O0`/`-O2` corpus builder, DWARF/PDB/AST ground-truth extractor, regression scorer, and `clang -fsyntax-only` validator |
| `crates/hexveil-ui` | GPU bin (`hexveil-studio`) | Native `wgpu` 3-panel UI with OS system fonts, IME/CJK support, live `.hxv` reactivity, and embedded authenticated MCP HTTP server |

`spikes/` holds archived v0.0 prototypes and is excluded from Cargo workspace builds.

## Automated Decompiler Quality Oracle (`hexveil-oracle`)

Measured by `./target/release/hexveil-oracle` on `aarch64-macos` (`commit 98bd905c`) against `42` stripped binaries (`366` functions across 7 corpus categories in [bench/oracle/corpus/](bench/oracle/corpus/) compiled for `arm64-macho`, `x86_64-elf`, and `x86_64-pe`). Ground truth combines DWARF (`gimli`), PDB (`pdb2`), unstripped symbols/relocations, `clang -Xclang -ast-dump=json`, and `clang -fsyntax-only` syntax verification:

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

Run locally:

```sh
cargo build --release -p hexveil-oracle -p hexveil-cli --locked
./target/release/hexveil-oracle build --out target/oracle-bin --manifest target/oracle-bin/corpus-manifest.json
./target/release/hexveil-oracle run --manifest target/oracle-bin/corpus-manifest.json --out target/oracle-bin/oracle-report.v1.json
./target/release/hexveil-oracle compare benchmarks/oracle-report.v1.json target/oracle-bin/oracle-report.v1.json --max-drop 0.002
```

## Reproducible 3-Tier Benchmarks

Full harness, scripts, and raw JSON output live in [benchmarks/README.md](benchmarks/README.md) and [benchmarks/bench-manifest.json](benchmarks/bench-manifest.json).

### macOS vs. Ghidra 12.2 and radare2 6.1.6

Host: Apple M4 Max (`16` logical CPUs, `64.0 GiB` RAM, `macOS 26.5.2`, `arm64`). All binaries are single-architecture ARM64 Mach-O; universal `clang` is thin-sliced with `lipo -thin arm64`. Each `hexveil` cell reports 1 warmup + 5 timed trials (process wall-clock median and 20 ms PGID max RSS capturing child processes such as Ghidra's native C++ `decompile` binary).

| Target (ARM64 Mach-O) | Tool / Config | B1: Parse Only | B2: Full Analysis | B3: Top-50 Decompile | Peak PGID RSS (Max) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Tier 1: `cargo-clippy`** (`1.08 MiB`, 163 fns) | `hexveil` (16T) | 33.45 ms | **32.19 ms** | **416.46 ms** | 90.39 MiB (B2: 6.78 MiB) |
| | `hexveil` (1T) | 33.45 ms | 37.13 ms | 1,570.30 ms | 51.38 MiB (B2: 6.30 MiB) |
| | `Ghidra 12.2` (2G heap) | 2,808.60 ms | 6,310.97 ms | 7,689.55 ms | 1,112.78 MiB |
| | `Ghidra 12.2` (8G heap) | 2,851.54 ms | 6,420.98 ms | 7,772.59 ms | 1,252.14 MiB |
| | `radare2 6.1.6` | 115.40 ms | `aa` 348.20 ms / `aaa` 723.01 ms | `pdc` 672.27 ms | 38.56 MiB |
| **Tier 2: `cargo`** (`29.79 MiB`, 35,440 fns) | `hexveil` (16T) | 26.59 ms | **67.02 ms** | **1,740.33 ms** | 436.98 MiB (B2: 125.28 MiB) |
| | `hexveil` (1T) | 26.59 ms | 220.52 ms | 12,638.23 ms | 325.22 MiB (B2: 122.42 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 5,934.78 / 5,865.18 ms | timeout (>180s) | skipped | 17,231.36 / 14,623.00 MiB |
| | `radare2 6.1.6` | 849.67 ms | `aa` 75.44s / `aaa` 114.85s | `pdc` 82.07s | 1,514.08 MiB |
| **Tier 3a: `mise`** (`81.04 MiB`, 99,637 fns) | `hexveil` (16T) | 33.94 ms | **172.83 ms** | **2,028.45 ms** | 785.36 MiB (B2: 325.31 MiB) |
| | `hexveil` (1T) | 33.94 ms | 544.17 ms | 16,361.34 ms | 701.48 MiB (B2: 318.17 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 8,043.52 / 8,100.27 ms | timeout (>300s) | skipped | 20,400.86 / 20,177.84 MiB |
| | `radare2 6.1.6` | 7,057.56 ms | `aa` 188.01s / `aaa` 296.35s | `pdc` 208.83s | 3,904.50 MiB |
| **Tier 3b: `clang-arm64`** (`134.82 MiB`, 142,371 fns) | `hexveil` (16T) | 66.08 ms | **220.20 ms** | **7,635.49 ms** | 1,981.52 MiB (B2: 435.66 MiB) |
| | `hexveil` (1T) | 66.08 ms | 700.87 ms | 36,872.96 ms | 1,579.80 MiB (B2: 429.80 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 18,851.92 / 19,108.16 ms | timeout (>300s) | skipped | 17,033.95 / 18,745.23 MiB |
| | `radare2 6.1.6` | 9,265.57 ms | `aa`/`aaa` timeout (>300s) | `pdc` timeout (>300s) | 4,727.69 MiB |

Methodology notes:
- `Ghidra 12.2` ran via `analyzeHeadless` with OpenJDK `25.0.5.0.3` and default analyzers (no selective analyzer pruning). On Tiers 2–3, `Ghidra` exceeded the per-stage timeout (`180s` Tier 2, `300s` Tier 3) during B2 auto-analysis, so B3 was marked skipped.
- `radare2 6.1.6` `B3` runs `aa` plus `af; pdc` over the same Top-50 addresses (`16`s–`209`s on Tiers 2–3a); `pdc` emits non-SSA pseudo-disassembly rather than SSA C pseudocode.
- Peak PGID RSS reports the maximum process-group RSS observed across B1–B3 (`hexveil` B3 `clang-arm64` peak reflects materializing `176.67 MiB` / `185,256,846 B` of C output across the 50 largest functions).

### Linux ARM64 ELF `cgroup v2` Peak Memory

Measured inside Docker `rust:1.95` via `/sys/fs/cgroup/memory.peak` (1 warmup + 3 timed trials):

| ELF Target | B1 Parse (`internal` / `memory.peak`) | B2 Index 16T (`internal` / `memory.peak`) | B2 Index 1T (`internal` / `memory.peak`) | B3 Top-50 16T (`internal` / `memory.peak`) | B3 Top-50 1T (`internal` / `memory.peak`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `rustc` (`2.23 MiB`, 648 fns) | 1.42 ms / 10.16 MiB | 4.13 ms / 13.14 MiB | 4.20 ms / 13.02 MiB | 102.22 ms / 49.39 MiB | 924.97 ms / 20.59 MiB |
| `cargo` (`38.73 MiB`, 39,577 fns) | 15.22 ms / 28.76 MiB | 76.51 ms / 99.93 MiB | 280.77 ms / 76.53 MiB | 1,977.91 ms / 491.66 MiB | 16,778.73 ms / 242.73 MiB |
| `librustc_driver-*.so` (`106.50 MiB`, 77,455 fns) | 39.56 ms / 62.15 MiB | 172.42 ms / 195.06 MiB | 493.85 ms / 170.74 MiB | 22,025.07 ms / 2,889.29 MiB | 140,824.28 ms / 1,533.46 MiB |

## Quickstart

Requires Rust `1.95.0` (managed by `rust-toolchain.toml`).

```sh
cargo build --release --workspace --locked
```

### Headless CLI (`hexveil`)

```sh
# Binary metadata & section summary
./target/release/hexveil info /path/to/binary --json

# Parallel indexing benchmark
./target/release/hexveil index /path/to/binary --threads 16 --json

# List largest functions & search strings
./target/release/hexveil funcs /path/to/binary --sort size --limit 25
./target/release/hexveil strings /path/to/binary --query "error" --limit 25

# Disassemble or decompile by name, numeric ID, or hex RVA (supports @FILE / CSV batch)
./target/release/hexveil disasm /path/to/binary main -n 80
./target/release/hexveil decompile /path/to/binary 0x100001000 --project sample.hxv

# Annotate .hxv overlay & export C project
./target/release/hexveil --project sample.hxv overlay rename-fn /path/to/binary 0x100001000 parse_header
./target/release/hexveil --project sample.hxv export-c /path/to/binary -o ./out_c
```

### AI-First MCP Server & Live Studio Attach

All 14 MCP tools mirror the CLI 1:1 with `32 KiB` hard payload caps and cursor pagination:
- **Read**: `open_binary`, `list_functions`, `search_strings`, `get_xrefs`, `get_disasm`, `decompile_function`, `get_callgraph`, `get_overlay_status`
- **Write (WAL-backed)**: `rename_function`, `rename_variable`, `set_variable_type`, `set_comment`, `apply_patch_plan`, `export_c_project`

```sh
# Start MCP over stdio (default)
./target/release/hexveil mcp /path/to/binary --workspace-root /allowed/dir --stdio

# Start authenticated loopback HTTP MCP server
./target/release/hexveil mcp /path/to/binary --workspace-root /allowed/dir --http

# Attach CLI tools or bridge stdio to a running hexveil-studio HTTP session
./target/release/hexveil attach --latest --list-tools
./target/release/hexveil attach --latest --tool decompile_function --args '{"target":"0x100001000"}'
./target/release/hexveil mcp-bridge --latest
```

### Native 3-Panel GPU Studio (`hexveil-studio`)

```sh
cargo run --release -p hexveil-ui -- /path/to/binary --wal sample.hxv
```

When launched without `--no-mcp`, `hexveil-studio` starts an embedded loopback Streamable HTTP MCP server and registers its discovery metadata so AI agents calling `apply_patch_plan` or `rename_function` update the live GUI views within two frames.

## Security & Safety Boundaries

- **Read-only binary access**: Input binaries are opened read-only via `memmap2` or `std::fs::read` (`--no-mmap`). Source executables are never modified; analyst and agent edits go exclusively to `.hxv` JSONL WAL files guarded by input SHA-256 verification.
- **Authenticated loopback HTTP MCP**: Binds strictly to `127.0.0.1` (`localhost`), enforces a 256-bit constant-time `Authorization: Bearer <token>` header, and validates `Origin`/`Host` headers to block browser cross-origin DNS-rebinding or XHR requests (`401`/`403`).
- **Workspace path containment & session permissions**: `--workspace-root` resolves path components cleanly against symlink escapes and `..` traversal; studio/server session files in `~/.hexveil/sessions/<pid>.json` are created atomically with `0600` permissions on Unix.

## Scope, Limitations & Licensing

- **Supported architectures (v0.1)**: ARM64 Mach-O (macOS), x86_64/ARM64 ELF (Linux), and x86_64 PE (Windows, optional `--pdb`). 32-bit x86/ARM32, dynamic debuggers, and binary re-writing/patching are out of scope for v0.1.
- **Unresolved edge cases in v0.1**: Indirect virtual-table calls remain `(*fn_ptr)(...)` without devirtualization; Swift symbols show raw/prefix-identified names (`swift-demangle` reserved for v0.2); complex vectorized loops fall back to scalarized register/stack expressions where full SIMD lane recovery does not apply.
- **Licensing**: Dual-licensed under either [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE) (`MIT OR Apache-2.0`). All `518` transitive dependencies in `Cargo.lock` and CI policy enforcement are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [deny.toml](deny.toml), with `0` copyleft dependencies and `0` bundled default-font crates.
