<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg" />
  <img alt="BinStudio: Open large compiled binaries in milliseconds and read them with your AI agent" src="assets/banner-light.svg" width="100%" />
</picture>

# Open large compiled binaries in milliseconds and read them with your AI agent

Turn compiled macOS, Linux, and Windows executables into readable C and visual control flow right on your desktop, and let Claude Code, Codex, or Cursor rename functions and explain code live on screen in 1 frame.

v0.1 decompiles ARM64 and x86_64 executables in Mach-O, ELF, and PE format. On optimized, stripped C and C++ binaries its C is less accurate than Ghidra's and Kuna's, and types, call arguments, or control flow can be wrong without a warning; on the one Rust function tested it did better than both, and IDA has not been tested ([side-by-side comparison](docs/comparison.md)). It is built for a fast first look at large binaries with AI agents annotating live; check the functions that matter against the disassembly or another decompiler.

> v0.1.4 (`rust-toolchain.toml` = `1.95.0`). Prebuilt binaries for macOS (Apple silicon), Linux (x86_64), and Windows (x86_64) are on the [Releases](https://github.com/JungHoonGhae/binstudio/releases) page.

</div>

<p align="center">
  <img src="assets/studio-mcp-live.gif" alt="binstudio-app opening /usr/bin/sqlite3 while an MCP client renames functions and variables, with all three panels updating" width="100%" />
</p>

<p align="center">
  <sub><code>binstudio-app</code> opening macOS's <code>/usr/bin/sqlite3</code> while a scripted MCP client renames functions and variables through the app's local MCP server. The frames are rendered offscreen by the app's own <code>wgpu</code> renderer (<a href="crates/binstudio-app/examples/capture_showcase.rs"><code>crates/binstudio-app/examples/capture_showcase.rs</code></a>).</sub>
</p>

## Why developers use BinStudio

- **"What is this downloaded binary or third-party SDK actually doing?"** Check whether an unfamiliar executable, closed-source CLI, or vendor library makes hidden network calls, reads local files, or touches credentials, while AI explains cryptic functions in plain English.
- **"Understand or fix a legacy binary when the source code is gone."** Drop a compiled tool in, get readable C and a visual flow chart right away, and ask Claude or Codex where a hardcoded config path, port number, or failing CLI flag lives.
- **"Inspect compiled libraries without installing Java or paying $2,000+."** No JVM setup friction, no heavy project database import, and no commercial license wall (`MIT OR Apache-2.0`). Parses and indexes a 135 MiB executable in 0.22 s; each function is decompiled when you open it.
- **"See what your AI agent is doing instead of trusting a wall of terminal text."** Watch your agent rename functions, infer argument types, and leave concise notes live inside a 60fps desktop app in 1 frame. Your original executable opens read-only and never changes on disk.

## Try it in 30 seconds

### 0. Install `binstudio` and `binstudio-app`

macOS (Apple silicon) or Linux (x86_64):

```sh
curl -fsSL https://raw.githubusercontent.com/JungHoonGhae/binstudio/main/install.sh | sh
```

Windows (x86_64), in PowerShell:

```powershell
irm https://raw.githubusercontent.com/JungHoonGhae/binstudio/main/install.ps1 | iex
```

The script ([`install.sh`](install.sh), [`install.ps1`](install.ps1)) downloads the latest release for your platform, checks it against the release's `SHA256SUMS.txt`, and installs both binaries into `~/.local/bin` (`%LOCALAPPDATA%\Programs\BinStudio` on Windows) without `sudo` or administrator rights. On Linux, `binstudio` needs glibc 2.34 or newer and `binstudio-app` needs glibc 2.39 or newer (for example Ubuntu 24.04 or Debian 13). On other platforms, [build from source](#getting-started).

<details>
<summary>Manual download</summary>

Download the archive for your platform from the [latest release](https://github.com/JungHoonGhae/binstudio/releases/latest) (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, or `x86_64-pc-windows-msvc`), check it against `SHA256SUMS.txt`, and put both binaries on your `PATH`. On an Apple silicon Mac:

```sh
curl -LO https://github.com/JungHoonGhae/binstudio/releases/latest/download/binstudio-aarch64-apple-darwin.tar.gz
curl -LO https://github.com/JungHoonGhae/binstudio/releases/latest/download/SHA256SUMS.txt
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
tar -xzf binstudio-aarch64-apple-darwin.tar.gz
sudo mkdir -p /usr/local/bin
sudo install -m 755 binstudio-aarch64-apple-darwin/binstudio binstudio-aarch64-apple-darwin/binstudio-app /usr/local/bin/
binstudio --version
```

On Linux, check with `sha256sum -c --ignore-missing SHA256SUMS.txt`.

</details>

### 1. Install the built-in AI skill

The `binstudio` CLI bundles [skills/binstudio/SKILL.md](skills/binstudio/SKILL.md) directly inside the binary:

```sh
# Install for Claude Code, Codex, and Cursor at once (~/.claude, ~/.codex, ~/.cursor)
binstudio install-skill --agent all

# Or target a single agent, a project folder, preview changes, or print to stdout
binstudio install-skill --agent claude
binstudio install-skill --agent codex --dir .
binstudio install-skill --agent all --dry-run
binstudio install-skill --print
```

### 2. Connect your AI agent via MCP

Pick **Live Workbench Bridge** when collaborating inside an open `binstudio-app` window (recommended), or **Headless Stdio MCP** in scripts and servers without a GUI.

<details open>
<summary><b>Claude Code (`claude mcp add` or `.mcp.json`)</b></summary>

```sh
# Live collaboration with a running binstudio-app window:
claude mcp add binstudio -- binstudio mcp-bridge --latest

# Or standalone headless server scoped to a folder:
claude mcp add binstudio -- binstudio mcp /path/to/binary --workspace-root . --stdio
```

Or in `.mcp.json`:

```json
{
  "mcpServers": {
    "binstudio": {
      "command": "binstudio",
      "args": ["mcp-bridge", "--latest"]
    }
  }
}
```

</details>

<details>
<summary><b>Codex (`~/.codex/config.toml`)</b></summary>

```toml
# Live collaboration with a running binstudio-app window:
[mcp_servers.binstudio]
command = "binstudio"
args = ["mcp-bridge", "--latest"]

# For standalone headless mode instead, use:
# args = ["mcp", "/path/to/binary", "--workspace-root", "/allowed/dir", "--stdio"]
```

</details>

<details>
<summary><b>Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`)</b></summary>

```json
{
  "mcpServers": {
    "binstudio": {
      "command": "binstudio",
      "args": ["mcp-bridge", "--latest"]
    }
  }
}
```

</details>

### 3. Paste a prompt in everyday English

Launch `binstudio-app /path/to/binary` and paste any of these directly into Claude Code, Codex, or Cursor:

> **"Check what this binary does with local files, network connections, or secrets. Point out anything unexpected and rename the main helper functions in plain English so I can inspect them visually."**

> **"Trace how this legacy tool parses CLI flags and finds its config file without source code. Point me to any hardcoded paths or failing branches and add short notes explaining each step."**

> **"Look at the function I currently have open in BinStudio. Explain what it does in plain English, give its arguments clearer names and C types, and annotate the return paths live."**

## Using with REA or Ghidra?

BinStudio focuses on doing one job fast and cleanly, complementing other tools rather than claiming blanket replacement in v0.1:

- **Scope in v0.1**: Targets compiled `ARM64` and `x86_64` binaries in Mach-O (macOS), ELF (Linux), and PE (Windows) formats. Heavy obfuscation, packing, and complex C++ virtual class recovery are intentionally outside v0.1 parity goals.
- **With REA**: REA excels at headless, cross-ecosystem agent workflows spanning JavaScript bundles, Android APKs, web apps, and broad firmware targets. **BinStudio** is the zero-Java, 60fps native desktop workbench for compiled executables where humans and AI agents share the exact same live view and see every rename or note appear in 1 frame.
- **With Ghidra**: Ghidra brings decades of processor modules, deep C++ class tooling, and mature community plugins, and its decompiler output is more accurate than BinStudio's on optimized code ([comparison](docs/comparison.md)). **BinStudio** complements it when you want cold startup in milliseconds without a JVM, less memory than Ghidra for loading and indexing (decompiling the 50 largest functions of a 135 MiB binary still peaks at 1,982 MiB), and live side-by-side collaboration with AI coding agents.

## Speed and memory

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/benchmarks-light.svg" />
  <img alt="BinStudio vs Ghidra 12.2 and radare2 6.1.6 benchmark multipliers on Apple M4 Max" src="assets/benchmarks-light.svg" width="100%" />
</picture>

Measured on an Apple M4 Max (`16` logical CPUs, `64.0 GiB` RAM, ARM64 Mach-O binaries) across `1` warmup + `5` timed trials with 20 ms process-group RSS sampling including child processes. The tools do not do the same work in these rows: the "What is timed" column says what each side does, and the ratio is plain wall time and memory, not a speedup on equal work. For the same functions decompiled by BinStudio, Ghidra, and Kuna, with the output side by side, see [docs/comparison.md](docs/comparison.md). These rows were measured at commit `98bd905c`, before the decompiler fixes in [#38](https://github.com/JungHoonGhae/binstudio/pull/38) to [#52](https://github.com/JungHoonGhae/binstudio/pull/52), [#68](https://github.com/JungHoonGhae/binstudio/pull/68) to [#73](https://github.com/JungHoonGhae/binstudio/pull/73), and [#78](https://github.com/JungHoonGhae/binstudio/pull/78) to [#84](https://github.com/JungHoonGhae/binstudio/pull/84), and have not been measured again since; the comparison's own timing of the old and new builds is in [docs/comparison.md](docs/comparison.md#speed-and-memory-before-and-after).

| Workload | What is timed | `BinStudio` (`binstudio`) | Baseline | Ratio (baseline / BinStudio) |
| :--- | :--- | :--- | :--- | :--- |
| Cold parse (`clang-arm64`, `134.8 MiB`) | BinStudio reads the container headers (`bench-load --parse-only`). Ghidra starts the JVM and imports the file into a project without analysis (`-import -noanalysis`). r2 loads the file and lists sections and symbols. | `66.1 ms` (`221 MiB`) | `Ghidra 12.2`: `18.85 s` (`r2`: `9.27 s`) | `285.3x` time (`140.2x` vs `r2`) |
| Index vs. analysis (`cargo-clippy`, `1.08 MiB`) | BinStudio builds its index: function table, strings, cross-references, and call targets (`index`), with no type or data-flow analysis and no decompiling. Ghidra runs its full default auto-analysis, which does much more. | `32.2 ms · 6.8 MiB` (`16T`) | `Ghidra 12.2 (2G)`: `6.31 s · 874 MiB` | `196.1x` time · `128.9x` RAM |
| Index vs. analysis (`cargo`, `29.8 MiB`) | As above; r2 runs `aaa`, its full analysis. | `67.0 ms · 125 MiB` (`16T`) | `r2 aaa`: `114.85 s · 1.48 GiB` (`Ghidra`: `>180s` timeout, `16.8 GiB`) | `1,713.6x` time · `12.1x` RAM (`137.5x` RAM vs `Ghidra`) |
| Index vs. analysis (`mise`, `81.0 MiB`) | As above. | `172.8 ms · 325 MiB` (`16T`) | `r2 aaa`: `296.35 s · 3.81 GiB` (`Ghidra`: `>300s` timeout, `19.9 GiB`) | `1,714.7x` time · `12.0x` RAM (`62.7x` RAM vs `Ghidra`) |
| Index vs. analysis (`clang-arm64`, `134.8 MiB`) | As above. | `220.2 ms · 436 MiB` (`16T`) | `Ghidra 12.2` / `r2`: `>300s` timeout (`16.6` / `4.6 GiB`) | `>1,362.4x` time · `39.1x` RAM (vs `Ghidra 2G`) |
| Top-50 decompile (`cargo-clippy`, `1.08 MiB`) | BinStudio starts cold, parses and indexes the file, and decompiles its 50 largest functions. Ghidra starts the JVM, opens a project that was analyzed beforehand (the analysis is not counted), and decompiles the same 50. | `416.5 ms · 90.4 MiB` (`16T`) | `Ghidra 12.2 (2G)`: `7.69 s · 1,113 MiB` | `18.5x` time · `12.3x` RAM |

<details>
<summary><b>Full macOS, Linux cgroup v2, and automated C quality tables</b></summary>

### Host macOS raw medians ([benchmarks/bench-manifest.json](benchmarks/bench-manifest.json))

| Target (ARM64 Mach-O) | Tool / Config | B1: Parse Only | B2: Index (BinStudio) / Full Analysis (Ghidra, r2) | B3: Top-50 Decompile | Peak PGID RSS (Max) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`cargo-clippy`** (`1.08 MiB`, 163 fns) | `binstudio` (16T) | 33.45 ms | 32.19 ms | 416.46 ms | 90.39 MiB (B2: 6.78 MiB) |
| | `binstudio` (1T) | 33.45 ms | 37.13 ms | 1,570.30 ms | 51.38 MiB (B2: 6.30 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 2,808.60 / 2,851.54 ms | 6,310.97 / 6,420.98 ms | 7,689.55 / 7,772.59 ms | 1,112.78 / 1,252.14 MiB |
| | `radare2 6.1.6` | 115.40 ms | `aa` 348.20 ms / `aaa` 723.01 ms | `pdc` 672.27 ms | 38.56 MiB |
| **`cargo`** (`29.79 MiB`, 35,440 fns) | `binstudio` (16T) | 26.59 ms | 67.02 ms | 1,740.33 ms | 436.98 MiB (B2: 125.28 MiB) |
| | `binstudio` (1T) | 26.59 ms | 220.52 ms | 12,638.23 ms | 325.22 MiB (B2: 122.42 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 5,934.78 / 5,865.18 ms | timeout (>180s) | skipped | 17,231.36 / 14,623.00 MiB |
| | `radare2 6.1.6` | 849.67 ms | `aa` 75.44s / `aaa` 114.85s | `pdc` 82.07s | 1,514.08 MiB |
| **`mise`** (`81.04 MiB`, 99,637 fns) | `binstudio` (16T) | 33.94 ms | 172.83 ms | 2,028.45 ms | 785.36 MiB (B2: 325.31 MiB) |
| | `binstudio` (1T) | 33.94 ms | 544.17 ms | 16,361.34 ms | 701.48 MiB (B2: 318.17 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 8,043.52 / 8,100.27 ms | timeout (>300s) | skipped | 20,400.86 / 20,177.84 MiB |
| | `radare2 6.1.6` | 7,057.56 ms | `aa` 188.01s / `aaa` 296.35s | `pdc` 208.83s | 3,904.50 MiB |
| **`clang-arm64`** (`134.82 MiB`, 142,371 fns) | `binstudio` (16T) | 66.08 ms | 220.20 ms | 7,635.49 ms | 1,981.52 MiB (B2: 435.66 MiB) |
| | `binstudio` (1T) | 66.08 ms | 700.87 ms | 36,872.96 ms | 1,579.80 MiB (B2: 429.80 MiB) |
| | `Ghidra 12.2` (2G / 8G) | 18,851.92 / 19,108.16 ms | timeout (>300s) | skipped | 17,033.95 / 18,745.23 MiB |
| | `radare2 6.1.6` | 9,265.57 ms | `aa`/`aaa` timeout (>300s) | `pdc` timeout (>300s) | 4,727.69 MiB |

Methodology notes:
- The columns do not time the same work for every tool. B1 is header parsing for `binstudio` (`bench-load --parse-only`), JVM start plus `-import -noanalysis` for Ghidra, and loading plus section and symbol listing for `r2`. B2 is the `binstudio` index (function table, strings, cross-references, call targets; no types, data flow, or decompiling), Ghidra's full default auto-analysis, and `r2` `aa` or `aaa`. B3 includes process start, parsing, and indexing for `binstudio`, and JVM start plus opening a project analyzed beforehand, without the analysis, for Ghidra.
- `Ghidra 12.2` ran via `analyzeHeadless` with OpenJDK `25.0.5.0.3` and stock default analyzers (no selective analyzer pruning). Universal `clang` was thin-sliced with `lipo -thin arm64`.
- `radare2 6.1.6` `B3` runs `aa` plus `af; pdc`; `pdc` produces non-SSA pseudo-disassembly rather than SSA C pseudocode.
- `binstudio` B3 peak RSS on `clang-arm64` reflects materializing `176.67 MiB` (`185,256,846 B`) of C output across its 50 largest functions. See [benchmarks/README.md](benchmarks/README.md) to reproduce locally.

### Linux ARM64 ELF `cgroup v2` Peak Memory (`rust:1.95` Docker)

Measured via `/sys/fs/cgroup/memory.peak` across 1 warmup + 3 timed trials:

| ELF Target | B1 Parse (`internal` / `memory.peak`) | B2 Index 16T (`internal` / `memory.peak`) | B2 Index 1T (`internal` / `memory.peak`) | B3 Top-50 16T (`internal` / `memory.peak`) | B3 Top-50 1T (`internal` / `memory.peak`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `rustc` (`2.23 MiB`, 648 fns) | 1.42 ms / 10.16 MiB | 4.13 ms / 13.14 MiB | 4.20 ms / 13.02 MiB | 102.22 ms / 49.39 MiB | 924.97 ms / 20.59 MiB |
| `cargo` (`38.73 MiB`, 39,577 fns) | 15.22 ms / 28.76 MiB | 76.51 ms / 99.93 MiB | 280.77 ms / 76.53 MiB | 1,977.91 ms / 491.66 MiB | 16,778.73 ms / 242.73 MiB |
| `librustc_driver-*.so` (`106.50 MiB`, 77,455 fns) | 39.56 ms / 62.15 MiB | 172.42 ms / 195.06 MiB | 493.85 ms / 170.74 MiB | 22,025.07 ms / 2,889.29 MiB | 140,824.28 ms / 1,533.46 MiB |

### Automated Decompiler Quality Oracle ([benchmarks/oracle-report.v1.json](benchmarks/oracle-report.v1.json))

Scored by `binstudio-oracle` against `42` stripped binaries (`366` functions across `arm64-macho`, `x86_64-elf`, `x86_64-pe` in [bench/oracle/corpus/](bench/oracle/corpus/)) against DWARF (`gimli`), PDB (`pdb2`), `clang -Xclang -ast-dump=json`, and `clang -fsyntax-only`:

| Metric | `-O0` Gate | `-O0` Measured | `-O2` Gate | `-O2` Measured |
| :--- | ---: | ---: | ---: | ---: |
| `func_boundary_f1` | >= 0.99 | **1.0000** | >= 0.96 | **0.9945** |
| `cfg_block_recall` | >= 0.99 | **0.9913** | >= 0.95 | **0.9872** |
| `cfg_edge_recall` | >= 0.98 | **0.9880** | >= 0.94 | **0.9727** |
| `callgraph_edge_f1` | >= 0.99 | **1.0000** | >= 0.96 | **0.9888** |
| `abi_arity_accuracy` | >= 0.97 | **1.0000** | >= 0.92 | **1.0000** |
| `branch_cond_accuracy` | >= 0.95 | **0.9799** | >= 0.90 | **0.9597** |
| `spurious_goto_per_fn` | <= 0.05 | **0.1311** (fails) | <= 0.35 | **0.1823** |
| `cyclomatic_ratio_median` | 0.95..1.15 | **1.0000** | <= 1.35 | **1.0000** |
| `c_syntax_validity_rate` | 1.00 | **1.0000** | 1.00 | **1.0000** |
| `placeholder_failures` | 0 | **0** | 0 | **0** |

These scores are measured on the project's own corpus of seven small C programs, and third-party optimized binaries show lower accuracy, including output that is wrong without a warning ([docs/comparison.md](docs/comparison.md)). The `-O0` `goto` gate fails since [#49](https://github.com/JungHoonGhae/binstudio/pull/49), which keeps control-flow edges and value copies that the structurer used to drop, at the cost of more `goto` statements ([details](docs/comparison.md#oracle)).

```sh
cargo build --release -p binstudio-oracle -p binstudio-cli --locked
./target/release/binstudio-oracle build --corpus bench/oracle/corpus --out target/oracle-bin
./target/release/binstudio-oracle run --manifest target/oracle-bin/corpus-manifest.json --out target/oracle-bin/oracle-report.v1.json
./target/release/binstudio-oracle compare benchmarks/oracle-report.v1.json target/oracle-bin/oracle-report.v1.json --max-drop 0.002
```

</details>

## Getting started

Requirements: Rust `1.95.0` (managed automatically by `rust-toolchain.toml`).

```sh
cargo build --release --workspace --locked
```

### Launch the desktop workbench (`binstudio-app`)

```sh
cargo run --release -p binstudio-app -- /path/to/binary --wal sample.bst
```

`binstudio-app` automatically starts an authenticated local MCP server and writes a `0600` session file under `~/.binstudio/sessions/<pid>.json` so AI coding agents can connect live. Pass `--no-mcp` to disable it.

### Run the headless CLI (`binstudio`)

```sh
# Inspect binaries, search strings, or export readable C + headers
./target/release/binstudio inspect /path/to/binary
./target/release/binstudio funcs /path/to/binary --sort size --limit 25
./target/release/binstudio strings /path/to/binary --query "http" --limit 25
./target/release/binstudio decompile /path/to/binary 0x100001000 --project sample.bst
./target/release/binstudio --project sample.bst export-c /path/to/binary -o ./out_c

# Bridge to an open BinStudio desktop window or run standalone stdio MCP
./target/release/binstudio mcp-bridge --latest
./target/release/binstudio mcp /path/to/binary --workspace-root /allowed/dir --stdio
```

<details>
<summary><b>Under the hood: 9-crate architecture, compiler internals, and 14 MCP tools</b></summary>

### 9-crate architecture

`binstudio-app` is the only crate allowed to depend on `wgpu`, `eframe`, `egui`, or `winit`; all other eight crates stay 100% headless (`spikes/` holds archived prototypes excluded from workspace builds):

| Crate | Kind | Responsibility |
| :--- | :--- | :--- |
| `crates/binstudio-loader` | Headless lib | Read-only mmap/file loading, Mach-O/ELF/PE parsing, `.eh_frame`/compact-unwind/SEH function seeding, string & parallel xref indexing |
| `crates/binstudio-ir` | Headless lib | ARM64 & x86_64 lifting, iterative Tarjan SCC `noreturn` propagation, jump tables, Braun SSA, stack slot promotion, ABI & flag folding |
| `crates/binstudio-decompile` | Headless lib | TIE/Union-Find type inference, SAILR-style CFG structuring, C complexity budgets, C pseudocode & line-to-RVA provenance |
| `crates/binstudio-db` | Headless lib | `BinDb` reactive store, wait-free `ArcSwap<OverlaySnapshot>`, `.bst` JSONL WAL undo/redo/compaction, SHA-256 identity guard |
| `crates/binstudio-cfg-layout` | Headless lib | Pure-Rust deterministic Sugiyama orthogonal CFG node/edge routing and LOD metrics |
| `crates/binstudio-mcp` | Headless lib | `rmcp 3.12.1` server (`stdio` + loopback Streamable HTTP), 14 bounded tools, 256-bit Bearer auth, `Origin`/`Host` & symlink-safe path guards |
| `crates/binstudio-cli` | Headless bin (`binstudio`) | Subcommands with 1:1 MCP tool parity, `--json` mode, batch parallel decompile, `mcp`, `mcp-bridge`, `attach`, `install-skill`, and `bench-load` |
| `crates/binstudio-oracle` | Headless bin (`binstudio-oracle`) | Multi-arch `-O0`/`-O2` corpus builder, DWARF/PDB/AST ground-truth extractor, regression scorer, and `clang -fsyntax-only` validator |
| `crates/binstudio-app` | GPU bin (`binstudio-app`) | Native `wgpu` UI with OS system fonts, IME/CJK support, live `.bst` WAL reactivity, and embedded authenticated MCP HTTP server |

### 14 bounded MCP tools (`32 KiB` response cap, cursor paginated)

- **Read**: `open_binary`, `list_functions`, `search_strings`, `get_xrefs`, `get_disasm`, `decompile_function`, `get_callgraph`, `get_overlay_status`
- **Write (atomic `.bst` WAL)**: `rename_function`, `rename_variable`, `set_variable_type`, `set_comment`, `apply_patch_plan`, `export_c_project`

</details>

## Built with

| Layer | Technology |
| :--- | :--- |
| Language & Parallelism | Rust `1.95.0` (Edition `2024`) · `rayon` · `memmap2` |
| Binary Parsing & Disassembly | `object` · `gimli` · `pdb2` · `macho-unwind-info` · `exarmo-aarch64` · `iced-x86` |
| Reactive State & Annotations | `arc-swap` · `parking_lot` · `serde_json` (`.bst` JSONL WAL) |
| GPU Desktop Workbench | `eframe` / `egui 0.38` · `wgpu 30` · `egui_tiles` · `egui_system_font_provider` |
| AI Protocol & HTTP | `rmcp 3.12` · `axum 0.8` · `tokio` · `schemars` |

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before starting (covers Rust `1.95.0`, the headless/GPU separation invariant, `binstudio-oracle` parity checks, and Conventional Commits PR titles). Participation follows the [Code of Conduct](CODE_OF_CONDUCT.md).

Browse [`good first issue`](https://github.com/JungHoonGhae/binstudio/labels/good%20first%20issue) or join [GitHub Discussions](https://github.com/JungHoonGhae/binstudio/discussions) to propose larger changes first.

<a href="https://github.com/JungHoonGhae/binstudio/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=JungHoonGhae/binstudio&columns=20&max=100" alt="Contributors" />
</a>

## Security

Source executables open read-only (`memmap2` / `std::fs::read`) and never get patched on disk. Embedded MCP HTTP binds strictly to `127.0.0.1`, enforces a 256-bit constant-time `Authorization: Bearer` header, validates `Origin`/`Host` headers against DNS rebinding, restricts paths with symlink-safe `--workspace-root`, and writes session discovery files with `0600` permissions on Unix.

Found a vulnerability? Report it privately through [GitHub Security Advisories](https://github.com/JungHoonGhae/binstudio/security/advisories/new) instead of opening a public issue. See [SECURITY.md](SECURITY.md) for scope and untrusted-binary guidance.

## License

Dual-licensed under either [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE) (`MIT OR Apache-2.0`), with inbound contributions licensed outbound under the same terms (no CLA required). Third-party crates (`518` external dependencies in `Cargo.lock`, `0` copyleft crates, `0` bundled font crates) are audited in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and enforced in CI via [deny.toml](deny.toml).
