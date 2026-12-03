# Wayfinder Prototype #6: GPU CFG 60fps UI, 1M-Line `CodeView`, and Live MCP Sync Spike Report

> [!NOTE]
> Isolated prototype spike validating every handoff requirement from [gpu-ui-and-mcp-architecture.md](../research/gpu-ui-and-mcp-architecture.md) §6. Code lives exclusively in [spikes/ui-mcp-spike/](../../spikes/ui-mcp-spike/) with `rust-toolchain.toml` pinned to `1.95.0`; no root repository crates or files were modified.

## Test Environment

- **Host**: macOS Darwin `25.5.0` (`arm64`), Apple M4 Max (16 CPUs, 64 GiB RAM)
- **GPU Adapter**: `Apple M4 Max` (`Metal` / `IntegratedGpu` via `wgpu 30.0.2`)
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`
- **Clippy Gate**: `cd spikes/ui-mcp-spike && cargo clippy --workspace --all-targets --locked -- -D warnings` — **0 warnings, 0 errors**
- **Cargo Test Gate**: `cd spikes/ui-mcp-spike && cargo test --workspace --locked` — **10 passed, 0 failed, 0 warnings**:
  - `hexveil-spike-cfg-layout` (2): `test_back_edge_reversal_branch_ports_and_orthogonality`, `test_500_and_1000_block_cfg_invariants_and_guard`
  - `hexveil-spike-db` (3): `test_atomic_batch_rollback_caller_invalidation_and_repaint_hook`, `test_wal_roundtrip_korean_utf8_and_sha256_mismatch_guard`, `test_one_million_disasm_lines_and_stress_cfg_shape`
  - `hexveil-spike-mcp` (1): `test_streamable_http_auth_tools_truncation_and_wal_roundtrip`
  - `hexveil-spike-ui` (4): `test_code_view_one_million_lines_drag_selection_copy_and_rva_sync`, `test_korean_cjk_rendering_and_ime_preedit_no_crash`, `test_live_mcp_streamable_http_to_three_panels_sync_within_two_frames`, `test_wgpu_metal_offscreen_smoke`

---

## 1. License Compliance & Headless Crate Separation Gate

### Workspace Crate Topology

| Crate | Purpose | GPU / GUI Deps |
|---|---|---|
| [hexveil-spike-db](../../spikes/ui-mcp-spike/crates/hexveil-spike-db/Cargo.toml) | Immutable `BinaryIndex`, wait-free `ArcSwap<OverlaySnapshot>`, `parking_lot::Mutex` atomic batches, `.hxv` JSONL WAL, 1M-line disasm & live C emitter | **None** |
| [hexveil-spike-cfg-layout](../../spikes/ui-mcp-spike/crates/hexveil-spike-cfg-layout/Cargo.toml) | Pure-Rust 5-stage orthogonal Sugiyama + Brandes-Köpf + Left-Edge channel/outer-gutter router + 3-tier LOD | **None** |
| [hexveil-spike-mcp](../../spikes/ui-mcp-spike/crates/hexveil-spike-mcp/Cargo.toml) | Embedded `rmcp 3.12.1` + `axum 0.8.9` Streamable HTTP (`127.0.0.1:0`, Bearer auth, 32 KiB guard) + `stdio` | **None** |
| [hexveil-spike-ui](../../spikes/ui-mcp-spike/crates/hexveil-spike-ui/Cargo.toml) | `eframe 0.38.0` (`default-features = false`), `egui 0.38.0`, `egui-wgpu 0.38.0` (`wgpu 30.0.2`), `egui_tiles 0.19.0`, `egui_system_font_provider 0.38.0` | `wgpu` / Metal |

### Dependency Isolation (`cargo tree`)

| Command | Result | Status |
|---|---|---|
| `cargo tree -i epaint_default_fonts` | `did not match any packages` (0 matches) | **PASS** |
| `cargo tree -p hexveil-spike-mcp -i wgpu` / `-i eframe` / `-i egui` | `did not match any packages` (0 matches each) | **PASS** |
| `cargo tree -p hexveil-spike-db -i wgpu` / `-i eframe` | `did not match any packages` (0 matches each) | **PASS** |
| `cargo tree -p hexveil-spike-cfg-layout -i wgpu` / `-i eframe` | `did not match any packages` (0 matches each) | **PASS** |

### Full SPDX License Audit (`cargo metadata --locked --format-version 1`)

Audited over all **481 external packages** resolved in [Cargo.lock](../../spikes/ui-mcp-spike/Cargo.lock) (`256` active normal runtime crates on `aarch64-apple-darwin`):

- **Mandatory `GPL` / `AGPL` / `LGPL` / `MPL-2.0` / `Ubuntu-font-1.0` / `null` crates**: **`0`**
- **Disjunctive dual/multi-licensed crates (`OR` with `MIT`/`Apache-2.0`)**: **`2`** (both allow electing `MIT` or `Apache-2.0`):
  - `self_cell 1.3.0`: `Apache-2.0 OR GPL-2.0-only` (pulled by `epaint 0.38.0`; active on `aarch64-apple-darwin`, elect `Apache-2.0`).
  - `r-efi 6.0.0`: `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (UEFI target-gated via `getrandom`, not compiled or linked on macOS/Linux/Windows).
- **Remaining 479 external crates**:
  - `215` `MIT OR Apache-2.0`, `113` `MIT`, `48` `Apache-2.0 OR MIT`, `18` `Unicode-3.0`, `15` `Apache-2.0`, `14` `MIT/Apache-2.0`, `12` `Zlib OR Apache-2.0 OR MIT`, `7` `Unlicense OR MIT`, `6` `MIT OR Apache-2.0 OR Zlib`, `5` `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`, `4` `Zlib`, `3` `(MIT OR Apache-2.0) AND Unicode-3.0`, `2` `BSL-1.0`, `2` `MIT OR Zlib OR Apache-2.0`, `2` `BSD-3-Clause OR Apache-2.0`, `2` `BSD-3-Clause OR MIT OR Apache-2.0`, `2` `Apache-2.0/MIT`, `2` `Unlicense/MIT`, `2` `BSD-2-Clause OR Apache-2.0 OR MIT`, `1` `0BSD OR MIT OR Apache-2.0`, `1` `MIT / Apache-2.0`, `1` `Apache-2.0 AND MIT`, `1` `ISC`, `1` `MIT AND BSD-3-Clause`.

---

## 2. Pure-Rust 5-Stage Orthogonal CFG Layout & 60fps Benchmark

Implemented in [hexveil-spike-cfg-layout/src/lib.rs](../../spikes/ui-mcp-spike/crates/hexveil-spike-cfg-layout/src/lib.rs):
1. Iterative entry-rooted DFS back-edge reversal (preserving `is_back_edge` and loop header ordering).
2. Kahn longest-path + reverse compaction layering + dummy vertex insertion (`Δrank > 1`).
3. 4-sweep barycenter crossing minimization with locked `TrueBranch` (left) / `FalseBranch` (right) port bias.
4. 4-direction variable-width Brandes-Köpf horizontal placement + per-layer strict non-overlap pass (`node_gap_x = 28px`).
5. Left-Edge interval channel track assignment + outer-gutter loop back-edge routing + 3-tier LOD (`Overview` `< 0.25`, `HeadersOnly` `0.25..0.55`, `FullText` `>= 0.55`) + complexity guard (`> 5,000` blocks / `> 15,000` edges).

### Layout Latency (`cargo run --release -p hexveil-spike-ui --locked -- bench`, 20 runs after 3 warmups)

Both **tall loop/diamond chains** (`make_stress_cfg_function`) and **wide 16-lane multi-branch CFGs** (`make_wide_stress_cfg_function`) were measured:

| Graph Fixture | Blocks / Edges | Layers / Dummies | Median | `p95` | `max` | Stage Breakdown (`us`: cycle / layer / cross / place / route) | Target |
|---|---|---|---|---|---|---|---|
| `500-block tall` | `500` / `826` | `500` / `378` | **`0.429 ms`** | `0.479 ms` | `0.479 ms` | `15 / 13 / 73 / 92 / 153` | `< 15 ms` (**35x headroom**) |
| `500-block wide` | `500` / `1,039` | `34` / `0` | **`0.325 ms`** | `0.368 ms` | `0.386 ms` | `12 / 9 / 87 / 29 / 162` | `< 15 ms` (**46x headroom**) |
| `1000-block tall` | `1,000` / `1,655` | `1,000` / `757` | **`0.845 ms`** | `0.901 ms` | `0.905 ms` | `26 / 23 / 194 / 170 / 299` | `< 50 ms` (**59x headroom**) |
| `1000-block wide` | `1,000` / `2,066` | `65` / `0` | **`0.813 ms`** | `0.881 ms` | `0.904 ms` | `26 / 18 / 332 / 72 / 318` | `< 50 ms` (**61x headroom**) |

Geometric unit invariants verified in `cargo test`: **0 overlapping real block AABBs**, **100% strictly orthogonal horizontal/vertical segments**, `TrueBranch` exit `x < FalseBranch` exit `x`, and `ComplexityGuardExceeded` rejection at `5,001` blocks.

### 3-Tier LOD Pan/Zoom & `wgpu 30.0.2` Metal Offscreen Frame Times (`1440x900`, 60 frames/tier)

| Workload | Zoom / LOD Tier | Visible Blocks | CPU + Tessellation (`p50` / `p95` / `p99` / `max`) | Real `wgpu` Metal Offscreen (`p50` / `p95` / `p99` / `max`) |
|---|---|---|---|---|
| `500-tall` | `0.18` (`Overview`) | `46 / 500` | `0.054 / 0.060 / 0.060 / 0.237 ms` | — |
| `500-tall` | `0.40` (`HeadersOnly`) | `22 / 500` | `0.056 / 0.063 / 0.067 / 0.217 ms` | — |
| `500-tall` | `0.90` (`FullText`) | `10 / 500` | `0.049 / 0.052 / 0.056 / 0.206 ms` | **`0.295 / 0.825 / 0.861 / 0.923 ms`** |
| `1000-tall` | `0.18` (`Overview`) | `46 / 1000` | `0.055 / 0.061 / 0.062 / 0.426 ms` | — |
| `1000-tall` | `0.40` (`HeadersOnly`) | `22 / 1000` | `0.058 / 0.064 / 0.069 / 0.429 ms` | — |
| `1000-tall` | `0.90` (`FullText`) | `10 / 1000` | `0.049 / 0.055 / 0.055 / 0.413 ms` | **`0.275 / 0.324 / 0.363 / 0.795 ms`** |
| `500-wide` | `0.18` (`Overview`) | `309 / 500` | `0.299 / 0.333 / 0.337 / 0.460 ms` | **`0.568 / 0.598 / 0.600 / 0.646 ms`** |
| `500-wide` | `0.40` (`HeadersOnly`) | `103 / 500` | `0.224 / 0.246 / 0.267 / 0.436 ms` | — |
| `500-wide` | `0.90` (`FullText`) | `23 / 500` | `0.091 / 0.129 / 0.175 / 0.321 ms` | — |
| `1000-wide` | `0.18` (`Overview`) | `467 / 1000` | `0.365 / 0.380 / 0.388 / 0.810 ms` | **`0.628 / 0.696 / 0.741 / 0.741 ms`** |
| `1000-wide` | `0.40` (`HeadersOnly`) | `136 / 1000` | `0.238 / 0.261 / 0.268 / 0.617 ms` | — |
| `1000-wide` | `0.90` (`FullText`) | `36 / 1000` | `0.111 / 0.127 / 0.148 / 0.548 ms` | **`0.388 / 0.435 / 0.479 / 0.486 ms`** |

> **60fps Target Check**: Even with `467 / 1000` blocks visible simultaneously (`Overview` zoom `0.18` on `1000-wide`), full Metal offscreen rendering + `queue.submit` + `device.poll` stays at **`0.696 ms` p95 / `0.741 ms` p99**, well inside the `< 8.0 ms` p95 and `< 16.6 ms` p99 targets (**11x–22x headroom**).

---

## 3. 1,000,000-Line Virtualized `CodeView`, Multi-Row Selection & RVA Sync

Implemented in [code_view.rs](../../spikes/ui-mcp-spike/crates/hexveil-spike-ui/src/code_view.rs) and [selection.rs](../../spikes/ui-mcp-spike/crates/hexveil-spike-ui/src/selection.rs) inside an `egui_tiles 0.19.0` 3-panel dock ([app.rs](../../spikes/ui-mcp-spike/crates/hexveil-spike-ui/src/app.rs)):

- **1,000,000-Line Scroll Benchmark** (`60` scroll positions `0..997,139` across full 3-panel studio UI):
  - **`p50 = 0.335 ms`, `p95 = 0.354 ms`, `p99 = 0.357 ms`, `max = 0.367 ms`** (`< 4.0 ms` target — **10.9x headroom**).
- **Automated Integration Verification** (`test_code_view_one_million_lines_drag_selection_copy_and_rva_sync`):
  - Verified scrolling directly to rows `749,950..750,100` and `999,900` inside `1,000,000` rows.
  - Verified logical `(row, char_col)` selection extraction across `750,002` scrolled-off rows (`0..=750,002`).
  - Verified real pointer press -> multi-row drag -> release -> `Event::Copy` emits `OutputCommand::CopyText` with exact multi-line text.
  - Verified bidirectional RVA sync: clicking a Disassembly row updates shared `SelectionSync.active_rva` (highlighting Disassembly, C Pseudocode, and CFG), and clicking a C Pseudocode line moves `active_rva` cleanly.

---

## 4. Reactive `HexDb`, `.hxv` WAL & Live `rmcp 3.12.1` Streamable HTTP Sync

Implemented in [hexveil-spike-db](../../spikes/ui-mcp-spike/crates/hexveil-spike-db/src/lib.rs) and [hexveil-spike-mcp](../../spikes/ui-mcp-spike/crates/hexveil-spike-mcp/src/lib.rs):

- **Security & Token Guardrails** (`test_streamable_http_auth_tools_truncation_and_wal_roundtrip`):
  - Loopback-only `127.0.0.1:0` listener with constant-time Bearer token middleware (`401 Unauthorized` when missing/invalid).
  - `rmcp 3.12.1` `allowed_hosts` + `allowed_origins` (`403 Forbidden` on `Origin: https://evil.example`).
  - All 6 MCP tools (`list_functions`, `get_disasm`, `decompile_function`, `rename_function`, `set_comment`, `apply_patch_plan`) verified end-to-end; `list_functions` with padded long names enforces the deterministic **`32,768`-byte** truncation guard (`truncated: true`, `next_cursor: "offset:..."`).
  - `.hxv` JSONL WAL rejects mismatched binary SHA-256 unless `force_rebase = true`, and replays all renames, variable overrides, and Korean UTF-8 comments cleanly on reopen.
- **Live MCP-to-UI Sync (`<= 2` Frames)**:
  - Automated test (`test_live_mcp_streamable_http_to_three_panels_sync_within_two_frames`) invokes `rename_function`, Korean `set_comment`, and a 20-op atomic `apply_patch_plan` over live HTTP `/mcp`, confirms `3/3` immediate `repaint_hook` fires, and verifies within **`1` `egui` frame** (`<= 2` target) that the Symbol Sidebar, CFG node header & comment, Disassembly lines & callee operands, and C Pseudocode all reflect every mutation.
  - Release end-to-end timing (`bench` section `[6]`): 20-op atomic `apply_patch_plan` HTTP RTT + `.hxv` WAL `sync_data()` = **`6.781 ms`**, single-frame 3-panel UI sync = **`0.567 ms`** (`~7.35 ms` total, 1 repaint hook, `1` frame).

---

## 5. Korean / CJK System Font Fallback & IME Preedit Notes

- With `default_fonts` completely disabled (`epaint_default_fonts` absent), `egui_system_font_provider::SystemFontProvider` (`fontique 0.13.0`) resolves OS CoreText fonts via zero-copy `mmap`:
  - Latin Monospace (`'a'`): `system:Courier:0:0` (`1,153,400` bytes)
  - Korean Hangul (`'키'`): `system:Apple SD Gothic Neo:0:0` (`55,373,848` bytes)
  - Japanese Kanji (`'制'`) / Chinese Han (`'密'`): `system:Apple SD Gothic Neo:0:0` (`55,373,848` bytes)
- `test_korean_cjk_rendering_and_ime_preedit_no_crash` renders `"키 스케줄 초기화 / 制御フローグラフ / 密钥调度"` across all views and drives `Event::Ime(ImeEvent::Preedit { ... })` -> `Event::Ime(ImeEvent::Commit("한글"))` inside the sidebar comment input without missing-glyph panics or crashes.

---

## 6. Concrete Adjustments to Carry into `/to-spec`

1. **Pin `parlance` (`<= 0.1.1`) while workspace MSRV is `1.95.0`**: `fontique 0.13.0` (`egui_system_font_provider 0.38.0`) resolves `parlance 0.1.2` by default, which bumped its `rust-version` to **`1.96`**. Until `hexveil` upgrades its pinned toolchain to `>= 1.96.0`, keep `parlance@0.1.1` (MSRV `1.88`) locked via `Cargo.lock`.
2. **Account for disjunctive `OR` licenses in `deny.toml`**: `epaint 0.38.0` pulls `self_cell 1.3.0` (`Apache-2.0 OR GPL-2.0-only`) and UEFI targets reference `r-efi 6.0.0` (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`). Configure CI license checks (`cargo-deny`) to validate disjunctive satisfaction of `Apache-2.0` / `MIT` rather than substring-rejecting `OR GPL-2.0-only` / `OR LGPL-2.1-or-later`.
3. **`egui 0.38` / `eframe 0.38` / `egui_tiles 0.19` API updates**:
   - `eframe::App` uses `fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame)` (`Panel::show` / `CentralPanel::show` replace deprecated `show_inside`).
   - `egui::Id::unique(...)` replaces `egui::Id::new(...)` (`egui_tiles::Tree` requires `egui::Id`, not `&str`), `Galley::cursor_from_pos` returns `CharIndex` (`.into()` -> `usize`), and `ImeEvent::Enabled`/`Disabled` are deprecated (use `Preedit` / `Commit`).
   - `FullOutput::textures_delta` has a `debug_assert!(self.is_empty())` `Drop` guard — headless test harnesses must call `.textures_delta.clear()`, and `egui_wgpu` `textures_delta.set` holds `SmallVec<[ImageDelta; 1]>` per texture ID.
4. **Custom virtual scrollbar for `>= 700K`-line `CodeView` precision**: `egui::ScrollArea::show_rows` calculates pixel height in `f32`, where `2^24` (~`16.77M px`, ~`730K` rows at `23px` stride) begins losing sub-pixel ULP precision (`2px` step at `1M` rows). Keep `ScrollArea::show_rows` for per-function/per-segment views, and implement a lightweight `f64`-backed virtual scrollbar for whole-binary linear views above ~500K lines.
5. **Avoid `ScrollArea` / `Scene` frame-1 font enumeration jitter**: `SystemFontProvider::new()` enumerates macOS CoreText asynchronously on a background thread; the first glyph lookup blocks briefly until enumeration completes. Initialize `SystemFontProvider` as early as possible during `CreationContext` startup (or bundle a single `Apache-2.0` monospace font like `Roboto Mono` as immediate fallback alongside `SystemFontProvider`) so frame 1 paints instantly with zero startup stutter.
6. **`rmcp 3.12.1` exact server wiring**: Use `ContentBlock::text`, `ServerConfig` from `ServerHandler::get_info`, `#[tool_handler(router = self.tool_router)]` (avoiding per-call router reconstruction and dead-code warnings), and `StreamableHttpServerConfig` with `legacy_session_mode = false`, `json_response = true`, `allowed_hosts`, and `allowed_origins` (`"http://127.0.0.1:*"`, `"http://localhost:*"`).
7. **`serde_json` WAL timestamps**: Use `u64` UNIX-ms timestamps in `.hxv` WAL records (default `serde_json` rejects `u128` without `arbitrary_precision`).
