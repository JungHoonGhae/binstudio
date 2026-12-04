# Third-Party Notices

`BinStudio` is dual-licensed under `MIT OR Apache-2.0`.

This document summarizes the third-party crate license audit generated from
`cargo metadata --locked --format-version 1` over `Cargo.lock` on branch
`feat/v01-workspace-vertical-slice` (`rust-toolchain.toml` = `1.95.0`).

## Audit Summary

- **Total external packages in `Cargo.lock`**: `518`
- **Packages missing SPDX metadata**: `0`
- **Mandatory copyleft crates (`GPL`, `AGPL`, `LGPL`, `MPL-2.0`)**: `0`
- **Bundled font crates (`epaint_default_fonts`, `Ubuntu-font-1.0`, `OFL-1.1`)**: `0` (`egui` / `eframe` configured with `default-features = false` + `egui_system_font_provider`)
- **Pinned toolchain compatibility lock**: `parlance = "=0.1.1"` (prevents `fontique 0.13.0` from resolving `parlance 0.1.2`, which requires Rust `1.96`)

## Disjunctive `OR` License Elections

The following two crates publish disjunctive `OR` license expressions that
include a permissive option alongside a copyleft option. BinStudio elects the
permissive option under SPDX `OR` rules:

1. **`self_cell` `1.3.0`** - declared `Apache-2.0 OR GPL-2.0-only` (transitive via `harfrust` / `fontique` / `egui_system_font_provider`)
   - **Elected license**: `Apache-2.0`
2. **`r-efi` `6.0.0`** - declared `MIT OR Apache-2.0 OR LGPL-2.1-or-later` (target-gated under `getrandom` for `*-uefi` targets; unused on macOS/Linux/Windows)
   - **Elected license**: `MIT OR Apache-2.0`

## Permissive License Breakdown (`518` external crates)

| SPDX Expression | Crate Count | Notable / Edge-Case Crates |
| :--- | ---: | :--- |
| `MIT OR Apache-2.0` | 241 | `exarmo-aarch64`, `iced-x86`, `object`, `gimli`, `pdb2`, `macho-unwind-info`, `egui`, `eframe`, `wgpu`, `clap`, `serde`, `serde_json`, `tokio`, `rayon`, `memmap2`, `parking_lot` |
| `MIT` | 115 | `axum`, `hyper`, `tower`, `http`, `arc-swap`, `rmcp`, `schemars`, `memchr` (dual), `tempfile` (dual), etc. |
| `Apache-2.0 OR MIT` | 50 | `parlance 0.1.1`, `harfrust`, `fontique`, `egui_system_font_provider`, etc. |
| `Unicode-3.0` | 18 | `icu_*`, `tinystr`, `zerovec`, `zerotrie`, `litemap`, `yoke`, `zerofrom` |
| `Apache-2.0` | 17 | `naga`, `wgpu-*`, `accesskit*`, `objc2*` permissive / core crates |
| `MIT/Apache-2.0` | 17 | Legacy SPDX slash notation for `MIT OR Apache-2.0` |
| `Zlib OR Apache-2.0 OR MIT` | 12 | `simd-adler32`, `miniz_oxide`, compression helpers |
| `Unlicense OR MIT` | 8 | `memchr` ecosystem / byte helpers |
| `MIT OR Apache-2.0 OR Zlib` | 6 | `flate2` / image codecs |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 5 | `compiler_builtins` / low-level helpers |
| `Zlib` | 4 | `foldhash` / checksum codecs |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 3 | `unicode-ident`, `unicode-normalization`, `unicode-properties` |
| `Apache-2.0/MIT` | 2 | Legacy SPDX slash notation |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 | Platform helpers |
| `BSD-3-Clause OR Apache-2.0` | 2 | `moxcms 0.8.1`, `pxfm 0.1.30` |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 2 | `num_enum 0.7.6`, `num_enum_derive 0.7.6` |
| `BSL-1.0` | 2 | `clipboard-win 5.4.3`, `error-code 3.4.0` (Windows-only targets) |
| `MIT OR Zlib OR Apache-2.0` | 2 | Image helpers |
| `Unlicense/MIT` | 2 | Legacy SPDX slash notation |
| `0BSD OR MIT OR Apache-2.0` | 1 | `adler2 2.0.1` |
| `Apache-2.0 AND MIT` | 1 | `dpi 0.1.2` |
| `Apache-2.0 OR GPL-2.0-only` | 1 | `self_cell 1.3.0` (`Apache-2.0` elected) |
| `ISC` | 1 | `libloading 0.8.9` |
| `MIT / Apache-2.0` | 1 | Legacy SPDX slash notation |
| `MIT AND BSD-3-Clause` | 1 | `matchit 0.8.4` |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 1 | `r-efi 6.0.0` (UEFI-only target; `MIT OR Apache-2.0` elected) |
| `MIT/NCSA` | 1 | `msvc-demangler 0.11.0` |
