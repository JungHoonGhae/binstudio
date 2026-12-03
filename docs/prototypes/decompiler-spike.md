# Wayfinder Prototype #5: Core Decompiler Spike Report

> [!NOTE]
> Isolated prototype spike implementing all 6 handoff validation items from [binary-frontend-and-ir.md](../research/binary-frontend-and-ir.md) §6 and [decompiler-pipeline-and-oracle.md](../research/decompiler-pipeline-and-oracle.md). Code lives exclusively in [spikes/decompiler-spike/](../../spikes/decompiler-spike/).

## Test Environment

- **Host**: macOS Darwin 25.5.0, Apple M4 Max (16 CPUs), 64 GiB RAM
- **Toolchain**: `rustc 1.94.1`, `cargo 1.94.1`, `Apple clang 21.0.0`, `/opt/homebrew/bin/x86_64-linux-gnu-gcc`, `rust-lld` (`-flavor link`), `otool`, `x86_64-linux-gnu-objdump`
- **Cargo Test Gate**: `cd spikes/decompiler-spike && cargo test` — **7 passed, 0 failed, 0 warnings** (`test_macho_loader_and_stub_resolution`, `test_macho_fat_universal_and_arm64e_pac_fixups`, `test_elf_x86_64_loader_and_plt_resolution`, `test_pe_x86_64_pdata_iat_eat_loader`, `test_pe_x86_64_real_clang_lld_dll`, `test_arm64_exarmo_vs_farm64_decode_parity`, `test_end_to_end_decompile_and_clang_syntax_check`)

---

## 1. `exarmo-aarch64 0.4.0` vs `fARM64 0.1.0` A/B Benchmark

### Verdict: **Adopt `exarmo-aarch64 0.4.0`**

| Metric | `bench_baseline` (no decoder) | `exarmo-aarch64 0.4.0` | `fARM64 0.1.0` (default) | `fARM64 0.1.0` (`full`) |
| --- | --- | --- | --- | --- |
| Clean release compile time | `4.03s` | `17.27s` | `3.86s` | `5.18s` |
| Incremental release rebuild | — | `1.57s` | `1.49s` | — |
| Raw release binary size | `563,936 B` | `1,627,056 B` | `845,696 B` | `966,096 B` |
| Stripped (`strip -x`) binary size | `484,352 B` | `1,406,072 B` | `733,688 B` | `851,400 B` |
| Stripped delta vs baseline | `+0.0 KiB` | `+900.1 KiB` | `+243.5 KiB` | `+358.4 KiB` |
| `mise` (`45.01 MiB` `__text`, `11,800,225` words) 1T decode-only | — | **`89.501 ms` (`502.9 MiB/s`, `131.84 M insn/s`)** | `136.166 ms` (`330.6 MiB/s`, `86.66 M insn/s`) | `133.273 ms` (`337.8 MiB/s`, `88.54 M insn/s`) |
| `mise` 1T decode + classify (`branch` + `ADRP` pair) | — | **`132.597 ms` (`339.5 MiB/s`, `88.99 M insn/s`)** | `143.843 ms` (`312.9 MiB/s`, `82.04 M insn/s`) | `143.359 ms` (`314.0 MiB/s`, `82.31 M insn/s`) |
| `mise` 16T decode-only | — | **`7.772 ms` (`5,791.5 MiB/s`, `1,518.20 M insn/s`)** | `11.739 ms` (`3,834.7 MiB/s`, `1,005.24 M insn/s`) | `11.479 ms` (`3,921.5 MiB/s`, `1,028.00 M insn/s`) |
| `mise` 16T decode + classify | — | **`11.570 ms` (`3,890.7 MiB/s`, `1,019.92 M insn/s`)** | `12.417 ms` (`3,625.1 MiB/s`, `950.30 M insn/s`) | `12.886 ms` (`3,493.1 MiB/s`, `915.71 M insn/s`) |
| `mise` invalid / un-decoded words (of `11,800,225`) | — | **`56`** | `7,403` | `56` |
| `/bin/ls` `arm64e` (`15,268 B`, `3,817` words) err / branches / `adrp` / pairs | — | `0` / `966` / `380` / `291` | `0` / `874` / `380` / `149` | `0` / `874` / `380` / `149` |

### `otool -arch arm64e -tV /bin/ls` Sanity Check (`--dump-first 15`)

- `exarmo-aarch64 0.4.0` and `fARM64 0.1.0` both decoded all `3,817` words in `/bin/ls` `arm64e` `__text` with `0` errors and matched `otool -arch arm64e -tV` mnemonic-for-mnemonic across the first 15 instructions (`0x100000700`–`0x100000738`: `add x0, x0, #0x68` ... `cmp x10, x11`, `b.le 0x10000073c`, `mov w0, #0x1`, `ret`).
- On `mise`, `fARM64` with default features failed to decode `7,403` words (`ok=11,792,822`), requiring its `full` feature (`ok=11,800,169`, `err=56`, matching `exarmo-aarch64`'s `56` non-instruction words).
- In `bench_farm64.rs`'s `(Operand::Reg, Operand::Reg, Operand::ImmUnsigned)` + `(Operand::Reg, Operand::MemImm)` matcher, `fARM64` matched `62,007` pairs on `mise` (`149` on `/bin/ls`) and `874` `FlowControl` branches on `/bin/ls`, versus `exarmo-aarch64`'s `286,714` `ADRP+ADD/LDR` pairs (`291` on `/bin/ls`) and `966` `BranchKind` entries (`insn.at(va).branch()`).
- **Decision rationale**: Although `exarmo-aarch64` costs `+12.09s` extra clean compile (`17.27s` vs `5.18s`) and `+541.7 KiB` stripped binary size (`1.41 MiB` vs `851 KiB`), incremental rebuilds are nearly identical (`1.57s` vs `1.49s`), while `exarmo-aarch64` delivers **1.52x faster 16T decode (`5.79 GiB/s` vs `3.92 GiB/s`)**, **1.49x faster 1T decode (`502.9 MiB/s` vs `337.8 MiB/s`)**, full A64/arm64e coverage by default, and cleaner branch/target classification.
- **API pitfall discovered for `/to-spec`**: `exarmo-aarch64` encodes GP registers in arithmetic/load operands as `Reg::XSp(XRegSp::new(n))` / `Reg::WSp(WRegSp::new(n))` for `x0..x30` as well as `sp`. Register-index code MUST check `reg.num() < 31` rather than filtering out `Reg::XSp(_)` / `Reg::WSp(_)`.

---

## 2. 3-Format Loader Verification & Import Stub Resolution (Objectives 2 & 3)

Verified against real compiled binaries and synthetic edge-case fixtures via `decompiler-spike load` and `cargo test`:

| Binary / Fixture | Format / Arch | Seeds | Metadata Parsed | Resolved Import Stubs (Sample) |
| --- | --- | --- | --- | --- |
| `/tmp/hexveil-spike-fixtures/sample_arm64_O2` | Mach-O ARM64 (`entry=0x7f4`) | `7` | `function_starts=6`, `unwind_info=2`, `chained_bind=5`, `got_imports=5`, `import_stubs=4` | `0x100000858 -> 0x100004000 => ___stack_chk_fail`, `0x100000864 -> 0x100004010 => _free`, `0x100000870 -> 0x100004018 => _malloc`, `0x10000087c -> 0x100004020 => _printf` (`chained_bind=true`) |
| `/bin/ls` | Mach-O FAT (`[X86_64, Aarch64 arm64e=true]`) | `51` | `function_starts=50`, `unwind_info=26`, `chained_rebase=23`, `chained_bind=90`, `chained_auth_bind=84`, `got_imports=90`, `import_stubs=84` | `0x1000042a4 -> 0x100008028 => ___assert_rtn`, `0x1000042f4 -> 0x100008050 => _abort`, `0x1000043c4 -> 0x1000080b8 => _err` (`chained_bind=true`, `arm64e` PAC auth binds) |
| `/tmp/hexveil-spike-fixtures/sample_x64_O2` | ELF x86_64 (`entry=0x4010b0`) | `16` | `eh_frame_fde=10`, `got_imports=5`, `import_stubs=3` | `0x401030 -> 0x404000 => free`, `0x401040 -> 0x404008 => printf`, `0x401050 -> 0x404010 => malloc` |
| `/tmp/hexveil-spike-fixtures/sample_pe.dll` | PE x86_64 (`clang` + `rust-lld -flavor link`) | `6` | `pdata=3`, `eat_exports=3` | Verified PE `.pdata` (`IMAGE_RUNTIME_FUNCTION_ENTRY`) + EAT exports (`classify_signed_unsigned`, `sum_array`, `alloc_helper`) |
| Synthetic PE64 unit fixture (`test_pe_x86_64_pdata_iat_eat_loader`) | PE32+ x86_64 | — | `.pdata` entry, EAT export (`exported_fn`), IAT (`KERNEL32.dll!VirtualAlloc`, `ExitProcess`) + `FF 25` stub | `FF 25` indirect-jump thunks resolved to `KERNEL32.dll!VirtualAlloc` / `ExitProcess` and emitted as `XrefKind::Call` targets |

---

## 3. 50–100 MB Large Binary Load & Peak RSS Benchmark (Objective 4)

Read-only measurements on three local 58–93 MiB macOS ARM64 binaries:

- **`libnode.147.dylib`**: `/opt/homebrew/Cellar/node/26.14.0/lib/libnode.147.dylib` — `60,741,920 B` (`57.93 MiB`), SHA-256 `f4371e2f64c4cc6b8214d7e5af67fe6276b5d74a6321b67d019c9b235bc5e014`
- **`mise`**: `/opt/homebrew/Cellar/mise/2026.3.9/bin/mise` — `84,981,424 B` (`81.04 MiB`), SHA-256 `b176d2c53dd3c0300a00075a9470aca807622a03d44784ee79a68ad57af28d76`
- **`dsymutil`**: `/Library/Developer/CommandLineTools/usr/bin/dsymutil` — `97,964,848 B` (`93.43 MiB`), FAT Universal (`x86_64` + `arm64`), SHA-256 `6703190370808e0f75799e805932df4459523fa94801ed8a75bb6b254b064b2b`

### Stage 0–3 Timings & `/usr/bin/time -l` Memory (`mmap` vs `--no-mmap`, 16T vs 1T)

| Binary | Mode / Threads | Stage 0 (ms) | Stage 1 (ms) | Stage 2 (ms) | Stage 3 (ms) | Total (ms) | Max RSS | Peak Footprint |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `libnode.147.dylib` (`57.93 MiB`) | `mmap`, 16T (run 1) | `54.81` | `141.48` | `6.73` | `17.58` | **`220.62`** | — | — |
| `libnode.147.dylib` (`57.93 MiB`) | `mmap`, 16T (5-run med) | `11.61` | `136.55` | `7.31` | `17.23` | **`171.73`** (`170.0` wall) | **`172.53 MiB`** | `113.30 MiB` |
| `libnode.147.dylib` (`57.93 MiB`) | `mmap`, 1T (3-run med) | `11.22` | `142.41` | `70.71` | `35.87` | `260.69` | `168.23 MiB` | `108.98 MiB` |
| `mise` (`81.04 MiB`) | `mmap`, 16T (run 1) | `19.40` | `49.07` | `14.52` | `47.78` | **`130.78`** | — | — |
| `mise` (`81.04 MiB`) | `mmap`, 16T (5-run med) | `19.08` | `50.46` | `15.20` | `47.94` | **`132.72`** (`140.0` wall) | **`265.61 MiB`** | `183.44 MiB` |
| `mise` (`81.04 MiB`) | `mmap`, 1T (3-run med) | `18.95` | `60.32` | `163.87` | `98.05` | `343.03` | `259.48 MiB` | `177.30 MiB` |
| `mise` (`81.04 MiB`) | `--no-mmap`, 16T (1 run) | `25.28` | `53.73` | `14.68` | `51.30` | `144.99` | `266.72 MiB` | `265.58 MiB` |
| `dsymutil` (`93.43 MiB`) | `mmap`, 16T (run 1) | `24.08` | `93.34` | `9.81` | `17.64` | **`144.89`** | — | — |
| `dsymutil` (`93.43 MiB`) | `mmap`, 16T (5-run med) | `7.63` | `94.31` | `9.47` | `17.81` | **`129.57`** (`130.0` wall) | **`191.97 MiB`** | `97.23 MiB` |
| `dsymutil` (`93.43 MiB`) | `mmap`, 1T (3-run med) | `7.40` | `102.39` | `103.36` | `43.15` | `256.88` | `187.34 MiB` | `92.58 MiB` |
| `dsymutil` (`93.43 MiB`) | `--no-mmap`, 16T (1 run) | `13.51` | `96.21` | `9.68` | `18.15` | `137.55` | `192.70 MiB` | `191.34 MiB` |

> **Target check**: All three binaries clear `<1,000 ms` total (`130–221 ms`, 4.5x–7.7x headroom) and `<400 MB` Peak RSS (`172.53–265.61 MiB`, well below limit). Comparing `mmap` vs `--no-mmap`, `memmap2` keeps macOS `peak memory footprint` **`81.66 MiB` lower on `mise`** (`183.92` vs `265.58 MiB`) and **`93.71 MiB` lower on `dsymutil`** (`97.63` vs `191.34 MiB`, where only the ARM64 slice is touched).

### Extracted Artifact Counts & `ADRP+ADD/LDR` Resolution

| Binary | Code Size (`__text`) | Decoded Insns | Functions (`extra_discovered`) | Strings | Total Xrefs | Call Xrefs | String Xrefs | `ADRP` (`resolved %`) | External Callees |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `libnode.147.dylib` | `19.79 MiB` | `5,176,546` | `58,943` (`0`) | `94,311` | `1,155,149` | `351,677` | `67,818` | `148,016` (`147,820` / `99.9%`) | `2,121` |
| `mise` | `45.02 MiB` | `11,800,169` | `99,638` (`48`) | `9,862` | `2,915,032` | `1,013,689` | `45,924` | `286,792` (`286,676` / `100.0%` [99.96%]) | `368` |
| `dsymutil` | `27.66 MiB` | `7,251,291` | `40,927` (`0`) | `93,854` | `1,636,722` | `311,287` | `32,175` | `110,600` (`110,029` / `99.5%`) | `268` |
| `sample_arm64_O0` | `824 B` | `206` | `6` (`0`) | `2` | `51` | `11` | `2` | `4` (`4` / `100.0%`) | `4` |
| `sample_arm64_O2` | `936 B` | `234` | `6` (`0`) | `2` | `46` | `11` | `2` | `7` (`5` / `71.4%`) | `4` |

- **`ADRP+ADD/LDR` string xref recall**: `otool -tV` confirms `sample_arm64_O0` and `sample_arm64_O2` each contain `2` `__cstring` references (`"total=%d\n"`, `"done=%d\n"`). Both builds recovered `2/2` (`100%` string xref recall). In `sample_arm64_O2`, the 2 un-resolved `ADRP`s (`0x1000006dc: adrp x11, 0` and `0x1000006e0: adrp x10, 0` in `alloc_helper`) were hoisted out of their consuming blocks across `cmp w19, #0x10; b.hs 0x1000006f4`, which the block-local Stage-2 tracker resets on control-flow instructions.

---

## 4. End-to-End `HexIR` -> C Pseudocode Side-by-Side (Objective 5)

Fixture source: [spikes/decompiler-spike/fixtures/sample.c](../../spikes/decompiler-spike/fixtures/sample.c). Notice zero synthetic cleanup was applied—the outputs below are verbatim from `./target/release/decompiler-spike decompile`.

### Original C (`fixtures/sample.c`)

```c
NOINLINE
int32_t classify_signed_unsigned(int32_t a, uint32_t b) {
    if (a < 0) {
        return -1;
    } else if (a > 10 && b > 100u) {
        return 2;
    } else if (b > 50u) {
        return 1;
    } else {
        return 0;
    }
}

NOINLINE
int32_t sum_array(const int32_t *arr, int32_t n) {
    int32_t acc = 0;
    for (int32_t i = 0; i < n; i++) {
        acc += arr[i];
    }
    return acc;
}

NOINLINE
uint32_t count_steps(uint32_t x) {
    uint32_t steps = 0;
    while (x > 1u) {
        if ((x & 1u) == 0u) {
            x = x >> 1;
        } else {
            x = x * 3u + 1u;
        }
        steps++;
    }
    return steps;
}

NOINLINE
int32_t local_array_and_call(int32_t seed) {
    int32_t buf[4];
    buf[0] = seed;
    buf[1] = seed + 1;
    buf[2] = seed + 2;
    buf[3] = seed + 3;
    int32_t total = sum_array(buf, 4);
    printf("total=%d\n", total);
    return total;
}

NOINLINE
int32_t alloc_helper(uint32_t n) {
    int32_t *p = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    if (!p) {
        return -1;
    }
    for (uint32_t i = 0; i < n; i++) {
        p[i] = (int32_t)(i + 1u);
    }
    int32_t s = sum_array(p, (int32_t)n);
    free(p);
    return s;
}

int main(void) {
    int32_t c = classify_signed_unsigned(12, 200u);
    uint32_t steps = count_steps(7u);
    int32_t t = local_array_and_call(c + (int32_t)steps);
    int32_t h = alloc_helper(4u);
    printf("done=%d\n", t + h);
    return 0;
}
```

### ARM64 Mach-O (`Apple clang -O0`)

```c
// === _classify_signed_unsigned (0x100000460..0x1000004e0) ===
int32_t classify_signed_unsigned(int32_t arg0, uint32_t arg1) {
    int32_t v0 = 0;
    if ((arg0 >= 0)) {
        if ((arg0 <= 10)) {
L_bb_8:
            if ((arg1 <= 50u)) {
                v0 = 0;
            } else {
                v0 = 1;
            }
        } else {
            if ((arg1 <= 100u)) {
                goto L_bb_8;
            } else {
                v0 = 2;
            }
        }
    } else {
        v0 = -1;
    }
    return v0;
}

// === _sum_array (0x1000004e0..0x100000544) ===
int32_t sum_array(int32_t * arg0, int32_t arg1) {
    int32_t v0 = 0;
    int32_t v1 = 0;
    int32_t v2;
    v0 = 0;
    v1 = 0;
    while ((v0 < arg1)) {
        v2 = arg0[v0];
        v0 = (v0 + 1);
        v1 = (v1 + v2);
    }
    return v1;
}

// === _count_steps (0x100000544..0x1000005b4) ===
int32_t count_steps(int32_t arg0) {
    uint32_t v0 = 0;
    int32_t v1 = 0;
    uint32_t v2 = 0;
    v0 = arg0;
    v1 = 0;
    while ((v0 > 1u)) {
        if (((v0 & 1) != 0)) {
            v2 = ((v0 * 3) + 1);
        } else {
            v2 = (v0 >> 1u);
        }
        v0 = v2;
        v1 = (v1 + 1);
    }
    return v1;
}

// === _local_array_and_call (0x1000005b4..0x100000660) ===
int32_t local_array_and_call(int32_t arg0) {
    int32_t buf_0[4];
    int32_t v0;
    int64_t v1;
    buf_0[0] = arg0;
    buf_0[1] = (arg0 + 1);
    buf_0[2] = (arg0 + 2);
    buf_0[3] = (arg0 + 3);
    v0 = sum_array(buf_0, 4);
    v1 = printf("total=%d\n", v0);
    return v0;
}

// === _alloc_helper (0x100000660..0x100000710) ===
int32_t alloc_helper(uint32_t arg0) {
    int32_t * v0;
    uint32_t v1 = 0;
    int32_t v2;
    int32_t v3 = 0;
    v0 = malloc((arg0 << 2));
    if ((v0 != 0)) {
        v1 = 0;
        while ((v1 < arg0)) {
            v0[v1] = (v1 + 1);
            v1 = (v1 + 1);
        }
        v2 = sum_array(v0, arg0);
        free(v0);
        v3 = v2;
    } else {
        v3 = -1;
    }
    return v3;
}

// === _main (0x100000710..0x100000798) ===
int32_t main(void) {
    int64_t v0;
    int64_t v1;
    int64_t v2;
    int64_t v3;
    v0 = classify_signed_unsigned(12, 200);
    v1 = count_steps(7);
    v2 = local_array_and_call((v0 + v1));
    v3 = alloc_helper(4);
    *(&stack_36) = v3;
    printf("done=%d\n", (v2 + 0));
    return 0;
}
```

### ARM64 Mach-O (`Apple clang -O2`)

```c
// === _classify_signed_unsigned (0x1000004b0..0x1000004e0) ===
int32_t classify_signed_unsigned(int32_t arg0, uint32_t arg1) {
    if ((arg0 < 0)) {
        return -1;
    }
    if (((arg0 < 11u) || (arg1 <= 100u))) {
        return (arg1 > 50u);
    }
    return 2;
}

// === _sum_array (0x1000004e0..0x1000005d8) ===
int32_t sum_array(int32_t arg0, int32_t arg1) {
    int64_t v0 = 0;
    int64_t v1 = 0;
    int64_t v2 = 0;
    int64_t v3 = 0;
    int32_t v4 = 0;
    int32_t v5 = 0;
    int64_t v6 = 0;
    int64_t v7 = 0;
    if ((arg1 < 1)) {
        return 0;
    }
    if ((arg1 > 3u)) {
        if ((arg1 >= 16u)) {
            v0 = (arg1 & 2147483632);
            do {
                v0 = (v0 - 16);
            } while ((v0 != 16));
            /* intrinsic: addv s0, v0.4s */
            if (!((arg1 & 2147483632) == arg1)) {
                if (((arg1 & 12) == 0)) {
                    v3 = (arg1 & 2147483632);
                    v4 = /* intrinsic: fmov w8, s0 */ 0;
L_bb_15:
                    v5 = v4;
                    v6 = (arg1 - v3);
                    do {
                        v5 = (v3 + v5);
                        v6 = (v6 - 1);
                    } while ((v6 != 1));
                    v7 = v5;
                } else {
                    v1 = (arg1 & 2147483632);
L_bb_11:
                    v2 = (v1 - (arg1 & 2147483644));
                    do {
                        v2 = (v2 + 4);
                    } while (((v2 + 4) != 0));
                    /* intrinsic: addv s0, v0.4s */
                    if (!((arg1 & 2147483644) == arg1)) {
                        v3 = (arg1 & 2147483644);
                        v4 = /* intrinsic: fmov w8, s0 */ 0;
                        goto L_bb_15;
                    }
                }
            }
        } else {
            v1 = 0;
            goto L_bb_11;
        }
    } else {
        v3 = 0;
        v4 = 0;
        goto L_bb_15;
    }
    return v7;
}

// === _count_steps (0x1000005d8..0x100000610) ===
int32_t count_steps(uint32_t arg0) {
    uint32_t v0 = 0;
    int32_t v1 = 0;
    if ((arg0 < 2u)) {
        return 0;
    }
    v0 = arg0;
    v1 = 0;
    do {
        v0 = (((v0 & 1) == 0) ? (v0 >> 1u) : ((v0 * 3) + 1));
        v1 = (v1 + 1);
    } while ((v0 > 1u));
    return v1;
}

// === _local_array_and_call (0x100000610..0x1000006a0) ===
int32_t local_array_and_call(int32_t arg0) {
    int32_t buf_0[4];
    int64_t v0;
    int32_t v1;
    int64_t v2;
    buf_0[0] = arg0;
    v0 = *(const uint64_t *)(0x100000890);
    buf_0[1] = (/* intrinsic: dup v0.2s, w0 */ 0 + v0);
    buf_0[3] = (arg0 + 3);
    v1 = sum_array(buf_0, 4);
    v2 = printf("total=%d\n", v1);
    return v1;
}

// === _alloc_helper (0x1000006a0..0x1000007f4) ===
int32_t alloc_helper(uint32_t arg0) {
    int32_t * v0;
    int64_t v1 = 0;
    int64_t v2 = 0;
    int32_t * v3 = 0;
    int64_t v4 = 0;
    int64_t v5 = 0;
    int64_t v6 = 0;
    int32_t v7;
    int64_t v8 = 0;
    v0 = malloc(((arg0 & 4294967295) << 2));
    if ((v0 == 0)) {
        v8 = -1;
    } else {
        if (!(arg0 == 0)) {
            if ((arg0 > 3u)) {
                if ((arg0 >= 16u)) {
                    v1 = (arg0 & 4294967280);
                    do {
                        (v0 + 32)[-2] = (/* intrinsic: uzp1 v7.4s, v1.4s, v0.4s */ 0 + /* intrinsic: movi v2.4s, #0x1 */ 0);
                        ((v0 + 32) + -32)[1] = (/* intrinsic: uzp1 v7.4s, v1.4s, v0.4s */ 0 + /* intrinsic: movi v3.4s, #0x5 */ 0);
                        v0[2] = (/* intrinsic: uzp1 v7.4s, v1.4s, v0.4s */ 0 + /* intrinsic: movi v4.4s, #0x9 */ 0);
                        (v0 + 32)[1] = (/* intrinsic: uzp1 v7.4s, v1.4s, v0.4s */ 0 + /* intrinsic: movi v5.4s, #0xd */ 0);
                        v1 = (v1 - 16);
                    } while ((v1 != 16));
                    if (!((arg0 & 4294967280) == arg0)) {
                        if (((arg0 & 12) == 0)) {
                            v5 = (arg0 & 4294967280);
L_bb_16:
                            v6 = (arg0 - v5);
                            do {
                                v6 = (v6 - 1);
                            } while ((v6 != 1));
                        } else {
                            v2 = (arg0 & 4294967280);
L_bb_13:
                            v3 = (v0 + (v2 << 2));
                            v4 = (v2 - (arg0 & 4294967292));
                            do {
                                *(v3) = (/* intrinsic: uzp1 v4.4s, v1.4s, v0.4s */ 0 + /* intrinsic: movi v2.4s, #0x1 */ 0);
                                v3 = (v3 + 16);
                                v4 = (v4 + 4);
                            } while (((v4 + 4) != 0));
                            if (!((arg0 & 4294967292) == arg0)) {
                                v5 = (arg0 & 4294967292);
                                goto L_bb_16;
                            }
                        }
                    }
                } else {
                    v2 = 0;
                    goto L_bb_13;
                }
            } else {
                v5 = 0;
                goto L_bb_16;
            }
        }
        v7 = sum_array(v0, arg0);
        free(v0);
        v8 = v7;
    }
    return v8;
}

// === _main (0x1000007f4..0x100000858) ===
int32_t main(void) {
    int64_t v0;
    int64_t v1;
    int64_t v2;
    int64_t v3;
    v0 = classify_signed_unsigned(12, 200);
    v1 = count_steps(7);
    v2 = local_array_and_call((v1 + v0));
    v3 = alloc_helper(4);
    printf("done=%d\n", (v3 + v2));
    return 0;
}
```

### x86_64 ELF (`x86_64-linux-gnu-gcc -O0`)

```c
// === classify_signed_unsigned (0x401107..0x401145) ===
int32_t classify_signed_unsigned(int32_t arg0, uint32_t arg1) {
    int64_t v0 = 0;
    if ((arg0 >= 0)) {
        if (((arg0 <= 10) || (arg1 <= 100u))) {
            if ((arg1 <= 50u)) {
                v0 = 0;
            } else {
                v0 = 1;
            }
        } else {
            v0 = 2;
        }
    } else {
        v0 = -1;
    }
    return v0;
}

// === sum_array (0x401145..0x40118a) ===
int32_t sum_array(int32_t * arg0, int32_t arg1) {
    int32_t v0 = 0;
    int32_t v1 = 0;
    int32_t v2;
    v0 = 0;
    v1 = 0;
    while ((v0 < arg1)) {
        v2 = arg0[v0];
        v0 = (v0 + 1);
        v1 = (v1 + v2);
    }
    return v1;
}

// === count_steps (0x40118a..0x4011c7) ===
int32_t count_steps(int32_t arg0) {
    uint32_t v0 = 0;
    int32_t v1 = 0;
    uint32_t v2 = 0;
    v0 = arg0;
    v1 = 0;
    while ((v0 > 1u)) {
        if (((v0 & 1) != 0)) {
            v2 = (((v0 + v0) + v0) + 1);
        } else {
            v2 = (v0 >> 1u);
        }
        v0 = v2;
        v1 = (v1 + 1);
    }
    return v1;
}

// === local_array_and_call (0x4011c7..0x401220) ===
int32_t local_array_and_call(int32_t arg0) {
    int32_t buf_0[4];
    int32_t v0;
    buf_0[0] = arg0;
    buf_0[1] = (arg0 + 1);
    buf_0[2] = (arg0 + 2);
    buf_0[3] = (arg0 + 3);
    v0 = sum_array(buf_0, 4);
    printf("total=%d\n", v0);
    return v0;
}

// === alloc_helper (0x401220..0x4012a2) ===
int32_t alloc_helper(uint32_t arg0) {
    int32_t * v0;
    uint32_t v1 = 0;
    int32_t v2;
    int64_t v3 = 0;
    v0 = malloc((arg0 << 2));
    if ((v0 != 0)) {
        v1 = 0;
        while ((v1 < arg0)) {
            v0[v1] = (v1 + 1);
            v1 = (v1 + 1);
        }
        v2 = sum_array(v0, arg0);
        free(v0);
        v3 = v2;
    } else {
        v3 = -1;
    }
    return v3;
}

// === main (0x4012a2..0x401308) ===
int32_t main(void) {
    int64_t v0;
    int64_t v1;
    int64_t v2;
    int64_t v3;
    v0 = classify_signed_unsigned(12, 200);
    v1 = count_steps(7);
    v2 = local_array_and_call((v0 + v1));
    v3 = alloc_helper(4);
    printf("done=%d\n", (v3 + v2));
    return 0;
}
```

### x86_64 ELF (`x86_64-linux-gnu-gcc -O2`)

```c
// === main (0x401060..0x4010a3) ===
int32_t main(void) {
    int64_t v0;
    int64_t v1;
    int64_t v2;
    int64_t v3;
    v0 = classify_signed_unsigned(12, 200);
    v1 = count_steps(7);
    v2 = local_array_and_call((v1 + v0));
    v3 = alloc_helper(4);
    printf("done=%d\n", (v2 + v3));
    return 0;
}

// === classify_signed_unsigned (0x401160..0x401182) ===
int32_t classify_signed_unsigned(int32_t arg0, uint32_t arg1) {
    int64_t v0 = 0;
    if ((arg0 < 0)) {
        v0 = -1;
L_bb_5:
        return v0;
    } else {
        if (((arg0 <= 10) || (arg1 <= 100u))) {
            return (arg1 > 50u);
        }
        goto L_bb_5;
    }
}

// === sum_array (0x401190..0x4011b3) ===
int32_t sum_array(int32_t * arg0, int32_t arg1) {
    int32_t v0 = 0;
    int32_t * v1 = 0;
    int32_t v2;
    if ((arg1 <= 0)) {
        return 0;
    }
    v0 = 0;
    v1 = arg0;
    do {
        v2 = *(v1);
        v0 = (v0 + v2);
        v1 = (v1 + 4);
    } while ((v1 != (arg0 + (arg1 * 4))));
    return v0;
}

// === count_steps (0x4011c0..0x4011f1) ===
int32_t count_steps(uint32_t arg0) {
    uint8_t v0 = 0;
    int32_t v1 = 0;
    uint32_t v2 = 0;
    int32_t v3 = 0;
    if (!(arg0 > 1u)) {
        return 0;
    }
    v0 = arg0;
    v1 = 0;
    do {
        if (!(((v0 & 1) == 0) || (((v0 * 3u) + 1u) > 1u))) {
            return (v1 + 1);
        }
        v2 = v0;
        v3 = v1;
    } while (((v2 >> 1u) != 1));
    return (v3 + 1);
}

// === local_array_and_call (0x401200..0x401242) ===
int32_t local_array_and_call(int32_t arg0) {
    int32_t buf_0[4];
    int32_t v0;
    buf_0[0] = arg0;
    buf_0[1] = (arg0 + 1);
    buf_0[3] = (arg0 + 3);
    buf_0[2] = (arg0 + 2);
    v0 = sum_array(buf_0, 4);
    printf("total=%d\n", v0);
    return v0;
}

// === alloc_helper (0x401250..0x40129d) ===
int32_t alloc_helper(int32_t arg0) {
    int32_t * v0;
    int32_t v1 = 0;
    int32_t * v2 = 0;
    int32_t v3;
    int32_t v4 = 0;
    v0 = malloc((arg0 << 2));
    if ((v0 == 0)) {
        v4 = -1;
    } else {
        if (!(arg0 == 0)) {
            v1 = 0;
            v2 = v0;
            do {
                (v2 + 4)[-1] = (v1 + 1);
                v1 = (v1 + 1);
                v2 = (v2 + 4);
            } while ((v1 != arg0));
        }
        v3 = sum_array(v0, arg0);
        free(v0);
        v4 = v3;
    }
    return v4;
}
```

### Discovered Structuring & IR Gaps

1. **x86_64 subregister SSA aliasing + irreducible multi-entry loops (`sample_x64_O2` `count_steps`)**:
   `x86_64-linux-gnu-gcc -O2` compiles the Collatz loop into a mid-loop entry (`4011c5: ja 4011da`), a shared bit-test (`4011da: test $0x1, %dil`), and two mutually cycling blocks (`4011d0` and `4011da`). Treating `dil` as its own 8-bit SSA variable (`uint8_t v0`) instead of `edi & 0xff`, combined with single-header loop recovery without SAILR node splitting on irreducible `{0x4011d0, 0x4011da}`, dropped the backedge `v0`/`v1` updates.
2. **ARM64 NEON / SLP auto-vectorization (`sample_arm64_O2` `sum_array`, `local_array_and_call`, `alloc_helper`)**:
   Apple Clang `-O2` emits `movi`, `dup`, `uzp1`, `addv`, `fmov`, and 64-bit constant pool loads (`ldr d1, [x8, #0x890]`). The scalar-only prototype emits `/* intrinsic: ... */ 0`, losing array initialization values and creating multi-exit prologue/vector/epilogue tails with `goto`.
3. **Byte-offset pointer stride vs typed pointer arithmetic (`sample_x64_O2` `sum_array`, `alloc_helper`)**:
   GCC `-O2` emits pointer-walking loops where `v1 = (v1 + 4)` advances an `int32_t *` by 4 **bytes**, and stores to `[v2 - 4]` render as `(v2 + 4)[-1]`. C emission must normalize byte strides against pointed element size (`int32_t *` `v1 += 1` or `(uint8_t *)v1 + 4`).
4. **Darwin ARM64 `-O0` stack spill vs variadic stack-slot interaction (`sample_arm64_O0` `main`)**:
   `-O0` spills `v3` (`h`) onto `[sp + ...]`, while Darwin ABI also passes variadic `printf` arguments via `[sp + 0]`, leaving `*(&stack_36) = v3;` and `printf("done=%d\n", (v2 + 0));` (`-O2` avoids this and emits `printf("done=%d\n", (v3 + v2));`).
5. **Cross-BB hoisted `ADRP` tracking (`sample_arm64_O2` `alloc_helper`)**:
   Two hoisted `adrp` instructions (`0x1000006dc`, `0x1000006e0`) crossed `b.hs 0x1000006f4`, lowering `alloc_helper`'s binary `ADRP` pair rate to `71.4%` (5/7), even though `__cstring` xref recall remained `100%` (2/2).
6. **Shared-tail duplication for `goto`-free structuring (`sample_arm64_O0` `classify_signed_unsigned`, `sample_x64_O2` `classify_signed_unsigned`)**:
   When a shared return/tail block is entered from two `if` arms, adding bounded tail-duplication (SAILR threshold) eliminates `goto L_bb_8;` / `goto L_bb_5;`.

---

## 5. License Compliance Gate (Objective 6)

Audited via `cd spikes/decompiler-spike && cargo metadata --locked --format-version 1` over all **34 external transitive dependencies** (normal + build):

- **Copyleft / weak-copyleft (`GPL`, `AGPL`, `LGPL`, `MPL-2.0`) count**: **`0`**
- **License breakdown (34 crates)**:
  - `21` `MIT OR Apache-2.0`
  - `2` `Apache-2.0` (`exarmo-aarch64`, `exarmo-core`)
  - `2` `Apache-2.0 OR MIT`
  - `2` `BSD-2-Clause OR Apache-2.0 OR MIT`
  - `2` `MIT` (`fARM64`, `iced-x86`)
  - `2` `MIT/Apache-2.0`
  - `1` `(MIT OR Apache-2.0) AND Unicode-3.0`
  - `1` `MIT/NCSA` (`msvc-demangler`)
  - `1` `Unlicense OR MIT` (`memchr`)
- **Direct dependencies verified**: `cpp_demangle 0.6.0` (`MIT OR Apache-2.0`), `exarmo-aarch64 0.4.0` (`Apache-2.0`), `fARM64 0.1.0` (`MIT`), `gimli 0.34.0` (`MIT OR Apache-2.0`), `iced-x86 1.22.0` (`MIT`), `macho-unwind-info 0.5.0` (`MIT/Apache-2.0`), `memchr 2.8.3` (`Unlicense OR MIT`), `memmap2 0.9.12` (`MIT OR Apache-2.0`), `msvc-demangler 0.11.0` (`MIT/NCSA`), `object 0.41.0` (`Apache-2.0 OR MIT`), `rayon 1.12.0` (`MIT OR Apache-2.0`), `rustc-demangle 0.1.28` (`MIT/Apache-2.0`), `rustc-hash 2.1.3` (`Apache-2.0 OR MIT`).

---

## 6. Concrete Adjustments to Carry into `/to-spec`

1. **Decoder selection**: Standardize ARM64 frontend on `exarmo-aarch64 0.4.0`; drop `fARM64` from production dependency tree to avoid dual decoder build/size overhead, and standardize register-index extraction on `reg.num() < 31` (`XRegSp` quirk).
2. **Stage 1 lazy symbol demangling**: `libnode.147.dylib` (`136.55 ms`) and `dsymutil` (`94.31 ms`) spend 70–80% of cold load in Stage 1 (`cpp_demangle` + string interning), while Stage 2 parallel decode finishes in `6.7–15.2 ms`. Defer full C++ demangling until function inspection or run demangling lazily on a background thread.
3. **Subregister aliasing in `HexIR` (x86_64)**: Model partial register reads (`al`, `ax`, `eax`, `dil`) explicitly as bit-slice extractions / masked insertions on canonical 64-bit architectural registers instead of disjoint SSA variables.
4. **Full SAILR node splitting & bounded tail duplication**: Add controlled node splitting for irreducible multi-entry loops (`x86_64 -O2` Collatz pattern) and tail duplication for shared exit blocks.
5. **128-bit SIMD lane ops & byte-stride pointer normalization**: Represent common vector/SLP idioms (`movi`, `dup`, `addv`, `uzp1`) in `HexIR`, and rewrite byte-stepped pointer induction variables before C emission.
6. **Intra-function CFG `ADRP` page propagation**: Keep Stage 2's fast block-local `ADRP` pass for whole-binary xref indexing (99.5–100.0% recall), and run a lightweight dominator-tree `ADRP` page pass per lifted function to catch hoisted cross-BB `ADRP` pairs.
