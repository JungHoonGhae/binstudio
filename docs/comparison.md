# BinStudio, Ghidra, and Kuna on the same functions

This page puts the C output of BinStudio 0.1.0 next to Ghidra 12.2 and Kuna 1.1014 for eleven functions from five public, optimized, symbol-stripped binaries, with the original source as ground truth. It also times the three tools on the same workload on one machine.

The functions were fixed in a commit before any of the three tools ran on them, and the rule that picked them is below. Everything here can be regenerated with [`benchmarks/comparison/compare.py`](../benchmarks/comparison/compare.py).

After the fixes that this comparison called for, the same functions and a held-out set of ten more were run again with BinStudio 0.1.1, and then with 0.1.2, 0.1.3 and 0.1.4: see [Re-comparison after the fixes](#re-comparison-after-the-fixes). The sections after it describe BinStudio 0.1.0 and keep its numbers.

## Read this first

- **In BinStudio 0.1.1 to 0.1.4, none of the 11 outputs is wrong without a warning where we checked (0.1.0 had 5), and none of the 10 held-out outputs is cut short without a warning.** Outside the places we checked, 0.1.1 was still wrong without a warning in ways that 0.1.2 fixes or marks: 14 arm64 loads and stores accessed the wrong byte, and a register read after a call gave its value from before the call, as in the second half of 67 returned values in `jv_dump_term` ([0.1.2](#012)). BinStudio is still less accurate than Ghidra and Kuna on this set: 0 right and 11 right with errors, against 3 and 8 right, and types, call arguments, and widths are still wrong in places without a warning. Its speed and memory are about the same as 0.1.0's, except where a function is now decompiled whole. See [Re-comparison after the fixes](#re-comparison-after-the-fixes). The rest of this list describes 0.1.0.
- **BinStudio's output is less accurate than Ghidra's and Kuna's on this set.** None of the eleven BinStudio outputs is fully right. Five of them change what the code does without any warning: a dropped tail call, a loop that loses an exit, a value folded to a constant, a function cut short by a Windows unwind-table bug, and a switch on the wrong expression. In Ghidra's and Kuna's outputs the errors we found are in argument lists and types; where they could not decompile part of a function, they said so in a warning.
- **Kuna was the most accurate of the three on this set:** 8 of 11 right, against 3 for Ghidra and none for BinStudio.
- **BinStudio was ahead on one function.** On the Rust `Display` implementation it is the only tool that decompiled all nine `match` arms; Ghidra and Kuna left the jump table unresolved. It also keeps some call arguments that Ghidra drops (string arguments in ninja's `Builder::Build`, floating-point arguments in ninja's status printer).
- **Speed:** on the same workload (start cold, then decompile the listed functions of one binary), BinStudio took 31 to 84 ms per binary, Kuna 117 ms to 1.1 s, and Ghidra 13.6 to 106.9 s with its default auto-analysis (3.2 to 10.7 s with `-noanalysis`). Peak memory was 12 to 27 MiB for BinStudio, 97 to 203 MiB for Kuna, and 1.0 to 3.3 GiB for Ghidra. Most of Ghidra's time is the whole-program auto-analysis, which BinStudio does not do, so these ratios say more about how much each tool does before it decompiles than about decompiler speed. The machine was not idle, so treat the numbers as indicative; see [Speed and memory](#speed-and-memory).

## Re-comparison after the fixes

The first run (everything below this section) used BinStudio 0.1.0. The causes it found were then fixed or marked in PRs [#38](https://github.com/JungHoonGhae/binstudio/pull/38) to [#49](https://github.com/JungHoonGhae/binstudio/pull/49), each with a regression test built from a small reproducer, and the same eleven functions were run again on 2026-12-04 with BinStudio built from `main` at [`803d3c1`](https://github.com/JungHoonGhae/binstudio/commit/803d3c1475dcc3d3bbc8ebfa52785f5e4dad8d3b), together with a held-out set of ten functions committed in [#37](https://github.com/JungHoonGhae/binstudio/pull/37) before any fix and before any tool ran on those binaries. That run left two causes that were wrong without a warning, both fixed before the 0.1.1 release: [#51](https://github.com/JungHoonGhae/binstudio/pull/51) (a call that returns treated as one that does not) and [#52](https://github.com/JungHoonGhae/binstudio/pull/52) (sign versus zero extension). The tables below give BinStudio 0.1.1, built from [`d514703`](https://github.com/JungHoonGhae/binstudio/commit/d5147036e47ad7fe29e2ba547042c5bbf0ff38c1) with the version set to 0.1.1, against 0.1.1's starting point, 0.1.0.

For 0.1.1, 0.1.2, 0.1.3 and 0.1.4 only BinStudio was run again, on all 21 functions. Ghidra 12.2 and Kuna 1.1014 were run on all 21 in the `803d3c1` run, and their outputs for the original eleven are byte-identical to the first run. `results.json` and `heldout-results.json` hold BinStudio 0.1.4's outputs (`binstudio_rerun_at`) and Ghidra's and Kuna's from the `803d3c1` run (`generated_at`). The first run's `results.json` is in the history of [`6c452a9`](https://github.com/JungHoonGhae/binstudio/commit/6c452a9), the `803d3c1` run's in [`5c477fb`](https://github.com/JungHoonGhae/binstudio/commit/5c477fb), 0.1.1's in [`25611a6`](https://github.com/JungHoonGhae/binstudio/commit/25611a60f3b6826f7ff5fc3d7e67bf1c53789691), 0.1.2's in [`6a91cbb`](https://github.com/JungHoonGhae/binstudio/commit/6a91cbb9a8d21405b7f3d0381aeba95254b774c7), and 0.1.3's in [`e91aa2b`](https://github.com/JungHoonGhae/binstudio/commit/e91aa2b41a5ee93b38bac62f344438ed60f90f67). The tables below compare 0.1.1 with 0.1.0; what 0.1.2, 0.1.3 and 0.1.4 change is under [0.1.2](#012), [0.1.3](#013) and [0.1.4](#014).

### The original eleven, before and after

The "after" verdicts were checked at the places each function's section names, against the source and the disassembly, as in the first run. For the five long outputs (marked *) we did not re-read every line.

| # | Function | BinStudio 0.1.0 | BinStudio 0.1.1 | What changed |
| ---: | :--- | :--- | :--- | :--- |
| 1 | `sqlite3_errstr` | Right, with errors | Right, with errors | Output unchanged: the 64-bit pointer is still stored in `int32_t`. |
| 2 | `unixRandomness` | Right, with errors | Right, with errors | The pointer temporaries now have pointer types; the extra call arguments remain. |
| 3 | `sqlite3_str_vappendf`* | Wrong | Right, with errors | The flag `switch` is on the format character minus 32, matching its case labels ([#41](https://github.com/JungHoonGhae/binstudio/pull/41)); the conditions that were folded to constants (`0 == 10` for `%Q`) read the values again ([#43](https://github.com/JungHoonGhae/binstudio/pull/43), [#44](https://github.com/JungHoonGhae/binstudio/pull/44)). The three parameters are still `int32_t` where the source has pointers. |
| 4 | `jq_report_error` | Wrong | Right, with errors | The tail call through `jq->err_cb` is a call, not `abort()` ([#40](https://github.com/JungHoonGhae/binstudio/pull/40)). It passes only `err_cb_data`, typed `int32_t`; the `jv value` argument (two registers) is dropped. |
| 5 | `jvp_utf8_next` | Wrong | Right, with errors | The loop leaves on a bad continuation byte, and a code point above `0x10FFFF` stays `-1` ([#49](https://github.com/JungHoonGhae/binstudio/pull/49)). The first byte and the continuation bytes index the tables zero-extended, as the binary does (`(void *)5634432u + (uint8_t)v1`, [#52](https://github.com/JungHoonGhae/binstudio/pull/52)); at `803d3c1` they were still `int8_t` and sign-extended, so every byte from `0x80` up read the wrong table entry. Left: the stack guard read from `fs:0x28` is printed as a read of address 40, and the control flow has 6 `goto` statements. |
| 6 | `jv_dump_term`* | Wrong | Right, with errors | Seven parameters, not six ([#42](https://github.com/JungHoonGhae/binstudio/pull/42)); the `switch` statements are on a value, not the jump target ([#41](https://github.com/JungHoonGhae/binstudio/pull/41)); the 15 conditions that read through null read the values ([#43](https://github.com/JungHoonGhae/binstudio/pull/43), [#44](https://github.com/JungHoonGhae/binstudio/pull/44)). Parameter types are still wrong: by the x86_64 calling convention the fourth parameter is the `int` `flags`, printed as `int32_t *`. |
| 7 | `Fatal` | Right, with errors | Right, with errors, 1 warning | `(0 & 255u)` is gone. The function reads `al` on entry (the count of vector registers a variadic call passes), now shown as `in_rax` with a warning. |
| 8 | `StatusPrinter::PrintStatus`* | Right, with errors | Right, with errors, 3 warnings | Three `movhps` instructions the lifter does not model are marked (`unlifted_<address>`) instead of read as older values. The extra parameters and the format strings printed as numbers remain. |
| 9 | `Builder::Build` (Linux)* | Right, with errors | Right, with errors, 1 warning | The 19 calls printed as `indirect_call` now show the pointer they call through ([#39](https://github.com/JungHoonGhae/binstudio/pull/39)); an `adc` is marked. The 14 parameters remain. |
| 10 | `Builder::Build` (Windows)* | Wrong | Right, with errors | The chained `.pdata` entries are folded into the function ([#38](https://github.com/JungHoonGhae/binstudio/pull/38)), so the whole function is printed (555 lines, was 218) with its main loop; the two `abort()` left follow calls to ninja's `Win32Fatal`, which does not return. |
| 11 | `<ErrorKind as Display>::fmt` | Right, with errors | Right, with errors | All nine `match` arms, as before; the `&str` data is still not shown as text. |

Totals for BinStudio: 0.1.0 had 0 right, 6 right with errors, and 5 wrong. 0.1.1 has 0 right, 11 right with errors (three of them with warnings), and 0 wrong; `803d3c1` had 0, 10, and 1 (`jvp_utf8_next`). Ghidra (3 right, 6 right with errors, 2 incomplete and warned) and Kuna (8 right, 2 right with errors, 1 incomplete and warned) are unchanged. BinStudio is still less accurate than both on this set.

Lines and `goto` statements in the BinStudio outputs, 0.1.0 then 0.1.1. The structurer now keeps the value copies and the target of every edge, which costs `goto` statements where it used to drop an edge. [#52](https://github.com/JungHoonGhae/binstudio/pull/52) adds a cast where a byte or halfword is extended (135 `(uint8_t)`, 13 `(int8_t)`, and 5 `(uint16_t)` across the 21 functions), which adds up to 16 lines per function where a cast moves an expression into a temporary:

| Function | Lines | `goto` | Warnings |
| :--- | ---: | ---: | ---: |
| `sqlite3_str_vappendf` | 3,647 to 4,071 | 67 to 168 | 0 to 0 |
| `jvp_utf8_next` | 101 to 115 | 1 to 6 | 0 to 0 |
| `jv_dump_term` | 2,174 to 2,238 | 84 to 87 | 0 to 0 |
| `StatusPrinter::PrintStatus` | 1,816 to 1,835 | 41 to 43 | 0 to 3 |
| `Builder::Build` (Linux) | 2,328 to 3,161 | 64 to 94 | 0 to 1 |
| `Builder::Build` (Windows) | 218 to 555 | 3 to 14 | 0 to 0 |

### Held-out set

Ten functions from five binaries that the first run did not use, chosen by the same rule and committed before any tool ran on them ([`heldout-cases.json`](../benchmarks/comparison/heldout-cases.json)). They show whether the fixes generalize. We did not write verdicts for all thirty outputs; the table gives what can be counted, and the notes give what we checked.

| Function | Binary | Size | BinStudio 0.1.0 | BinStudio 0.1.1 | Ghidra | Kuna |
| :--- | :--- | ---: | :--- | :--- | ---: | ---: |
| `boolop` | macOS awk, arm64e | 220 B | 55 lines | 57 lines | 42 lines | 37 lines |
| `format` | macOS awk, arm64e | 2,208 B | 697 lines | 709 lines | 333 lines | 291 lines |
| `parse_env` | tini, x86_64 ELF | 91 B | 25 lines | 25 lines | 19 lines | 13 lines |
| `reap_zombies` | tini, x86_64 ELF | 956 B | 420 lines | 423 lines | 93 lines | 78 lines |
| `Storage::remove_from_remote_storage` | ccache, x86_64 ELF | 613 B | 144 lines | 150 lines, 1 warning | 90 lines | 77 lines |
| `to_string(const RemoteStorageConfig&)` | ccache, x86_64 ELF | 3,804 B | 36 lines, **cut short** | 867 lines | 461 lines | 404 lines |
| `BinaryReaderLogging::OnBlockExpr` | wasm2wat.exe, x86_64 PE | 110 B | 7 lines, ends in `abort()` | 24 lines | 15 lines | 9 lines |
| `BinaryReader::ReadSections` | wasm2wat.exe, x86_64 PE | 1,772 B | 261 lines | 278 lines, 1 warning | 362 lines | 290 lines |
| `BinaryReader::ReadTypeSection` | wasm2wat.exe, x86_64 PE | 2,357 B | 15 lines, **cut short** | 729 lines | 396 lines | 361 lines |
| `CommandTemplate::new` | fd, x86_64 ELF (Rust) | 601 B | 200 lines | 207 lines | 114 lines | 107 lines |

What the held-out set shows:

- **Two fixes generalize.** `ReadTypeSection` is continued by chained `.pdata` entries: 0.1.0 printed only the first piece (15 lines ending in `abort()`), and 0.1.1 prints the whole function. `OnBlockExpr` ends in a tail call through a pointer: 0.1.0 printed `abort()`, and 0.1.1 prints the call. No output prints `indirect_call` any more: each call through a pointer shows the pointer.
- **The cause found here is fixed.** In ccache's `to_string`, 0.1.0 and `803d3c1` stopped after the call at `0x4b0842` to `0x4ae2e0` and printed `abort()`, although the binary continues at `0x4b0847`: about 3.7 KiB of the 3.8 KiB function was missing, with no warning. The callee's unwind entry covers `0x4ae2e0..0x4ae5d3`, but the index ends it at `0x4ae47a`, where its cold part jumps back in, so its `ret` was outside the range the noreturn analysis walked. A callee is now treated as noreturn only when every path through it is seen to end ([#51](https://github.com/JungHoonGhae/binstudio/pull/51)), and 0.1.1 prints the whole function; its two `abort()` follow `std::__throw_length_error`, which does not return. The split itself is still open (see the causes below).
- **The new warnings mark gaps that 0.1.0 hid.** In `ReadSections` an indirect jump that BinStudio cannot resolve is marked and its code is not shown (0.1.0 printed `abort()` there), so that output is now incomplete and warned. In `remove_from_remote_storage` a byte read that no write reaches is named `undef_4b479c` with a warning.
- **BinStudio's outputs are still the longest** on nine of the ten functions (eight at `803d3c1`, where `to_string` was cut short), as in the first run.

### Speed and memory, before and after

BinStudio 0.1.0 and 0.1.1 were timed on the same workload as the first run (start cold, then decompile the listed functions of one binary), alternating the two builds run by run so they shared the machine's load: 1 warmup and 5 timed runs each, median wall time, highest peak memory of the process group. **The machine was not quiet:** the 1-minute load average was 5.4 to 5.9 on 16 logical CPUs throughout. Ghidra and Kuna were not timed again: their versions and outputs did not change, so their rows under [Speed and memory](#speed-and-memory) stand, and they were not timed on the held-out binaries.

| Binary (functions) | 0.1.0 | 0.1.1 | 0.1.0 decompile step | 0.1.1 decompile step |
| :--- | ---: | ---: | ---: | ---: |
| sqlite3 (3) | 76.5 ms, 18.9 MiB | 78.6 ms, 20.5 MiB | 52.7 ms | 51.0 ms |
| jq (3) | 61.8 ms, 20.9 MiB | 63.5 ms, 22.0 MiB | 42.7 ms | 44.6 ms |
| ninja (3) | 81.1 ms, 16.3 MiB | 85.6 ms, 16.7 MiB | 54.7 ms | 56.2 ms |
| ninja.exe (1) | 29.3 ms, 11.4 MiB | 33.7 ms, 12.4 MiB | 11.8 ms | 18.6 ms |
| ripgrep (1) | 31.6 ms, 26.7 MiB | 31.8 ms, 27.3 MiB | 0.5 ms | 0.5 ms |
| macOS awk (2) | 33.3 ms, 9.5 MiB | 33.2 ms, 9.5 MiB | 8.6 ms | 8.9 ms |
| tini (2) | 33.2 ms, 13.1 MiB | 33.5 ms, 13.0 MiB | 10.6 ms | 10.9 ms |
| ccache (2) | 61.2 ms, 28.8 MiB | 66.1 ms, 29.4 MiB | 20.8 ms | 26.1 ms |
| wasm2wat.exe (3) | 27.7 ms, 13.3 MiB | 59.8 ms, 16.9 MiB | 9.3 ms | 41.1 ms |
| fd (1) | 30.7 ms, 27.1 MiB | 30.6 ms, 27.8 MiB | 7.7 ms | 7.9 ms |

The decompile step, which BinStudio times itself, changed only where a function is now decompiled whole: `ReadTypeSection` (wasm2wat.exe, 9.3 to 41.1 ms), the Windows `Builder::Build` (11.8 to 18.6 ms), and ccache's `to_string` (both ccache functions together, 20.8 to 26.1 ms). Elsewhere it moved by at most 1.9 ms. Apart from wasm2wat.exe (+32.1 ms), wall times differ by -0.1 to +4.9 ms between the builds. Peak memory stayed within 1.6 MiB, except wasm2wat.exe (13.3 to 16.9 MiB).

### Causes: fixed, marked, and open

| Cause | Status |
| :--- | :--- |
| An unresolved indirect jump becomes `abort()`, so tail calls through pointers disappear (bug 1) | Fixed: tail calls through pointers are calls, and a jump that is still unresolved is marked ([#40](https://github.com/JungHoonGhae/binstudio/pull/40)) |
| Chained `.pdata` entries are loaded as separate functions (bug 2) | Fixed ([#38](https://github.com/JungHoonGhae/binstudio/pull/38)) |
| Switches on the jump target instead of the index (bug 3) | Fixed ([#41](https://github.com/JungHoonGhae/binstudio/pull/41)) |
| Values folded to constants or read through null (bug 4) | Fixed where the lifter models the value ([#43](https://github.com/JungHoonGhae/binstudio/pull/43)); a value the C cannot express is named and marked instead of printed as 0 ([#44](https://github.com/JungHoonGhae/binstudio/pull/44)) |
| Loops that lose an exit, assignments that are overwritten (bug 4) | Fixed ([#49](https://github.com/JungHoonGhae/binstudio/pull/49)) |
| Indirect calls lose their target or vtable slot (bug 5) | Fixed ([#39](https://github.com/JungHoonGhae/binstudio/pull/39)) |
| Stack arguments and registers read on entry printed as 0 (found during the fixes) | Fixed, and a register read on entry that is not a parameter is marked ([#42](https://github.com/JungHoonGhae/binstudio/pull/42)) |
| Flag conditions read from the wrong instruction or the wrong flag (found during the fixes) | Fixed for the flags the lifter models; a condition on flags it does not model (`adc`, `sbb`, arm64 `adcs`, `fccmp`) is marked ([#47](https://github.com/JungHoonGhae/binstudio/pull/47)) |
| x86 `mul`, `div`, `xchg` keep one result; a constant moved into a float register is lost (found during the fixes) | Fixed ([#46](https://github.com/JungHoonGhae/binstudio/pull/46), [#45](https://github.com/JungHoonGhae/binstudio/pull/45)) |
| Type inference takes exponential time on long select chains, so the decompiler hangs (found during the fixes) | Fixed ([#48](https://github.com/JungHoonGhae/binstudio/pull/48)); none of the 21 functions takes longer than 0.1 s |
| A byte the binary zero-extends is typed `int8_t` and used sign-extended (function 5); arm64 `sbfx` is not sign-extended | Fixed: a byte or halfword is cast to its unsigned type where the binary zero-extends it, and arm64 `sbfx`, `sbfiz`, and `sbfm` sign-extend their field ([#52](https://github.com/JungHoonGhae/binstudio/pull/52)) |
| A call that returns is treated as one that does not (ccache `to_string`, held-out) | Fixed: a callee is treated as noreturn only when every path through it is seen to end ([#51](https://github.com/JungHoonGhae/binstudio/pull/51)) |
| Instructions the lifter does not model (x86 `adc`, `movhps`; arm64 `extr`, `umaddl`) | Marked: the result is `unlifted_<address>` with a warning |
| Width and type: pointers stored in `int32_t`, returns typed `int32_t` where the source returns 64 bits, `1 << n` printed as a 32-bit shift, pointer arithmetic on a struct pointer scaled wrongly, a 32-bit value the binary zero-extends to 64 bits kept in a signed type ([#52](https://github.com/JungHoonGhae/binstudio/pull/52) casts only bytes and halfwords) | **Open**, wrong without a warning in some reproducers |
| Extra or missing call arguments (bug 5), and the `jv` argument dropped from `err_cb` (function 4) | Partly fixed in 0.1.2: a register left from before a call is no longer passed to it or taken as a parameter ([#73](https://github.com/JungHoonGhae/binstudio/pull/73)). **Open**: a call to a variadic function linked into the binary passes every argument register, now as marked unknowns ([#72](https://github.com/JungHoonGhae/binstudio/issues/72)); a second return value passed on to a call of unknown signature is dropped from its arguments where the caller leaves it in the register it came back in ([#75](https://github.com/JungHoonGhae/binstudio/issues/75); 0.1.3 keeps it where the caller moves it to another register, [#84](https://github.com/JungHoonGhae/binstudio/pull/84)); where the callee's signature is unknown, the previous call's result can still be passed as an extra first argument; `err_cb` still gets only `err_cb_data` |
| A function is split where its cold part jumps back in: the index takes the jump target as a new function and ends the first piece there, although one unwind entry covers the whole function (found while fixing [#51](https://github.com/JungHoonGhae/binstudio/pull/51); ccache `0x4ae2e0`) | **Open**, wrong without a warning: the pieces decompile as separate functions, the first ends in `abort()` where its code continues, and a caller of a function cut this way can lose the return value |
| Strings loaded with 32-bit immediates and Rust `&str` data are not shown as text (bug 6) | **Open** |
| One reproducer (`parse_num`, x86_64, Ubuntu clang 18 `-O1`) returns a wrong value without a warning | **Open**; it is left out of the regression test, as [#49](https://github.com/JungHoonGhae/binstudio/pull/49) says |

### Oracle

The project's oracle (42 binaries built with clang from seven small C programs) did not catch these causes and still does not: it has no C++, no Rust, no GCC or MSVC output, and no function as large as the ones above, and it scores control flow, the call graph, argument counts, and syntax, not what the decompiled C computes. On `803d3c1` it reports `abi_arity_accuracy` 1.0000 at `-O0` and `-O2` (was 0.9945), `-O2` `cfg_edge_recall` 0.9727 (was 0.9703), and `spurious_goto_per_fn` 0.1311 at `-O0` (was 0.0328) and 0.1823 at `-O2` (was 0.1436); 0.1.1, 0.1.2, 0.1.3 and 0.1.4 report the same, since [#51](https://github.com/JungHoonGhae/binstudio/pull/51), [#52](https://github.com/JungHoonGhae/binstudio/pull/52), and the fixes in 0.1.2, 0.1.3 and 0.1.4 change no aggregate. **The `-O0` goto gate (at most 0.05) now fails**: [#49](https://github.com/JungHoonGhae/binstudio/pull/49) keeps the edges it used to drop, at the cost of `goto` statements. The reproducers behind the fixes are in the decompile tests (`crates/binstudio-decompile/tests/decompile_tests.rs`), which compile the decompiled C and run it against the original; they have not been added to the oracle corpus.

### 0.1.2

After 0.1.1, BinStudio was run over every function in both slices of a large Swift and Objective-C Mach-O application (152,587 arm64 and 134,505 x86_64 functions), with no crash and no hang. That sweep found twelve classes of bugs, filed with synthetic reproducers as [#54](https://github.com/JungHoonGhae/binstudio/issues/54) to [#65](https://github.com/JungHoonGhae/binstudio/issues/65). 0.1.2 fixes the four that gave wrong C without a warning: arm64 pre-indexed loads and stores ([#54](https://github.com/JungHoonGhae/binstudio/issues/54), fixed in [#68](https://github.com/JungHoonGhae/binstudio/pull/68)), the registers a call does not preserve ([#55](https://github.com/JungHoonGhae/binstudio/issues/55), [#73](https://github.com/JungHoonGhae/binstudio/pull/73)), arm64 chained fixups ([#56](https://github.com/JungHoonGhae/binstudio/issues/56), [#70](https://github.com/JungHoonGhae/binstudio/pull/70)), and x86_64 `LC_DYLD_INFO_ONLY` bind opcodes ([#62](https://github.com/JungHoonGhae/binstudio/issues/62), [#69](https://github.com/JungHoonGhae/binstudio/pull/69)). The other eight are open, as are four found while fixing these ([#67](https://github.com/JungHoonGhae/binstudio/issues/67), [#71](https://github.com/JungHoonGhae/binstudio/issues/71), [#72](https://github.com/JungHoonGhae/binstudio/issues/72), [#75](https://github.com/JungHoonGhae/binstudio/issues/75)). The same sweep with 0.1.2 again had no crash and no hang. It found that decompiling a function takes time proportional to the number of imports in the binary, which since [#69](https://github.com/JungHoonGhae/binstudio/pull/69) includes x86_64 Mach-O files, so these decompile more slowly than with 0.1.1 ([#76](https://github.com/JungHoonGhae/binstudio/issues/76)).

BinStudio 0.1.2 was run on the 21 functions as 0.1.1 was; Ghidra and Kuna were not run again. 13 of the 21 outputs change. No verdict in the tables above moves: in the places each verdict covers, the errors listed for 0.1.1 are the same or fewer. Outside those places, 0.1.1 was wrong without a warning in ways that 0.1.2 fixes or marks:

- **Pre-indexed loads and stores** ([#68](https://github.com/JungHoonGhae/binstudio/pull/68)). 0.1.1 lifted an arm64 pre-indexed access such as `ldrb w11, [x20, #0x1]!`, which reads `x20 + 1`, as an access to `x20 + 2`, twice the offset. In `sqlite3_str_vappendf` 13 byte loads and stores move to the right offset (for example `*(const uint8_t *)(v17 + 2)` becomes `*(const uint8_t *)(v17 + 1)`), and in awk's `format` one.
- **Imported data** ([#70](https://github.com/JungHoonGhae/binstudio/pull/70)). awk's `format` indexes `_DefaultRuneLocale.__runetype` through the address in a GOT slot. 0.1.1 printed `v37 = *(const uint64_t *)_DefaultRuneLocale;`, which reads the struct's first word as that address; 0.1.2 prints `v37 = _DefaultRuneLocale;`.
- **Registers a call does not preserve** ([#73](https://github.com/JungHoonGhae/binstudio/pull/73)). In 0.1.1 a call set only the return registers, so a register read after a call gave its value from before the call. `jv_dump_term` uses the 16-byte `jv` values that 67 of its calls return in `rax:rdx`, and 0.1.1 read the second half of each as the old `rdx`, for example the argument it had just passed in it: `v224 = sub_40ff60(v221, v222, v223, 1); *(uint64_t *)v214 = v224; *(uint64_t *)(v214 + 2) = (uint64_t)(uintptr_t)v223;`. 0.1.2 names a register read after a call for the call (`rdx_after_41f508`) and warns.

The same change removes most of the extra parameters and call arguments that the tables above list as errors. Parameters: tini `reap_zombies` 14 to 2; `StatusPrinter::PrintStatus` 14 to 2 (the binary does not read `rdx`); `Builder::Build` 14 to 6 on Linux and 4 to 2 on Windows; wasm2wat `ReadTypeSection` 4 to 2 and `OnBlockExpr` 4 to 3. `jv_dump_term` keeps seven, and its fourth, `flags`, is now `int32_t`, not `int32_t *`. Call arguments: `unixRandomness` calls `time(buf_0)` and passes the `read` call its three arguments (`getpid` and `__error` keep one extra, the previous call's result); `Fatal` calls `fputc(10, v2)` (was four arguments); the Windows `Builder::Build` passes only `this` to its virtual calls. Warnings go up, one for each register a call does not preserve that is read after it: the 67 second halves in `jv_dump_term`, and arguments that a call passes in a register its caller never set for it, which are now marked unknowns instead of old values. Most of the latter are calls to a variadic function linked into the binary, whose summary counts every argument register ([#72](https://github.com/JungHoonGhae/binstudio/issues/72)); in `sqlite3_str_vappendf` the warnings are for copies of `x1` and `x16` on paths that do not use them. Lines go up where the new values need copies at joins.

The 13 outputs that change, 0.1.1 then 0.1.2:

| Function | Parameters | Lines | `goto` | Warnings |
| :--- | ---: | ---: | ---: | ---: |
| `unixRandomness` | 3 to 3 | 45 to 45 | 0 to 0 | 0 to 0 |
| `sqlite3_str_vappendf` | 3 to 3 | 4,071 to 4,172 | 168 to 168 | 0 to 27 |
| `jv_dump_term` | 7 to 7 | 2,238 to 2,222 | 87 to 82 | 0 to 91 |
| `Fatal` | 14 to 14 | 40 to 40 | 0 to 0 | 1 to 1 |
| `StatusPrinter::PrintStatus` | 14 to 2 | 1,835 to 2,033 | 43 to 48 | 3 to 140 |
| `Builder::Build` (Linux) | 14 to 6 | 3,161 to 3,056 | 94 to 91 | 1 to 197 |
| `Builder::Build` (Windows) | 4 to 2 | 555 to 465 | 14 to 10 | 0 to 0 |
| awk `format` | 4 to 4 | 709 to 693 | 25 to 25 | 0 to 0 |
| tini `reap_zombies` | 14 to 2 | 423 to 540 | 3 to 3 | 0 to 117 |
| wasm2wat `OnBlockExpr` | 4 to 3 | 24 to 28 | 0 to 0 | 0 to 4 |
| wasm2wat `ReadSections` | 3 to 3 | 278 to 299 | 5 to 5 | 1 to 9 |
| wasm2wat `ReadTypeSection` | 4 to 2 | 729 to 750 | 41 to 41 | 0 to 21 |
| fd `CommandTemplate::new` | 3 to 3 | 207 to 201 | 2 to 2 | 0 to 0 |

`Fatal` keeps 14 parameters because it is variadic and saves every argument register for `va_start`.

0.1.1 and 0.1.2 were timed as 0.1.0 and 0.1.1 were above, alternating the two builds run by run. The machine was busier than for that timing: the 1-minute load average was 20.6 to 23.4 on 16 logical CPUs, from work not part of this comparison.

| Binary (functions) | 0.1.1 | 0.1.2 | 0.1.1 decompile step | 0.1.2 decompile step |
| :--- | ---: | ---: | ---: | ---: |
| sqlite3 (3) | 92.0 ms, 21.3 MiB | 87.6 ms, 22.3 MiB | 57.9 ms | 64.6 ms |
| jq (3) | 75.6 ms, 20.9 MiB | 82.9 ms, 21.3 MiB | 47.6 ms | 50.4 ms |
| ninja (3) | 90.8 ms, 16.0 MiB | 87.5 ms, 18.5 MiB | 60.5 ms | 62.5 ms |
| ninja.exe (1) | 33.9 ms, 12.4 MiB | 34.6 ms, 12.8 MiB | 20.1 ms | 20.6 ms |
| ripgrep (1) | 28.6 ms, 26.3 MiB | 31.9 ms, 28.3 MiB | 0.6 ms | 0.6 ms |
| macOS awk (2) | 34.2 ms, 9.5 MiB | 34.0 ms, 11.1 MiB | 10.6 ms | 12.0 ms |
| tini (2) | 29.6 ms, 13.6 MiB | 34.9 ms, 13.7 MiB | 10.9 ms | 12.3 ms |
| ccache (2) | 61.1 ms, 30.1 MiB | 61.6 ms, 30.5 MiB | 29.7 ms | 30.1 ms |
| wasm2wat.exe (3) | 61.6 ms, 17.3 MiB | 64.2 ms, 16.8 MiB | 45.5 ms | 45.6 ms |
| fd (1) | 30.4 ms, 27.5 MiB | 33.8 ms, 26.8 MiB | 8.7 ms | 9.1 ms |

The decompile step took 0.0 to 6.7 ms longer (sqlite3 the most, 57.9 to 64.6 ms): each call now defines a value for every register it does not preserve, and those values need copies where paths join. Wall times differ by -4.4 to +7.3 ms and peak memory by -0.7 to +2.5 MiB.

### 0.1.3

The 0.1.2 sweep of the same application found that decompiling took longer than with 0.1.1 ([#76](https://github.com/JungHoonGhae/binstudio/issues/76)), and that most of the output that did not compile came from four causes: a read of one of Swift's parameter registers, which the platform ABI preserves, printed as an undeclared `saved_r20` ([#57](https://github.com/JungHoonGhae/binstudio/issues/57)); imported names used as values but never declared ([#58](https://github.com/JungHoonGhae/binstudio/issues/58)); an `export-c` header that declared prototypes with each function's own `struct struct_0` ([#59](https://github.com/JungHoonGhae/binstudio/issues/59)); and the arm64 saves of `d8` to `d15` taken for stores to a local buffer, printed as undeclared `saved_r136` to `saved_r143` ([#64](https://github.com/JungHoonGhae/binstudio/issues/64)). 0.1.3 fixes #76 ([#78](https://github.com/JungHoonGhae/binstudio/pull/78)), #58 ([#82](https://github.com/JungHoonGhae/binstudio/pull/82)), #59 ([#80](https://github.com/JungHoonGhae/binstudio/pull/80)) and #64 ([#79](https://github.com/JungHoonGhae/binstudio/pull/79)). For #57 ([#83](https://github.com/JungHoonGhae/binstudio/pull/83)), such a read is declared as the register's value on entry, with a warning, and a store of `self` into a struct that the function passes on is kept; the value is not yet a parameter, so #57 stays open. [#84](https://github.com/JungHoonGhae/binstudio/pull/84) keeps a value that the caller moves into an argument register as an argument of a call of unknown signature, part of [#75](https://github.com/JungHoonGhae/binstudio/issues/75). Calls to Objective-C selector stubs, which drop the receiver, were found while fixing #58 and are [#81](https://github.com/JungHoonGhae/binstudio/issues/81).

BinStudio 0.1.3 was run on the 21 functions as 0.1.2 was. Two outputs change, and no verdict moves:

- **`sqlite3_str_vappendf`** ([#79](https://github.com/JungHoonGhae/binstudio/pull/79), [#83](https://github.com/JungHoonGhae/binstudio/pull/83)). 0.1.2 took the prologue's saves of `d8` to `d15` for stores to the local buffer below them: it printed eight stores of the undeclared `saved_r136` to `saved_r143` into `buf_5`, which it gave 96 bytes instead of 24. 0.1.3 prints no such store. It also declares `saved_r26`, which 0.1.2 printed undeclared, with a warning that `x26` is read before it is written.
- **awk's `format`** ([#82](https://github.com/JungHoonGhae/binstudio/pull/82)) declares `extern uint8_t _DefaultRuneLocale[];`, the name it reads since 0.1.2.

| Function | Parameters | Lines | `goto` | Warnings |
| :--- | ---: | ---: | ---: | ---: |
| `sqlite3_str_vappendf` | 3 to 3 | 4,172 to 4,165 | 168 to 168 | 27 to 28 |
| awk `format` | 4 to 4 | 693 to 694 | 25 to 25 | 0 to 0 |

0.1.2 and 0.1.3 were timed as 0.1.1 and 0.1.2 were, with the 1-minute load average at 16.2 to 17.1 on 16 logical CPUs.

| Binary (functions) | 0.1.2 | 0.1.3 | 0.1.2 decompile step | 0.1.3 decompile step |
| :--- | ---: | ---: | ---: | ---: |
| sqlite3 (3) | 92.8 ms, 21.3 MiB | 67.7 ms, 21.9 MiB | 54.0 ms | 54.4 ms |
| jq (3) | 66.3 ms, 22.6 MiB | 65.5 ms, 21.4 MiB | 46.2 ms | 45.7 ms |
| ninja (3) | 91.1 ms, 17.7 MiB | 67.6 ms, 17.7 MiB | 58.7 ms | 58.4 ms |
| ninja.exe (1) | 33.4 ms, 12.4 MiB | 33.5 ms, 12.4 MiB | 18.8 ms | 19.1 ms |
| ripgrep (1) | 27.2 ms, 26.2 MiB | 25.3 ms, 27.2 MiB | 0.6 ms | 0.6 ms |
| macOS awk (2) | 33.4 ms, 11.1 MiB | 33.7 ms, 10.9 MiB | 10.2 ms | 10.4 ms |
| tini (2) | 30.4 ms, 13.8 MiB | 28.7 ms, 13.7 MiB | 11.0 ms | 11.4 ms |
| ccache (2) | 58.5 ms, 30.8 MiB | 55.5 ms, 30.4 MiB | 27.9 ms | 27.9 ms |
| wasm2wat.exe (3) | 61.8 ms, 16.8 MiB | 60.3 ms, 18.0 MiB | 42.4 ms | 43.4 ms |
| fd (1) | 31.2 ms, 26.5 MiB | 31.0 ms, 27.0 MiB | 8.5 ms | 8.2 ms |

The decompile step took the same time to within a millisecond (-0.5 to +1.0 ms). What [#78](https://github.com/JungHoonGhae/binstudio/pull/78) saves grows with the number of imports, and none of these binaries is an x86_64 Mach-O file, where 0.1.2 was slower than 0.1.1. Wall times of one build varied by up to 30 ms from run to run (sqlite3 took 66 or 93 ms with either build), so the medians differ by -25.1 to +0.3 ms without a change in the work; peak memory differs by -1.2 to +1.2 MiB.

### 0.1.4

BinStudio 0.1.4 fixes calls to arm64 Objective-C selector stubs (`objc_msgSend$<selector>` in `__objc_stubs`), which previously dropped the receiver and arguments and printed non-void calls twice ([#87](https://github.com/JungHoonGhae/binstudio/pull/87), fixes [#81](https://github.com/JungHoonGhae/binstudio/issues/81)); stops `x86_64` `double` stores after `xorpd` + scalar arithmetic phis from splitting into `float` + undeclared `phi_N` while rolling back failed vector lane extractions ([#88](https://github.com/JungHoonGhae/binstudio/pull/88), fixes [#86](https://github.com/JungHoonGhae/binstudio/issues/86)); strips the `[swift] ` display tag from C identifiers and `binstudio_types.h` prototypes in `export-c` ([#89](https://github.com/JungHoonGhae/binstudio/pull/89), fixes [#60](https://github.com/JungHoonGhae/binstudio/issues/60)); and declares imported names printed by value for writable non-classref bound slots (such as `_tlv_bootstrap` on Mach-O thread-local variable descriptors) and import stub addresses ([#90](https://github.com/JungHoonGhae/binstudio/pull/90), follow-up to [#58](https://github.com/JungHoonGhae/binstudio/issues/58)).

BinStudio 0.1.4 was run on the 21 functions as 0.1.3 was. Three outputs change by one `extern` declaration each ([#90](https://github.com/JungHoonGhae/binstudio/pull/90)), no verdict moves, and total warnings stay at 609:

- **`unixRandomness`** (`sqlite3`, 45 to 46 lines, 0 warnings) adds `extern uint8_t read[];` before the indirect call through `*(const uint64_t *)read`.
- **`Fatal`** (`ninja`, 40 to 41 lines, 1 warning) and **`StatusPrinter::PrintStatus`** (`ninja`, 2,033 to 2,034 lines, 140 warnings) each add `extern uint8_t stderr[];` before `*(const uint64_t *)stderr`.

0.1.3 and 0.1.4 were timed as 0.1.2 and 0.1.3 were, with the 1-minute load average at 5.1 to 5.4 on 16 logical CPUs.

| Binary (functions) | 0.1.3 | 0.1.4 | 0.1.3 decompile step | 0.1.4 decompile step |
| :--- | ---: | ---: | ---: | ---: |
| sqlite3 (3) | 87.8 ms, 21.6 MiB | 83.2 ms, 20.4 MiB | 56.2 ms | 53.7 ms |
| jq (3) | 66.8 ms, 22.5 MiB | 62.0 ms, 22.7 MiB | 41.7 ms | 41.5 ms |
| ninja (3) | 66.8 ms, 18.5 MiB | 66.5 ms, 17.8 MiB | 52.0 ms | 51.6 ms |
| ninja.exe (1) | 34.0 ms, 12.5 MiB | 34.3 ms, 12.1 MiB | 18.1 ms | 17.9 ms |
| ripgrep (1) | 27.3 ms, 27.4 MiB | 26.4 ms, 26.3 MiB | 0.6 ms | 0.6 ms |
| macOS awk (2) | 32.9 ms, 10.9 MiB | 32.1 ms, 10.9 MiB | 10.0 ms | 9.6 ms |
| tini (2) | 29.3 ms, 13.7 MiB | 33.4 ms, 13.5 MiB | 8.2 ms | 8.1 ms |
| ccache (2) | 60.5 ms, 30.6 MiB | 60.0 ms, 30.0 MiB | 19.4 ms | 19.4 ms |
| wasm2wat.exe (3) | 61.1 ms, 16.8 MiB | 56.5 ms, 16.8 MiB | 34.1 ms | 35.3 ms |
| fd (1) | 33.4 ms, 27.6 MiB | 30.8 ms, 27.3 MiB | 7.9 ms | 7.8 ms |

Decompile-step medians differ by -2.5 to +1.2 ms, total wall medians by -4.8 to +4.1 ms, and peak memory by -1.2 to +0.2 MiB.

## Results at a glance

Each cell is a verdict against the source and the disassembly:

- **Right**: control flow, calls, and values match the source; names and style aside.
- **Right, with errors**: the logic is right, but a type, an argument list, or a name is wrong in a way that would mislead a reader.
- **Incomplete, warned**: part of the function has no code in the output, and the tool says so in a warning.
- **Wrong**: the output does something the binary does not do, with no warning.

For the five long outputs (marked *), the verdict covers the parts we checked line by line, which are listed in each section; we did not verify every line of a 200 to 3,600 line output.

| # | Function | Binary | BinStudio | Ghidra | Kuna |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | [`sqlite3_errstr`](#1-sqlite3_errstr) | sqlite3, arm64e | Right, with errors | Right | Right |
| 2 | [`unixRandomness`](#2-unixrandomness) | sqlite3, arm64e | Right, with errors | Right | Right |
| 3 | [`sqlite3_str_vappendf`](#3-sqlite3_str_vappendf)* | sqlite3, arm64e | Wrong | Incomplete, warned | Right |
| 4 | [`jq_report_error`](#4-jq_report_error) | jq, x86_64 ELF | Wrong | Right, with errors | Right, with errors |
| 5 | [`jvp_utf8_next`](#5-jvp_utf8_next) | jq, x86_64 ELF | Wrong | Right | Right |
| 6 | [`jv_dump_term`](#6-jv_dump_term)* | jq, x86_64 ELF | Wrong | Right, with errors | Right |
| 7 | [`Fatal`](#7-fatal) | ninja, x86_64 ELF | Right, with errors | Right, with errors | Right |
| 8 | [`StatusPrinter::PrintStatus`](#8-statusprinterprintstatus)* | ninja, x86_64 ELF | Right, with errors | Right, with errors | Right, with errors |
| 9 | [`Builder::Build`](#9-builderbuild-linux)* | ninja, x86_64 ELF | Right, with errors | Right, with errors | Right |
| 10 | [`Builder::Build`](#10-builderbuild-windows)* | ninja.exe, x86_64 PE | Wrong | Right, with errors | Right |
| 11 | [`<ErrorKind as Display>::fmt`](#11-errorkind-as-displayfmt) | ripgrep, x86_64 ELF | Right, with errors | Incomplete, warned | Incomplete, warned |

Totals: BinStudio 0 right, 6 right with errors, 5 wrong. Ghidra 3 right, 6 right with errors, 2 incomplete and warned. Kuna 8 right, 2 right with errors, 1 incomplete and warned.

Output length is not a quality score, but it is what a reader has to get through. For four of the five long outputs BinStudio's is 2.6 to 3.8 times longer than Ghidra's or Kuna's; the fifth is shorter only because a bug cuts the function short (function 10):

| Function | BinStudio lines | Ghidra lines | Kuna lines |
| :--- | ---: | ---: | ---: |
| `sqlite3_str_vappendf` | 3,647 | 977 | 1,334 |
| `jv_dump_term` | 2,174 | 709 | 723 |
| `StatusPrinter::PrintStatus` | 1,816 | 514 | 481 |
| `Builder::Build` (Linux) | 2,328 | 897 | 794 |
| `Builder::Build` (Windows) | 218 | 247 | 238 |

## Speed and memory

Measured on Apple M4 Max (16 logical CPUs, 64 GiB RAM, macOS 26.5.2) on 2026-12-04: 1 warmup and 3 timed runs per tool and binary. Each cell is the median wall time and the highest peak resident memory of the whole process group (sampled every 20 ms, child processes included). The workload is the same for all tools: start cold, then decompile the listed functions of one binary.

| Binary (functions) | BinStudio | Ghidra, default analysis | Ghidra, `-noanalysis` | Kuna |
| :--- | ---: | ---: | ---: | ---: |
| sqlite3 (3) | 84 ms, 19 MiB | 40.8 s, 1,783 MiB | 3.4 s, 611 MiB | 1.1 s, 203 MiB |
| jq (3) | 67 ms, 20 MiB | 47.4 s, 2,072 MiB | 10.7 s, 1,969 MiB | 227 ms, 103 MiB |
| ninja (3) | 84 ms, 16 MiB | 13.6 s, 1,020 MiB | 3.5 s, 564 MiB | 637 ms, 111 MiB |
| ninja.exe (1) | 31 ms, 12 MiB | 19.9 s, 1,819 MiB | 5.4 s, 1,305 MiB | 323 ms, 97 MiB |
| ripgrep (1) | 64 ms, 27 MiB | 106.9 s, 3,380 MiB | 3.2 s, 677 MiB | 117 ms, 105 MiB |

Where the time goes, medians of the same runs (Kuna does not report a split):

| Binary | BinStudio: load and index | BinStudio: decompile | Ghidra: decompile step only | Ghidra `-noanalysis`: decompile step only |
| :--- | ---: | ---: | ---: | ---: |
| sqlite3 | 4.1 ms | 52 ms | 190 ms | 278 ms |
| jq | 7.1 ms | 44 ms | 139 ms | 6.8 s |
| ninja | 3.0 ms | 59 ms | 273 ms | 372 ms |
| ninja.exe | 6.0 ms | 14 ms | 44 ms | 77 ms |
| ripgrep | 25 ms | 0.6 ms | 13 ms | 29 ms |

**The machine was not idle.** Other work running on this machine, not part of this comparison, kept the 1-minute load average between 4.3 and 8.2 on 16 logical CPUs during the runs (recorded before and after every run in `results.json`). For the same tool and binary, the slowest of the three timed runs was up to 18% slower than the fastest for Ghidra and Kuna, and up to 71% for BinStudio, whose runs take less than 0.1 s, so that scheduling noise from the other work is a large share of each run.

**The ripgrep row was measured twice.** From about 07:25 to 07:38 UTC, a load generator started by other work on this machine held all 16 cores. It overlapped the last ripgrep Ghidra run of the first pass and all of the ripgrep `-noanalysis` and Kuna runs, which ran with the load average between 88 and 99. That whole row was discarded and measured again from about 07:46 UTC, after the load generator had stopped; the first pass is in the history of `results.json` (commit [`8bc958f`](https://github.com/JungHoonGhae/binstudio/commit/8bc958f977cb37d21c885ee5c2e1296bfe681af2)). The other four binaries were measured between about 07:10 and 07:20 UTC, before the load generator started.

What each column does, which is not the same amount of work:

- **BinStudio** (`binstudio --json decompile <binary> --addrs @<list>`): parses the file, builds its index (functions from symbols and unwind tables, strings, cross-references, call targets), then lifts and decompiles only the listed functions. It does no whole-program type or data-flow analysis.
- **Ghidra, default analysis** (`analyzeHeadless <tmp> Compare -import <binary> -readOnly -deleteProject -postScript DecompileAddrs.java <list> <out>`): starts the JVM, imports the file into a temporary project, runs the default auto-analysis over the whole program, then decompiles the listed functions. This is how the Ghidra outputs on this page were made.
- **Ghidra, `-noanalysis`**: the same command without auto-analysis. It is not a normal way to use Ghidra: the analyzers that find non-returning functions, apply library signatures, and propagate types do not run, so these are not the outputs compared on this page. It is here to show how much of the Ghidra time is JVM start, import, and decompiling.
- **Kuna** (`kuna decompile-all <binary> --addr @<list> --json`): loads the file and decompiles the listed functions in one process. In its `fast` preset (jq and ripgrep) it also walks the whole image to discover functions.

## How the functions were chosen

The selection was committed in [`benchmarks/comparison/cases.json`](../benchmarks/comparison/cases.json) (commit [`5f25275`](https://github.com/JungHoonGhae/binstudio/commit/5f25275b6c1ab00f78a8363535ca1a28c2586aa0)) before BinStudio, Ghidra, or Kuna was run on any of these addresses. No function was added, dropped, or swapped after the outputs were seen. The only record of this order is the commit history: the branch was first pushed after the runs, so there is no public timestamp from before them. The rule, as committed:

> Binaries: public, optimized, symbol-stripped release builds, one per container, compiler, and language combination that BinStudio v0.1 claims: Mach-O arm64e (Apple clang, C), ELF x86_64 (GCC, C, static), ELF x86_64 (GCC, C++), PE x86_64 (MSVC, C++), ELF x86_64 (rustc, Rust).
>
> Functions: chosen from the public source by feature. L = loop, S = switch or multi-way branch, P = field access through a struct or class pointer, I = indirect call (function pointer, C++ virtual call, or arm64e authenticated call). Size bucket comes from the compiler-emitted unwind table (__unwind_info / LC_FUNCTION_STARTS, .eh_frame, .pdata), not from any compared tool: small < 256 B, medium 256 B to 2 KiB, large > 2 KiB.
>
> Constraints: the function must exist out of line in the binary (its own unwind entry), and it must reference a string literal or assert message that lets a reader find it in the stripped binary without trusting any of the compared tools (see locate.py).
>
> Coverage target: every feature at least 3 times, every size bucket at least 3 times, at least one function per binary.
>
> Rejected during selection, before any decompiler ran: sqlite3LoadExtension (extension loading is compiled out of Apple's build), sqlite3ErrStr as its own function (inlined into 11 callers; its public wrapper sqlite3_errstr is used instead), ninja Lexer::TokenName (inlined, no out-of-line copy), sqlite3VdbeExec (34 KB, too large to show side by side).

`locate.py` in the rule is now the `locate` step of `compare.py`; nothing else in the rule changed.

One label was wrong in that commit and was corrected afterwards in its own commit ([`8f59e5e`](https://github.com/JungHoonGhae/binstudio/commit/8f59e5e512b2a21b91bf191c46b891cd23426dd5)): the function at `0x41b790` in ninja is `StatusPrinter::PrintStatus` with `StatusPrinter::FormatProgressStatus` inlined into it, not `FormatProgressStatus` itself. Only the label and the source line changed; the address, size, and features are the ones that were committed first.

The `locate` step of `compare.py` checks every address without trusting any of the compared tools: it finds the anchor string in the file, finds the instructions that reference it with `objdump -d`, and checks that they fall in an unwind-table entry (`.eh_frame`, `.pdata`, or `LC_FUNCTION_STARTS`) that starts at the listed address and has the listed size.

| # | Function | Address | Size (bytes) | Bucket | Features | Anchor string | Source |
| ---: | :--- | :--- | ---: | :--- | :--- | :--- | :--- |
| 1 | `sqlite3_errstr` | `0x10004cd58` | 124 | small | S | `another row available` | `src/main.c:1639 (sqlite3ErrStr) and src/main.c:2803 (sqlite3_errstr)` |
| 2 | `unixRandomness` | `0x10003bee8` | 224 | small | L, I | `/dev/urandom` | `src/os_unix.c:6801` |
| 3 | `sqlite3_str_vappendf` | `0x100038588` | 7,524 | large | L, S, P | `(NULL)` | `src/printf.c:176` |
| 4 | `jq_report_error` | `0x4053c0` | 93 | small | I, P | `jq_report_error` | `src/execute.c:326` |
| 5 | `jvp_utf8_next` | `0x420590` | 391 | medium | L | `jvp_utf8_next` | `src/jv_unicode.c:30` |
| 6 | `jv_dump_term` | `0x41e690` | 6,107 | large | L, S, P | `<skipped: too deep>` | `src/jv_print.c:219` |
| 7 | `Fatal` | `0x417800` | 205 | small | none | `ninja: fatal: ` | `src/util.cc:67` |
| 8 | `StatusPrinter::PrintStatus` | `0x41b790` | 3,909 | large | L, S, P | `unknown placeholder '%%%c' in $NINJA_STATUS` | `src/status_printer.cc:408 and :264` |
| 9 | `Builder::Build` (Linux) | `0x434120` | 6,360 | large | L, P, I | `cannot make progress due to previous errors` | `src/build.cc:703` |
| 10 | `Builder::Build` (Windows) | `0x140012f80` | 1,272 | medium | L, P, I | `cannot make progress due to previous errors` | `src/build.cc:703` |
| 11 | `<ErrorKind as Display>::fmt` | `0x1ac770` | 303 | medium | S, P | `invalid use of **; must be one path component` | `crates/globset/src/lib.rs:224 (description) and :264 (fmt)` |

Features: L = loop, S = switch or multi-way branch, P = field access through a struct or class pointer, I = indirect call.

## Binaries

| Binary | File | Format | Compiler, language | SHA-256 of the analyzed file | Source and license |
| :--- | :--- | :--- | :--- | :--- | :--- |
| sqlite3 | macOS /usr/bin/sqlite3, arm64e slice | Mach-O arm64e | Apple clang, C | `efcf26c5df7676e876c508922623f5f129b1893ccc3a309d355593c4b769c80a` | [SQLite 3.51.0 (Apple build of check-in f0ca7bba1c, 2025-06-12)](https://github.com/sqlite/sqlite/tree/792d1d1b6d61453c4c4af6813f5877818f51a13c), Public domain |
| jq | jq 1.8.2 jq-linux-amd64 | ELF x86_64 | GCC (static, glibc), C | `b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f` | [jq 1.8.2](https://github.com/jqlang/jq/tree/jq-1.8.2), MIT |
| ninja | ninja 1.13.2 ninja-linux.zip | ELF x86_64 | GCC, C++ | `607e668f90dd6cd82e1a42ae572647ad1b1fd43063964295b9547836d8c15d99` | [ninja 1.13.2](https://github.com/ninja-build/ninja/tree/v1.13.2), Apache-2.0 |
| ninja.exe | ninja 1.13.2 ninja-win.zip | PE x86_64 | MSVC, C++ | `e52a7ad9538d9618c67a0bd777964e2eec8a30f68b810a2f6adce1f2daf847b8` | [ninja 1.13.2](https://github.com/ninja-build/ninja/tree/v1.13.2), Apache-2.0 |
| ripgrep | ripgrep 16.0.0 x86_64-unknown-linux-musl | ELF x86_64 | rustc (static-pie, musl), Rust | `a60f4ad2206cb0234c077d9789231fd8a0f9895ff2e2dbbb3d2c944dc14b2613` | [ripgrep 16.0.0](https://github.com/BurntSushi/ripgrep/tree/16.0.0), MIT OR Unlicense |

The macOS `sqlite3` is the arm64e slice of `/usr/bin/sqlite3` from macOS 26.5.2 (25F84), taken with `lipo -thin arm64e`. It is not redistributed here, and another macOS build ships a different file, so `compare.py fetch` skips it unless the local file has the pinned hash. Apple's SQLite check-in (`f0ca7bba1c`) is not on the public trunk; the source links point to the public trunk commit from the same day, so small differences from Apple's build are possible. The other four binaries are official release downloads and are fetched by URL and checked against the pinned hashes.

## Tools and commands

| Tool | Version | License |
| :--- | :--- | :--- |
| BinStudio | `binstudio 0.1.0`, release build of the `v0.1.0` tag (commit `12ffa8d`) | MIT OR Apache-2.0 |
| Ghidra | 12.2 (Homebrew), OpenJDK 25.0.5.0.3, default 2 GB heap | Apache-2.0 |
| Kuna | 1.1014 (release archive `kuna-v1.1014-macos-arm64.tar.gz`, SHA-256 pinned in `compare.py`) | Apache-2.0 |

Commands used for the outputs on this page:

```sh
# sqlite3
target/release/binstudio --json decompile target/comparison/bins/sqlite3-arm64e <address> --max-lines 1000000 --no-line-map
/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless <tmpdir> Compare -import target/comparison/bins/sqlite3-arm64e -readOnly -deleteProject -scriptPath benchmarks/ghidra_scripts -postScript DecompileAddrs.java target/comparison/addrs/sqlite3-arm64e.txt target/comparison/out/_ghidra/sqlite3-arm64e with-containing
target/comparison/tools/kuna-1.1014/kuna decompile-all target/comparison/bins/sqlite3-arm64e --addr @target/comparison/addrs/sqlite3-arm64e.txt --json
# jq
target/release/binstudio --json decompile target/comparison/bins/jq-linux-amd64 <address> --max-lines 1000000 --no-line-map
/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless <tmpdir> Compare -import target/comparison/bins/jq-linux-amd64 -readOnly -deleteProject -scriptPath benchmarks/ghidra_scripts -postScript DecompileAddrs.java target/comparison/addrs/jq-linux-amd64.txt target/comparison/out/_ghidra/jq-linux-amd64 with-containing
target/comparison/tools/kuna-1.1014/kuna decompile-all target/comparison/bins/jq-linux-amd64 --addr @target/comparison/addrs/jq-linux-amd64.txt --json
# ninja
target/release/binstudio --json decompile target/comparison/bins/ninja-linux <address> --max-lines 1000000 --no-line-map
/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless <tmpdir> Compare -import target/comparison/bins/ninja-linux -readOnly -deleteProject -scriptPath benchmarks/ghidra_scripts -postScript DecompileAddrs.java target/comparison/addrs/ninja-linux.txt target/comparison/out/_ghidra/ninja-linux with-containing
target/comparison/tools/kuna-1.1014/kuna decompile-all target/comparison/bins/ninja-linux --addr @target/comparison/addrs/ninja-linux.txt --json
# ninja.exe
target/release/binstudio --json decompile target/comparison/bins/ninja-win <address> --max-lines 1000000 --no-line-map
/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless <tmpdir> Compare -import target/comparison/bins/ninja-win -readOnly -deleteProject -scriptPath benchmarks/ghidra_scripts -postScript DecompileAddrs.java target/comparison/addrs/ninja-win.txt target/comparison/out/_ghidra/ninja-win with-containing
target/comparison/tools/kuna-1.1014/kuna decompile-all target/comparison/bins/ninja-win --addr @target/comparison/addrs/ninja-win.txt --json
# ripgrep
target/release/binstudio --json decompile target/comparison/bins/rg-linux-musl <address> --max-lines 1000000 --no-line-map
/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless <tmpdir> Compare -import target/comparison/bins/rg-linux-musl -loader ElfLoader -loader-imagebase 0 -readOnly -deleteProject -scriptPath benchmarks/ghidra_scripts -postScript DecompileAddrs.java target/comparison/addrs/rg-linux-musl.txt target/comparison/out/_ghidra/rg-linux-musl with-containing
target/comparison/tools/kuna-1.1014/kuna decompile-all target/comparison/bins/rg-linux-musl --addr @target/comparison/addrs/rg-linux-musl.txt --json
```

- **BinStudio** runs once per function so that the full C text is printed (`--max-lines 1000000`).
- **Ghidra** imports the file, runs its default auto-analysis, then runs [`DecompileAddrs.java`](../benchmarks/ghidra_scripts/DecompileAddrs.java) with default decompiler options. If auto-analysis did not create a function at an address, the script creates one there (what a user would do by pressing F) and records that in the status. For the position-independent ripgrep ELF, `-loader ElfLoader -loader-imagebase 0` keeps Ghidra at the file's own addresses; by default Ghidra moves such a file to `0x100000`. A first run of this comparison missed that and decompiled the wrong bytes for function 11. That was a mistake in our harness, not in Ghidra, and it is fixed in the script.
- **Kuna** runs `decompile-all` once per binary in its default `auto` mode, which picks a preset from the file size: `aggressive` below 500 KiB (ninja), `reliable` from 500 KiB to 2 MiB (ninja.exe, sqlite3), and `fast` from 2 MiB (jq, ripgrep). For ripgrep it detects Rust and prints Rust syntax.

Ghidra created functions at all addresses except one during its own analysis. The exception is function 11 (ripgrep): it is reached only by a tail jump and through a function pointer, and the script had to create it.

## Function by function

Code blocks are copied unchanged from the tools' output files, except that excerpts are dedented. Source excerpts are quoted from the projects' public repositories under their licenses (see [Licenses](#licenses-and-what-is-quoted)).

### 1. `sqlite3_errstr`

sqlite3 (arm64e), `0x10004cd58`, 124 bytes. Source: [`main.c:2803`](https://github.com/sqlite/sqlite/blob/792d1d1b6d61453c4c4af6813f5877818f51a13c/src/main.c#L2803-L2805), which inlines [`sqlite3ErrStr`](https://github.com/sqlite/sqlite/blob/792d1d1b6d61453c4c4af6813f5877818f51a13c/src/main.c#L1639-L1698):

```c
  switch( rc ){
    case SQLITE_ABORT_ROLLBACK: {
      zErr = "abort due to ROLLBACK";
      break;
    }
    case SQLITE_ROW: {
      zErr = "another row available";
      break;
    }
    case SQLITE_DONE: {
      zErr = "no more rows available";
      break;
    }
    default: {
      rc &= 0xff;
      if( ALWAYS(rc>=0) && rc<ArraySize(aMsg) && aMsg[rc]!=0 ){
        zErr = aMsg[rc];
      }
      break;
    }
  }
  return zErr;
}
```

| Tool | Notes |
| :--- | :--- |
| BinStudio | Same control flow as the source: a `switch` on 100, 101, and 516, then the masked table lookup with the same validity mask (`21037060` is `0x1410004`). It loads the 64-bit table entry into `int32_t v0` and returns that, so as written the returned pointer is cut to 32 bits. The table address is printed in decimal. |
| Ghidra | Right. An `if` chain instead of a `switch`; names the table after its first entry (`PTR_s_not_an_error_1001642e8`). |
| Kuna | Right. A `switch`, and the table as a raw address. |

BinStudio:

```c
const char * sub_10004cd58(uint32_t arg0) {
    int32_t v0;
    int64_t t0;
    void * t1;
    switch (arg0) {
        case 100:
            return "another row available";
        case 101:
            return "no more rows available";
        case 516:
            return "abort due to ROLLBACK";
        default:
            t0 = (1 << (arg0 & 255u)) & 21037060;
            if ((arg0 & 255u) > 28u || t0 != 0) {
                return "unknown error";
            }
            t1 = (void *)4296426216u + ((arg0 & 255u) << 3);
            v0 = *(const uint64_t *)t1;
            return (const char *)(uintptr_t)v0;
    }
}
```

Ghidra:

```c
char * FUN_10004cd58(uint param_1)

{
  if (param_1 == 0x204) {
    return "abort due to ROLLBACK";
  }
  if (param_1 == 0x65) {
    return "no more rows available";
  }
  if (param_1 == 100) {
    return "another row available";
  }
  param_1 = param_1 & 0xff;
  if ((param_1 < 0x1d) && ((1L << ((ulong)param_1 & 0x3f) & 0x1410004U) == 0)) {
    return (&PTR_s_not_an_error_1001642e8)[param_1];
  }
  return "unknown error";
}
```

Kuna:

```c
char * sub_10004cd58(unsigned int a0)
{
  switch(a0) {
    case 100:
      return "another row available";
    case 0x65:
      return "no more rows available";
    case 0x204:
      return "abort due to ROLLBACK";
    
  }
  a0 &= 0xff;
  if ((a0 <= 0x1c) && (!((long)(1UL << (a0 & 0x3fUL)) & 0x1410004U)))
    return *(char **)(a0 * 8UL + 0x1001642e8);
  return "unknown error";
}
```

### 2. `unixRandomness`

sqlite3 (arm64e), `0x10003bee8`, 224 bytes. Source: [`os_unix.c:6801`](https://github.com/sqlite/sqlite/blob/792d1d1b6d61453c4c4af6813f5877818f51a13c/src/os_unix.c#L6801-L6837):

```c
  */
  memset(zBuf, 0, nBuf);
  randomnessPid = osGetpid(0);
#if !defined(SQLITE_TEST) && !defined(SQLITE_OMIT_RANDOMNESS)
  {
    int fd, got;
    fd = robust_open("/dev/urandom", O_RDONLY, 0);
    if( fd<0 ){
      time_t t;
      time(&t);
      memcpy(zBuf, &t, sizeof(t));
      memcpy(&zBuf[sizeof(t)], &randomnessPid, sizeof(randomnessPid));
      assert( sizeof(t)+sizeof(randomnessPid)<=(size_t)nBuf );
      nBuf = sizeof(t) + sizeof(randomnessPid);
    }else{
      do{ got = osRead(fd, zBuf, nBuf); }while( got<0 && errno==EINTR );
      robust_close(0, fd, __LINE__);
    }
  }
#endif
  return nBuf;
}
```

| Tool | Notes |
| :--- | :--- |
| BinStudio | Control flow and return values match. `osRead` is called through SQLite's system-call table with an arm64e authenticated branch (`blraaz`); BinStudio prints `indirect_call(v2, arg2, arg1, 0, 0)`, so the reader cannot see which function is called. It passes arguments that the callees do not take (`getpid(v0, arg1)`, `time(buf_0, 0, 0, 0, 0)`, `__error(v3, ...)`), and the global `randomnessPid` is the number `4296463744`. |
| Ghidra | Right, and the clearest of the three: `(*(code *)PTR__read_100169468)(...)` names the table slot after the `read` pointer it holds. |
| Kuna | Right. The slot is `dat_100169468`, without the `read` name. |

All three show five arguments for `robust_open`, which takes three in the source; we did not look into why.

BinStudio:

```c
struct struct_0 {
    int64_t field_0;
    int32_t field_8;
};
int32_t sub_10003bee8(int32_t arg0, int32_t arg1, struct struct_0 * arg2) {
    int32_t buf_0[4];
    int32_t v0;
    int32_t v1;
    int32_t v2;
    int32_t v3;
    int32_t * v4;
    int32_t v5;
    int32_t v6;
    int32_t v7;
    int32_t v8 = 0;
    v0 = bzero(arg2, arg1);
    v1 = getpid(v0, arg1);
    *(int32_t *)(void *)4296463744u = v1;
    v2 = sub_10005cef8("/dev/urandom", 0, 0, 0, 0);
    if (v2 < 0) {
        *(uint64_t *)buf_0 = 0;
        time(buf_0, 0, 0, 0, 0);
        v6 = *(const uint64_t *)buf_0;
        arg2->field_0 = v6;
        v7 = *(const int32_t *)(void *)4296463744u;
        arg2->field_8 = v7;
        v8 = 12;
    } else {
        do {
            v3 = indirect_call(v2, arg2, arg1, 0, 0);
            if (v3 >= 0) {
                break;
            }
            v4 = __error(v3, arg2, arg1, 0, 0);
            v5 = *v4;
        } while (v5 == 4);
        sub_10005d184(0, v2, 51671);
        v8 = arg1;
    }
    return v8;
}
```

Ghidra:

```c
undefined8 FUN_10003bee8(undefined8 param_1,undefined8 param_2,time_t *param_3)

{
  int iVar1;
  undefined8 uVar2;
  int *piVar3;
  time_t local_48;
  
  _bzero(param_3,(long)(int)param_2);
  DAT_10016d580 = _getpid();
  uVar2 = FUN_10005cef8("/dev/urandom",0,0,0,0);
  if ((int)uVar2 < 0) {
    local_48 = 0;
    _time(&local_48);
    *param_3 = local_48;
    *(pid_t *)(param_3 + 1) = DAT_10016d580;
    param_2 = 0xc;
  }
  else {
    do {
      iVar1 = (*(code *)PTR__read_100169468)(uVar2,param_3,(long)(int)param_2);
      if (-1 < iVar1) break;
      piVar3 = ___error();
    } while (*piVar3 == 4);
    FUN_10005d184(0,uVar2,0xc9d7);
  }
  return param_2;
}
```

Kuna:

```c
unsigned long sub_10003bee8(unsigned long a0,unsigned long a1,struct_0 *a2)
{
  unsigned long v1; // stack - 0x48 | x8
  int v2; // w0
  unsigned long v3; // x0 | x22
  
  bzero(a2,(int)a1);
  dat_10016d580 = getpid();
  v3 = sub_10005cef8("/dev/urandom",0,0,0,0);
  if (0 <= (int)v3) { // branch-flip
    do {
      v2 = (*dat_100169468)(v3,a2,(long)(int)a1);
      if (0 <= v2) break;
    } while (*(int *)__error() == 4);
    sub_10005d184(0,v3,0xc9d7);
  }
  else {
    v1 = 0;
    time(&v1);
    a2->field_0x0 = v1;
    a2->field_0x8 = dat_10016d580;
    a1 = 0xc;
  }
  return a1;
}
```

### 3. `sqlite3_str_vappendf`

sqlite3 (arm64e), `0x100038588`, 7,524 bytes. Source: [`printf.c:176-946`](https://github.com/sqlite/sqlite/blob/792d1d1b6d61453c4c4af6813f5877818f51a13c/src/printf.c#L176-L946), SQLite's `printf` engine. The outputs are 3,647 (BinStudio), 977 (Ghidra), and 1,334 (Kuna) lines, so we compared three places.

**Signature.** The source is `void sqlite3_str_vappendf(sqlite3_str *pAccum, const char *fmt, va_list ap)`. BinStudio prints `(int32_t arg0, int32_t arg1, int32_t arg2)`, three pointers as 32-bit integers. Ghidra prints `(long *, byte *, double *)` and Kuna `(long *, unsigned long *, unsigned long *)`.

**The flag switch** ([`printf.c:246`](https://github.com/sqlite/sqlite/blob/792d1d1b6d61453c4c4af6813f5877818f51a13c/src/printf.c#L246-L253)), compiled to a 26-entry jump table for the characters `' '` to `'9'`:

```c
switch( c ){
  case '-':   flag_leftjustify = 1;     break;
  case '+':   flag_prefix = '+';        break;
  case ' ':   flag_prefix = ' ';        break;
  case '#':   flag_alternateform = 1;   break;
  case '!':   flag_altform2 = 1;        break;
  case '0':   flag_zeropad = 1;         break;
  case ',':   cThousand = ',';          break;
```

BinStudio switches on the jump-target address and shows two case labels, so the flag cases cannot be read from it:

```c
while ((v25 & 255u) - 32u <= 25u) {
    t16 = (v25 & 255u) - 32u <= 25u;
    t17 = t16 ? (v25 & 255u) - 32u : 0;
    t18 = (const int32_t *)((void *)4295205612u + (t17 << 2));
    v39 = *t18;
    t19 = (v25 & 255u) - 32u <= 25u;
    t20 = t19 ? (void *)4295198720u + v39 : 0;
    switch ((uintptr_t)t20) {
        case 0:
        case 11:
```

Ghidra does not recover this jump table. It prints the dispatch as a call followed by `return`, so in its output every conversion whose first character after `%` is between `' '` and `'9'` (all flags, widths, `*`, and `.`) has no code:

```c
uVar24 = (ulong)(bVar21 - 0x20);
if (bVar21 - 0x20 < 0x1a) {
  if (0x19 < uVar24) {
    uVar24 = 0;
  }
              /* WARNING: Could not execute MULTIEQUAL */
              /* WARNING: Treating indirect jump as call */
  (*(code *)((long)(int)(&DAT_10003a2ec)[uVar24] + 0x100038800))();
  return;
```

Kuna recovers it (`'!'` is `0x21`, `','` is `0x2c`):

```c
switch(v50) {
  case 0x21:
    v34 = 1;
    break;
  /* ... */
  case 0x2c:
    v42 = 0x2c;
    break;
```

**`%q`, `%Q`, `%w` with a NULL argument** ([`printf.c:770`](https://github.com/sqlite/sqlite/blob/792d1d1b6d61453c4c4af6813f5877818f51a13c/src/printf.c#L770-L774)):

```c
if( escarg==0 ){
  escarg = (xtype==etESCAPE_Q ? "NULL" : "(NULL)");
}else if( xtype==etESCAPE_Q ){
  needQuote = 1;
}
```

Where the source tests `xtype`, BinStudio's output tests the constant `0`, so as written `%Q` never prints `NULL` and never quotes. Thirty-two conditions in this output are folded to constants in the same way (`0 == 10`, `(0 & 1) != 0`):

```c
v276 = v255 == 0 ? 0 : 0 == 10;
/* ... */
t168 = v255 != 0 ? (const char *)(uintptr_t)v255 : 0 == 10 ? "NULL" : "(NULL)";
```

Ghidra and Kuna keep the comparison with `10` (`etESCAPE_Q`):

```c
bVar10 = bVar21 == 10;
pcVar28 = "NULL";
if (!bVar10) {
  pcVar28 = "(NULL)";
}
```

```c
v49 = (unsigned char *)"NULL";
if (v45 != 10)
  v49 = (unsigned char *)"(NULL)";
v54 = (!v58) ? v49 : v58;
v53 = v58 != NULL && v45 == 10;
```

### 4. `jq_report_error`

jq (x86_64 ELF), `0x4053c0`, 93 bytes. Source: [`execute.c:326`](https://github.com/jqlang/jq/blob/jq-1.8.2/src/execute.c#L326-L330):

```c
void jq_report_error(jq_state *jq, jv value) {
  assert(jq->err_cb);
  // callback must jv_free() its jv argument
  jq->err_cb(jq->err_cb_data, value);
}
```

The binary ends with a tail call through `jq->err_cb`, passing `value` through in `rsi` and `rdx` unchanged:

```text
4053ef:  mov  rdi, qword ptr [rdi + 0x20]
4053f3:  add  rsp, 0x18
4053f7:  jmp  rax
```

| Tool | Notes |
| :--- | :--- |
| BinStudio | Wrong. The tail call `jmp rax` is printed as `abort()`, so the call to the error callback, which is the whole point of the function, is missing. The stack-protector load from `fs:[0x28]` is printed as a read of absolute address 40. |
| Ghidra | The call is there, but with one argument: the `jv value` passed through in registers is not shown. The stack check compares the canary with itself, a side effect of the tail call. |
| Kuna | The call is there with one argument, like Ghidra. The stack protector is removed. The `assert` failure call is shown as if it returned, with a warning comment. |

BinStudio:

```c
void sub_4053c0(int64_t * arg0) {
    int32_t v0;
    int32_t v1;
    int32_t v2;
    v0 = *(const uint64_t *)40;
    v1 = arg0[3];
    if (v1 == 0) {
        sub_493bb0("jq->err_cb", "src/execute.c", 327, "jq_report_error");
        sub_4dc830();
        abort();
    }
    v2 = *(const uint64_t *)40;
    if (v0 - v2 != 0) {
        sub_4dc830();
        abort();
    }
    abort();
}
```

Ghidra:

```c
void FUN_004053c0(long param_1)

{
  long in_FS_OFFSET;
  
  if (*(code **)(param_1 + 0x18) == (code *)0x0) {
                    /* WARNING: Subroutine does not return */
    FUN_00493bb0("jq->err_cb","src/execute.c",0x147,"jq_report_error");
  }
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    FUN_004dc830();
  }
                    /* WARNING: Could not recover jumptable at 0x004053f7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(param_1 + 0x18))(*(undefined8 *)(param_1 + 0x20));
  return;
}
```

Kuna:

```c
void sub_4053c0(void *a0)
{
  if (((void (**)(unsigned long))a0)[3]) {
    (*((void (**)(unsigned long))a0)[3])(((unsigned long *)a0)[4]); // jump-as-call
    return;
  }
  sub_493bb0("jq->err_cb","src/execute.c",0x147,"jq_report_error");
  sub_4dc830(); // warn: funcboundflow: fall-through reached the next function entry; truncating flow here
}
```

### 5. `jvp_utf8_next`

jq (x86_64 ELF), `0x420590`, 391 bytes. Source: [`jv_unicode.c:30`](https://github.com/jqlang/jq/blob/jq-1.8.2/src/jv_unicode.c#L30-L76), the UTF-8 decoder:

```c
const char* jvp_utf8_next(const char* in, const char* end, int* codepoint_ret) {
  assert(in <= end);
  if (in == end) {
    return 0;
  }
  int codepoint = -1;
  unsigned char first = (unsigned char)in[0];
  int length = utf8_coding_length[first];
  if ((first & 0x80) == 0) {
    /* Fast-path for ASCII */
    codepoint = first;
    length = 1;
  } else if (length == 0 || length == UTF8_CONTINUATION_BYTE) {
    /* Bad single byte - either an invalid byte or an out-of-place continuation byte */
    length = 1;
  } else if (length > end - in) {
    /* String ends before UTF8 sequence ends */
    length = end - in;
  } else {
    codepoint = ((unsigned)in[0]) & utf8_coding_bits[first];
    for (int i=1; i<length; i++) {
      unsigned ch = (unsigned char)in[i];
      if (utf8_coding_length[ch] != UTF8_CONTINUATION_BYTE){
        /* Invalid UTF8 sequence - not followed by the right number of continuation bytes */
        codepoint = -1;
        length = i;
        break;
      }
      codepoint = (codepoint << 6) | (ch & 0x3f);
    }
    if (codepoint < utf8_first_codepoint[length]) {
      /* Overlong UTF8 sequence */
      codepoint = -1;
    }
    if (0xD800 <= codepoint && codepoint <= 0xDFFF) {
      /* Surrogate codepoints can't be encoded in UTF8 */
      codepoint = -1;
    }
    if (codepoint > 0x10FFFF) {
      /* Outside Unicode range */
      codepoint = -1;
    }
  }
```

| Tool | Notes |
| :--- | :--- |
| BinStudio | Wrong in three places, each checked against the disassembly. (1) The first byte is read as `int8_t` and used as a signed table index (`(void *)5634432u + v1`); the binary zero-extends it (`movzx edx, dil`). (2) In the continuation-byte loop, the branch for a bad continuation byte (`0x42066e`) sets the error values but does not leave the loop, so as written `do { ... } while (1)` never ends on that path. (3) For code points above `0x10FFFF`, `v13 = -1` is immediately overwritten by `v13 = v9`. |
| Ghidra | Right. |
| Kuna | Right. The `assert` failure call is shown as if it returned, with a warning comment. |

<details>
<summary>BinStudio (101 lines)</summary>

```c
int8_t * sub_420590(int8_t * arg0, int8_t * arg1, int32_t * arg2) {
    int32_t v0;
    int8_t v1;
    int8_t v2;
    int8_t v3;
    int8_t * v4 = 0;
    int32_t v5 = 0;
    int8_t v6;
    int8_t v7;
    int32_t v8 = 0;
    int32_t v9 = 0;
    int8_t * v10 = 0;
    int32_t v11;
    int32_t v12 = 0;
    int32_t v13 = 0;
    int8_t * v14 = 0;
    int8_t * v15 = 0;
    int32_t v16;
    const uint8_t * t0;
    const uint8_t * t1;
    const uint8_t * t2;
    int8_t * t3;
    const int32_t * t4;
    v0 = *(const uint64_t *)40;
    if (arg1 >= arg0) {
        if (arg0 == arg1) {
            v15 = 0;
        } else {
            v1 = arg0[0];
            t0 = (const uint8_t *)((void *)5634432u + v1);
            v2 = *t0;
            if (v1 >= 0) {
                v12 = v1;
                goto L_bb_3;
            }
            if (((v2 + 18446744073709551615u) & 255u) > 253u) {
                v13 = -1;
                v14 = arg0 + 1;
            } else {
                if (v2 > arg1 - arg0) {
                    v13 = -1;
                    v14 = arg1;
                } else {
                    t1 = (const uint8_t *)((void *)5634176u + v1);
                    v3 = *t1;
                    if (v2 == 1) {
                        v12 = v1 & v3;
L_bb_3:
                        v13 = v12;
                        v14 = arg0 + 1;
                    } else {
                        v4 = arg0 + 1;
                        v5 = v1 & v3;
                        do {
                            v6 = v4[0];
                            t2 = (const uint8_t *)((void *)5634432u + v6);
                            v7 = *t2;
                            if (v7 == -1) {
                                t3 = arg0 + (v2 + -2) + 2;
                                if (v4 + 1 == t3) {
                                    break;
                                }
                                v4 = v4 + 1;
                                v5 = (v5 << 6) | v6 & 63;
                            } else {
                                v8 = v4 - (arg0 + 1) + 1;
                                v9 = -1;
                                v10 = v4;
                            }
                        } while (1);
                        v8 = v2;
                        v9 = (v5 << 6) | v6 & 63;
                        v10 = arg0 + v2;
                        t4 = (const int32_t *)((void *)5634144u + v8 * 4);
                        v11 = *t4;
                        if (v11 > v9 || v9 + 18446744073709496320u <= 2047u) {
                            v13 = -1;
                            v14 = v10;
                        } else {
                            if (v9 > 1114111) {
                                v13 = -1;
                                v14 = v10;
                            }
                            v13 = v9;
                            v14 = v10;
                        }
                    }
                }
            }
            *arg2 = v13;
            v15 = v14;
        }
        v16 = *(const uint64_t *)40;
        if (v0 - v16 == 0) {
            return v15;
        }
        sub_4dc830();
    }
    sub_493bb0("in <= end", "src/jv_unicode.c", 31, "jvp_utf8_next");
    abort();
}
```

</details>

<details>
<summary>Ghidra (70 lines)</summary>

```c
byte * FUN_00420590(byte *param_1,byte *param_2,uint *param_3)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  uint uVar4;
  uint uVar5;
  ulong uVar6;
  long in_FS_OFFSET;
  
  lVar3 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 < param_1) {
                    /* WARNING: Subroutine does not return */
    FUN_00493bb0("in <= end","src/jv_unicode.c",0x1f,"jvp_utf8_next");
  }
  if (param_1 == param_2) {
    param_2 = (byte *)0x0;
    goto LAB_004205e3;
  }
  bVar1 = *param_1;
  uVar6 = (ulong)bVar1;
  bVar2 = (&DAT_0055f980)[uVar6];
  if ((char)bVar1 < '\0') {
    if ((byte)(bVar2 - 1) < 0xfe) {
      if ((long)param_2 - (long)param_1 < (long)(ulong)bVar2) {
        uVar5 = 0xffffffff;
      }
      else {
        uVar4 = (uint)bVar2;
        uVar6 = (ulong)(bVar1 & (&DAT_0055f880)[uVar6]);
        if (bVar2 == 1) goto LAB_004205dc;
        param_2 = param_1 + 1;
        do {
          bVar1 = *param_2;
          if ((&DAT_0055f980)[bVar1] != -1) {
            uVar5 = 0xffffffff;
            uVar4 = ((int)param_2 - (int)(param_1 + 1)) + 1;
            goto LAB_0042067a;
          }
          param_2 = param_2 + 1;
          uVar5 = (int)uVar6 << 6 | bVar1 & 0x3f;
          uVar6 = (ulong)uVar5;
        } while (param_2 != param_1 + (ulong)(bVar2 - 2) + 2);
        param_2 = param_1 + bVar2;
LAB_0042067a:
        if ((((int)uVar5 < *(int *)(&DAT_0055f860 + (long)(int)uVar4 * 4)) ||
            (uVar5 - 0xd800 < 0x800)) || (0x10ffff < (int)uVar5)) {
          uVar5 = 0xffffffff;
        }
      }
    }
    else {
      param_2 = param_1 + 1;
      uVar5 = 0xffffffff;
    }
  }
  else {
LAB_004205dc:
    uVar5 = (uint)uVar6;
    param_2 = param_1 + 1;
  }
  *param_3 = uVar5;
LAB_004205e3:
  if (lVar3 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    FUN_004dc830();
  }
  return param_2;
}
```

</details>

<details>
<summary>Kuna (50 lines)</summary>

```c
unsigned char * sub_420590(unsigned char *a0,unsigned char *a1,unsigned int *a2)
{
  unsigned char v1; // al | dil | dl | sil
  unsigned char v2; // bl | r10b | r11b
  int v3; // ebx
  unsigned int v4; // eax | edi | edx
  
  if (a1 < a0)
    sub_493bb0("in <= end","src/jv_unicode.c",0x1f,"jvp_utf8_next");
  if (a0 == a1) // warn: funcboundflow: fall-through reached the next function entry; truncating flow here
    return NULL;
  v1 = *a0;
  v4 = v1;
  v2 = *(unsigned char *)(v4 + 0x55f980UL);
  if ((char)v1 < '\0') {
    if (v2 < 1 || 0xfe < v2) {
      a1 = &a0[1];
      v4 = 0xffffffff;
      goto label_4205e0;
    }
    if (a1 - a0 < (long)v2) {
      v4 = 0xffffffff;
      goto label_4205e0;
    }
    v3 = v2;
    v4 = v1 & *(unsigned char *)(v4 + 0x55f880UL);
    if (v2 != 1) {
      a1 = &a0[1];
      do {
        v1 = *a1;
        if (*(char *)(v1 + 0x55f980UL) != '\xff') {
          v4 = 0xffffffff;
          v3 = ((int)a1 - (int)&a0[1]) + 1;
          goto label_42067a;
        }
        a1 = &a1[1];
        v4 = v4 << 6 | v1 & 0x3f;
      } while (a1 != &a0[((unsigned int)v2 - 2) + 2UL]);
      a1 = &a0[v2];
label_42067a:
      if ((((int)v4 < *(int *)(v3 * 4L + 0x55f860)) || (0xd800 <= v4 && v4 <= 0xdfff)) || (0x10ffff < (int)v4))
        v4 = 0xffffffff;
      goto label_4205e0;
    }
  }
  a1 = &a0[1];
label_4205e0:
  *a2 = v4;
  return a1;
}
```

</details>

### 6. `jv_dump_term`

jq (x86_64 ELF), `0x41e690`, 6,107 bytes. Source: [`jv_print.c:219-387`](https://github.com/jqlang/jq/blob/jq-1.8.2/src/jv_print.c#L219-L387), the JSON printer. Outputs: 2,174 (BinStudio), 709 (Ghidra), and 723 (Kuna) lines. We checked the signature, the dispatch on the value kind, and the depth-limit path.

```c
static void jv_dump_term(struct dtoa_context* C, jv x, int flags, int indent, FILE* F, jv* S) {
  char buf[JVP_DTOA_FMT_MAX_LEN];
  const char* color = 0;
  double refcnt = (flags & JV_PRINT_REFCOUNT) ? jv_get_refcnt(x) - 1 : -1;
  if ((flags & JV_PRINT_COLOR) && jv_get_kind(x) != JV_KIND_INVALID) {
    color = colors[(int)jv_get_kind(x) - 1];
    put_str(color, F, S, flags & JV_PRINT_ISATTY);
  }
  if (indent > MAX_PRINT_DEPTH) {
    put_str("<skipped: too deep>", F, S, flags & JV_PRINT_ISATTY);
  } else switch (jv_get_kind(x)) {
```

**Signature.** `jv x` is a 16-byte struct passed in two registers and `jv* S` is the seventh argument, on the stack. Kuna shows seven parameters; Ghidra shows seven; BinStudio shows six and misses `S`:

```c
void sub_41e690(void * arg0, void * arg1, int32_t * arg2, int32_t * arg3, int32_t arg4, int32_t * arg5) {
```

```c
void FUN_0041e690(undefined8 param_1,undefined8 param_2,undefined8 param_3,uint param_4,int param_5,
                 undefined8 param_6,undefined1 (*param_7) [16])
```

```c
void sub_41e690(unsigned long a0,unsigned long a1,int *a2,unsigned int a3,int a4,unsigned long a5,unsigned long *a6) // return-dupe x4
```

**Dispatch.** The source switches on `jv_get_kind(x)`. Kuna prints exactly that, `switch(sub_40c790(a1,a2))`. Ghidra calls `FUN_0040c790(param_2)`, passing only one half of `x`, and switches on the result. BinStudio switches on the jump-target address instead, so its case labels do not follow from its own code:

```c
v24 = ((void *)5633976u)[v23];
switch ((uintptr_t)(v24 + (void *)5633976u)) {
    case 0:
```

BinStudio also prints branches on constant conditions that read through a null pointer, where a value has been folded to 0 (15 constant conditions in this output):

```c
if (arg4 == 10001) {
    if (0 != 0) {
        v25 = *(const uint64_t *)0;
        v26 = *(const uint64_t *)(0 + 8);
        v182 = v25;
```

### 7. `Fatal`

ninja (x86_64 ELF), `0x417800`, 205 bytes. Source: [`util.cc:67`](https://github.com/ninja-build/ninja/blob/v1.13.2/src/util.cc#L67-L83):

```cpp
void Fatal(const char* msg, ...) {
  va_list ap;
  fprintf(stderr, "ninja: fatal: ");
  va_start(ap, msg);
  vfprintf(stderr, msg, ap);
  va_end(ap);
  fprintf(stderr, "\n");
#ifdef _WIN32
  // On Windows, some tools may inject extra threads.
  // exit() may block on locks held by those threads, so forcibly exit.
  fflush(stderr);
  fflush(stdout);
  ExitProcess(1);
#else
  exit(1);
#endif
}
```

| Tool | Notes |
| :--- | :--- |
| BinStudio | The calls are in the right order, but: the variadic signature becomes 14 parameters; the `al` register check that guards saving the vector registers is folded to `if ((0 & 255u) != 0)`; `stderr` is read one level too deep (`*(const uint64_t *)stderr`) and once into an `int32_t`; `fputc` gets four arguments; and an `abort()` follows `exit(1)`. |
| Ghidra | Right in behavior, but the variadic signature becomes 15 parameters (the eight vector registers first, so the format string is `param_9`). Marks `exit` as not returning. |
| Kuna | Right: `(char *a0, ...)`, and the three calls read like the source. |

BinStudio:

```c
void sub_417800(const char * arg0, int32_t arg1, int32_t arg2, int32_t arg3, int32_t arg4, int32_t arg5, double arg6, double arg7, double arg8, double arg9, double arg10, double arg11, double arg12, double arg13) {
    int32_t buf_0[6];
    int32_t buf_1[44];
    int32_t buf_2[4];
    void * v0;
    void * v1;
    int32_t v2;
    uintptr_t t0;
    uintptr_t t1;
    *(uint64_t *)((uint8_t *)buf_1 + 8) = arg1;
    *(uint64_t *)((uint8_t *)buf_1 + 16) = arg2;
    *(uint64_t *)((uint8_t *)buf_1 + 24) = arg3;
    *(uint64_t *)((uint8_t *)buf_1 + 32) = arg4;
    *(uint64_t *)((uint8_t *)buf_1 + 40) = arg5;
    if ((0 & 255u) != 0) {
        *(double *)((uint8_t *)buf_1 + 48) = arg6;
        *(double *)((uint8_t *)buf_1 + 64) = arg7;
        *(double *)((uint8_t *)buf_1 + 80) = arg8;
        *(double *)((uint8_t *)buf_1 + 96) = arg9;
        *(double *)((uint8_t *)buf_1 + 112) = arg10;
        *(double *)((uint8_t *)buf_1 + 128) = arg11;
        *(double *)((uint8_t *)buf_1 + 144) = arg12;
        *(double *)((uint8_t *)buf_1 + 160) = arg13;
    }
    t0 = (uintptr_t)*(const uint64_t *)stderr;
    v0 = (void *)t0;
    fwrite("ninja: fatal: ", 1u, 14u, v0);
    t1 = (uintptr_t)*(const uint64_t *)stderr;
    v1 = (void *)t1;
    *(uint64_t *)((uint8_t *)buf_0 + 8) = (uint64_t)(uintptr_t)buf_2;
    buf_0[0] = 8;
    buf_0[1] = 48;
    *(uint64_t *)((uint8_t *)buf_0 + 16) = (uint64_t)(uintptr_t)buf_1;
    vfprintf(v1, arg0, buf_0);
    v2 = *(const uint64_t *)stderr;
    fputc(10, v2, buf_0, v0);
    exit(1);
    abort();
}
```

Ghidra:

```c
void FUN_00417800(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 char *param_9,undefined8 param_10,undefined8 param_11,undefined8 param_12,
                 undefined8 param_13,undefined8 param_14,undefined1 param_15)

{
  char in_AL;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined1 *local_d0;
  undefined1 *local_c8;
  undefined1 local_b8 [8];
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_b0 = param_10;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  fwrite("ninja: fatal: ",1,0xe,stderr);
  local_d0 = &param_15;
  local_c8 = local_b8;
  local_d8 = 8;
  local_d4 = 0x30;
  vfprintf(stderr,param_9,&local_d8);
  fputc(10,stderr);
                    /* WARNING: Subroutine does not return */
  exit(1);
}
```

Kuna:

```c
__attribute__((noinline)) void sub_417800(char *a0,...)
{
  unsigned int arg; // stack - 0xd8
  char v2 [176]; // stack - 0xb8
  unsigned int v3; // stack - 0xd4
  char *v4; // rax | stack - 0xd0
  char *v5; // rax | stack - 0xc8
  
  fwrite("ninja: fatal: ",1,0xe,stderr);
  v4 = ((char *)__builtin_dwarf_cfa());
  v5 = v2;
  arg = 8;
  v3 = 0x30;
  vfprintf(stderr,a0,&arg);
  fputc(10,stderr);
  exit(1); // no-return
}
```

### 8. `StatusPrinter::PrintStatus`

ninja (x86_64 ELF), `0x41b790`, 3,909 bytes. Source: [`status_printer.cc:408`](https://github.com/ninja-build/ninja/blob/v1.13.2/src/status_printer.cc#L408-L442), with [`FormatProgressStatus`](https://github.com/ninja-build/ninja/blob/v1.13.2/src/status_printer.cc#L264-L406) inlined; it expands placeholders such as `%f` and `%e` in `$NINJA_STATUS`. Outputs: 1,816 (BinStudio), 514 (Ghidra), and 481 (Kuna) lines. We checked the signature and every `snprintf` call.

**Signature.** The callers set three argument registers (`this`, `edge`, `time_millis`). Ghidra and Kuna show two parameters; BinStudio shows fourteen (six integer and eight floating-point registers).

**`snprintf` calls.** The binary loads the format strings with 32-bit immediates (`mov edx, 0x4397ae`). BinStudio leaves them as decimal numbers (`4429742` is `0x4397ae`, which holds `"%.3f"`), so its output does not show which placeholder each branch handles, but it keeps the `double` arguments. Ghidra shows the strings but drops the value argument from both floating-point calls (`"%.3f"`, `"%.1f"`) and from the shared call that prints `"%d"` and `"%3i%%"`. Kuna shows strings and arguments everywhere. BinStudio also drops the value at that shared call.

```c
/* BinStudio */
snprintf(buf_5, 32u, 4429742, v128);
snprintf(buf_5, 32u, v246);
```

```c
/* Ghidra */
snprintf((char *)&local_58,0x20,"%.3f");
snprintf((char *)&local_58,0x20,__format);
```

```c
/* Kuna */
snprintf((char *)&s,0x20,"%.3f",v42);
snprintf((char *)&s,0x20,format,v18);
```

### 9. `Builder::Build` (Linux)

ninja (x86_64 ELF), `0x434120`, 6,360 bytes. Source: [`build.cc:703-821`](https://github.com/ninja-build/ninja/blob/v1.13.2/src/build.cc#L703-L821), the main build loop. Outputs: 2,328 (BinStudio), 897 (Ghidra), and 794 (Kuna) lines. We checked the signature, the error messages assigned to `*err`, and the virtual calls.

**Signature.** The source is `ExitStatus Builder::Build(string* err)`, two arguments with `this`. Ghidra (`long param_1, string *param_2`) and Kuna (`void *a0, unsigned long a1`) show two; BinStudio shows fourteen.

**Error messages.** The source assigns five messages to `*err` ([`build.cc:776-814`](https://github.com/ninja-build/ninja/blob/v1.13.2/src/build.cc#L776-L814)). Kuna shows all five. BinStudio shows all five, under the mangled name and with extra arguments. Ghidra drops the string argument at all five `assign` calls, so none of the messages appears in its output:

```c
/* BinStudio */
_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6assignEPKc(
    arg1,
    "cannot make progress due to previous errors",
    v423,
    v190,
    v425,
    v430
);
```

```c
/* Ghidra */
if (*(int *)(*(long *)(param_1 + 8) + 0x10) < 2) {
  std::__cxx11::string::assign((char *)param_2);
}
else {
  std::__cxx11::string::assign((char *)param_2);
}
```

```c
/* Kuna */
if (2 <= *(int *)(((long *)a0)[1] + 0x10)) // branch-flip
  std::__cxx11::basic_string::assign(a1,"subcommands failed");
else {
  std::__cxx11::basic_string::assign(a1,"subcommand failed");
}
```

**Virtual calls.** Ghidra and Kuna show the vtable load and the slot. BinStudio prints these calls as `indirect_call(...)` (19 in this output) with the object pointer as the first argument and no slot, so the reader cannot tell which method is called. The same call to `command_runner_->CanRunMore()` in each:

```c
/* BinStudio */
v195 = *(const uint64_t *)(arg0 + 144);
v196 = indirect_call(v195, v185, v186, v187, v189, v188);
/* Ghidra */
local_1e0 = (**(code **)(**(long **)(param_1 + 0x90) + 0x10))();
/* Kuna */
v46 = (**(unsigned long (**)(void))(*((long **)a0)[0x12] + 0x10))();
```

### 10. `Builder::Build` (Windows)

ninja.exe (x86_64 PE, MSVC), `0x140012f80`, 1,272 bytes in its first unwind entry. Same source as function 9. Outputs: 218 (BinStudio), 247 (Ghidra), and 238 (Kuna) lines. We checked the signature and the main loop.

**Signature.** Two arguments with `this`. Kuna shows two; Ghidra and BinStudio show four.

**Main loop.** In the source, the scheduling loop asks `plan_.FindWork()` for the next edge ([`build.cc:731`](https://github.com/ninja-build/ninja/blob/v1.13.2/src/build.cc#L727-L734)):

```cpp
while (plan_.more_to_do()) {
  // See if we can start any more commands.
  if (failures_allowed) {
    size_t capacity = command_runner_->CanRunMore();
    while (capacity > 0) {
      Edge* edge = plan_.FindWork();
      if (!edge)
        break;
```

Ghidra and Kuna both show this loop calling the function at `0x140010b50` on `plan_` (offset `0x10`). BinStudio calls it once, outside any loop, and then prints `abort()`; its output has no loop at all and no `"interrupted by user"` path:

```c
/* BinStudio */
v30 = arg0->field_112;
v31 = indirect_call(v30, v25, v26, v21);
if (v31 != 0) {
    sub_140010b50(arg0 + 16);
    abort();
```

```c
/* Ghidra */
uVar8 = (**(code **)(*(longlong *)param_1[0xe] + 8))();
while ((uVar8 != 0 &&
       (plVar9 = (longlong *)FUN_140010b50((longlong)(param_1 + 2)), plVar9 != (longlong *)0x0
       ))) {
```

```c
/* Kuna */
v17 = (*(unsigned long long (*)(void))v2)();
while (v17) {
  v8 = (long long *)sub_140010b50((long long)a0 + 0x10);
  if (!v8) break;
```

The cause is a BinStudio loader bug, not this function: the callee at `0x140010b50` has a second `.pdata` entry at `0x140010bb6` marked `UNW_FLAG_CHAININFO` (a continuation of the same function), BinStudio treats it as a separate function, so the callee appears to end without returning, and BinStudio then marks it as never returning and cuts its callers short. See [BinStudio bugs found](#binstudio-bugs-found).

### 11. `<ErrorKind as Display>::fmt`

ripgrep (x86_64 ELF, Rust), `0x1ac770`, 303 bytes. Source: [`globset/src/lib.rs:264`](https://github.com/BurntSushi/ripgrep/blob/16.0.0/crates/globset/src/lib.rs#L264-L280), with `ErrorKind::description` ([`lib.rs:224`](https://github.com/BurntSushi/ripgrep/blob/16.0.0/crates/globset/src/lib.rs#L224-L250)) inlined:

```rust
impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            ErrorKind::InvalidRecursive
            | ErrorKind::UnclosedClass
            | ErrorKind::UnopenedAlternates
            | ErrorKind::UnclosedAlternates
            | ErrorKind::NestedAlternates
            | ErrorKind::TooManyNestedAlternates
            | ErrorKind::DanglingEscape
            | ErrorKind::Regex(_) => write!(f, "{}", self.description()),
            ErrorKind::InvalidRange(s, e) => {
                write!(f, "invalid range; '{}' > '{}'", s, e)
            }
        }
    }
}
```

The enum uses a niche: the `Regex(String)` variant stores its `String` in place, and the other variants are encoded as `0x8000000000000000 ^ index` in the first word. The compiled code decodes that, handles `InvalidRange` (index 2) with a `write!`, and sends the other eight variants through a jump table to a (pointer, length) pair for the message.

| Tool | Notes |
| :--- | :--- |
| BinStudio | The only output with all nine arms. The niche decode is right, `InvalidRange` passes both `char` values to the formatter, and each jump-table case loads the right message and length (we decoded each pointer: case 0 is `"invalid use of **; must be one path component"`, 45 bytes, and so on; case 8 uses the `Regex` variant's own `String`). Case 2 is the compiler's `ud2` trap, printed as `abort()`. Errors: the `switch` is on the jump-target address instead of the decoded index; the messages are decimal addresses because Rust strings are not NUL-terminated; and `*(const int32_t *)(arg0 + 8)` is pointer arithmetic on a struct pointer (8 structs, not 8 bytes). |
| Ghidra | The niche decode and `InvalidRange` are right. The jump table is not recovered (`Could not recover jumptable at 0x001ac7f4. Too many branches`), so the other eight arms have no code. Ghidra's analysis had not created a function here; the script did. |
| Kuna | Same as Ghidra, in Rust syntax: the jump table is printed as `// jump-as-call` and the eight messages are missing. |

<details>
<summary>BinStudio (99 lines)</summary>

```c
struct struct_0 {
    int64_t field_0;
    void * field_8;
    int32_t field_12;
    int64_t field_16;
};
struct struct_1 {
    int64_t field_0;
    int64_t field_8;
};
int32_t sub_1ac770(struct struct_0 * arg0, struct struct_1 * arg1) {
    int32_t buf_0[4];
    int32_t buf_2[8];
    int64_t v0;
    int32_t v1;
    int32_t v2;
    int32_t v3;
    int32_t v4;
    int32_t v5;
    int32_t v6;
    void * v7;
    int32_t v8;
    void * v9 = 0;
    int32_t v10 = 0;
    int32_t v11;
    int32_t v12;
    int32_t v13;
    uintptr_t t0;
    int64_t t1;
    const int32_t * t2;
    uintptr_t t3;
    v0 = arg0->field_0;
    if ((v0 < 0 ? (-9223372036854775807LL - 1) ^ v0 : 8) == 2) {
        v1 = *(const int32_t *)(arg0 + 8);
        buf_0[0] = v1;
        v2 = arg0->field_12;
        buf_0[1] = v2;
        *(uint64_t *)buf_2 = (uint64_t)(uintptr_t)buf_0;
        *(uint64_t *)((uint8_t *)buf_2 + 8) = sub_191ab0;
        t0 = (uintptr_t)&buf_0[1];
        *(uint64_t *)((uint8_t *)buf_2 + 16) = (uint64_t)t0;
        *(uint64_t *)((uint8_t *)buf_2 + 24) = sub_191ab0;
        v3 = arg1->field_0;
        v4 = arg1->field_8;
        v5 = sub_187830(v3, v4, (void *)3864185u, buf_2);
        return v5;
    }
    t1 = (v0 < 0 ? (-9223372036854775807LL - 1) ^ v0 : 8) * 4;
    t2 = (const int32_t *)((void *)3836884u + t1);
    v6 = *t2;
    switch ((uintptr_t)(v6 + (void *)3836884u)) {
        case 0:
            v9 = (void *)4186379u;
            v10 = 45;
L_bb_11:
            *(uint64_t *)((uint8_t *)buf_0 + 4) = (uint64_t)(uintptr_t)v9;
            *(uint64_t *)((uint8_t *)buf_0 + 12) = v10;
            t3 = (uintptr_t)&buf_0[1];
            *(uint64_t *)buf_2 = (uint64_t)t3;
            *(uint64_t *)((uint8_t *)buf_2 + 8) = sub_1432d0;
            v11 = arg1->field_0;
            v12 = arg1->field_8;
            v13 = sub_187830(v11, v12, (void *)3853926u, buf_2);
            return v13;
        case 1:
            v9 = (void *)4186424u;
            v10 = 37;
            goto L_bb_11;
        case 2:
            abort();
            break;
        case 3:
            v9 = (void *)4186484u;
            v10 = 68;
            goto L_bb_11;
        case 4:
            v9 = (void *)4186552u;
            v10 = 68;
            goto L_bb_11;
        case 5:
            v9 = (void *)4186620u;
            v10 = 39;
            goto L_bb_11;
        case 6:
            v9 = (void *)4186659u;
            v10 = 34;
            goto L_bb_11;
        case 7:
            v9 = (void *)4186693u;
            v10 = 12;
            goto L_bb_11;
        case 8:
            v7 = arg0->field_8;
            v8 = arg0->field_16;
            v9 = v7;
            v10 = v8;
            goto L_bb_11;
    }
}
```

</details>

Ghidra:

```c
void FUN_001ac770(ulong *param_1,undefined8 *param_2)

{
  ulong uVar1;
  undefined4 uStack_34;
  undefined4 auStack_30 [4];
  undefined4 *puStack_20;
  code *pcStack_18;
  undefined4 *puStack_10;
  code *pcStack_8;
  
  uVar1 = 8;
  if ((long)*param_1 < 0) {
    uVar1 = *param_1 ^ 0x8000000000000000;
  }
  if (uVar1 == 2) {
    uStack_34 = (undefined4)param_1[1];
    auStack_30[0] = *(undefined4 *)((long)param_1 + 0xc);
    puStack_20 = &uStack_34;
    pcStack_18 = FUN_00191ab0;
    puStack_10 = auStack_30;
    pcStack_8 = FUN_00191ab0;
    FUN_00187830(*param_2,param_2[1],&DAT_003af679,&puStack_20);
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x001ac7f4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)(&DAT_003a8bd4 + *(int *)(&DAT_003a8bd4 + uVar1 * 4)))();
  return;
}
```

Kuna:

```rust
#[allow(non_snake_case, unused_mut, unused_variables, unused_parens, dead_code)]
unsafe fn sub_1ac770(mut a0: *mut u64, mut a1: *mut u64)
{
  let mut v1: u64; // rax | rcx
  let mut v2: u32; // eax | stack - 0x34
  let mut v3: [u32; 4]; // eax | stack - 0x30
  let mut v4: *mut u32; // rax | stack - 0x20
  let mut v5: *mut *const (); // stack - 0x18
  let mut v6: *mut u32; // rcx | stack - 0x10
  let mut v7: *mut *const (); // stack - 0x8
  
  v1 = 8;
  if (*a0 as i64) <= -1 {
    v1 = *a0 ^ 0x8000000000000000;
  }
  if v1 == 2 {
    v2 = *(a0.wrapping_byte_offset(((1 as i64) as isize).wrapping_mul(8)) as *mut u32);
    v3[0] = *(i64::wrapping_add(a0 as i64,0xc) as *mut u32);
    v4 = &mut v2;
    v5 = sub_191ab0;
    v6 = v3;
    v7 = sub_191ab0;
    sub_187830(*a1,*a1.wrapping_byte_offset(((1 as i64) as isize).wrapping_mul(8)),0x3af679,&mut v4);
    return;
  }
  (*(i64::wrapping_add((0x3a8bd4 as *mut i32)[v1 as usize] as i64,0x3a8bd4) as *mut *const ()))(); // jump-as-call
}
```

## BinStudio bugs found

These were found in the first run, with 0.1.0, and each one is visible in the outputs above. What became of each in 0.1.1 to 0.1.4 is under [Causes: fixed, marked, and open](#causes-fixed-marked-and-open).

1. **An indirect jump it cannot resolve becomes `abort()`.** [`crates/binstudio-ir/src/ssa.rs:1012`](../crates/binstudio-ir/src/ssa.rs#L1012-L1014) lowers `LowInsnKind::IndirectJump` to `Terminator::Trap`, which the structurer prints as `abort()`. A tail call through a function pointer (`jmp rax`) therefore disappears (function 4). The x86_64 lifter emits `IndirectJump` for every indirect `jmp` that does not go through an import slot ([`lift_x86_64.rs:1000`](../crates/binstudio-ir/src/lift_x86_64.rs#L1000-L1022)), and the arm64 lifter does the same for `br` ([`lift_arm64.rs:575`](../crates/binstudio-ir/src/lift_arm64.rs#L575)).
2. **Chained `.pdata` entries are loaded as separate functions.** [`crates/binstudio-loader/src/format.rs:1009`](../crates/binstudio-loader/src/format.rs#L1009-L1033) seeds a function for every `RUNTIME_FUNCTION` without checking `UNW_FLAG_CHAININFO`. MSVC uses chained entries to describe one function in several pieces (ninja.exe has 334 of them), so functions are split, the first piece looks like it never returns, and callers are cut short (function 10).
3. **Switches on a computed jump target.** When a jump table is recovered, the printed `switch` expression is the target address (`table + offset`) rather than the index, while the case labels are indices (functions 3, 6, and 11).
4. **Lost values and types.** Values that should flow into a condition are folded to constants (`0 == 10` in function 3, `(0 & 255u)` in function 7, `if (0 != 0)` with null reads in function 6); a 64-bit pointer is stored in `int32_t` (function 1); a signed byte is used where the binary zero-extends (function 5); loops can lose an exit and a conditional assignment can be overwritten (function 5).
5. **Call arguments.** Many calls and signatures get more arguments than the source has (functions 2, 7, 8, 9), and virtual calls lose their vtable slot (functions 9 and 10).
6. **Strings loaded with 32-bit immediates are not shown as strings** in some functions (function 8), and Rust `&str` data is never shown as text (function 11).

## What this comparison does not show

- **IDA (Hex-Rays) was not tested.** We have no license on this machine, so this page says nothing about how BinStudio compares with it.
- **Eleven functions are a small sample.** They were chosen by a fixed rule to cover common shapes, not to be representative of all code. A different set could change the totals, though not, we expect, the ordering.
- **The verdicts are one reviewer's reading.** For the large functions only the named parts were checked line by line. The raw outputs are regenerated by the script so anyone can check the rest.
- **The macOS binary depends on the macOS build.** Other macOS versions ship a different `/usr/bin/sqlite3`; the script refuses to use a file with a different hash.
- **The timing machine was not idle.** See the load averages under the timing tables; the numbers are indicative.
- **All three tools ran with default settings.** A Ghidra or Kuna user would normally fix function boundaries, apply types, and rename as they go, and every tool's output improves with that. We compared first-pass output on purpose, because that is what each tool shows a user first.

## Licenses and what is quoted

- Ghidra and Kuna are under Apache-2.0. Neither tool is redistributed here; `compare.py` downloads Kuna's release archive (checked against a pinned SHA-256) into `target/`, and Ghidra is installed separately. Their output is quoted as program output.
- The analyzed programs are SQLite (public domain), jq (MIT), ninja (Apache-2.0), and ripgrep (MIT or Unlicense). Short source excerpts are quoted with links to the exact upstream lines. No binary is committed to this repository.
- Decompiled output of the macOS `sqlite3` is quoted in short excerpts for comparison; the file itself is not redistributed.

## How to regenerate

Requirements: a release build of `binstudio` (check out the `v0.1.0` tag to rebuild the exact version used here; a later build may print different output), Ghidra 12.2 with Java 25 (paths can be set with `GHIDRA_HEADLESS` and `JAVA_HOME_25`), and LLVM `objdump` and `dwarfdump` for `locate`.

```sh
cargo build --release -p binstudio-cli --locked
python3 benchmarks/comparison/compare.py fetch        # download and hash-check the binaries
python3 benchmarks/comparison/compare.py fetch-kuna   # download and hash-check Kuna 1.1014
python3 benchmarks/comparison/compare.py locate       # check every address without the compared tools
python3 benchmarks/comparison/compare.py decompile    # raw outputs in target/comparison/out/<function>/
python3 benchmarks/comparison/compare.py time         # timing and memory rows in results.json
```

The held-out set runs through the same steps with `--cases benchmarks/comparison/heldout-cases.json --results benchmarks/comparison/heldout-results.json`; `--binstudio <path>` picks the BinStudio build. The `803d3c1` run used a release build of that commit for all three tools. For 0.1.1 and 0.1.2 only BinStudio's part of `decompile` was run, with the same command `compare.py` uses (one process per function), on a release build of each.

`python3 benchmarks/comparison/compare.py all` runs all five steps. Raw results, tool versions, and the exact commands are written to [`benchmarks/comparison/results.json`](../benchmarks/comparison/results.json).
