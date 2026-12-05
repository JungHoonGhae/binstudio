# Synthetic reproducers from a Mach-O sweep

These reproducers were written for bugs found while sweeping a large Swift and Objective-C Mach-O
application with BinStudio 0.1.1. Every file here is synthetic: none contains code, names or strings
from that application. Each issue gives the expected and the actual C.

Unless the list below says otherwise, each source is built on macOS arm64 with Apple clang 21.0.0
(`-arch x86_64` for the x86_64 builds):

    clang -O2 -arch arm64 -Wl,-undefined,dynamic_lookup <source> -o <binary>

and decompiled with:

    binstudio --json decompile <binary> _<function> --max-lines 1000 --no-line-map

| Issue | Directory | Functions | Bug |
| :--- | :--- | :--- | :--- |
| [#54](https://github.com/JungHoonGhae/binstudio/issues/54) | `preindex/` | `ldr_pre`, `str_pre`, `ldp_pre` (`preindex.s`); `keep_next` (`preindex.c`) | arm64 pre-indexed loads and stores access base + 2 * imm |
| [#55](https://github.com/JungHoonGhae/binstudio/issues/55) | `call-clobber/` | `get_or_trap`, `get_or_default` (`second_return.c`, both arches); `parse_or_minus_one` (`swift_error.c`); `big_frame` (`stack_probe.c`, both arches, a call that preserves every register) | registers a call clobbers keep their values from before the call |
| [#56](https://github.com/JungHoonGhae/binstudio/issues/56) | `chained-fixups/` | `make_array`, `greeting`, `objc_msgSend$count` (`import_data.m`); `get_greeting`, `call_answer` (`rebase.c` with `rebase_table.c`) | arm64 chained fixups are not applied |
| [#57](https://github.com/JungHoonGhae/binstudio/issues/57) | `swift-registers/` | `ctx_field`, `ctx_pass`, `may_fail`, `async_step` (`swift_registers.c`); `call_super` (`self_store.c`); both arches | Swift's parameter registers are treated as callee-saved |
| [#58](https://github.com/JungHoonGhae/binstudio/issues/58) | `chained-fixups/`, `import-names/` | `greeting`, `make_array` (`import_data.m`); `release_with`, `err_stream` (`import_values.c`); `make_list` (`class_ref.m`, both arches); `bump_tls` (`tlv_var.c`, both arches) | imported data symbols are never declared |
| [#59](https://github.com/JungHoonGhae/binstudio/issues/59) | `export-struct/` | `export-c` of the binary | the export-c header uses each function's own `struct struct_0` |
| [#60](https://github.com/JungHoonGhae/binstudio/issues/60) | `swift-name/` | `export-c` of the binary | the `[swift] ` tag is kept in C names |
| [#61](https://github.com/JungHoonGhae/binstudio/issues/61) | `landing-pad/` | `guarded` | exception landing pads are dropped without a warning |
| [#62](https://github.com/JungHoonGhae/binstudio/issues/62) | `dyld-info/` | `strlen_plus_one`, `tail_free` | Mach-O bind opcodes are not parsed |
| [#63](https://github.com/JungHoonGhae/binstudio/issues/63) | `sret/` | `make_triple` | the arm64 indirect result register is an unknown entry value |
| [#64](https://github.com/JungHoonGhae/binstudio/issues/64) | `fp-saves/` | `fp_and_buf` | saves of `d8` to `d15` print as undeclared `saved_r136` to `saved_r143` |
| [#65](https://github.com/JungHoonGhae/binstudio/issues/65) | `fp-args/` | `second`, `twice`, `keep_two`, `add2` | doubles that go through a call of unknown signature are lost |
| [#75](https://github.com/JungHoonGhae/binstudio/issues/75) | `call-clobber/` | `pass_second`, `pass_both`, `pass_self` (`forward.c`, both arches) | a second return value passed on to a call of unknown signature is dropped |
| [#81](https://github.com/JungHoonGhae/binstudio/issues/81) | `objc-stubs/` | `count_plus_one`, `make_list`, `object_at`, `set_kv`, `call_one_char` (`objc_stub_call.m`) | calls to `objc_msgSend$<selector>` stubs drop receiver and arguments |
| [#86](https://github.com/JungHoonGhae/binstudio/issues/86) | `vec-phi/` | `store_twice` (`lane_phi.c`, `x86_64`) | a `double` zeroed with `xorpd` on one path and stored twice splits into float + undeclared `phi_N` |

Builds that differ from the default:

- `chained-fixups/`: `clang -O2 -arch arm64 -fobjc-arc -framework Foundation import_data.m -o import_data`
  and `clang -O2 -arch arm64 rebase.c rebase_table.c -o rebase`. Both are linked without
  `-Wl,-undefined,dynamic_lookup`, which makes ld use bind opcodes instead of chained fixups.
- `import-names/`: `import_values.c` is linked without `-Wl,-undefined,dynamic_lookup`, and
  `clang -O2 -arch arm64 -mmacosx-version-min=11.0 -fobjc-arc -fno-objc-msgsend-selector-stubs
  -framework Foundation class_ref.m -o class_ref` keeps the class reference in `__DATA`.
- `landing-pad/`: `clang++` instead of `clang`.
- `dyld-info/`: `clang -arch x86_64 -mmacosx-version-min=10.13 got_calls.s -o got_calls`.
