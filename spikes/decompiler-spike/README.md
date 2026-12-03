# hexveil Core Decompiler Prototype Spike (`spikes/decompiler-spike`)

Isolated throwaway prototype validating the Phase 1/2 architecture decisions from:
- [binary-frontend-and-ir.md](../../docs/research/binary-frontend-and-ir.md) §6
- [decompiler-pipeline-and-oracle.md](../../docs/research/decompiler-pipeline-and-oracle.md)

Report & full empirical results: [docs/prototypes/decompiler-spike.md](../../docs/prototypes/decompiler-spike.md).

## Layout

- `src/loader.rs`: Thin `object 0.41.0` wrapper for ARM64/arm64e Mach-O (`LC_FUNCTION_STARTS`, `LC_DYLD_CHAINED_FIXUPS`, `macho-unwind-info`, FAT slice selection, `__stubs`/`__auth_stubs`), x86_64 ELF (`.eh_frame` via `gimli`, `.symtab`/`.dynsym`, `.plt`/`.plt.sec` -> `.rela.plt`), and x86_64 PE (`.pdata`, IAT + `FF 25` thunks, EAT).
- `src/index.rs`: Stage 0–3 parallel indexer (`memmap2`, `rayon`, `memchr`, `rustc-hash`) producing 32-byte `FunctionRecord`, 16-byte `Xref`, 16-byte `StringRef`, and CSR callgraph arrays.
- `src/ir.rs`: `LowIR` -> CFG + Cooper-Harvey-Kennedy dominators/post-dominators -> Braun (2013) SSA + dead-stack-canary stripping, stack-slot promotion, algebraic simplification, and ABI call recovery.
- `src/lift_arm64.rs`, `src/lift_x86_64.rs`: Minimal lifters (`exarmo-aarch64 0.4.0`, `iced-x86 1.22.0`).
- `src/structure.rs`: Phoenix + SAILR-Lite control-flow structuring (`if/else`, `while`, `do-while`, P1 short-circuit `&&`/`||`, P2 eager returns, H1/H2/H3 fallback `goto`) and typed C pseudocode emission.
- `src/bin/bench_{baseline,exarmo,farm64}.rs`: Feature-isolated A/B decoder benchmark binaries (`dec-exarmo`, `dec-farm64`, `dec-farm64-full`).
- `fixtures/sample.c`: Portable multi-construct C test fixture (`-O0`/`-O2` Mach-O/ELF and PE DLL).
- `tests/spike_tests.rs`: 7 automated integration tests (loader, import stubs, PE DLL, decoder parity, end-to-end decompilation + `clang -fsyntax-only` check).

## Quick Commands

```sh
# 1. Run integration tests (builds fixtures into /tmp/hexveil-spike-test-fixtures)
cargo test --locked

# 2. Run exarmo-aarch64 vs fARM64 A/B benchmarks on a local ARM64 Mach-O binary
cargo run --release --no-default-features --bin bench_baseline -- /bin/ls
cargo run --release --no-default-features --features dec-exarmo --bin bench_exarmo -- /opt/homebrew/Cellar/mise/2026.3.9/bin/mise
cargo run --release --no-default-features --features dec-farm64 --bin bench_farm64 -- /opt/homebrew/Cellar/mise/2026.3.9/bin/mise
cargo run --release --no-default-features --features dec-farm64-full --bin bench_farm64 -- /opt/homebrew/Cellar/mise/2026.3.9/bin/mise

# 3. Inspect loader seeds / import stubs or benchmark Stage 0-3 indexing with Peak RSS
cargo build --release --locked --bin decompiler-spike
/usr/bin/time -l ./target/release/decompiler-spike index /opt/homebrew/Cellar/mise/2026.3.9/bin/mise
./target/release/decompiler-spike load /bin/ls

# 4. Decompile compiled sample fixture functions end-to-end
./target/release/decompiler-spike decompile /tmp/hexveil-spike-fixtures/sample_arm64_O0
./target/release/decompiler-spike decompile /tmp/hexveil-spike-fixtures/sample_x64_O2

# 5. License compliance check on Cargo.lock
cargo metadata --locked --format-version 1
```
