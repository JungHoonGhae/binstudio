# binstudio Benchmark & Regression Suite

This directory holds reproducible verification harnesses covering both decompiler output quality (`binstudio-oracle`) and 3-tier speed and peak-memory comparisons against `Ghidra 12.2` and `radare2 6.1.6`.

## Artifacts

- [`oracle-report.v1.json`](oracle-report.v1.json): Regression report over the 42 stripped multi-architecture binaries (`366` functions across `arm64-macho`, `x86_64-elf`, `x86_64-pe`, compiled at `-O0` and `-O2`).
- [`bench-manifest.json`](bench-manifest.json): Full 3-tier × 4-stage timings (median, IQR, p95), peak PGID RSS / footprint, Linux Docker `cgroup v2` `memory.peak`, SHA-256 digests, and tool versions.
- [`measure_pgid.py`](measure_pgid.py): Process-group timing and memory sampler using `/usr/bin/time -l` (macOS byte units) plus 20 ms `ps -o rss= -g <pgid>` polling so Ghidra's parent JVM and native C++ `decompile` child are captured together.
- [`run_benchmarks.py`](run_benchmarks.py): End-to-end 3-tier runner comparing `binstudio` (`1T` and `16T`) against `Ghidra 12.2` (`GHIDRA_HEADLESS_MAXMEM=2G` default and `8G`) and `radare2 6.1.6` (`aa`, `aaa`, and `pdc`).
- [`run_linux_cgroup_bench.sh`](run_linux_cgroup_bench.sh): Builds and runs `binstudio` inside `rust:1.95` Docker containers on Linux ARM64 ELF binaries, recording exact kernel `/sys/fs/cgroup/memory.peak`.
- [`ghidra_scripts/DumpStats.java`](ghidra_scripts/DumpStats.java) and [`ghidra_scripts/BenchTop50.java`](ghidra_scripts/BenchTop50.java): Pure Java `GhidraScript` helpers reusing a single `DecompInterface` instance across the shared Top-50 largest function address list.

## Running Quality Regression Oracle

```sh
cargo build --release -p binstudio-oracle -p binstudio-cli --locked
./target/release/binstudio-oracle build --corpus bench/oracle/corpus --out target/oracle-bin
./target/release/binstudio-oracle run --manifest target/oracle-bin/corpus-manifest.json --out target/oracle-bin/oracle-report.v1.json
./target/release/binstudio-oracle compare benchmarks/oracle-report.v1.json target/oracle-bin/oracle-report.v1.json --max-drop 0.002
```

## Running 3-Tier Speed & Memory Benchmarks

1. Host macOS comparison (`binstudio` vs `Ghidra 12.2` vs `radare2 6.1.6`):

```sh
cargo build --release -p binstudio-cli --locked
python3 benchmarks/run_benchmarks.py
```

For large stress benchmarking on Apple Command Line Tools `clang`, `run_benchmarks.py` extracts the thin ARM64 slice into `target/bench-bins/clang-arm64` via `lipo -thin arm64` so universal fat binaries are compared single-arch-to-single-arch.

2. Linux Docker `cgroup v2` `memory.peak` verification:

```sh
bash benchmarks/run_linux_cgroup_bench.sh
```

## Fairness & Measurement Notes

- **Memory unit normalization**: macOS `/usr/bin/time -l` reports `maximum resident set size` and `peak memory footprint` in **bytes**, whereas `ps -o rss=` and GNU `/usr/bin/time -v` report **KiB**. `measure_pgid.py` normalizes all values to bytes (`1 MiB = 1,048,576 B`).
- **Thread symmetry**: `binstudio` is reported separately at both `1` thread (`--threads 1`) and `16` threads (`--threads 16`), alongside `Ghidra 12.2` (both stock `2G` and `8G` heap) and single-threaded `radare2 6.1.6`.
- **`radare2` caveats**: `aa` and `aaa` are recorded separately. Built-in `r2 pdc` performs non-SSA pseudo-disassembly rather than SSA C decompilation.
- **Warmup & repeats**: All `binstudio` measurements run 1 warmup + 5 timed trials, reporting median, IQR, and p95. Slow competitor runs (`>= 20s` per trial) drop to 3 trials; runs exceeding timeout (`180s` Tier 1–2, `300s` Tier 3) or `OutOfMemoryError` are recorded with their exact `timeout` or `oom` status.
