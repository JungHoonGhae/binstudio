# 바이너리 파싱 · x86_64/ARM64 디코딩 · IR 리프팅 생태계 및 `<1s` 병렬 인덱싱 아키텍처 조사

- **관련 이슈**: [JungHoonGhae/binstudio#2](https://github.com/JungHoonGhae/binstudio/issues/2) (Wayfinder Map: [#1](https://github.com/JungHoonGhae/binstudio/issues/1), 후속 스파이크: [#5](https://github.com/JungHoonGhae/binstudio/issues/5))
- **기준일 / 검증 환경**: `2026-12-03` (crates.io Live API, GitHub `Cargo.toml`·`LICENSE`·소스 코드 원문 대조, 로컬 툴체인 `rustc 1.94.1` / `cargo 1.94.1`)
- **목적**: `hexveil` v0.1 (`MIT OR Apache-2.0` 듀얼 라이선스, Zero-Java / Pure-Rust, ARM64 Mach-O · x86_64/ARM64 ELF · x86_64 PE 지원, 100MB 바이너리 1초 미만 로드·인덱싱)을 위한 프론트엔드 파서 · 디코더 · IR 리프터 · 병렬 인덱싱 스택 확정 및 라이선스 호환성 감사.

---

## 1. Executive Summary & #1 추천 스택

1차 소스(crates.io 메타데이터, 의존성 트리, 원천 저장소 `Cargo.toml`·`LICENSE`·구현 코드) 전수 검증 결과, **`hexveil` v0.1은 외부 C/C++/Java FFI 없이 100% Pure-Rust 및 `MIT OR Apache-2.0` 완전 호환 스택으로 구축 가능**하다. 특히 ARM64 디코딩 생태계에서는 2026년 10월 Binary Ninja(Vector 35)가 C++ 플러그인(`arch-arm64`/`bad64`)을 아카이브하고 공식 ARM A64 XML/SysReg/ACLE 스펙에서 생성한 순수 Rust 디코더 **`exarmo-aarch64` (`0.4.0`, `Apache-2.0`)**를 공개하면서 결정적인 공백이 해소되었다.

### #1 추천 스택 (`hexveil` v0.1 Core Frontend + Decoder + IR)

| 계층 | #1 선택 크레이트 (버전) | SPDX 라이선스 | 선택 핵심 근거 |
| :--- | :--- | :--- | :--- |
| **Memory Mapping** | `memmap2` (`0.9.12`) | `MIT OR Apache-2.0` | 제로카피 OS 페이지 매핑, `--no-mmap` (`fs::read`) 폴백 병행 |
| **Binary Container** | `object` (`0.41.0`) | `Apache-2.0 OR MIT` | Mach-O `LC_FUNCTION_STARTS`·`LC_DYLD_CHAINED_FIXUPS`(PAC 포함)·`FatHeader`, ELF, PE `ImportTable`/`ExportTable` 및 `ReadRef` 제로카피 네이티브 지원 (런타임 필수 의존성 `memchr` 1개) |
| **Mach-O Unwind / Debug / Demangle** | `macho-unwind-info` (`0.5.0`) + `gimli` (`0.34.0`) + `pdb2` (`0.11.0`) + `cpp_demangle` (`0.6.0`) + `rustc-demangle` (`0.1.28`) | 모두 `MIT`/`Apache-2.0` 호환 | `__unwind_info` 파싱, zero-dep DWARF, 2026년 활성 유지보수 PDB(`pdb2` 포크), C++/Rust 디맹글링 |
| **Thin Loader Glue** | 자체 `hexveil-loader` (~250–350 LOC) | `MIT OR Apache-2.0` | PE `.pdata` `ImageRuntimeFunctionEntry` 슬라이스 캐스트, ELF `.plt`/`.plt.sec`→GOT, Mach-O `__stubs`/`__auth_stubs`→GOT 심볼 해석 |
| **x86_64 Decoder** | `iced-x86` (`1.22.0`) | `MIT` | 순수 Rust, 필수 의존성 0개, `>250 MB/s`, 40B `Instruction`, R/W·RFLAGS·제어흐름 메타데이터(`InstructionInfoFactory`)·토큰 포매터 완비 |
| **ARM64 Decoder (Primary)** | `exarmo-aarch64` (`0.4.0`) + `exarmo-core` (`0.4.0`) | `Apache-2.0` | `#![no_std]`, `#![deny(unsafe_code)]`, 외부 의존성 0개, Arm `2026-09` A64 XML/SysReg/ACLE 기반 생성, `flags()`/`branch()`/`write_tokens()` 내장 |
| **ARM64 Decoder (Plan B / #5 A/B)** | `fARM64` (`0.1.0`) | `MIT` (crates.io `0.1.0`) / `MIT AND BSD-3-Clause` (`main`) | 의존성 0개, `iced-x86`형 API, `Copy` `Instruction <= 112B`, Apple AMX/GXF 지원, 낮은 MSRV(`1.74.1`) 및 경량 코드베이스 (스파이크 `#5`에서 컴파일 시간 A/B 비교) |
| **IR & Lifter** | 자체 2단계 SSA-ready **`HexIR`** (`LowIR` → `SsaIR`) | `MIT OR Apache-2.0` | `x86_64`+`ARM64` 2개 ISA 전용 ~35–45 코어 옵코드 + `Intrinsic` 탈출구. SLEIGH/P-code의 플래그 폭발·C++ FFI·무거운 런타임 제거 |
| **병렬 인덱싱** | `rayon` (`1.12.0`) + `memchr` (`2.8.3`) + `rustc-hash` (`2.1.3`) + `smallvec` (`1.16.6` pin `1.x`) | `MIT`/`Apache-2.0`/`Unlicense` | Work-stealing 병렬 디코드, SIMD 문자열 스캔, 스레드-로컬 `Vec` → 병렬 정렬·CSR 평탄화 |

- **Workspace MSRV 권장**: **`1.92+`** (`exarmo-aarch64 0.4.0`이 Rust edition `2024`, MSRV `1.91.1` 요구; 로컬 환경 `rustc 1.94.1` 검증 완료). 만약 스파이크 `#5` A/B 실측에서 컴파일 속도 이유로 `fARM64 0.1.0`으로 전환 시 MSRV는 `gimli 0.34.0` 기준 **`1.88`**까지 낮아진다.

```mermaid
flowchart LR
    Bin["Binary File (Mach-O / ELF / PE)"] --> Mmap["Stage 0: memmap2 + object 0.41.0 Zero-Copy Parse"]
    Mmap --> Seeds["Stage 1: ABI Seed Extraction (.pdata / LC_FUNCTION_STARTS / .eh_frame / symtab / memchr strings)"]
    Seeds --> Decode["Stage 2: rayon Parallel Decode (iced-x86 + exarmo-aarch64) & Local Vec Xref Scan"]
    Decode --> CSR["Stage 3: Merge & Parallel Sort -> Flat CSR Vec<FunctionRecord>, Vec<Xref>, Vec<StringRef>"]
    CSR --> Lazy["On-Demand Per-Function: HexIR (LowIR -> SsaIR) -> C Pseudocode / UI / MCP"]
```

---

## 2. 검증된 의존성 및 라이선스 매트릭스 (Primary Sources)

`AGENTS.md`의 라이선스 정책(`MIT OR Apache-2.0`, 직접·전이 런타임 의존성의 `GPL`/`AGPL`/`LGPL`/`MPL-2.0` 명시 플래그)에 따라 모든 후보와 전이 의존성을 1차 소스 기준으로 감사했다.

### 2.1 바이너리 파싱 · 메모리 매핑 · 디버그 정보 · 디맹글링

| 크레이트 | 최신 버전 | 배포/푸시 일자 | MSRV | SPDX 라이선스 | FFI / 필수 런타임 의존성 | 호환성 판정 및 비고 | 1차 소스 URL |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`object`** | `0.41.0` | `2026-11-10` | `1.85` | `Apache-2.0 OR MIT` | Pure Rust (`memchr ^2.4.1` 필수; 그 외 optional) | **호환 (#1 채택)**. Mach-O chained fixups·function starts·FAT·ELF·PE 완비 | [gimli-rs/object](https://github.com/gimli-rs/object) |
| `goblin` | `0.10.7` | `2026-05-28` | `1.85.0` | `MIT` | Pure Rust (`plain`, `scroll`) | 호환. 단, Mach-O `LC_DYLD_CHAINED_FIXUPS`·`LC_FUNCTION_STARTS` 파서 미구현, eager `Vec` 할당으로 탈락 | [m4b/goblin](https://github.com/m4b/goblin) |
| **`memmap2`** | `0.9.12` | `2026-10-21` | `1.65` | `MIT OR Apache-2.0` | Pure Rust (`libc ^0.2.151`) | **호환 (#1 채택)**. `unsafe` 매핑 안전 불변식 관리 필요 | [RazrFalcon/memmap2-rs](https://github.com/RazrFalcon/memmap2-rs) |
| **`gimli`** | `0.34.0` | `2026-06-25` | `1.88` | `MIT OR Apache-2.0` | Pure Rust (필수 의존성 0개) | **호환 (#1 채택)**. DWARF & `.eh_frame` 파싱 표준 | [gimli-rs/gimli](https://github.com/gimli-rs/gimli) |
| **`pdb2`** | `0.11.0` | `2026-10-20` | 미지정 | `MIT OR Apache-2.0` | Pure Rust (`fallible-iterator`, `scroll`, `uuid`) | **호환 (#1 채택)**. 정체된 `pdb` 크레이트의 활성 유지보수 포크 | [afranchuk/pdb](https://github.com/afranchuk/pdb) |
| `pdb` | `0.8.0` | `2022-06-08` | 미지정 | `MIT OR Apache-2.0` | Pure Rust (`fallible-iterator`, `scroll`, `uuid`) | 호환되나 crates.io 2022년 이후 배포 정체 (`pdb2` 권장) | [getsentry/pdb](https://github.com/getsentry/pdb) |
| **`macho-unwind-info`** | `0.5.0` | `2024-12-06` | 미지정 | `MIT/Apache-2.0` (repo `Apache-2.0`) | Pure Rust (`zerocopy ^0.8`, `thiserror ^2`) | **호환 (#1 채택)**. Apple `__unwind_info` 제로카피 파싱 | [mstange/macho-unwind-info](https://github.com/mstange/macho-unwind-info) |
| `addr2line` | `0.27.1` | `2026-08-01` | `1.88` | `Apache-2.0 OR MIT` | Pure Rust (`gimli`) | 호환. 디버그 심볼 라인 매핑(선택) | [gimli-rs/addr2line](https://github.com/gimli-rs/addr2line) |
| **`cpp_demangle`** | `0.6.0` | `2026-11-15` | 미지정 | `MIT OR Apache-2.0` | Pure Rust | **호환 (#1 채택)**. Itanium C++ 심볼 디맹글링 | [gimli-rs/cpp_demangle](https://github.com/gimli-rs/cpp_demangle) |
| **`rustc-demangle`** | `0.1.28` | `2026-07-08` | 미지정 | `MIT/Apache-2.0` (repo `Apache-2.0`) | Pure Rust | **호환 (#1 채택)**. Rust v0/legacy 심볼 디맹글링 | [rust-lang/rustc-demangle](https://github.com/rust-lang/rustc-demangle) |
| `mach2` | `0.8.0` | `2026-12-01` | 미지정 | `BSD-2-Clause OR MIT OR Apache-2.0` | Pure Rust (`libc`) | 호환되나 **Mach-O 파일 파서가 아님** (Mach 3.0 커널 IPC/VM 바인딩) | [JohnTitor/mach2](https://github.com/JohnTitor/mach2) |
| `pelite` | `0.10.0` | `2022-11-04` | 미지정 | `MIT` | Pure Rust | 호환. PE 전용이며 2022년 이후 업데이트 중단 | [CasualX/pelite](https://github.com/CasualX/pelite) |
| `elf` | `0.8.0` | `2025-05-14` | `1.81.0` | `MIT/Apache-2.0` | Pure Rust | 호환. ELF 전용이므로 단일 추상화 `object` 대비 메리트 없음 | [cole14/rust-elf](https://github.com/cole14/rust-elf) |
| `lief` | `1.0.0` | `2026-07-12` | `1.85.0` | `Apache-2.0` | **C++ FFI** | 허용 라이선스이나 C++ FFI·무거운 빌드 체인으로 배제 | [lief-project/LIEF](https://github.com/lief-project/LIEF) |
| `apple-codesign` | `0.29.0` | `2024-11-29` | `1.81` | **`MPL-2.0`** | Pure Rust | **FLAG (`MPL-2.0` 약한 카피레프트) — 사용 금지** | [indygreg/apple-platform-rs](https://github.com/indygreg/apple-platform-rs) |
| `exe` | `0.5.7` | `2026-04-19` | 미지정 | **`GPL-3.0`** | Pure Rust | **FLAG (`GPL-3.0` 강한 카피레프트) — 사용 금지** | [frank2/exe-rs](https://github.com/frank2/exe-rs) |
| `macho2` | `0.6.2` | `2025-04-13` | 미지정 | **`GPL-3.0`** | Pure Rust | **FLAG (`GPL-3.0` 강한 카피레프트) — 사용 금지** | [crates.io/crates/macho2](https://crates.io/crates/macho2) |

### 2.2 x86_64 및 ARM64(AArch64) 디코더 · 디스어셈블러

| 크레이트 | 최신 버전 | 배포/푸시 일자 | MSRV | SPDX 라이선스 | FFI / 런타임 의존성 | 호환성 판정 및 비고 | 1차 소스 URL |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`iced-x86`** | `1.22.0` | `2026-10-31` | `1.64.0` | `MIT` | Pure Rust (필수 의존성 0개; `lazy_static`/`serde` optional) | **호환 (#1 x86_64 채택)**. `>250 MB/s`, 40B `Instruction`, `InstructionInfo` 제공 | [icedland/iced](https://github.com/icedland/iced) |
| `yaxpeax-x86` | `2.2.1` | `2026-11-17` | 미지정 | `0BSD` | Pure Rust (`yaxpeax-arch`, `num-traits`, `cfg-if`) | 호환. 빠르나 RFLAGS/암묵적 피연산자 메타데이터가 `iced-x86`보다 빈약 | [iximeow/yaxpeax-x86](https://github.com/iximeow/yaxpeax-x86) |
| `zydis` | `4.1.1` | `2024-03-09` | 미지정 | `MIT` | **C FFI** (`zydis-sys`) | 허용 라이선스이나 C FFI 및 2024년 이후 정체로 배제 | [zyantific/zydis-rs](https://github.com/zyantific/zydis-rs) |
| **`exarmo-aarch64`** (+ `exarmo-core`) | `0.4.0` | `2026-10-08` | `1.91.1` (ed. 2024) | `Apache-2.0` | Pure Rust (`#![no_std]`, `#![deny(unsafe_code)]`, 외부 deps 0개) | **호환 (#1 ARM64 채택)**. ARM `2026-09` A64 XML/SysReg/ACLE 기반 생성; Binary Ninja 공식 Rust 대체재 | [Vector35/exarmo](https://github.com/Vector35/exarmo) |
| **`fARM64`** | `0.1.0` | `2026-09-20` (repo `2026-10-03`) | `1.74.1` | `MIT` (crates.io `0.1.0`) / `MIT AND BSD-3-Clause` (`main`) | Pure Rust (`#![no_std]`, 필수/빌드 deps 0개) | **호환 (Plan B / #5 A/B 후보)**. `iced-x86`형 API, Apple AMX/GXF 지원. `main`은 Arm AArch32 테이블로 인해 `BSD-3-Clause` 고지 조건 동반 | [valeria-org/fARM64](https://github.com/valeria-org/fARM64) |
| `yaxpeax-arm` | `0.5.0` | `2026-09-11` | 미지정 | `0BSD` | Pure Rust (`bitvec`, `yaxpeax-arch`) | 호환되나 **미완성**: `a64.rs`에 `BTI` 0건, `control_flow`/플래그 API 부재 | [iximeow/yaxpeax-arm](https://github.com/iximeow/yaxpeax-arm) |
| `disarm64` (+ `disarm64_defn`) | `0.2.0` | `2026-07-02` | 미지정 | `Unlicense OR MIT` | Pure Rust (`bitfield-struct`) | 호환되나 **미완성**: SVE/SME 미지원, 구조적 피연산자 매칭/포매팅 WIP | [kromych/disarm64](https://github.com/kromych/disarm64) |
| `bad64` (+ `bad64-sys`) | `0.13.0` / `0.11.0` | `2026-09-30` (archived `2026-10-03`) | 미지정 | `Apache-2.0` | **C FFI** (`cc`, `bindgen`) | **ARCHIVED / DEAD**. README가 명시적으로 `exarmo` 이주 권고 | [yrp604/bad64](https://github.com/yrp604/bad64) |
| `capstone` (+ `capstone-sys`) | `0.14.0` / `0.18.0` | `2026-01-04` | `1.70` | `MIT` wrapper + `BSD-3-Clause` C lib | **C FFI** (`cc`, optional `bindgen`) | 허용 라이선스이나 C FFI·높은 힙 할당·느린 속도로 배제 | [capstone-rust/capstone-rs](https://github.com/capstone-rust/capstone-rs) |

### 2.3 IR 리프터 및 기존 디컴파일러 프레임워크

| 크레이트 / 프로젝트 | 최신 버전 | 배포/푸시 일자 | MSRV | SPDX 라이선스 | FFI / 런타임 의존성 | 호환성 판정 및 비고 | 1차 소스 URL |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `libsla` (+ `libsla-sys`, `sleigh-compiler`, `sleigh-config`) | `1.2.0` / `0.1.5` / `2.0.2` / `1.0.1` | `2025-11-16` / `2025-12-10` | 미지정 | `Apache-2.0` | **C++ FFI** (`cxx`, `cxx-build`) | 허용 라이선스이나 Ghidra `libsla` C++ 컴파일/링크 필수 + P-code 과다 생성으로 배제 | [mnemonikr/libsla](https://github.com/mnemonikr/libsla) |
| `jingle_sleigh` (`jingle`) | `0.7.0` (`0.6.40`) | `2026-12-01` | `1.88` | `MIT` | **C++ FFI** (`cxx`, `cxx-build`) | 허용 라이선스이나 Ghidra C++ SLEIGH FFI + 알파 단계 SMT 연구용으로 배제 | [toolCHAINZ/jingle](https://github.com/toolCHAINZ/jingle) |
| `sleigh-rs` / `sleigh2rust` | `0.1.5` / `0.1.6` | `2023-07-18` (repo `2024-12-29`) | 미지정 | `MIT` | Pure Rust (`nom`, `thiserror`) | 호환되나 2023년 이후 crates.io 유지보수 정체 | [rbran/sleigh-rs](https://github.com/rbran/sleigh-rs) |
| `icicle-emu` (`sleigh-compile 0.3.0`, `sleigh-runtime 0.1.0`, `pcode 0.2.0`) | git 전용 (crates.io 미배포) | `2026-12-01` | 미지정 | `Apache-2.0` | Pure Rust (`.ldefs`/`.slaspec` 입력 필요) | 허용 라이선스이나 git 전용, 퍼징/JIT 에뮬레이터 목적, P-code 플래그 폭발로 배제 | [icicle-emu/icicle-emu](https://github.com/icicle-emu/icicle-emu) |
| `fugue-ir` (`fugue-core`) | `0.2.102` | `2025-05-06` (repo `2026-08-15`) | 미지정 | `MIT` | 런타임 Pure Rust (`.sla` 필요; `fugue-sleighc`는 C++) | 호환되나 심볼릭/콘콜릭 분석 중심이며 `.sla`·P-code 오버헤드로 배제 | [fugue-re/fugue-core](https://github.com/fugue-re/fugue-core) |
| `ghidra-decompiler` | `2.1.0` | `2026-09-25` | `1.88` | `Apache-2.0` | Pure Rust (`object 0.37`, `lzma-rs`, `miniz_oxide`, `regex`) | **주의**: Ghidra 12.2 C++을 AI 에이전트가 1:1 기계 포팅(~90여 개 모듈·임베디드 `.sla`). 병렬 인덱싱·독자 SSA IR/UI 통합 불가 → 코어 배제, 단 **Pure-Rust 오라클 비교용** 참고 가능 | [koute/ghidra-decompiler](https://github.com/koute/ghidra-decompiler) |
| `cranelift-codegen` | `0.138.0` | `2026-11-20` | `1.97.0` | `Apache-2.0 WITH LLVM-exception` | Pure Rust | 허용 라이선스이나 컴파일러 백엔드(Lowering 전용, x86/ARM64 리프터 부재) + MSRV `1.97.0` > 로컬 `1.94.1` | [bytecodealliance/wasmtime](https://github.com/bytecodealliance/wasmtime) |
| `falcon` | `0.6.0` | `2026-03-12` (repo `2026-03-24`) | 미지정 | 크레이트: `Apache-2.0` / **전이 `falcon_capstone 0.5.3`: `LGPL-3.0`** | **C FFI** (`cmake`, `bindgen`) | **CRITICAL FLAG: 전이 의존성 `falcon_capstone`가 `LGPL-3.0` + Mach-O 미지원 — 절대 사용 금지** | [falconre/falcon](https://github.com/falconre/falcon) |
| `fidget` | `0.5.1` | `2026-09-27` | `1.95` | **`MPL-2.0`** | Pure Rust | **FLAG (`MPL-2.0` 약한 카피레프트 + 도메인 무관)**: implicit surface 수식 JIT 크레이트로 바이너리 디컴파일러 IR이 아님 — **사용 금지** | [mkeeter/fidget](https://github.com/mkeeter/fidget) |
| `vex-sys` / `angr/vex` | `0.3.1` | `2024-12-03` | 미지정 | 래퍼 `MIT` / **Valgrind LibVEX `GPL-2.0+` / `angr/vex` `GPL-3.0`** | **C FFI** | **CRITICAL FLAG: 래퍼가 `MIT`여도 원천 C 라이브러리(LibVEX)가 `GPL` 강한 카피레프트 — 절대 사용 금지** | [noam93k/libvex-rs](https://github.com/noam93k/libvex-rs) / [angr/vex](https://github.com/angr/vex) |
| `radare2` (`r2pipe 0.8.0`) | git / `0.8.0` | `2026-12-03` / `2026-03-10` | 미지정 | **`LGPL-3.0`** (+선택 GPL 플러그인) / `r2pipe` `MIT OR Apache-2.0` | C 바이너리/라이브러리 | **FLAG (`LGPL-3.0`/GPL) — 코어 임베딩 금지** | [radareorg/radare2](https://github.com/radareorg/radare2) |
| `rizin` / `rz-ghidra` | git | `2026-12-03` / `2026-11-24` | 미지정 | **`LGPL-3.0`** | C / C++ | **FLAG (`LGPL-3.0`) — 사용 금지** | [rizinorg/rizin](https://github.com/rizinorg/rizin) / [rizinorg/rz-ghidra](https://github.com/rizinorg/rz-ghidra) |
| `r2dec-js` | git | `2026-08-16` | 미지정 | `BSD-3-Clause` (`radare2` `LGPL-3.0` 런타임 의존) | JS/C (Meson) | 비-Rust이며 `radare2`(`LGPL-3.0`) 종속으로 배제 | [wargio/r2dec-js](https://github.com/wargio/r2dec-js) |
| `iaito` | git | `2026-12-03` | 미지정 | **`GPL-3.0`** | C++/Qt | **FLAG (`GPL-3.0`) — 사용 금지** | [radareorg/iaito](https://github.com/radareorg/iaito) |

### 2.4 병렬 인덱싱 및 자료구조 지원 크레이트

| 크레이트 | 최신 버전 | 배포 일자 | MSRV | SPDX 라이선스 | 비고 | 1차 소스 URL |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`rayon`** | `1.12.0` | `2026-04-14` | `1.80` | `MIT OR Apache-2.0` | Work-stealing 병렬 디코드 및 `par_sort_unstable` | [rayon-rs/rayon](https://github.com/rayon-rs/rayon) |
| **`memchr`** | `2.8.3` | `2026-07-08` | `1.61` | `Unlicense OR MIT` | x86_64/AArch64 SIMD 가속 문자열·널 바이트 스캔 (`object`도 사용) | [BurntSushi/memchr](https://github.com/BurntSushi/memchr) |
| **`rustc-hash`** | `2.1.3` | `2026-07-02` | `1.77` | `Apache-2.0 OR MIT` | 심볼/주소 해시맵(`FxHashMap`) 고속 룩업 | [rust-lang/rustc-hash](https://github.com/rust-lang/rustc-hash) |
| **`smallvec`** | `1.16.6` (`1.x` 고정) | `2026-11-18` | 미지정 | `MIT OR Apache-2.0` | 주의: `2.0.0-rc.1`(`2026-11-29`)은 `MIT` 단일 라이선스 + MSRV `1.100`으로 변경되었으므로 **`1.x` 고정 권장** | [smallvec/smallvec](https://github.com/smallvec/smallvec) |

---

## 3. 바이너리 파싱 및 포맷 갭 분석 (`object` vs `goblin` + 디버그 정보)

### 3.1 `object 0.41.0` vs `goblin 0.10.7` 포맷 기능 대조

| 비교 항목 | `object 0.41.0` (`gimli-rs/object`) | `goblin 0.10.7` (`m4b/goblin`) | 판정 및 근거 |
| :--- | :--- | :--- | :--- |
| **아키텍처 철학 & 메모리 모델** | `ReadRef<'data>` 트레이트 기반 **진정한 제로카피** (`&[u8]` mmap 슬라이스에서 필요 테이블만 lazy 슬라이스/반복) | `MachO::parse` / `PE::parse` 시 섹션·심볼·로드커맨드 `Vec`을 **선제(eager) 할당** | 대용량 100MB cold load 시 `object`가 RSS와 초기 지연 압도적 유리 |
| **패닉 안전성** | 경계 검사 실패 시 `read::Error` 반환 (`Result`) | `src/pe/mod.rs` 상단에 `// TODO: panics with unwrap on None for apisetschema.dll, fhuxgraphics.dll and some others` 주석 존재 | 악성·특이 PE 처리 시 `object`가 안전 |
| **Apple Silicon ARM64 Mach-O: `LC_FUNCTION_STARTS`** | `LoadCommandData::function_starts` → `FunctionStartsIterator` (`src/read/macho/function_starts.rs`) ULEB128 델타 디코딩 **완전 구현** | `src/mach/load_command.rs`에 상수만 있고 파서 구현 **0건** | **`object` 필수** (스트립된 macOS ARM64 바이너리의 핵심 함수 시드) |
| **Apple Silicon ARM64 Mach-O: `LC_DYLD_CHAINED_FIXUPS`** | `LoadCommandData::dyld_chained_fixups` → `DyldChainedFixups`, `DyldChainedSegment`, `Fixup` (`FixupRebase`, `FixupBind`, **`FixupAuth`** PAC 포함, `src/read/macho/fixup.rs`) **완전 구현** | `src/mach/load_command.rs` 상수 외 파서 구현 **0건** (`imports.rs`는 구형 `dyld_info` 바인드 옵코드만 처리) | **`object` 필수** (macOS 12+ / Apple Silicon 바이너리 GOT/데이터 포인터 및 임포트 복원) |
| **Mach-O FAT Universal / Exports Trie / Sections** | `FatHeader` / `FatArch`, `exports_trie()`, `DyldCache`, `__TEXT`/`__DATA_CONST`, Objective-C(`__objc_*`) 및 Swift(`__swift5_*`) 섹션 raw 바이트 접근 지원 | `MultiArch` FAT 지원, `exports.rs` 트라이 지원 | 동등 이상 (`object`는 `DyldCache`도 내장) |
| **Mach-O `__unwind_info`** | raw 섹션 바이트만 제공 | 미파싱 | **`macho-unwind-info 0.5.0`** 조합으로 해결 |
| **ELF (x86_64 / ARM64)** | `.symtab`/`.dynsym`, 동적 재배치(`.rela.plt`/`.rela.dyn`), `.eh_frame`/`.debug_*` 바이트 접근 (`gimli`와 동일 `gimli-rs` 생태계) | ELF 섹션/심볼/relocs 지원 | `object` + `gimli` 결합 일관성 우수 |
| **Windows PE (x86_64): `.pdata` / `UNWIND_INFO`** | `src/pe.rs`에 `IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3` 및 `ImageRuntimeFunctionEntry` (`begin_address`, `end_address`, `unwind_info_address_or_data`, 각 `U32<LE>`, 12B `Pod`) 정의 완료. 단 `DataDirectories`에 `.exception_table()` 래퍼 없음 | `src/pe/exception.rs`(112 KB)에 `ExceptionData`/`RuntimeFunction`/`UnwindInfo` 풀 파서 보유 | `object`에서 12B `ImageRuntimeFunctionEntry` 제로카피 슬라이스 캐스팅 ~40 LOC로 즉시 해결 가능 |
| **Windows PE: IAT / DelayLoad / EAT & 디버그** | `DataDirectories::import_table()`, `delay_load_import_table()`, `export_table()`, CodeView `pdb` debug directory 지원 | `Import`/`Export` 지원 (`unwrap` TODO 유의) | `object` + **`pdb2 0.11.0`** (`pdb 0.8.0`은 crates.io 2022년 정체) |

### 3.2 `object 0.41.0` 위의 얇은 커스텀 로더 글루 (`hexveil-loader`, ~250–350 LOC)

`goblin`을 혼용하는 대신 **`object 0.41.0` + `gimli 0.34.0` + `pdb2 0.11.0` + `macho-unwind-info 0.5.0`**으로 단일화하고, 비어 있는 3개의 얇은 틈만 `hexveil-loader`로 직접 구현한다.

1. **Windows PE `.pdata` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`) + 선택적 `UNWIND_INFO` 헤더 (~90 LOC)**:
   - `object::read::pe::DataDirectories::get(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)`로 RVA/크기를 얻고 `file_range(&sections)` 또는 `SectionTable` 매핑 후 `&[pe::ImageRuntimeFunctionEntry]`(12바이트 엔트리)로 제로카피 순회.
   - `begin_address`/`end_address`만으로 함수 시작·끝 범위(ABI 시드)가 즉시 확보되며, 프롤로그 크기·예외 핸들러 RVA(`Flags & UNW_FLAG_EHANDLER`/`UHANDLER`)가 필요할 때만 `unwind_info_address_or_data`가 가리키는 4바이트 `UNWIND_INFO` 헤더를 읽는다.
2. **ELF `.plt` / `.plt.sec` → `.rela.plt` / GOT 슬롯 스텁 해석 (~120 LOC)**:
   - `object`는 `.rela.plt`(`R_X86_64_JUMP_SLOT`, `R_AARCH64_JUMP_SLOT`)와 `.dynsym`은 주지만 "PLT 엔트리 VA ↔ 임포트 심볼 이름" 매핑은 제공하지 않는다.
   - `.plt` / `.plt.sec`(x86_64 IBT/CET) 및 ARM64 `.plt` 각 16바이트 스텁에서 GOT 참조 주소(`jmp [rip+disp]` 또는 `adrp+ldr`)를 디코더(`iced-x86`/`exarmo-aarch64`) 1~2개 인스트럭션만 디코딩해 `.rela.plt` 오프셋과 매칭하면 `call sym@plt`가 즉시 외부 심볼 이름으로 해석된다.
3. **Mach-O `__TEXT,__stubs` / `__auth_stubs` → `indirect_symbols` / `DyldChainedFixups` 매핑 (~80 LOC)**:
   - `__stubs`(x86_64 6B / ARM64 12B) 및 `__auth_stubs`(ARM64e 16B)의 각 스텁에서 타깃 GOT/lazy pointer 주소를 추출하고, `MachOFile::macho_load_commands()`의 `dysymtab().indirect_symbols()` 또는 `dyld_chained_fixups()`의 `FixupBind` 오디널(`DyldChainedImport::name()`)과 연결한다.
4. **Objective-C / Swift 메타데이터 섹션 브릿지 (선택 확장)**:
   - `object::Object::section_by_name("__objc_classlist")` / `"__objc_methlist"` / `"__objc_selrefs"` / `"__swift5_types"`를 통해 로더 단계에서 제로카피 슬라이스로 함수 포인터(IMP) 시드만 먼저 수확하고, 상세 클래스/타입 복원은 후속 마일스톤에서 얹는다.

### 3.3 `memmap2` 안전성 및 폴백 정책
- `memmap2::Mmap::map(&file)`은 Rust에서 `unsafe`다(외부 프로세스가 매핑된 파일을 `truncate`하면 `SIGBUS` UB 발생).
- **정책**:
  1. 파일을 읽기 전용(`File::open`)으로 열고 OS 힌트(`Mmap::advise(Advice::WillNeed)` on Unix)를 부여하되, 기본 분석 파이프라인은 바운즈가 검증된 `&[u8]` 슬라이스 위에서만 동작한다.
  2. 네트워크 마운트/휘발성 임시 파일 또는 `--no-mmap` CLI 플래그가 주어지거나 `metadata().len() < 16 MiB`인 소형 바이너리는 `std::fs::read` 기반 `Owned` 백엔드로 폴백해 `SIGBUS` 위험과 시스템 콜 오버헤드를 모두 회피한다.

---

## 4. 디코더 및 IR 리프터 트레이드오프 분석

### 4.1 x86_64 디코더 비교: `iced-x86` vs `yaxpeax-x86` vs `zydis`
- **`iced-x86 1.22.0` (`MIT`)**는 사실상 x86_64 Pure-Rust 생태계의 단독 표준이다. 필수 의존성이 0개이며, `Instruction` 크기가 40바이트 고정(`Copy`), 디코더 무할당(`Decoder::decode_out`), 공식 벤치마크 기준 **디코드 `>250 MB/s` · 디코드+포맷 `>130 MB/s`**, 그리고 리프터 작성에 결정적인 `InstructionInfoFactory`(명시적/암묵적 레지스터 R/W, 메모리 접근, `RFLAGS` read/write/undefined/set/cleared 마스크, `FlowControl` 분기 분류)와 토큰 스트림 포매터(`FormatterOutput`)를 모두 제공한다.
- `yaxpeax-x86 2.2.1`(`0BSD`)은 속도는 빠르지만 RFLAGS 세분화 및 암묵적 레지스터 정보 API가 `iced-x86`에 못 미친다. `zydis 4.1.1`은 C FFI이며 2024년 이후 정체다. 따라서 x86_64는 **`iced-x86 1.22.0` 확정**이다.

### 4.2 ARM64 (AArch64) 디코더 심층 비교

2026년 현재 순수 Rust ARM64(A64) 디코더 시장은 `bad64`의 공식 아카이브(`2026-10-03`)와 함께 **`exarmo-aarch64`** 및 **`fARM64`**의 2강 구도로 재편되었다.

| 비교 축 | `exarmo-aarch64 0.4.0` (#1 Primary) | `fARM64 0.1.0` (Plan B / #5 A/B) | `yaxpeax-arm 0.5.0` | `disarm64 0.2.0` | `bad64 0.13.0` | `capstone 0.14.0` | 자체 ARM XML 코드젠 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **구현/생성 방식** | Arm 공식 `ISA_A64_xml_A_profile_FAT-2026-09` + `SysReg_xml` + ACLE에서 기계 생성(생성된 Rust 코드 체크인; 제너레이터 비공개) | Arm ARM 기반 수작업 디코드 트리 + 테스트 코퍼스 교차 검증 | 수작업 매크로/테이블(`a64.rs` 557 KB) | `opcodes-lab` JSON 기반 결정 트리 생성기 | Binary Ninja C 플러그인(`arch-arm64`) FFI | Capstone C 라이브러리(`v5`) FFI | Arm `ISA_A64_xml`(BSD-3 Clear) 직접 파싱·Rust 생성 |
| **라이선스 / FFI** | **`Apache-2.0`**, Pure Rust (`#![no_std]`, `#![deny(unsafe_code)]`, deps 0) | **`MIT`**(crates.io `0.1.0`) / `MIT AND BSD-3-Clause`(`main`), Pure Rust (`#![no_std]`, deps 0) | `0BSD`, Pure Rust (`bitvec`, `yaxpeax-arch`) | `Unlicense OR MIT`, Pure Rust | `Apache-2.0`, **C FFI (`ARCHIVED`)** | `MIT`+`BSD-3-Clause`, **C FFI** | `BSD-3-Clause Clear` XML + 생성 Rust 코드 `MIT OR Apache-2.0` |
| **ARMv8.0–8.5 / NEON / PAC / BTI / SVE·SME** | **전 범위 완비** (Base A64, NEON/FP, PAC, BTI, SVE/SVE2, SME/SME2, Future Tech 2026-09) | Base A64, NEON/FP, PAC, BTI, SVE/SVE2, SME/SME2, MOPS/CSSC + **Apple AMX/GXF**(런타임 게이트) | Base+NEON+일부 PAC(`PACIA`/`RETAA` 등) 있으나 **`BTI` 0건** 등 확장 누락 | Base+FP+SIMD 지원, **SVE/SME 미지원** | 구형 ARMv8.x C 플러그인 (동결됨) | 성숙하나 최신 Apple/ARMv9 확장 지연 | XML 파서 유지보수에 수주~수개월 엔지니어링 필요 |
| **IR 리프팅용 메타데이터** | **`Instruction::flags()`**(NZCV read/write), **`InstructionAt::branch()`**(`Direct`/`Indirect`/`DirectCall`/`IndirectCall`/`Return`), `operands()` 위치 뷰, **`unpredictable()`**, `intrinsics()`, `TokenSink` | **`implicit_registers()`**(`NZCV`/`PC`/`X30`/`SP`/`X16`/`X17`), `instruction_info()` R/W, `Instruction <= 112B` `Copy`, 토큰 `Formatter`, `SymbolResolver` | `[Operand; 4]`만 제공 (`flags`/`branch` 헬퍼 부재) | 구조적 피연산자 매칭 및 포매팅 **WIP** | C struct 기반 (사망) | `cs_detail` (`Detail` 힙 할당 유발) | 원하는 대로 설계 가능하나 개발 비용 과다 |
| **코드 크기 / 컴파일 부담 / MSRV** | `aarch64/src` **9.08 MB** (34파일; `intrinsics.rs` 2.28 MB, `sve`/`sme` 1.44 MB 포함). Rust **1.91.1** (ed. 2024) | 전체 `src/` 5.03 MB (이 중 `arm32` 2.32 MB + `encode` 0.74 MB 제외 시 **A64 디코더 ~2.0 MB**). MSRV **1.74.1** | ~0.6 MB | 경량 | C 컴파일 필요 | CMake/`cc` 필요 | 초기 구축·CI 부담 큼 |
| **버스 팩터 / 유지보수** | **Vector 35** (Binary Ninja 상용 엔진 주력 디코더, active `2026-10`) | 소규모/단독 오거나이제이션 (`binsnake`/`valeria-org`), v0.1.0 초기 | 개인 (`iximeow`), active | 개인 (`kromych`) | **아카이브됨** | 대규모 커뮤니티 | 내부 팀 전담 필요 |

**ARM64 결정 및 자체 XML 코드젠 불필요 사유**:
1. **Primary는 `exarmo-aarch64 0.4.0`**: Arm 공식 2026-09 XML에서 직접 생성되어 ISA 정확도·PAC/BTI/NEON/SVE 커버리지가 압도적이고, `#![deny(unsafe_code)]`, `flags()`/`branch()`/`operands()`/`TokenSink`가 디컴파일러 리프팅과 UI 신택스 하이라이팅에 그대로 들어맞는다. `bad64`가 공식적으로 `exarmo`로 대체되면서 사실상 업계 검증을 마친 순수 Rust AArch64 디코더다. 따라서 **v0.1에서 Arm `ISA_A64_xml`을 직접 파싱하는 커스텀 디코더 생성기를 만들 이유는 없다.**
2. **유일한 리스크 & Plan B (`fARM64 0.1.0`)**: `exarmo-aarch64`는 `aarch64/src` 소스 크기만 **9.08 MB**(단, 디코딩/리프팅에 불필요한 2.28 MB `intrinsics.rs` 포함, feature gate로 분리되어 있지 않음)이고 MSRV가 `1.91.1`이다. 만약 스파이크 `#5`에서 `exarmo-aarch64`의 clean/incremental 컴파일 시간 또는 바이너리 크기가 과도하거나 Apple AMX 명령어 디코딩이 필요할 경우, 의존성 0개·A64 코어 ~2.0 MB·`iced-x86` 스타일 API를 가진 **`fARM64 0.1.0`**으로 즉시 스왑할 수 있도록 `hexveil-decode` 트레잇 경계를 둔다.

---

### 4.3 IR 리프터 및 기존 프레임워크 비교: SLEIGH/P-code/Icicle/`ghidra-decompiler` vs 자체 `HexIR`

#### 기존 IR/프레임워크 평가 요약
1. **Ghidra SLEIGH / P-code 계열 (`libsla`, `jingle_sleigh`, `sleigh-rs`, `icicle-emu`, `fugue-ir`)**:
   - **C++ FFI 문제**: `libsla`(`1.2.0`)와 `jingle_sleigh`(`0.7.0`)는 `cxx`/`cxx-build`로 Ghidra C++ `libsla`를 컴파일·링크하므로 "Zero-C/C++" 목표에 정면 위배된다.
   - **Pure-Rust SLEIGH 계열의 한계**: `sleigh-rs`(`0.1.5`)는 2023년 이후 정체이고, `icicle-emu`(`sleigh-runtime`/`sleigh-compile`)는 crates.io 미배포 git 전용이며 퍼징·JIT 에뮬레이션 특화다. `fugue-ir`(`0.2.102`) 역시 `.sla` 파일과 심볼릭 분석 중심이다.
   - **디컴파일러 인체공학(Flag Explosion)**: P-code는 에뮬레이션 정확도를 위해 단순 `sub rax, rbx` / `cmp x0, x1` 하나도 `INT_SBORROW`, `INT_CARRY`, `INT_SLESS`, `ZEXT`, `SUBPIECE` 등 **6~12개의 미세 op와 임시 `unique` varnode**로 쪼갠다. 디컴파일러에서 `if (a < b)` 한 줄을 복구하려면 이를 다시 패턴 매칭으로 접어야 하는 이중 비용이 든다.
2. **`ghidra-decompiler 2.1.0` (`koute/ghidra-decompiler`, `Apache-2.0`)**:
   - Ghidra 12.2 C++ 디컴파일러(`src/decompile/cpp`)를 AI 에이전트가 Rust로 1:1 기계 포팅한 인상적인 순수 Rust 크레이트(~90여 개 모듈, `block.rs` 158 KB, `fspec.rs` 273 KB, `typeop.rs` 203 KB 등, `.sla` LZMA 내장).
   - **왜 `hexveil` 코어가 될 수 없는가**: (a) C++ 직역 거대 모놀리스 구조라 `hexveil`의 100MB `<1s` 병렬 인덱싱(CSR Xref), 60fps GPU UI 양방향 CFG/IR 하이라이팅, MCP AI 에이전트 세분화 API와 결합하기 어렵고, (b) `object 0.37`에 묶여 있으며 Mach-O chained fixups / Apple ABI / Swift·ObjC 확장 및 독자 타입 엔진을 깔끔히 얹기 힘들다. 단, **`Apache-2.0` 순수 Rust 구현이므로 티켓 `#3`/`#5`에서 C 출력 품질을 비교하는 로컬 차등 오라클(Differential Oracle) 참고용으로는 유용**하다.
3. **`cranelift-codegen 0.138.0`**:
   - 기계어→IR 리프터가 아니라 IR→기계어 컴파일러 백엔드(CLIF)이며 MSRV가 `1.97.0`으로 로컬 `rustc 1.94.1`보다 높다.
4. **카피레프트 함정 (`falcon`, `fidget`, `vex-sys`, `radare2`/`rizin`)**:
   - `falcon 0.6.0`은 루트 크레이트가 `Apache-2.0`이지만 전이 의존성 `falcon_capstone 0.5.3`이 **`LGPL-3.0`**이며 Mach-O를 미지원한다.
   - `vex-sys`(`libvex-rs`)는 래퍼가 `MIT`이지만 Valgrind LibVEX가 **`GPL-2.0+`**(`angr/vex`는 **`GPL-3.0`**)이다.
   - `fidget 0.5.1`은 **`MPL-2.0`**일 뿐 아니라 3D implicit surface 수식 평가 JIT 엔진으로 리버스 엔지니어링과 무관하다.

#### 왜 자체 미니멀 SSA-ready `HexIR`이 최적인가?
`hexveil` v0.1의 타깃 아키텍처는 **오직 `x86_64`와 `ARM64` 두 개뿐**이다(#1 Map에서 MIPS/RISC-V/WASM 등 비주류 ISA는 명시적 Out-of-scope). 40개 아키텍처를 추상화하기 위한 SLEIGH 가상머신을 끌어들이는 대신, Binary Ninja의 `LLIL → MLIL` 설계에서 영감받은 **35–45개 코어 옵코드의 목적 특화 2단계 IR (`HexIR`)**을 직접 구축하는 편이 훨씬 유리하다.

- **유지보수 및 구현량 정량화**:
  - `x86_64` 일반 명령어(정수/산술/비트/분기/스택/비교/조건이동)의 상위 95%는 **약 120~160개 `iced_x86::Mnemonic`**에 집중되어 있으며, 리프터 구현량은 **~1,500–2,200 LOC**다.
  - `ARM64`는 고정 32비트 폭에 직교성이 높아 상위 95% 커버리지 리프터가 **~1,200–1,800 LOC**로 충분하다.
  - 롱테일 명령어(AVX/NEON 벡터, AES/SHA 크립토, PAC `pacia`/`autia`, 시스템 명령)는 모두 **`Op::Intrinsic { name, args }`** 1개 노드로 패스스루해 디컴파일 파이프라인이 절대 패닉하거나 실패하지 않게 한다.
- **컴파일 시간·바이너리 크기·속도**: `cxx`/CMake/LZMA `.sla` 디코딩 오버헤드 제로. IR 노드 `Inst`가 16~24바이트 고정(`u32` `ValueId`/`BlockId` 아레나 인덱스)이므로 함수당 리프팅 비용이 **마이크로초(µs)** 단위다.
- **플래그 및 제어흐름 리프팅 인체공학**:
  - **2단계 설계 (`LowIR` → `SsaIR`)**:
    1. `LowIR`: 아키텍처 레지스터(`RegId`), 플래그 그룹(`FlagsSet { n, z, c, v }` 또는 추상 조건식 `FlagCond::SignedLt(lhs, rhs)`), 명시적 스택 오프셋을 유지한 채 1:1에 가깝게 리프팅. 특히 `cmp x0, x1; b.lt` / `cmp eax, ebx; jl`처럼 ARM64 `NZCV`와 x86_64 `RFLAGS`를 P-code처럼 비트 단위로 쪼개지 않고 **플래그 정의 연산(`CmpSub(a, b)`, `TestAnd(a, b)`)과 조건 소비(`CondBranch(FlagCond::SignedLt, ...)`)**로 유지하면, SSA 변환 직후 Dead-Flag Elimination과 조건식 결합이 **단 1회 도달 정의(reaching-def) 패스**로 완료된다.
    2. `SsaIR`: `LowIR`을 함수 단위로 `Mem2Reg`/레지스터 SSA(`Phi` 노드, `ValueId(u32)`, `VarId` 스택 슬롯 승격)로 변환하고 `x86_64`와 `ARM64`가 **100% 동일한 구조화(Structuring)·타입 추론·C 출력기**를 공유한다.

```rust
// HexIR 핵심 표현 스케치 (Arena 기반, 포인터/Rc 없는 u32 인덱스)
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValueId(u32);

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockId(u32);

#[derive(Clone, Copy, Debug)]
pub enum Width { B8, B16, B32, B64, B128 }

#[derive(Clone, Debug)]
pub enum IrOp {
    Const { val: u64, width: Width },
    RegRead(u16),
    RegWrite { reg: u16, val: ValueId },
    Load { addr: ValueId, width: Width },
    Store { addr: ValueId, val: ValueId, width: Width },
    BinOp { kind: BinKind, lhs: ValueId, rhs: ValueId, width: Width }, // Add, Sub, Mul, UDiv, SDiv, And, Or, Xor, Shl, Lshr, Ashr
    UnaryOp { kind: UnKind, val: ValueId, width: Width },              // Neg, Not, Zext, Sext, Trunc, FloatCast
    // P-code 플래그 폭발을 막는 고수준 조건/비교 추상화
    Cmp { pred: CmpPred, lhs: ValueId, rhs: ValueId, width: Width },   // Eq, Ne, Ult, Ule, Slt, Sle
    Select { cond: ValueId, t_val: ValueId, f_val: ValueId },          // cmov / csel
    Jump(BlockId),
    Branch { cond: ValueId, t_bb: BlockId, f_bb: BlockId },
    Call { target: CallTarget, args: Range<u32> },
    Ret(Option<ValueId>),
    Phi { incoming: Range<u32> }, // SsaIR 단계에서만 사용
    Intrinsic { op: u16, inputs: Range<u32>, outputs: Range<u32> },    // SIMD, PAC, Atomics 등
    Undefined,
}
```

---

## 5. 100MB 1초 미만 병렬 인덱싱 아키텍처

목표는 **100MB 바이너리(가정 프로파일: 코드 `.text`/`__text` ~40–50MB ≈ 1,000만 ARM64 명령 또는 1,200만 x86_64 명령, 읽기전용 데이터 `.rodata`/`__cstring` ~30MB, 약 30만 함수, 약 400만~600만 Xref)**를 콜드 스타트 기준 **`<1,000 ms`** 내에 로드·함수 발견·Xref 인덱싱 완료하고, **Peak RSS를 400MB 이하**로 억제하는 것이다.

### 5.1 4단계 병렬 파이프라인 및 지연 시간/메모리 예산

> **핵심 원칙 (Lazy Lifting)**: 초기 1초 미만 인덱싱 단계에서는 **절대로 전체 바이너리를 `HexIR` / SSA로 리프팅하지 않는다.** 초기 스캔은 오직 **(1) 함수 경계, (2) 제어흐름/데이터/문자열 Xref, (3) 임포트/문자열 테이블**만 구축하고, `HexIR` 리프팅·CFG·C 디컴파일은 사용자가 UI/CLI/MCP에서 특정 함수를 열 때 온디맨드로 수행한다(함수당 <1ms).

| 단계 | 작업 내용 | 사용 크레이트 / 기법 | 목표 소요 시간 (8코어 기준) |
| :--- | :--- | :--- | :--- |
| **Stage 0: 매핑 & 헤더 파싱** | 읽기 전용 `mmap` + `MADV_WILLNEED` 힌트; `object::File::parse` (FAT Mach-O는 호스트/선택 슬라이스 슬라이싱) | `memmap2`, `object` | **2 – 5 ms** |
| **Stage 1: ABI 시드 & 문자열/스텁 추출** | **병렬 실행(섹션 단위)**:<br>1. 함수 시드 수집: Mach-O(`LC_FUNCTION_STARTS` + `__unwind_info` + `symtab` + `exports_trie` + `DyldChainedFixups`), ELF(`.eh_frame` FDE 시작 주소 + `.symtab`/`.dynsym`), PE(`.pdata` `ImageRuntimeFunctionEntry` + EAT + `pdb2`)<br>2. 임포트 스텁 매핑(`__stubs`/`__auth_stubs`, `.plt`/`.plt.sec`, PE IAT)<br>3. `.rodata`/`__cstring`/`__const` 청크별 `rayon` + `memchr` 스캔 → `Vec<StringRef>` | `object`, `gimli`, `macho-unwind-info`, `pdb2`, `memchr`, `rayon` | **25 – 60 ms** |
| **Stage 2: `rayon` 병렬 디코드 & Xref 스캔** | - **ARM64**: 4B 고정폭이므로 `.text` 전체를 정렬된 **256KB 청크**(또는 함수 시드 그룹)로 균등 분할해 무경합 스캔 (`exarmo_aarch64::decode_word`). 각 스레드는 함수/블록 단위 `[Option<u64>; 32]` 스택 배열로 `ADRP Xd, #page` + 후속 `ADD/LDR/STR` 페어를 추적해 PC-상대 데이터/문자열/GOT Xref 복원.<br>- **x86_64**: 가변 길이 명령어(1–15B)이므로 Stage 1의 ABI 함수 범위(`.pdata`/`.eh_frame`/`symtab`) **128–256개 함수 배치**로 분할해 `iced_x86::Decoder` 스캔(함수 내 미탐색 갭만 로컬 재귀 하강). `near_branch_target()` + `MemoryDisplacement64`(RIP-상대 주소) 추출.<br>- 모든 스레드는 **스레드-로컬 `Vec<Xref>` / `Vec<u64>`**에만 기록 (락/공유 해시맵 경합 0). | `rayon`, `iced-x86`, `exarmo-aarch64` | **50 – 150 ms** |
| **Stage 3: 병합 · 재귀 시드 확장 · CSR 정렬** | 1. 스레드-로컬 `CallTarget`에서 아직 `FunctionRecord`에 없는 직접 호출 대상 주소만 추려 1~2회 잔여 함수 재귀 디코드(stripped 바이너리 보완).<br>2. Xref 병합 후 `par_sort_unstable_by_key(|x| x.to_va)` (또는 16-bit 버킷 기수 정렬)로 `xrefs_by_to` 구축.<br>3. 함수 ID 기준 CSR(`func_out_offsets` + `func_out_targets`) 구축 및 `FunctionRecord` 시작 VA 정렬. | `rayon` (`par_sort_unstable`), flat `Vec` | **80 – 180 ms** |
| **합계 (Cold Load → Interactive UI/MCP Ready)** | **총 157 – 395 ms** (목표 `<1,000 ms` 대비 **2.5x–6x 여유 마진**) | — | **~0.16 – 0.40 s** |

### 5.2 컴팩트 데이터 모델 (`Vec`/CSR vs 포인터 기반 `HashMap<u64, Vec<Xref>>`)

100MB 바이너리에서 ~500만 개의 Xref와 ~30만 개의 함수, ~20만 개의 문자열을 `HashMap<u64, Vec<Xref>>` + `String`으로 저장하면, 엔트리당 `Vec` 힙 헤더(24B) + 할당기 메타데이터/패딩 + 버킷 낭비로 **350–600MB의 힙 단편화**와 **수백만 번의 `malloc`/`free` 병목**이 발생한다. 대신 모든 인덱스 데이터를 **밀집 평탄 배열(`Vec`)과 CSR(Compressed Sparse Row)**로 유지한다.

```rust
/// 정확히 16바이트 (64비트 캐시라인당 4개 적재), Copy, 힙 할당 0
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xref {
    /// 하위 56비트: from_va (가상주소), 상위 8비트: XrefKind (Call, Jump, CondJump, DataRead, DataWrite, AddrOf)
    pub from_packed: u64,
    pub to_va: u64,
}
const _: () = assert!(core::mem::size_of::<Xref>() == 16);

/// 32바이트 함수 메타데이터 (이름 문자열은 단일 string_arena: Vec<u8> 슬라이스 오프셋 참조)
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FunctionRecord {
    pub start_va: u64,
    pub end_va: u64,
    pub name_off: u32,
    pub name_len: u32,
    pub flags: u32,      // SeedSource (Pdata, FunctionStarts, EhFrame, Symtab, CallTarget), CallingConv, IsThunk
    pub block_hint: u32, // 지연 리프팅 전 힌트
}

/// 16바이트 문자열 메타데이터 (별도 String 힙 할당 없이 mmap/rodata 직접 참조)
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StringRef {
    pub va: u64,
    pub file_off: u32,
    pub len_and_enc: u32, // 하위 28비트 길이, 상위 4비트 UTF-8 / UTF-16LE / CFString 등
}

/// 최종 불변/증분 인덱스 스토어
pub struct BinaryIndex {
    pub functions: Vec<FunctionRecord>,   // start_va 오름차순 정렬 -> binary_search < 50ns
    pub strings: Vec<StringRef>,          // va 오름차순 정렬
    pub xrefs_by_to: Vec<Xref>,           // to_va 기준 정렬 -> "이 주소/문자열을 누가 참조하는가?" O(log N) range slice
    pub func_out_offsets: Vec<u32>,       // CSR: len == functions.len() + 1
    pub func_out_targets: Vec<u32>,       // CSR: callee FunctionId 또는 ExternalSymbolId
    pub string_arena: Vec<u8>,            // 디맹글링된 심볼명 단일 버퍼
}
```

- **메모리 정량 비교**:
  - 500만 Xref × 16B = **80 MB** (정렬된 단일 `Vec<Xref>`)
  - 30만 `FunctionRecord` × 32B = **9.6 MB**
  - 20만 `StringRef` × 16B = **3.2 MB**
  - `string_arena` + CSR 에지 = **~20–35 MB**
  - **총 인덱스 상주 메모리: ~115–130 MB** (기존 `HashMap<u64, Vec<_>>` 대비 **~3–4배 메모리 절감**, L3 캐시 지역성 극대화, `mmap` 기반 페이지 공유로 전체 Peak RSS `<< 300 MB`).

### 5.3 주요 병목 지점 및 완화 대책

| 잠재 병목 | 발생 원인 | 완화 대책 |
| :--- | :--- | :--- |
| **Cold `mmap` 페이지 폴트 지연** | 첫 스캔 시 OS가 4KB/16KB 페이지를 온디맨드 폴트 처리 | `memmap2::Mmap::advise(Advice::WillNeed)` 선행 호출 + Stage 2 청크 256KB 단위로 순차 접근 |
| **x86_64 선형 디스어셈블리 탈동기화** | 코드 내 임베디드 점프테이블/패딩 바이트로 인한 잘못된 명령 경계 | Stage 1의 `.pdata`/`.eh_frame`/`symtab` 함수 경계 기준으로 파티셔닝; 각 함수 내 미도달 바이트만 제한적 재귀 하강 |
| **ARM64 `ADRP` 페어 분산** | 컴파일러가 `ADRP X8, #page`와 `LDR X8, [X8, #off]` 사이에 다른 명령 배치 | 256KB 청크/함수 스캔 중 레지스터별 `[Option<u64>; 32]` 스택 추적기를 유지, `ADD`/`LDR`/`STR` 시점까지 페이지 베이스 전파(분기 타깃에서 리셋) |
| **점프 테이블(Switch) 간접 분기** | 전체 바이너리 스캔 단계에서 슬라이싱으로 점프 테이블 해석 시 <1s 목표 초과 | Stage 2에서는 간접 분기(`BR Xn` / `JMP [rax*8+tbl]`)를 타깃 미상 표시만 하고, 상세 점프 테이블 복원은 함수 열람 시 온디맨드 `HexIR` 단계(티켓 `#3`)로 지연 |
| **스레드 간 Xref 수집 경합** | 전역 `Mutex<Vec>` 또는 `DashMap` 삽입 시 멀티코어 스케일링 붕괴 | 스레드-로컬 `Vec<Xref>` 버퍼 수집 후 Stage 3에서 일괄 병합·병렬 정렬 |
| **스트립된 바이너리 함수 누락** | 심볼/예외 테이블이 모두 제거된 악성코드/임베디드 바이너리 | `Call` 타깃 수집 + 프롤로그 시그니처(`PACIBSP`/`STP X29, X30`, `PUSH RBP`/`SUB RSP`) 보조 시드 패스 |

---

## 6. 티켓 `#5` (코어 디컴파일러 스파이크) 인계 검증 체크리스트

후속 프로토타입 티켓 [JungHoonGhae/binstudio#5](https://github.com/JungHoonGhae/binstudio/issues/5) (`spikes/decompiler-spike/`, `docs/prototypes/decompiler-spike.md`)에서 반드시 실측·확정해야 할 검증 항목:

1. **[ ] `exarmo-aarch64 0.4.0` vs `fARM64 0.1.0` 실측 A/B 벤치마크**:
   - `spikes/decompiler-spike`에서 두 크레이트의 (a) clean release 빌드 시간, (b) incremental 빌드 시간, (c) 바이너리 크기 증가분, (d) 실제 macOS ARM64 Mach-O 바이너리 대상 단일/멀티코어 디코딩 처리량(MB/s)을 실측한다.
   - 판단 기준: `exarmo-aarch64`의 컴파일 시간이 개발 루프를 심각하게 저해하지 않는 한 `exarmo-aarch64`를 유지한다. 만약 컴파일 비용이 과도하고 `fARM64`가 `otool`/`llvm-objdump` 차등 테스트를 통과하면 Plan B(`fARM64`) 전환을 ADR로 확정한다.
2. **[ ] 3대 포맷 로더 실증 (`object 0.41.0` + `hexveil-loader`)**:
   - 로컬 ARM64 Mach-O 바이너리(`LC_FUNCTION_STARTS`, `LC_DYLD_CHAINED_FIXUPS` 및 `FixupAuth` PAC, `__unwind_info`, FAT 슬라이스 선택), x86_64 ELF(`.eh_frame`, `.symtab`/`.dynsym`), x86_64 PE(`.pdata` `ImageRuntimeFunctionEntry` 및 IAT/EAT) 파싱 단위 테스트를 통과한다.
3. **[ ] 스텁 심볼 해석 검증**:
   - Mach-O `__stubs`/`__auth_stubs` → `FixupBind` 심볼명 및 ELF `.plt`/`.plt.sec` → `.rela.plt` 심볼명이 `Call` 타깃에 `printf`, `malloc` 등으로 정확히 표시되는지 확인한다.
4. **[ ] 50~100MB 대형 바이너리 `<1s` Cold Load & Peak RSS 실측**:
   - 실제 50–100MB 바이너리(예: 로컬 LLVM/Rust/Chromium 바이너리 또는 대형 릴리스 산출물)로 Stage 0–3 전체 파이프라인(함수 발견 + 병렬 디코드 + 문자열/Xref CSR 인덱스 구축) 실행 시간 **`<1,000 ms`** 및 Peak RSS **`<400 MB`** 달성 여부와 `ADRP+ADD/LDR` Xref 재현율을 기록한다.
5. **[ ] 최소 `HexIR` (`LowIR` → `SsaIR` → C 출력) 엔드투엔드 동작 검증**:
   - `clang -O0` 및 `clang -O2`로 컴파일한 ARM64 Mach-O · x86_64 ELF 테스트 바이너리(분기, 루프, 부호/무부호 비교, 지역 스택 변수, 함수 호출 포함)를 `HexIR`로 리프팅 → SSA 변환 → C 의사코드 출력까지 동작시키고 병목·구조화 개선점을 `docs/prototypes/decompiler-spike.md`에 기록한다.
6. **[ ] 라이선스 자동 게이트 확인**:
   - 스파이크 `Cargo.lock` 기준 `cargo metadata` (또는 `cargo deny check licenses`)를 실행해 **직접 및 전이 런타임 의존성 중 `GPL`, `AGPL`, `LGPL`, `MPL-2.0` 크레이트가 0건**임을 검증한다.
