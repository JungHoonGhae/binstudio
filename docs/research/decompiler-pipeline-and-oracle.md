# 순수 Rust 디컴파일 파이프라인(CFG → SSA → 타입 추론 → 구조화) 및 clang 자동 회귀 오라클 설계

> **Ticket**: [JungHoonGhae/binstudio#3](https://github.com/JungHoonGhae/binstudio/issues/3) (`wayfinder:research`)  
> **Wayfinder Map**: [JungHoonGhae/binstudio#1](https://github.com/JungHoonGhae/binstudio/issues/1)  
> **관련 티켓**: [#2 바이너리 파싱·디코더·IR 리프터](https://github.com/JungHoonGhae/binstudio/issues/2), [#5 코어 디컴파일러 스파이크](https://github.com/JungHoonGhae/binstudio/issues/5)  
> **작성 기준일**: 2026-12-03 | **라이선스 원칙**: `MIT OR Apache-2.0` (모든 런타임 의존성 검증 필수)

---

## 0. 핵심 결론 요약 (Executive Summary)

`hexveil` v0.1은 **Java/Python/C++ 런타임 의존성 없는 순수 Rust(Zero-C) 디컴파일러**를 지향하며, 대형 바이너리(50~100MB+)의 1초 미만 전체 로드·인덱싱과 인터랙티브 1함수 수 밀리초 디컴파일을 동시에 달성해야 한다. 본 설계서는 `#2`(바이너리 프론트엔드 & Low-Level IR)의 산출물을 입력받아 읽기 좋은 C 의사코드를 생성하는 **6단계 파이프라인**, **AI 워커용 `clang` 자동 회귀 오라클(`hexveil-oracle`)**, 그리고 **Ghidra 12.2 / radare2 6.1.6 대비 속도·메모리 공개 벤치마크 프로토콜**을 확정한다.

| 영역 | v0.1 확정 설계 | 채택 근거 및 기각 대안 | 라이선스 |
| :--- | :--- | :--- | :--- |
| **CFG 복원** | 후방 슬라이싱(Backward Slicing) 통합 점프 테이블 솔버 + 프레임 불변식 기반 Tail-Call 판별 + 콜그래프 SCC `noreturn` 고정점 전파 | 로컬 `Apple clang 21 -O2` 실측(ARM64 `ldrb+lsl#2+br`, x86_64 PIC `movslq+addq`, MSVC PE `int3` 트랩) 반영 | 자체 순수 Rust (`MIT OR Apache-2.0`) |
| **SSA 구축** | **Braun et al. (CC 2013)** 수요 기반(Demand-Driven) SSA + **Cooper–Harvey–Kennedy (2001)** 반복 도미네이터/포스트-도미네이터 트리 | Cytron et al. (1991) 대비 점프 테이블 확장 등 CFG 증분 갱신에 강하고, 구축 중 상수/자명한 $\phi$ 즉시 제거로 구현 복잡도·메모리 절감 | 자체 순수 Rust |
| **호출 규약(ABI)** | 4개 명시적 ABI 프로필: **AAPCS64**, **Apple Darwin ARM64**, **System V AMD64**, **Microsoft x64** | Apple ARM64의 `x18` 예약·스택 전용 가변인자·`x29` 프레임 레코드와 Win64의 32B 섀도우 스페이스·`xmm6..15` 보존 규칙 분리 필수 | 자체 순수 Rust |
| **제어흐름 구조화** | 클린룸 순수 Rust **`Phoenix + SAILR-Lite`** (Phoenix 시맨틱 보존 코어 + 5대 컴파일러 역최적화 + SAILR H1/H2/H3 엣지 가상화) | **DREAM** 기각(조건문/코드 복제 폭증·고복잡도), **rev.ng Combing** 기각(블록 복제로 UI 주소 매핑 훼손 및 `GPL-2.0` 라이선스) | 자체 순수 Rust (`BSD-2-Clause` `angr`의 논문 알고리즘 참조, 클린룸 구현) |
| **심볼 디맹글링** | `cpp_demangle 0.6.0` + `rustc-demangle 0.1.28` + `msvc-demangler 0.11.0` 직접 조합 | `symbolic-demangle` 기본 피처 기각(Swift에 `cc` C++17 빌드 강제), `swift-demangle 0.0.2` 기각(순수 Rust 아님 + FFI 메모리 누수 확인) | `MIT OR Apache-2.0`, `MIT/Apache-2.0`, `MIT/NCSA` |
| **기본 타입 추론** | **TIE 영감** 양방향 래티스 + Union-Find 솔버 (부호/너비·포인터·배열 스트라이드·구조체 오프셋 그룹핑·C 문자열 복원) | 다형성/재귀 타입 푸시다운 오토마타(**Retypd**)는 비용과 복잡도 때문에 v0.2로 이관, v0.1은 수 ms 이내 수렴 보장 | 자체 순수 Rust |
| **회귀 오라클** | `hexveil-oracle`: `clang`/`x86_64-linux-gnu-gcc`/Docker `rust:1.95` 코퍼스 + `gimli 0.34.0`/`pdb2 0.11.0`/`clang -ast-dump=json` 정답지 → JSON 채점 | 경계 F1, 블록/엣지 Recall, 부호/너비 조건식 정확도, `spurious_goto`, `clang -fsyntax-only` 구문 유효성 자동 게이트화 | `MIT OR Apache-2.0` (`gimli`, `pdb2`) |
| **공개 벤치마크** | 3-Tier(1MB / 30MB / 141~184MB) × 4-Stage(Load / Analysis / Top-50 Decompile / Process-Tree Peak RSS) vs **Ghidra 12.2** · **radare2 6.1.6** | Linux Docker `cgroup v2 memory.peak` 기준 + macOS `/usr/bin/time -l`·프로세스 그룹 RSS 샘플러로 Ghidra 자식 `decompile` 프로세스 누락 방지 | 비교 대상 로컬 검증 완료 |

---

## 1. 엔드투엔드 디컴파일 파이프라인 (`LIR → CFG → SSA → ABI → Types → Structuring → C AST`)

### 1.1 프론트엔드(#2)와의 경계 계약 (Boundary Contract)

성능 목표(100MB 바이너리 로드·인덱싱 `< 1s`)를 지키려면 전체 바이너리 인덱싱 단계와 단일 함수 심층 디컴파일 단계를 엄격히 분리해야 한다.

- **프론트엔드(`#2`)가 제공하는 불변 입력(`BinaryIndex`)**:
  - 메모리 매핑된 섹션 뷰(`memmap2`), 실행 가능 섹션(`.text`/`__TEXT,__text`), 읽기 전용 상수/문자열 섹션(`.rodata`/`__cstring`/`__const`/`.rdata`), 재배치(Relocation) 및 GOT/IAT/stub 심볼 테이블.
  - 예외/언와인드 및 함수 시작 메타데이터: Mach-O `LC_FUNCTION_STARTS`·`__unwind_info`, ELF `.eh_frame`, PE `.pdata`/`.xdata`.
  - 명령어 디코더가 함수 또는 코드 범위에 대해 내보내는 플랫 아레나 **Low-Level Register IR (`LIR`)**: 가상 레지스터가 아닌 아키텍처 물리 레지스터·서브레지스터 슬라이스(`x0/w0`, `rax/eax/ax/al`), 명시적 플래그(NZCV / RFLAGS) 정의·사용, 메모리 로드/스토어, 분기/호출 오퍼랜드가 명시된 비-SSA IR.

```mermaid
flowchart TD
    FE["Frontend (#2): BinaryIndex + LIR Arena + Unwind/Symtab/Stubs"]
    S1["Stage 1: Whole-Binary Fast CFG & Callgraph (rayon, <1s on 100MB)\n• Seed Discovery + Recursive Descent\n• Jump-Table Backward Slicing\n• Tail-Call vs Branch + SCC noreturn"]
    S2["Stage 2: Per-Function Braun SSA & Simplification\n• CHK Dominator/Post-Dom Tree\n• Braun et al. Lazy Phi + Trivial Phi Removal\n• Flag Folding + SCCP + Magic Div + Stack Promotion"]
    S3["Stage 3: Calling Convention & ABI Recovery\n• AAPCS64 / Darwin ARM64 / SysV AMD64 / Win64\n• Arg Arity, Return Liveness, Shadow/Red-Zone, Lib Signatures"]
    S4["Stage 4: Demangling & Lattice Type Inference\n• cpp_demangle + rustc-demangle + msvc-demangler\n• TIE-style Bidirectional Lattice + Union-Find\n• C-String Literal & Struct Offset Grouping"]
    S5["Stage 5: Control-Flow Structuring (Phoenix + SAILR-Lite)\n• Short-Circuit &&/|| + Return Dup + Switch Recovery\n• H1/H2/H3 Edge Virtualization -> Minimal Goto"]
    S6["Stage 6: Out-of-SSA Coalescing & C AST Printer\n• Expression Complexity Budget + Address Provenance Map\n• JSON / MCP / 3-Panel GPU UI Emission"]

    FE --> S1
    S1 -->|"Callgraph + Function Ranges (on-demand per function or batch)"| S2
    S2 --> S3
    S3 --> S4
    S4 --> S5
    S5 --> S6
```

### 1.2 2단계 병렬 실행 모델 (`rayon`)

1. **Whole-Binary Fast Pass (`rayon` 함수 단위 병렬)**:
   - 심볼·언와인드 테이블에서 함수 시드를 추출한 뒤, 함수별 인스트럭션 디코딩 + 기본 블록(Basic Block) 경계 + 점프 테이블 해석 + 직접 호출 에지 추출을 `rayon::par_iter`로 병렬 수행한다.
   - 콜그래프 완성 후 강연결 요소(SCC) 위상 역순으로 `noreturn` 속성을 전파하고, Tail-Call로 판명된 경계를 확정한다.
   - **원칙**: 이 단계에서는 SSA 구축·타입 추론·구조화를 절대 수행하지 않는다.
2. **On-Demand / Batched Per-Function Decompile (`rayon`)**:
   - UI에서 사용자가 함수를 클릭하거나 MCP/CLI/오라클이 함수 디컴파일을 요청할 때 Stage 2~6을 실행한다.
   - 각 함수는 Stage 1에서 생성된 불변 `CallgraphSummary`(callee의 `noreturn` 여부, 추론된 ABI arity, 알려진 라이브러리 시그니처)만 읽기 전용으로 참조하므로 **함수 간 락(Lock) 경합이 0**이며 수 밀리초 내 응답이 가능하다.

---

## 2. Stage 1: CFG 복원 (점프 테이블 · Tail-Call · `noreturn`)

### 2.1 간접 분기 및 점프 테이블 인식 (Apple Clang 21 실측 기반)

이 문서 작성 과정에서 로컬 `Apple clang 21.0.0`으로 `-O2` 컴파일한 10-case 밀집 `switch` 함수를 직접 디스어셈블하여 ARM64 Mach-O, x86_64 ELF(PIC/non-PIC), x86_64 PE/COFF 패턴을 교차 검증했다.

#### 로컬 Clang 21 `-O2` 실측 패턴

1. **ARM64 Mach-O (`clang -target arm64-apple-darwin -O2`) — 1바이트 압축 오프셋 테이블**:
   ```asm
   cmp   w0, #0x9            ; unsigned upper bound check
   b.hi  0x84                ; default case
   mov   w8, w0              ; zero-extend 32-bit index to x8
   adrp  x9, <table_page>
   add   x9, x9, <table_off> ; x9 = jump table base
   adr   x10, 0x24           ; x10 = anchor PC (first case)
   ldrb  w11, [x9, x8]       ; scaled 1B offset (also ldrh / ldrsw for larger funcs)
   add   x10, x10, x11, lsl #2
   br    x10
   ```
2. **ARM64 ELF PIC (일반 패턴)**:
   ```asm
   adrp  x9, <table_page>
   add   x9, x9, <table_off>
   ldrsw x11, [x9, x8, lsl #2] ; signed 32-bit offset relative to table or PC
   add   x10, x9, x11
   br    x10
   ```
   *(비-PIC에서는 `ldr x10, [x9, x8, lsl #3]; br x10` 형태도 병행 발생)*
3. **x86_64 ELF PIC & Windows PE/COFF (`clang -O2 -fPIC` / `x86_64-pc-windows-msvc`)**:
   ```asm
   cmpl  $0x9, %edi          ; (Win64는 %ecx)
   ja    <default>
   movl  %edi, %eax          ; 32-bit mov zero-extends into %rax
   leaq  <table>(%rip), %rcx
   movslq (%rcx,%rax,4), %rax ; signed 32-bit table entry
   addq  %rcx, %rax          ; target = table_base + entry
   jmpq  *%rax
   ```
4. **x86_64 ELF non-PIC (`clang -O2 -fno-pic`)**:
   ```asm
   cmpl  $0x9, %edi
   ja    <default>
   movl  %edi, %eax
   jmpq  *table(,%rax,8)     ; 64-bit absolute pointer table
   ```

> **관찰 사항**: 로컬 프로브에서 8-case(`0..7`) `switch`에 대해서는 Clang 21 `-O2`가 점프 테이블 대신 `cmp`/`b.gt`/`b.eq`/`cbz` **이진 탐색 트리**를 생성했고, 10-case(`0..9`)부터 위 점프 테이블을 방출했다. 따라서 점프 테이블 복원만으로는 `switch`를 다 잡을 수 없으며, Stage 5에서 **계단식/이진탐색 비교 트리 `switch` 복원 패스**가 반드시 짝을 이뤄야 한다.

#### 통합 후방 슬라이싱(Backward Slicing) 알고리즘

아키텍처별 패턴을 하드코딩하지 않고, LIR 레벨의 **단일 표현식 트리 매처**로 통일한다:

1. **트리거**: 기본 블록 말단의 `IndirectJump(target_expr)` (`br xN`, `jmpq *reg/mem`).
2. **후방 슬라이스 수집**: 현재 블록 및 지배자(Dominator) 블록에서 `target_expr`에 영향을 주는 최대 `D = 16`개 연산을 역추적한다(메모리 로드 1회, 산술/확장/시프트 조합 허용).
3. **정규형 매칭**: 슬라이스 결과를 아래 표준 형태 중 하나로 정규화한다.
   $$\text{Target}(i) = \text{Base} + \bigl(\text{Ext}_w(\text{Load}(\text{TableAddr} + i \times \text{Stride})) \ll \text{Shift}\bigr)$$
   - 절대 포인터 테이블(`jmpq *[table + idx*8]`): `Base = 0`, `Stride = 8`, `Shift = 0`, `Ext = ZExt64`.
   - Mach-O ARM64 `ldrb + lsl #2`: `Base = adr_pc`, `Stride = 1`, `Shift = 2`, `Ext = ZExt64`.
   - PIC ELF/PE `movslq + addq`: `Base = table_addr`, `Stride = 4`, `Shift = 0`, `Ext = SExt64`.
   - `TableAddr`는 섹션 재배치 또는 상수 폴딩(`adrp+add`, `lea [rip+disp]`)으로 해석되며, `.rodata` / `__TEXT,__const` / `.rdata` 또는 `.text` 내 읽기 전용 영역에 속해야 한다.
4. **인덱스 범위(Bounds) 추론**:
   - 지배자 분기 조건에서 `idx` 또는 `idx - low`에 대한 무부호 상한 가드 `UCmpLe(idx', N)` / `UCmpLt(idx', N+1)` (`b.hi` / `ja`의 거짓 경로)를 찾는다 → 범위 `[low, low + N]`.
   - 가드 대신 비트마스크 `And(idx, (1 << k) - 1)`가 존재하면 범위 `[0, 2^k - 1]`.
   - 가드를 못 찾은 경우 안전 상한(최대 1024 엔트리) 내에서 연속된 모든 테이블 슬롯의 계산된 `Target(i)`가 **현재 실행 섹션 내 유효 명령어 경계**이고, 다른 확정 함수 심볼(타 함수) 내부로 침범하지 않는 동안만 읽는다.
5. **CFG 확장**: 계산된 유효 타깃 집합 $\{t_0, \dots, t_{m-1}\}$을 블록의 나가는 에지(`SwitchEdge { case_values, target }`)로 추가하고, 미방문 타깃을 디스어셈블리 워크리스트에 재투입한다.

### 2.2 Tail-Call vs 내부 분기 판별 휴리스틱

무조건 직접 분기(`b target`, `jmp target`)는 최적화(`-O1`/`-O2`/`-Os`) 시 함수 내부 점프와 Tail-Call(`sibling call`)로 모두 쓰인다. 로컬 PE/COFF 실측에서도 `addq $0x28, %rsp; jmp <sink>`가 확인되었다. 다음 3단계 판별 규칙을 우선순위로 적용한다:

1. **외부 심볼/스텁 규칙 (확정 Tail-Call)**: `target`이 ELF `.plt`, Mach-O `__stubs`, PE IAT thunk, 또는 외부 심볼 주소이면 무조건 `TailCall`.
2. **권위 있는 함수 경계 규칙 (확정 Tail-Call)**: `target`이 `LC_FUNCTION_STARTS`, `.pdata` `RUNTIME_FUNCTION`, `.eh_frame` FDE, 또는 심볼 테이블에 등록된 **타 함수 엔트리**(`target != current_func.entry`)이면 `TailCall`.
   - 자기 자신(`target == current_func.entry`)으로 점프하는 경우: 현재 블록에서 스택/프레임이 이미 프롤로그 이전 상태(`sp_delta == 0`이고 callee-saved 레지스터가 복원됨)이면 **Tail-Recursion Call**(`TailCall`), 그렇지 않고 루프 백에지 형태이면 내부 루프로 분류한다.
3. **스택·프레임 복원 불변식 (Stripped 바이너리 휴리스틱)**: 메타데이터가 없을 때, `b/jmp` 직전 인스트럭션 슬라이스에서
   - 프롤로그에서 할당했던 스택 프레임이 해제(`add sp, sp, #N` / `ldp x29, x30, [sp], #N` / `add rsp, N` / `pop rbp` 등 `sp_delta == 0` 복귀)되고,
   - 저장했던 callee-saved 레지스터가 모두 복원되었으며,
   - `target`이 현재 함수의 이미 알려진 범위 밖이거나 별도 프롤로그(`stp x29, x30` / `sub rsp` / `endbr64` / `pacibsp`)로 시작하면 `TailCall`로 판정한다.
4. **Cold-Split Outlining 예외 처리**: GCC/LLVM `-O2` 프로필/콜드 분할(`foo.cold`, `.text.unlikely`)은 별도 주소에 떨어지지만 `.eh_frame` FDE/LSDA나 Mach-O unwind에서 부모 함수와 연결되거나 `foo.cold` 접미사를 가진다. 이 경우 외부 Tail-Call이 아니라 **부모 함수의 내부 블록(Outlined Cold Block)**으로 병합한다.

### 2.3 `noreturn` 판별 및 SCC 고정점 전파

로컬 PE/COFF 프로브(`my_abort`)에서 `callq my_abort` 바로 뒤에 `cc (int3)` 패딩이 오고, ARM64 Mach-O에서는 에필로그 없이 함수가 `bl _my_abort`로 끝나는 것을 직접 확인했다. `noreturn`을 모르면 뒤따르는 다른 함수의 프롤로그나 패딩 바이트(`int3`, `udf`, `.align` NOP)까지 CFG에 잘못 흡수된다.

1. **초기 시드(Seeds)**:
   - **심볼 테이블 시드**: C/POSIX(`abort`, `_exit`, `exit`, `quick_exit`, `thrd_exit`, `__assert_fail`, `__assert_rtn`, `__stack_chk_fail`, `longjmp`, `siglongjmp`, `err`, `errx`), C++(`__cxa_throw`, `__cxa_rethrow`, `_ZSt9terminatev`, `_Unwind_Resume`), Rust(`core::panicking::panic*`, `std::rt::begin_panic*`, `rust_begin_unwind`), Windows(`ExitProcess`, `TerminateProcess`, `RaiseException`, `__fastfail`, `_CxxThrowException`).
   - **구조적 트랩 시드**: 모든 경로가 `brk #1`/`udf`(ARM64) 또는 `ud2`/`int3`/`hlt`(x86_64)로 종결되고 `ret` 명령어가 **단 하나도 없는** 함수.
   - **언와인드/속성 시드**: Mach-O/ELF 심볼 플래그 및 알려진 wrapper.
2. **콜그래프 SCC 기반 고정점 전파**:
   - 콜그래프를 Tarjan SCC로 분해한 뒤 **역위상 순서(Callees → Callers)**로 전파한다.
   - 함수 $F$의 `return` 가능 경로가 하나도 없고, 모든 종료 블록이 (a) 트랩 인스트럭션이거나 (b) 이미 `noreturn`으로 확정된 함수로의 직접 `Call`/`TailCall`이면 $F$를 `noreturn`으로 마킹한다.
   - **보수적 안전 원칙**: 미해석 간접 호출(`call rax` / `blr x8`)이 살아있는 경로가 있거나, 상호 재귀 SCC 내부에 탈출 `ret` 가능성이 조금이라도 있으면 `may-return`으로 둔다(오탐으로 유효 코드를 잘라먹는 사고 방지).
3. **CFG 반영**: `noreturn` 함수 호출 직후의 fallthrough 에지를 끊고 블록을 `Terminator::NoReturnCall`로 종결한다.

---

## 3. Stage 2: SSA 변환 및 표현식 단순화 패스

### 3.1 SSA 구축 알고리즘 선택: Braun et al. (2013) vs Cytron et al. (1991)

디컴파일러는 컴파일러와 달리 CFG가 처음부터 완전히 닫혀 있지 않다. Stage 1에서 점프 테이블이나 `noreturn` 정제, 이후 스택 슬롯 승격(2차 SSA), Stage 5 구조화 중 블록 분할/병합이 수시로 발생한다.

| 비교 항목 | Cytron et al. (ACM TOPLAS 1991) | **Braun et al. (CC 2013) — v0.1 채택** |
| :--- | :--- | :--- |
| **사전 분석 요구사항** | **완전한 CFG + Dominator Tree + Dominance Frontier(IDF)** 필수 | **사전 분석 불필요** (블록별 `current_def` 맵과 선행자 목록만 있으면 즉시 구동) |
| **증분 CFG 변경 대응** | 점프 테이블 추가·블록 분할 시 IDF 재계산 필요 | `seal_block()` 전까지 불완전(incomplete) $\phi$ 유지, 간선 추가·수정에 자연스럽게 적응 |
| **구현 복잡도 및 Rust 코드량** | Lengauer–Tarjan + IDF 계산 + Rename 스택 (~600–900 LOC, 엣지 케이스 다수) | `write_var` / `read_var` / `read_var_recursive` / `try_remove_trivial_phi` **~200–280 LOC** |
| **불필요한 $\phi$ 생성** | IDF 기반 일괄 삽입 후 별도 DCE 패스로 제거 | 조회 시점 온디맨드 삽입 + **`try_remove_trivial_phi`로 생성 즉시 자명한 $\phi$ 및 사본 제거** |
| **비정형(Irreducible) 루프** | 도미네이터 트리 자체는 문제없으나 IDF/후처리 결합 복잡 | `seal_block` 직전 임시 `Phi` 플레이스홀더로 사이클 차단, 후속 `try_remove_trivial_phi`로 정리 (단, 비정형 루프 시 모든 선행자 확정 후 `seal_block` 호출 순서만 보장하면 건전) |

#### 채택 아키텍처: Braun et al. (2013) + Cooper–Harvey–Kennedy (2001)

- **SSA 구축**: Braun et al. (2013)의 RPO(Reverse Post-Order) 순회 기반 수요 주도 구축을 사용한다. RPO 순서로 블록을 채우면 루프 헤더만 미봉인(unsealed) 상태가 되고 비루프 블록은 진입 시점에 모든 선행자가 이미 채워져 즉시 `seal_block`할 수 있다.
- **도미네이터/포스트-도미네이터**: Cytron IDF가 없더라도 점프 테이블 가드 슬라이스 검증, 자연 루프 탐지, 그리고 SAILR H2 휴리스틱에는 도미네이터·포스트-도미네이터 트리가 필요하다. 여기에는 복잡한 Lengauer–Tarjan 대신 실무적으로 더 빠르고 구현이 50줄 수준인 **Cooper–Harvey–Kennedy (2001)** 반복 알고리즘을 채택한다.

```rust
// Braun et al. (CC 2013) 핵심 구조 스케치 (순수 Rust)
pub struct SsaBuilder {
    // (BlockId, VarId) -> ValueId
    current_def: HashMap<(BlockId, VarId), ValueId>,
    sealed_blocks: BitSet,
    incomplete_phis: HashMap<BlockId, Vec<(VarId, ValueId)>>,
}

impl SsaBuilder {
    pub fn write_var(&mut self, var: VarId, bb: BlockId, val: ValueId) {
        self.current_def.insert((bb, var), val);
    }

    pub fn read_var(&mut self, var: VarId, bb: BlockId, ir: &mut SsaFunc) -> ValueId {
        if let Some(&val) = self.current_def.get(&(bb, var)) {
            return val;
        }
        self.read_var_recursive(var, bb, ir)
    }

    fn read_var_recursive(&mut self, var: VarId, bb: BlockId, ir: &mut SsaFunc) -> ValueId {
        let val = if !self.sealed_blocks.contains(bb) {
            let phi = ir.insert_empty_phi(bb);
            self.incomplete_phis.entry(bb).or_default().push((var, phi));
            phi
        } else if ir.preds(bb).len() == 1 {
            let pred = ir.preds(bb)[0];
            self.read_var(var, pred, ir)
        } else {
            let phi = ir.insert_empty_phi(bb);
            self.write_var(var, bb, phi); // 루프 순환 끊기
            self.add_phi_operands(var, phi, bb, ir)
        };
        self.write_var(var, bb, val);
        val
    }
    // add_phi_operands -> try_remove_trivial_phi (단일 값 또는 자기자신+단일값이면 대체 후 users 재귀 단순화)
}
```

### 3.2 단순화 패스 파이프라인 (Bounded Fixed-Point, 최대 4회 반복)

로컬 `Apple clang 21 -O2` 출력물에서 관찰된 저수준 패턴(플래그 설정, 32비트 쓰기의 상위 32비트 암묵적 제로 확장, `add+lsl`/`lea` 곱셈 변환, 매직 넘버 나눗셈/나머지)을 깨끗한 C 수식으로 되돌리기 위해 다음 패스를 고정 순서로 실행한다:

1. **플래그 폴딩 및 죽은 플래그 제거 (Dead-Flag Elimination: NZCV / RFLAGS)**:
   - LIR 리프팅 단계에서 산술·비교 연산(`subs`, `cmp`, `adds`, `tst`, `sub`, `test`, `add`)은 결과 레지스터 외에 추상 플래그 값(`nzcv` 또는 `rflags`)을 명시적 SSA 값으로 정의한다.
   - `FlagFold` 패스는 `BranchCond(cc, flag_val)`, `Csel(cc, t, f, flag_val)`, `Cset(cc, flag_val)`, `Ccmp(...)`, `Jcc/CMovcc/Setcc(cc, flag_val)`가 참조하는 `flag_val`의 정의를 추적한다.
   - 예: `subs w8, w0, #10` (`flag_val`) + `b.gt L1` → `BranchIf(SignedGt(w0, 10), L1)`로 직접 치환; `cmp eax, 0` + `je` / `cbz w0` → `BranchIf(Eq(eax, 0))`; 플래그가 캐리 체인(`adc`/`sbc` 128비트 연산)에 쓰이지 않는 한, 폴딩 후 미사용 `flag_val` 정의는 DCE가 100% 제거한다.
2. **서브레지스터 폭 정규화 (Partial-Width Coalescing)**:
   - ARM64의 `wN` 쓰기와 x86_64의 32비트 `eax`/`ecx` 쓰기는 **상위 32비트를 0으로 클리어**하는 반면, `ax`/`al`/`ah` 쓰기는 상위 비트를 보존한다.
   - LIR에서 32비트 레지스터 쓰기를 `Reg64 = ZExt64(Op32(...))`로, 읽기를 `Trunc32(Reg64)`로 명시 모델링하면, `ZExt64`–`Trunc32` 쌍이 SSA 전파 과정에서 자동 상쇄되어 불필요한 `(uint64_t)(uint32_t)` 캐스트 남발을 막는다.
3. **상수·복사 전파(SCCP) 및 대수적 단순화(Algebraic Simplification)**:
   - **SCCP (Sparse Conditional Constant Propagation)**: 상수 분기 제거, `x ^ x -> 0`, `x & 0 -> 0`, `x + 0 -> x`.
   - **Shift-Add 곱셈 복원**: 로컬 Clang 21 실측 `add w0, w1, w1, lsl #1` / `leal (%rsi,%rsi,2), %esi` → `w1 * 3`, `lsl #3` 후 `sub`(`w1 * 7`) 패턴을 `Mul` 노드로 역변환.
   - **매직 넘버 나눗셈/나머지 역산 (Granlund–Montgomery / *Hacker's Delight*)**:
     - 로컬 `clang -target arm64-apple-darwin -O2` 실측에서 확인된:
       - `a / 3`: `mov w8, #0x5556; movk w8, #0x5555, lsl #16; smull x8, w1, w8; lsr x9, x8, #63; lsr x8, x8, #32; add w0, w8, w9`
       - `a % 5`: `0x66666667` `smull` + `asr #33` + `lsr #31` + `sub`
     - `MulHigh(x, M)` + 산술/논리 시프트 + 부호 보정 패턴을 `DivSigned(x, d)` / `DivUnsigned(x, d)` / `Mod(x, d)`로 복원한다(역산 후 2의 거듭제곱 범위 검산으로 정확성 보장).
4. **스택 슬롯 & 지역 변수 승격 (Stack-Slot / Mem2Reg Promotion)**:
   - `-O0` 바이너리는 모든 지역 변수와 인자를 스택(`[x29, #-0x14]`, `[rbp - 0x10]`, `[rsp + 0x1c]`)에 저장했다가 다시 읽는다.
   - **스택 프레임 포인터 해석**: 각 블록의 `sp_delta`(함수 진입 시 `SP_0` 기준 오프셋) 및 `FP/RBP` 에일리어싱을 상수 오프셋(`FrameSlot(offset)`)으로 정규화한다.
   - **3종 분류**:
     1. *Callee-saved 스필/복원 슬롯*: 프롤로그에서 저장하고 에필로그에서 동일 레지스터로 복원되며 중간에 쓰이지 않는 슬롯 → **완전 삭제**.
     2. *비탈출 스칼라 슬롯(Non-escaping)*: 슬롯 주소(`&FrameSlot(k)`)가 외부 호출 인자나 메모리에 저장되지 않고, 모든 접근이 동일 크기(또는 일치하는 하위 크기)의 상수 오프셋 Load/Store뿐인 슬롯 → **가상 변수 `LocalVar(k)`로 승격한 뒤 Braun 2차 SSA 패스 실행** (`-O0` 코드 가독성이 극적으로 개선됨).
     3. *주소 탈출 슬롯(Address-taken / Aggregate)*: `lea`/`add xN, sp, #k`로 주소가 전달되거나 동적 인덱스 접근이 있는 슬롯 → 스택 배열/구조체 로컬 객체로 보존하고, Stage 4 타입 추론의 구조체/배열 후보로 넘긴다.
5. **죽은 코드 제거(DCE) & 표현식 폴딩(Expression Folding)**:
   - 부작용(`Store`, `Call`, `Return`, `Branch`, `Trap`)을 루트로 역방향 마킹하여 미사용 연산 제거.
   - 단일 사용(single-use) 순수 표현식은 사용처에 인라인 폴딩하되, 메모리/호출(`Call`, `Store`) 사이드이펙트 펜스를 넘지 않으며, Stage 6의 **AST 복잡도 예산(depth/token budget)** 초과 시 가독성을 위해 SSA 임시 변수(`v12`)로 유지한다.

---

## 4. Stage 3: 호출 규약(ABI) 및 인자·반환값 복원

v0.1 타깃 3개 OS × 2개 아키텍처는 **총 4개의 서로 다른 ABI 프로필**을 정확히 모델링해야 한다. 특히 Apple Silicon(Darwin ARM64)은 표준 ARM AAPCS64와 결정적인 차이가 4가지 존재한다.

### 4.1 4대 타깃 ABI 명세 비교표

| 항목 | **AAPCS64** (Linux ARM64) | **Apple Darwin ARM64** (macOS) | **System V AMD64** (Linux/macOS x64) | **Microsoft x64** (Windows PE) |
| :--- | :--- | :--- | :--- | :--- |
| **1차 명세 출처** | ARM `abi-aa` (`aapcs64.rst`) | Apple *"Writing ARM64 code for Apple platforms"* | `gitlab.com/x86-psABIs/x86-64-ABI` | Microsoft Learn *x64 calling convention* |
| **정수/포인터 인자 레지스터** | `x0`–`x7` (8개) | `x0`–`x7` (8개) | `rdi, rsi, rdx, rcx, r8, r9` (6개) | **위치 기반 4슬롯**: `rcx`(1), `rdx`(2), `r8`(3), `r9`(4) |
| **부동소수점/SIMD 인자** | `v0`–`v7` (`d0`–`d7`/`s0`–`s7`) | `v0`–`v7` | `xmm0`–`xmm7` (8개, 정수 카운터와 독립) | **`xmm0`–`xmm3`** (정수 슬롯과 **1:1 공유**: 1번이 float면 `rcx` 건너뜀!) |
| **간접 구조체 반환 버퍼** | `x8` (`XR`) | `x8` | `rdi` (첫 숨은 인자로 시프트) | `rcx` (첫 숨은 인자, 반환값 `rax`에도 동일 포인터) |
| **반환값 레지스터** | `x0`, `x1` (128B: `x0:x1`, `v0`–`v3` HFA) | `x0`, `x1`, `v0`–`v3` | `rax`, `rdx` (128B: `rax:rdx`), `xmm0`, `xmm1` | `rax` (64B), `xmm0` (스칼라 FP; 128B 비스칼라는 메모리 반환) |
| **스택 인자 & 특수 영역** | 8B 슬롯, SP 16B 정렬 | 비가변인자 **sub-8B 패킹 허용**, SP 16B 정렬 | 8B 슬롯, **128B Red Zone** (`[rsp-128..rsp-1]`, 리프 함수 사용) | **32B Shadow/Home Space 필수 할당** (`[rsp+8..+39]` 진입 시), 5번째+ 인자 `[rsp+40..]` |
| **가변인자 (`variadic`)** | 레지스터+스택 혼용, 복잡한 `va_list` 구조체 | **모든 가변인자를 8B 정렬 스택 슬롯으로 강제 전달**, `va_list = char*` | `%al`에 사용된 XMM 레지스터 개수(0..8) 전달 | 정수와 FP 모두 8B 슬롯 전달 (호출자가 레지스터/스택 일치, 섀도우 스페이스에 spill) |
| **Callee-saved (비휘발성)** | `x19`–`x28`, `x29`(FP), `x30`(LR), `d8`–`d15` (하위 64b) | `x19`–`x28`, `x29`(FP), `x30`(LR), `d8`–`d15` | `rbx, rbp, r12`–`r15` (XMM 전부 휘발성!) | `rbx, rbp, rdi, rsi, r12`–`r15`, **`xmm6`–`xmm15` 전체(128b) 비휘발성!** |
| **플랫폼 특수 레지스터** | `x18` 플랫폼 정의(Linux에서는 일반 임시 레지스터로 취급) | **`x18` Apple 플랫폼 엄격 예약(절대 읽기/쓰기 가정 금지)**, `x29` 유효 프레임 레코드 강제 | `fs`/`gs` TLS 세그먼트 | `gs:[0x60]` TEB/PEB, `.pdata`/`.xdata` 언와인드 |

### 4.2 인자 개수(Arity)·반환값 복원 알고리즘

단일 함수 내부만 보면 레지스터가 인자인지 스크래치인지 모호할 수 있으므로, **Callee 증거 + Caller 증거 교차 검증**과 **표준 라이브러리 시그니처 DB**를 결합한다.

1. **표준 심볼 시그니처 테이블 (임베디드 ~250개)**:
   - 외부 import/stub 심볼(`malloc`, `calloc`, `memcpy`, `strlen`, `strcmp`, `printf`, `snprintf`, `open`, `read`, `write`, `pthread_create`, `__stack_chk_fail`, Win32 `CreateFileW`, `HeapAlloc`, Rust `alloc::alloc::alloc` 등)에 대해서는 정확한 시그니처와 `variadic` 플래그를 즉시 주입한다.
   - **특수 효과**: `printf(fmt, ...)` 같은 가변인자 함수는 포맷 문자열(`%d`, `%s`, `%lld`, `%f`) 리터럴을 `.rodata`/`__cstring`에서 파싱하면 호출 지점의 실제 인자 개수·타입을 100% 정확히 복원할 수 있다.
2. **Callee-Side Live-In 분석**:
   - 함수 진입 블록에서 쓰기(write) 이전에 읽기(read)가 발생한 ABI 인자 레지스터 집합 $R_{\text{live-in}}$을 구한다.
   - **연속성 정규화(Gap Closure)**: ABI 규칙상 3번째 인자(`x2`/`rdx`)가 사용되었는데 2번째(`x1`/`rsi`)가 미사용이면 `unused_arg1` 패딩 슬롯을 유지할지, 아니면 `x1`이 다른 위치/구조체 분할인지 체크한다. (Microsoft x64의 경우 위치 기반 슬롯 $k \in \{0,1,2,3\}$마다 정수 레지스터 vs XMM 레지스터 중 어느 쪽이 읽혔는지 확인하여 `int` vs `double` 구분).
   - **Apple ARM64 `x18` 필터링**: Mach-O 바이너리에서는 `x18` 읽기가 관찰되더라도 절대 함수 인자나 일반 변수로 승격하지 않고 플랫폼 접근으로 태깅한다.
   - **Win64 Shadow Space 정규화**: 함수 진입 시 `[rsp_entry + 8]`, `[+16]`, `[+24]`, `[+32]`에 `rcx/rdx/r8/r9`를 store하는 프롤로그 패턴(로컬 `-O0` 및 가변인자 함수에서 빈번)을 감지해 가짜 지역변수가 아니라 **인자 홈 슬롯(Home Slot)**으로 파라미터 이름(`arg0`..`arg3`)과 병합한다.
3. **Caller-Side 증거 교차 (Callsite Arity Intersection)**:
   - 내부 함수 $F$의 호출 지점들 $\{c_1, \dots, c_k\}$에서 호출 직전(다른 `Call` 이후) 정의된 ABI 인자 레지스터 집합의 교집합/최빈값을 이용해 Callee의 죽은 코드나 미사용 인자로 인한 과소/과대 추정을 보정한다.
4. **반환값(`void` vs 비-`void`) 판별**:
   - Callee의 모든 정상 `ret` 블록에서 반환 레지스터(`x0`/`v0` 또는 `rax`/`xmm0`)가 **함수 내부에서 새로 정의되었는지**(진입 시 값의 우연한 통과가 아닌지) 검사하고, 동시에 Caller들 중 단 하나라도 호출 직후 해당 레지스터를 재정의 없이 읽으면 비-`void`, Caller 전부가 읽지 않고 Callee도 반환 레지스터를 명시적으로 셋업하지 않았으면 `void`로 결정한다.

---

## 5. Stage 4: 제어흐름 구조화 알고리즘 비교 및 결정 (핵심 설계)

### 5.1 현대 제어흐름 구조화 알고리즘 비교

| 알고리즘 | 발표 / 1차 출처 | 원 구현 라이선스 | `goto` 억제율 | 코드 복제 · 부작용 | UI 주소 매핑(1:1 Provenance) | 순수 Rust v0.1 구현 난이도 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phoenix** | Schwartz et al., *USENIX Security 2013* | (BAP/angr `BSD-2-Clause` 재구현) | 중~상 (`-O0` 우수, `-O2`에서 최적화로 인한 가짜 `goto` 다수) | 복제 최소(tail/edge 가상화 시 일부) | 매우 우수 | **낮음** (~800–1,200 LOC) |
| **DREAM / DREAM++** | Yakdan et al., *NDSS 2015 / 2016* | 비공개(연구 프로토타입) + angr 부분 구현(`BSD-2-Clause`) | **100% gotoless** (이론상 `goto` 0) | **심각**: 상태/가드 불리언 플래그 변수(`v_cond`) 삽입, 조건식 지수적 팽창(BDD/SMT 필요) | 나쁨 (가짜 제어 변수로 원본 흐름과 괴리) | **매우 높음** (~3,000+ LOC + boolean/SMT 솔버) |
| **rev.ng Combing** | Gussoni et al., *ACM AsiaCCS 2020* | **`GPL-2.0`** (`revng/revng`) | 매우 높음 | 경로 정규화를 위해 **실제 코드 블록을 복제**("layered diamonds") | 나쁨 (한 명령어가 C 여러 줄에 복제되어 하이라이트 모호) | 높음 + **라이선스 비호환 (`GPL-2.0` 코드 참고/포팅 금지)** |
| **SAILR** | Basque et al., *USENIX Security 2024* | **`BSD-2-Clause`** (`angr/angr` `sailr.py`) | **최상** (Coreutils `-O2` 기준 의미 없는 *spurious goto* 최소화, 의도적 `goto`는 보존) | 역최적화(deoptimization) 적용으로 의미 보존 + 최소 복제 | **최상** (원본 C 구조와 가장 유사) | 중~상 (전체 GCC/Clang 역최적화 패스 수십 개 포함 시) |

### 5.2 v0.1 확정 설계: 클린룸 순수 Rust **`Phoenix + SAILR-Lite`**

**핵심 통찰** (`angr/angr`의 `sailr.py` 원 코드 검증 결과): SAILR는 Phoenix를 폐기한 별개 알고리즘이 아니라 **`PhoenixStructurer`를 기반으로 재귀 구조화 + 컴파일러 역최적화 패스 + 3단계 간선 가상화 휴리스틱(H1/H2/H3)을 얹은 알고리즘**이다. 또한 `rev.ng`가 `GPL-2.0`인 것과 달리 논문 수준 아이디어(역최적화 개념 및 `Phoenix` + `SAILR` 논문 공개 휴리스틱)는 `MIT OR Apache-2.0` 클린룸 순수 Rust로 깔끔하게 구현할 수 있다.

#### Phoenix + SAILR-Lite 동작 단계

```mermaid
flowchart LR
    R["Region CFG (Post-Order Loop Nesting)"] --> D1["1. Switch & Binary-Tree Recovery"]
    D1 --> D2["2. Short-Circuit && / || Collapsing"]
    D2 --> D3["3. Small Return & Shared-Tail Deopt"]
    D3 --> S["4. Recursive Schema Matcher\n(Seq / If-Else / While / DoWhile / Switch)"]
    S -->|"Unstructured Cycle or Multi-Exit"| H["5. SAILR H1/H2/H3 Edge Virtualization\n-> Break / Continue / Minimal Goto"]
    H -->|"Reduced Graph"| S
    S --> AST["Structured C AST"]
```

1. **재귀적 후위 순회 영역 구조화 (Recursive Phoenix Core)**:
   - Cooper–Harvey–Kennedy 도미네이터로 자연 루프(Natural Loop)를 식별해 **가장 안쪽 루프부터 바깥쪽 함수 루트까지** 재귀적으로 단일-진입(Single-Entry) 영역을 C AST 노드(`Seq`, `IfThen`, `IfThenElse`, `While`, `DoWhile`, `For`, `Switch`, `Break`, `Continue`, `Return`, fallback `Goto(LabelId)`)로 축약한다.
   - **시맨틱 보존 보증**: 어떤 경우에도 블록 실행 순서와 메모리/호출 부작용 순서를 바꾸지 않으며, 스키마 매칭이 실패하면 억지 코드 복제(DREAM 식 가짜 플래그 변수 남발) 대신 안전한 최소 `Goto`로 폴백한다.
2. **v0.1 필수 5대 컴파일러 역최적화 패스 (SAILR-Lite)**:
   - **(P1) 단락 평가(`&&` / `||`) & 조건부 실행 병합**:
     - 동일 성공 타깃 또는 동일 실패 타깃을 공유하는 연속 조건 분기 다이아몬드(예: `if (a) goto L_else; if (b) goto L_else;` → `if (!a || !b) goto L_else;` 또는 `if (a && b)`), 그리고 ARM64 `ccmp` 체인을 단일 복합 불리언 AST 표현식으로 병합한다.
   - **(P2) 작은 Return 블록 중복 허용 (Eager-Return Inversion)**:
     - 로컬 Clang 21 실측에서도 함수 끝 단일 `ret` 블록으로 점프하는 꼬리 분기가 빈번하다. 타깃 블록이 순수 반환(`return expr;` 또는 `return;`, 에필로그 제외 IR $\le 3$ ops)이면 공용 반환 블록으로의 점프(`goto ret_label`) 대신 각 분기에 `return expr;`를 직접 인라인한다. (SAILR 논문에서 spurious goto 감소 기여도가 가장 큰 패스 중 하나).
   - **(P3) 루프 형태 정제 (`while` / `do-while` / `for` + `break`/`continue`)**:
     - 컴파일러의 **Loop Rotation**(`-O2`가 `while`을 `if (cond) do { ... } while (cond)`로 변환)을 감지해 가드 `if`와 헤더 조건이 동치면 단일 `while (cond)`로 병합한다.
     - 루프 헤더에서 초기화 직전 정의되고 백에지 직전에 상수 스텝(`i += k`)으로 갱신되는 귀납 변수(Induction Variable)가 있으면 `for (init; cond; step)`로 승격한다.
     - 루프 탈출 직후 단일 후속 노드로 향하는 간선은 `break;`, 루프 헤더/래치로 직접 향하는 간선은 `continue;`로 치환해 `goto`를 제거한다.
   - **(P4) Switch 복원 (점프 테이블 + 이진 탐색 트리)**:
     - Stage 1에서 찾은 점프 테이블은 `Switch` 노드로 즉시 구조화한다.
     - 추가로, 로컬 Clang 21 `-O2` 실측(8-case)에서 확인된 **동일 변수 `v`에 대한 연속 `cmp` + `b.gt`/`b.eq` 이진 탐색 서브그래프**(리프들이 동일 exit 또는 return으로 수렴)를 탐지해 `switch (v) { case ... }`로 되돌린다.
   - **(P5) 제한적 공유 꼬리 복제 ($\le 4$ pure ops) + SAILR H1/H2/H3 엣지 가상화**:
     - 스키마 매칭이 교착(stuck)되면 제거(`goto`로 가상화)할 엣지 후보 $E_{\text{cand}}$를 **SAILR 논문 및 `sailr.py`에 검증된 3단 우선순위**로 정렬해 1개씩만 가상화한다:
       1. **H1 (최소 형제 진입 차수)**: 목적지 노드의 진입 차수(`in_degree(dst) - 1`)가 가장 적은 엣지를 우선 가상화 → 바깥쪽 `if` 스코프를 남기고 연쇄 가상화를 최소화.
       2. **H2 (최대 포스트-도미네이터 회복)**: 그래프 크기 제한(`|V| <= 50 && |E| <= 10`) 이내에서 엣지 제거 시 포스트-도미네이터 쌍(`postdom` edges) 수가 **최대가 되는** 엣지를 우선 선택 → 코드 선형성 극대화.
       3. **H3 (단순 Return 타깃 우선)**: 타깃이 단순 `return` 노드인 엣지를 우선 가상화(이후 P2 복제로 `goto` 자체가 사라질 확률이 높음).
       4. **Tie-breaker**: 결정론적 `(src.addr, dst.addr)` 오름차순(실행 간 재현성 100% 보장).
3. **v0.2 이관 항목**:
   - 난독화/제어흐름 평탄화(CFF) 역전, 거대 블록 일반 점프 스레딩(Jump Threading) 복제 역전, BDD/SMT 기반 불리언 식 최소화는 v0.2 확장 패스로 분리한다.

---

## 6. Stage 5: 심볼 디맹글링 (크레이트·라이선스 감사) & 기본 타입 추론

### 6.1 심볼 디맹글링 크레이트 및 라이선스 감사 (2026-12-03 crates.io 실측)

`AGENTS.md`의 **순수 Rust(Zero-C)** 및 **`MIT OR Apache-2.0` 호환성** 규칙에 따라 후보 크레이트들의 메타데이터와 실제 소스/빌드 스크립트를 1차 검증했다.

| 크레이트 | 최신 버전 (갱신일) | 라이선스 | 실제 구현 및 전이 의존성 | v0.1 채택 여부 |
| :--- | :--- | :--- | :--- | :--- |
| **`cpp_demangle`** | `0.6.0` (2026-11-15) | `MIT OR Apache-2.0` | **순수 Rust** (Itanium C++ ABI). 런타임 의존: `cfg-if ^1.0.0`만 존재 (`afl`은 optional `fuzz` 피처) | **채택 (필수)** |
| **`rustc-demangle`** | `0.1.28` (2026-07-08) | `MIT/Apache-2.0` | **순수 Rust** (Rust Legacy + v0). 일반 빌드 시 **전이 의존성 0개** | **채택 (필수)** |
| **`msvc-demangler`** | `0.11.0` (2025-02-06) | `MIT/NCSA` | **순수 Rust** (MSVC `??...` 심볼). 의존: `bitflags ^2`, `itoa ^1.0` (`MIT` 경로로 호환) | **채택 (필수)** |
| **`symbolic-demangle`** | `13.9.0` (2026-07-09) / `14.0.0-alpha.5` (2026-11-03) | `MIT` (Swift C++ 벤더 코드: `Apache-2.0 WITH LLVM-exception`) | `default = ["cpp", "msvc", "rust", "swift"]`. `build.rs` 검증 결과 **`swift` 피처가 `cc ^1.0.79`로 9개 C++17 파일(`vendor/swift/lib/Demangling/*.cpp`)을 컴파일함!** 또한 `symbolic-common`이 `debugid`, `memmap2`, `stable_deref_trait`, `uuid`를 끌어옴 | **기본 의존성 기각** (`default-features = false`로 써도 래퍼 오버헤드뿐이므로 직접 조합이 우월) |
| **`swift-demangle` / `swift_demangle`** | `0.0.2` (2024-10-04) | `MIT` (`eugenehp/swift-demangle`) | GitHub `src/demangle.rs` 직접 확인 결과 **순수 Rust가 아님!** `extern "C" { fn swift_demangle(...) }` 30줄 FFI 래퍼이며, 반환 `malloc` 포인터를 `free`하지 않고 `&'static str` 수명으로 캐스팅하는 **메모리 누수·미정의 동작(UB)** 보유 | **절대 기각** |

#### Objective-C 및 Swift 심볼 처리 전략 (v0.1)
- **Objective-C (`+[Class method:]`, `-[Class method:]`)**: 이미 가독성 있는 ASCII 셀렉터 문자열이므로 크레이트 없이 네이티브 정규화/파싱(메소드 시그니처 + 클래스명 추출). Mach-O `__objc_methname` / `__objc_classlist` 섹션 연동은 `objc_msgSend` 타깃 라벨링에 활용.
- **Swift (`$s...`, `_$s...`, `_T0...`, `_T...`)**:
  - v0.1 기본 빌드(Pure-Rust Strict): Swift 맹글링 접두사 탐지 및 모듈/엔티티 휴리스틱 프리뷰(예: `[swift] $s...`) 또는 추후 순수 Rust Swift 5 디맹글러(v0.2)로 연결되는 `DemangleBackend::Swift` 트레이트 경계만 정의한다.
  - 선택적 확장(Open Choice 2 참고): macOS 호스트 한정 런타임 `dlopen("/usr/lib/swift/libswiftDemangle.dylib")` opt-in 또는 Cargo non-default feature(`swift-demangle-cpp` → `symbolic-demangle` `features = ["swift"]`) 중 선택할 수 있도록 인터페이스를 분리한다.

### 6.2 기본 타입 추론 (TIE 영감 양방향 래티스 + Union-Find 솔버)

학술적 양대 축인 **TIE (Lee et al., NDSS 2011)**와 **Retypd (Noonan et al., PLDI 2016)** 중, v0.1은 **수 밀리초 응답 속도**와 **C 의사코드 즉시 가독성**을 위해 **TIE 기반 경량 양방향 래티스 + Union-Find 제약 솔버**를 채택하고, 다형성(polymorphic) 호출 그래프 및 재귀 타입(rational tree)을 푸는 Retypd 푸시다운 오토마타는 v0.2로 이관한다.

#### v0.1 타입 래티스 (`TypeLat`)

$$\top(\text{Unknown}<N>) \longrightarrow \begin{cases} \text{Bool} \\ \text{Int}(N, \text{Signed} \mid \text{Unsigned} \mid \text{UnknownSign}) \\ \text{Float}(32 \mid 64) \\ \text{Ptr}(\text{TypeId}) \longrightarrow \begin{cases} \text{CStr} \ (\text{Ptr}(\text{char})) \\ \text{Array}(\text{TypeId}, \text{Stride}) \\ \text{StructPtr}(\text{StructId}) \\ \text{FuncPtr}(\text{Sig}) \end{cases} \end{cases} \longrightarrow \bot(\text{RawBits}<N>)$$

#### 핵심 제약 수집 및 전파 규칙

1. **초기 시드 (Hard Constraints)**:
   - 상수 포인터가 `.rodata` / `__TEXT,__cstring` / `.rdata`를 가리키고, 해당 주소에서 ASCII/UTF-8 NUL 종료 문자열(`len >= 2`, 인쇄 가능 비율 $\ge 90\%$)이 확인되면 **`const char*` (`CStr`)** + 인라인 문자열 리터럴 주석/표현식(`"hello\n"`)으로 승격한다.
   - 함수 주소 또는 PLT/stub/vtable 슬롯을 가리키는 상수/호출 대상 → **`FuncPtr`**.
   - 알려진 외부 API 시그니처(`strlen(const char*)`, `malloc(size_t)` 반환 → `void*` 등)에서 역전파/순전파.
2. **연산자 기반 부호·부동소수점·너비 제약**:
   - `SDiv`, `SRem`, `AShr`, `SExt`, `SignedLt/Le/Gt/Ge` (`b.lt/b.ge/jl/jg`) → **`Signed` 정수**.
   - `UDiv`, `URem`, `LShr`, `ZExt`, `UnsignedLt/Le/Gt/Ge` (`b.lo/b.hi/jb/ja`) → **`Unsigned` 정수**.
   - `FAdd/FMul/FCmp` (`v0`/`xmm0` 레지스터 사용 포함) → **`Float32` / `Float64`**.
   - `Load(addr, width)` / `Store(addr, val, width)` → `addr`에 `Ptr(T_width)` 제약 부여.
3. **메모리 오프셋 패턴 기반 배열 vs 구조체 분기**:
   - **배열 (`Array(ElemT)`)**: 동일 베이스 포인터 `p`에 대해 변수 인덱스 `Load(p + i * stride + C)` 또는 루프 귀납 변수 증가(`p += stride`)가 관찰되면 `stride` 크기의 `ElemT` 배열(`p[i]`)로 추론.
   - **구조체 필드 오프셋 그룹핑 (`Struct(id)`)**: 동일 베이스 SSA 포인터 `p`에 대해 서로 다른 상수 오프셋 집합 $\{+0\ (\text{i32}), +8\ (\text{ptr}), +16\ (\text{u64})\}$에 걸친 `Load`/`Store`가 2개 이상의 필드에서 일관되게 나타나면 합성 구조체 `struct_K { int32_t field_0; void* field_8; uint64_t field_10; }`를 자동 생성하고 `*(uint64_t*)(p + 16)` 대신 **`p->field_10`**으로 출력한다.
4. **충돌 해결(Meet)**: 상충되는 제약(`Signed`와 `Unsigned` 동시 사용 등)은 `UnknownSign` 또는 C 캐스트를 최소화한 `uintN_t`/`intN_t`로 수렴하되, 포인터와 정수가 섞이면 포인터 우선순위를 높이고(`Ptr(T)`가 `Int(64)`보다 구체적), 복구 불가능한 다형성 슬롯만 $\bot(\text{RawBits}<N>)$ (`uint64_t` + explicit cast)로 안전 폴백한다.

---

## 7. `clang` 자동 회귀 오라클 설계 (AI 수렴 루프)

AI 워커들이 디컴파일러 패스를 수정할 때마다 정량 지표로 개선/퇴행을 자동 판정할 수 있도록 로컬 `clang` + 크로스 컴파일 코퍼스 기반 회귀 오라클(`hexveil-oracle`)을 구축한다.

### 7.1 로컬 Mac Studio 툴체인 실측 검증 결과

본 Mac Studio(`Apple M4 Max`, 16-core, 64GB RAM, `Darwin 25.5.0`, Docker `29.9.3` `linux/aarch64`)에서 `/tmp` 비파괴 빌드·링크 테스트를 직접 실행하여 즉시 가용한 타깃과 툴체인 함정을 확인했다.

| 타깃 포맷 | 검증된 로컬 커맨드 | 산출물 및 디버그 정보 상태 | 비고 및 주의사항 |
| :--- | :--- | :--- | :--- |
| **ARM64 Mach-O** (실행파일 + DWARF) | `clang -target arm64-apple-darwin -O{0,1,2,s} -g -c` → 링크 → `dsymutil` | 완전한 Mach-O + `.dSYM` (검증: `#functions: 2`, `#source variables: 6`) | **함정 발견**: `clang -g foo.c -o bin` 1단계 빌드 시 임시 `.o`가 삭제되어 `dsymutil`이 `#functions: 0`을 출력함. **반드시 2단계 `-c` 후 `dsymutil` 실행 필수!** |
| **x86_64 Mach-O** (실행파일 + DWARF) | `clang -target x86_64-apple-darwin -O{0,1,2,s} -g -c` → 링크 → `dsymutil` | 완전한 x86_64 Mach-O + `.dSYM` | Apple clang 21.0.0 내장 지원 |
| **x86_64 ELF** (동적/정적 실행파일 + DWARF) | `/opt/homebrew/bin/x86_64-linux-gnu-gcc -O{0,1,2,s} -g` / `clang -target x86_64-unknown-linux-gnu -c` | 완전한 ELF64 실행파일 (`with debug_info, not stripped`) 및 Clang `.o` | Homebrew `x86_64-linux-gnu-gcc 15.2.0` 사전 설치 확인됨 |
| **ARM64 ELF** (실행파일 + DWARF) | `docker run --rm -v ... rust:1.95 gcc -O{0,1,2,s} -g` / `clang -target aarch64-unknown-linux-gnu -c` | 완전한 ARM64 PIE ELF (`with debug_info, not stripped`) 및 Clang `.o` | 로컬 캐시된 `rust:1.95` (`gcc 14.2.0`, `rustc`) 즉시 사용 가능; `alpine:latest`로 `--platform linux/amd64` 에뮬레이션도 동작 확인됨 |
| **x86_64 PE/COFF** | `clang -target x86_64-pc-windows-msvc -c` / `-target x86_64-w64-mingw32 -c` | relocatable COFF `.obj` 생성 확인 | **주의**: 로컬에 `lld-link`/`x86_64-w64-mingw32-gcc`/`zig` 및 Windows SDK 헤더가 없어 완전한 `.exe`+`.pdb` 링크는 경량 Docker 빌더(`mingw-w64` + `lld`) 또는 `zig cc` 추가 필요 |
| **Rust (Mach-O / ELF)** | 로컬 `rustc 1.94.1` (`aarch64-apple-darwin`) + Docker `rust:1.95` (`aarch64-linux-gnu`) | Mach-O / ELF 디버그 바이너리 생성 가능 | `rustup target list --installed`는 현재 `aarch64-apple-darwin`만 설치됨 |

### 7.2 오라클 코퍼스 구성 (`bench/oracle/corpus/`)

코퍼스는 **35~50개 소스 파일 (약 250~400개 독립 함수)**로 구성하고, 각 소스를 `{-O0, -O1, -O2, -Os}` × `{unstripped(+DWARF/dSYM), stripped}` 조합으로 빌드한다.

1. **`01_cfg_branches/`**: 중첩 `if/else`, 다중 루프(`while`, `do-while`, `for`), `break`/`continue`, 단락 논리(`&&`, `||`, 삼항 연산자), 의도적 에러 처리 `goto cleanup;` (SAILR 철학 검증용).
2. **`02_switches/`**: 밀집 점프 테이블(`case 0..15`), 희소 스위치(이진 탐색 트리 유도), 오프셋 스위치(`case 100..112`), fallthrough 케이스, `default: abort()`(`noreturn`).
3. **`03_abi_calls/`**: 0~10개 인자(레지스터+스택 경계), 정수+FP 혼합(특히 Win64 위치 슬롯), `struct` 값/포인터 반환, 재귀/상호 재귀, tail-call 체인, 가변인자(`printf`/커스텀 `va_list`), `noreturn` 호출 후 데드코드 제거 검증.
4. **`04_arith_flags/`**: 부호 vs 무부호 비교(`int32` vs `uint32`, `int64` vs `uint64`), 상수 나눗셈/나머지(`/ 3`, `/ 7`, `% 5`, `% 10` — 매직 넘버 역산 검증), 비트필드/시프트/오버플로 플래그.
5. **`05_memory_types/`**: 1D/2D 배열 순회, 다중 오프셋 `struct` 접근(포인터·정수·배열 필드 혼합), 연결 리스트 순회, C-문자열(`strlen`/`strcmp`/리터럴) 참조, `const` 글로벌 테이블.
6. **`06_cpp_rust/`**: C++ 클래스 메서드/가상 함수/예외(`throw` → `noreturn` 전파)/Itanium 맹글링, Rust `Result`/`match`/패닉(`core::panicking`)/v0 맹글링.
7. **`07_real_micro/`** (모두 `MIT`/`BSD`/Public Domain 소형 알고리즘): CRC32, SHA-256, FNV-1a/SipHash, 최소 JSON 토크나이저, 이진 탐색 트리, 허프만 디코더.

### 7.3 정답지(Ground-Truth) 추출 파이프라인

오라클 채점기(`hexveil-oracle`, 순수 Rust)는 **Stripped 바이너리**를 `hexveil`에 입력하고, 아래 3개 소스에서 **정답지(`ground_truth.json`)**를 구축해 자동 대조한다:

1. **DWARF / PDB 파서 (`gimli 0.34.0`, `pdb2 0.11.0` — 둘 다 `MIT OR Apache-2.0`)**:
   - 참고: `crates.io` 검증 결과 기존 `pdb 0.8.0`은 2022년 이후 정체되어 있으므로, 2026-10-20에 갱신된 활성 포크 `pdb2 0.11.0`을 사용한다.
   - 추출 항목: 실제 함수 시작/끝 주소 범위(`DW_TAG_subprogram`, 인라인 제외), 파라미터 개수·이름·타입(`DW_TAG_formal_parameter`), 지역 변수, 반환 타입, 행 번호-라인 매핑.
2. **Unstripped 바이너리 & 재배치 기반 CFG/Callgraph 정답지**:
   - Unstripped 바이너리에서 심볼 경계, 직접 호출 대상, 점프 테이블 데이터 섹션 슬롯을 추출하고, `clang -S -emit-llvm` IR(`.ll`)의 블록/분기 수와 교차 검증해 각 함수의 참조 기본 블록 시작 주소 집합과 CFG 에지 집합을 생성한다.
3. **원본 소스 AST (`clang -Xclang -ast-dump=json`)**:
   - 각 소스 함수의 원본 맥케이브 순환 복잡도($M_{\text{src}} = E - N + 2$ 또는 결정 지점 $+ 1$), 원본 코드에 의도적으로 쓰인 `goto` 개수($G_{\text{src}}$), 원시 `if`/`for`/`while`/`switch` 개수를 기록한다.

### 7.4 채점 지표, 합격 게이트(v0.1) 및 기계 판독 JSON 계약

| 지표 키 (`metrics.*`) | 산출 공식 및 비교 기준 | v0.1 목표 게이트 (`-O0` / `-O2`) |
| :--- | :--- | :--- |
| `func_boundary_f1` | Stripped 복원 함수 $[s, e)$와 Unstripped/DWARF 함수 구간 간 정밀도·재현율 F1 (정확한 엔트리 + 끝 주소 허용오차 $\le$ 패딩 정렬) | $\ge 0.99$ / $\ge 0.96$ |
| `cfg_block_recall` | 참조 CFG 기본 블록 엔트리 주소 중 `hexveil`이 누락 없이 복원한 비율 (점프 테이블 포함) | $\ge 0.99$ / $\ge 0.95$ |
| `cfg_edge_recall` | 참조 CFG $(u \to v)$ 에지 중 정확히 복원된 비율 (Tail-Call 및 `noreturn` 컷 포함) | $\ge 0.98$ / $\ge 0.94$ |
| `callgraph_edge_f1` | `(caller, callee)` 직접 호출 및 Tail-Call 에지 F1 | $\ge 0.99$ / $\ge 0.96$ |
| `abi_arity_accuracy` | 인자 개수(Arity) 일치율 + `void` vs 비-`void` 반환 판별 일치율 | $\ge 0.97$ / $\ge 0.92$ |
| `branch_cond_accuracy` | 조건 분기의 부호(`signed`/`unsigned`) 및 피연산자 너비(`32`/`64`bit)가 DWARF/IR 정답과 일치하는 비율 | $\ge 0.95$ / $\ge 0.90$ |
| `spurious_goto_per_fn` | SAILR 기준 함수당 가짜 `goto` 수: $\max(0, G_{\text{decomp}} - G_{\text{src}})$의 평균 (의도적 `goto` 제외) | $\le 0.05$ / $\le 0.35$ |
| `cyclomatic_ratio` | $M_{\text{decomp}} / M_{\text{src}}$ 중앙값 (과도한 코드 복제 시 $> 1.5$로 급등하므로 블로트 감시기 역할) | $0.95 \le r \le 1.15$ / $\le 1.35$ |
| `c_syntax_validity_rate` | 합성 타입 프리앰블(`uint8_t..uint64_t`, `struct_K` 전방선언, 외부 함수 선언)을 붙여 `clang -fsyntax-only` 통과 비율 | $1.00$ (100% 필수) |
| `placeholder_failures` | 출력 C 코드 내 `TODO`, `UNIMPL`, `???`, 미해석 레지스터 원시 덤프 개수 | **`0` (무조건 0)** |

#### 기계 판독 JSON 스키마 예시 (`oracle-report.v1.json`)

```json
{
  "schema_version": "oracle-report.v1",
  "commit": "abcdef12",
  "timestamp_utc": "2026-12-03T14:20:00Z",
  "host_arch": "arm64-darwin",
  "aggregates": {
    "total_binaries": 24,
    "total_functions": 312,
    "by_opt_level": {
      "O0": {
        "func_boundary_f1": 0.994,
        "cfg_block_recall": 0.996,
        "cfg_edge_recall": 0.991,
        "abi_arity_accuracy": 0.981,
        "branch_cond_accuracy": 0.968,
        "spurious_goto_per_fn": 0.02,
        "cyclomatic_ratio_median": 1.00,
        "c_syntax_validity_rate": 1.0,
        "placeholder_failures": 0
      },
      "O2": {
        "func_boundary_f1": 0.971,
        "cfg_block_recall": 0.964,
        "cfg_edge_recall": 0.952,
        "abi_arity_accuracy": 0.936,
        "branch_cond_accuracy": 0.918,
        "spurious_goto_per_fn": 0.24,
        "cyclomatic_ratio_median": 1.12,
        "c_syntax_validity_rate": 1.0,
        "placeholder_failures": 0
      }
    }
  },
  "regressions": [],
  "worst_functions": [
    {
      "binary": "02_switches_arm64_O2_stripped",
      "func": "sw_sparse_jump",
      "addr": "0x100003a40",
      "spurious_gotos": 2,
      "missing_edges": 1,
      "reason": "indirect_jump_guard_not_folded"
    }
  ]
}
```

#### AI 워커 수렴 루프 (Hill-Climbing Workflow)
1. `hexveil-oracle build --corpus bench/oracle/corpus --out target/oracle-bin` (로컬 Mach-O + x86_64 ELF + Docker ARM64 ELF 빌드 및 DWARF/AST 정답지 캐시).
2. `hexveil-oracle run --hexveil target/release/hexveil --out current.json`.
3. `hexveil-oracle compare baseline.json current.json --max-drop 0.002` → 어떤 지표든 허용 오차(`0.002`) 이상 하락하거나 `placeholder_failures > 0`이면 0이 아닌 종료 코드 반환, 최악 함수 `worst_functions` 목록을 출력해 다음 에이전트 수정 타깃으로 즉시 제시.

---

## 8. 속도·메모리 공개 벤치마크 프로토콜 (vs Ghidra & radare2/rizin)

공개 전환(`Public`) 시 제시할 벤치마크는 공정성 논란을 원천 차단해야 한다. 로컬 환경 실사 결과 **Ghidra 12.2**와 **radare2 6.1.6**이 모두 설치되어 있으며, 특히 Ghidra의 프로세스 구조에서 흔히 빠뜨리는 **메모리 측정 함정**을 식별했다.

### 8.1 로컬 비교 도구 실사 결과 및 공정성 설정

1. **Ghidra 12.2 (`/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless`, `Apache-2.0`)**:
   - 로컬 실행 확인: 시스템 기본 `java` 경로는 비어 있으나, `JAVA_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home` (`OpenJDK 25.0.5.0.3`) 설정 시 `analyzeHeadless`가 정상 기동함을 확인했다.
   - **`analyzeHeadless` 스크립트 직접 검사에서 발견된 핵심 사실**:
     - 기본 힙 한도가 **`MAXMEM_DEFAULT=2G`** (`GHIDRA_HEADLESS_MAXMEM`로 재정의 가능)이고 JVM 스레드가 `-XX:ParallelGCThreads=2 -XX:CICompilerCount=2`로 제한된다. Tier 3(141~184MB) 바이너리를 2GB 기본값으로만 돌리면 GC 스래싱/OOM이 발생할 수 있으므로, 공정한 공개 벤치마크에서는 **Ghidra 기본값(`2G`)**과 **튜닝값(`GHIDRA_HEADLESS_MAXMEM=8G`)** 두 행을 모두 보고한다.
     - Ghidra 디컴파일러는 Java 프로세스 외부에 **네이티브 C++ 자식 프로세스**(`/opt/homebrew/Cellar/ghidra/12.2/libexec/Ghidra/Features/Decompiler/os/mac_arm_64/decompile`, 3.2MB)를 띄운다. 따라서 부모 Java PID의 RSS만 재면 Ghidra 메모리가 심각하게 과소 측정된다!
     - 디컴파일 측정 스크립트는 Jython 오버헤드를 배제하기 위해 **순수 Java `GhidraScript`**로 작성하고, `DecompInterface` 인스턴스를 함수마다 새로 띄우지 않고 **세션당 1회만 열어 재사용**해야 공정하다.
2. **radare2 6.1.6 (`/opt/homebrew/bin/radare2`, `r2`)**:
   - 로컬 실행 확인: `radare2 6.1.6 +0 abi:107 @ darwin-arm_64` 정상 동작(`r2 -q -c 'aaa; afl; q'` 실행 확인).
   - `pd:?` 확인 결과 내장 `pdc`(유사 C 디스어셈블리)만 탑재되어 있고 `r2ghidra`(`pd:g`)나 `rizin`/`rz-bin`은 로컬에 설치되어 있지 않다.
   - 공정성 원칙: `r2`는 **`aa` (빠른 분석)**과 **`aaa` (전체 분석)**를 분리 측정하고, `pdc`는 SSA 기반 디컴파일러가 아님을 명시한다. 공개 CI Docker 이미지에는 선택적으로 `rizin`(`LGPL-3.0`) 및 `r2ghidra`/`rz-ghidra`를 추가해 동일 Sleigh 백엔드 기준 비교까지 확장할 수 있다.

### 8.2 3-Tier 재현 가능 워크로드 매트릭스

이 머신과 CI Docker에서 실제 존재 및 크기를 검증한 바이너리 계층:

| Tier | 목적 | macOS (ARM64 Mach-O 로컬 실측 후보) | Linux (ELF Docker / 크로스 후보) |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Small, ~1–2 MB)** | 인터랙티브 CLI/라이브러리 응답성 | `cargo-clippy` (`1.1 MB`), `libr_anal.6.1.6.dylib` (`1.4 MB`), 오라클 C 번들 (`~1.5 MB`) | `x86_64-linux-gnu-gcc` 빌드 오라클 번들 (`~1.5 MB`) |
| **Tier 2 (Medium, 12–30 MB)** | 중형 실무 애플리케이션 | `clippy-driver` (`12 MB`), `cargo` (`30 MB` thin ARM64 Mach-O) | Docker `rust:1.95` 내 `cargo` (ARM64 ELF) |
| **Tier 3 (Large Stress, 135–185 MB)** | 100MB+ < 1s 로드·인덱싱 게이트 | `lipo -thin arm64 /Library/Developer/CommandLineTools/usr/bin/clang` (**`141,373,024` B / 134.8 MiB**), `x86_64` 슬라이스 (**`149,266,704` B / 142.4 MiB**), `librustc_driver-*.dylib` (`184 MB`) | Docker `rust:1.95` 내 `librustc_driver-*.so` (ARM64 ELF) |

> **참고**: 로컬 `/Library/Developer/CommandLineTools/usr/bin/clang`은 277MB Universal(Fat) 바이너리이므로, 단일 아키텍처 공정 비교를 위해 벤치마크 전 `lipo -thin arm64`로 추출한 141.4MB 슬라이스(및 SHA-256 해시 고정)를 사용한다.

### 8.3 4개 벤치마크 스테이지 (B1–B4) 및 실행 커맨드

| Stage | 측정 범위 | `hexveil` | Ghidra 12.2 Headless | radare2 6.1.6 (`r2`) |
| :--- | :--- | :--- | :--- | :--- |
| **B1: Cold Load & Parse** | 파일 오픈 + 헤더/섹션/심볼/reloc 파싱(분석 X) | `hexveil bench-load <bin> --json` | `analyzeHeadless <tmp_proj> Bench -import <bin> -noanalysis -readOnly -deleteProject` | `r2 -e bin.cache=true -q -c 'iI;iS;is;q' <bin>` |
| **B2: Full Auto-Analysis** | 전체 함수 경계 + 디스어셈블리 + CFG + Xrefs 구축 | `hexveil index <bin> --threads <1\|N> --json` | `analyzeHeadless <tmp_proj> Bench -import <bin> -readOnly -deleteProject -postScript DumpStats.java` (선택적 분석기 가감 금지, 기본 전체 분석기 유지) | `r2 -q -c 'aa;aflc;q'` 및 `r2 -q -c 'aaa;aflc;q'` 분리 기록 |
| **B3: Top-50 Decompile** | **동일한 50개 함수 주소 목록(`top50.txt`: 코드 크기/블록 수 상위 50개)** 디컴파일 | `hexveil decompile --addrs @top50.txt <bin>` | `-process` 또는 `-import` 후 단일 `DecompInterface` 루프(`BenchTop50.java`, timeout 30s/fn) | `r2 -q -c 'aaa; .(top50_pdc.r2); q'` (또는 `r2ghidra` 시 `pd:g`) |
| **B4: Peak Memory (전체 프로세스 트리)** | 프로세스 그룹 내 모든 자식(`decompile` C++ 포함) 합산 피크 메모리 | Linux cgroup v2 `memory.peak` + macOS `footprint`/PGID RSS | **Linux cgroup v2 `memory.peak` (공식)** + macOS PGID 합산 샘플러(`ps -o rss= -g <pgid>` 20ms 주기) | 동일 PGID / cgroup 계측 |

#### macOS vs Linux 메모리 계측 단위 함정 방지 규칙
- 로컬 확인 결과 macOS `/usr/bin/time -l`의 `maximum resident set size`와 `peak memory footprint`는 **바이트(bytes)** 단위인 반면, GNU `/usr/bin/time -v`의 `Maximum resident set size`는 **KiB** 단위다. 모든 하네스 파서는 OS별로 단위를 정규화하여 JSON에 `peak_rss_bytes` 및 `peak_footprint_bytes`로 통일 저장한다.
- Ghidra처럼 외부 네이티브 자식 프로세스를 스폰하는 경우 `/usr/bin/time -l` 단일 수치만 쓰면 부모 JVM만 잡힐 수 있으므로, **공식 공개 수치는 Linux Docker `cgroup v2` (`memory.peak`)에서 측정**하고, macOS 로컬 실행 시에는 반드시 **프로세스 그룹(`pgid`) 전체 RSS 합산 샘플링(20ms) + `footprint`**를 병행한다.

### 8.4 통계·재현성 규율
- **Warmup & 반복**: 디스크 페이지 캐시 편차를 통제하기 위해 1회 워밍업 후 **5회 측정(Cold filesystem 캐시는 별도 표기 가능)**하고 **중앙값(Median), IQR, p95**를 보고한다.
- **스레드 명시**: `hexveil`의 단일 스레드(`RAYON_NUM_THREADS=1`)와 전체 코어(`RAYON_NUM_THREADS=16`) 수치를 반드시 따로 표기해 Ghidra(`ParallelGCThreads=2`, 분석 스레드) 및 단일 스레드 `r2`와의 비교를 투명하게 공개한다.
- **환경 매니페스트**: CPU 모델, OS 커널, RAM, 각 바이너리 SHA-256 및 슬라이스 크기, 도구 버전/플래그 전체를 `bench-manifest.json`에 함께 커밋한다.

---

## 9. 미결 선택지 및 후속 작업 전달 사항 (`/to-spec` · `#5` 스파이크)

코어 스파이크([#5](https://github.com/JungHoonGhae/binstudio/issues/5)) 및 본 스펙(`/to-spec`) 진입 전 조율이 필요한 열린 선택지 4건:

1. **PE `.exe` + `.pdb` 오라클 크로스 컴파일러 선택**:
   - *옵션 A*: Docker 빌더 이미지(`debian:bookworm-slim` + `mingw-w64` + `lld`)로 ELF/PE 통합 생성.
   - *옵션 B*: 로컬에 `zig` (`zig cc`)를 설치해 Docker 없이 단일 커맨드로 Mach-O/ELF/PE 3종 크로스 컴파일 통일.
2. **Swift 심볼 디맹글링 정책**:
   - *옵션 A (순수 Rust 엄수)*: v0.1은 Swift 접두사 식별 + 원시 심볼 표기만 제공하고 순수 Rust Swift 5 파서는 v0.2에서 자체 구현.
   - *옵션 B*: macOS 실행 환경 한정으로 시스템 `/usr/lib/swift/libswiftDemangle.dylib` 동적 로드를 opt-in 보조기로 허용.
   - *옵션 C*: `symbolic-demangle/swift` C++ 피처를 Cargo non-default feature로 분리 제공.
3. **표현식 폴딩(Expression Folding) 복잡도 예산**:
   - `C AST` 한 줄의 최대 연산자 깊이(예: `max_expr_depth = 4`, `max_line_chars = 100`)를 몇으로 설정할 때 인간 분석가와 MCP AI 에이전트(토큰 효율·추론 정확도) 양쪽에서 가장 높은 점수를 얻는지 `#5` 스파이크에서 AB 테스트 필요.
4. **공개 벤치마크 대상에 `rizin` / `r2ghidra` 포함 여부**:
   - 로컬 설치된 `radare2 6.1.6`(`pdc`) + `Ghidra 12.2`만으로 v0.1 공개 벤치마크를 치를지, 아니면 Docker 벤치마크 러너에 `rizin` (`LGPL-3.0`) + `rz-ghidra`를 포함해 동일 Sleigh 기반 C 디컴파일 출력 속도까지 정면 비교할지 결정 필요.

---

## 10. 1차 참고 문헌 및 출처 (Primary Sources)

### 학술 논문 및 오픈소스 참조 구현
1. **Phoenix**: Edward J. Schwartz, JongHyup Lee, Maverick Woo, David Brumley, *"Native x86 Decompilation Using Semantics-Preserving Structural Analysis"*, USENIX Security Symposium 2013.
2. **DREAM**: Khaled Yakdan, Sebastian Eschweiler, Elmar Gerhards-Padilla, Matthew Smith, *"No More Gotos: Decompilation Using Pattern-Independent Control-Flow Structuring and Semantics-Preserving Transformations"*, NDSS 2015.
3. **rev.ng Comb**: Andrea Gussoni, Alessandro Di Federico, Pietro Fezzardi, Giovanni Agosta, *"A Comb for Decompiled C Code"*, ACM AsiaCCS 2020 (`revng/revng`, `GPL-2.0`).
4. **SAILR**: Zion Leonahenahe Basque et al., *"Ahoy SAILR! There is No Need to DREAM of C: A Compiler-Aware Structuring Algorithm for Binary Decompilation"*, USENIX Security Symposium 2024; `angr/angr` (`BSD-2-Clause`) `angr/analyses/decompiler/structuring/sailr.py`.
5. **Braun SSA**: Matthias Braun, Sebastian Buchwald, Sebastian Hack, Roland Leißa, Christoph Mallon, Andreas Zwinkau, *"Simple and Efficient Construction of Static Single Assignment Form"*, Compiler Construction (CC) 2013, Karlsruhe Institute of Technology.
6. **Cytron SSA**: Ron Cytron, Jeanne Ferrante, Barry K. Rosen, Mark N. Wegman, F. Kenneth Zadeck, *"Efficiently Computing Static Single Assignment Form and the Control Dependence Graph"*, ACM TOPLAS 1991.
7. **Dominators**: Keith D. Cooper, Timothy J. Harvey, Ken Kennedy, *"A Simple, Fast Dominance Algorithm"*, Rice University 2001.
8. **Type Inference (TIE / Retypd)**:
   - JongHyup Lee, Thanassis Avgerinos, David Brumley, *"TIE: Principled Reverse Engineering of Types in Binary Programs"*, NDSS 2011.
   - Matt Noonan, Alexey Loginov, David Cok, *"Polymorphic Type Inference for Machine Code (Retypd)"*, ACM PLDI 2016.
9. **Magic-Number Division**: Torbjörn Granlund, Peter L. Montgomery, *"Division by Invariant Integers using Multiplication"*, PLDI 1994; Henry S. Warren Jr., *Hacker's Delight*.

### 공식 ABI 명세서
- **AAPCS64**: ARM Architecture Procedure Call Standard for 64-bit (`ARM-software/abi-aa`, `aapcs64.rst`).
- **Apple Darwin ARM64**: Apple Developer Documentation, *"Writing ARM64 code for Apple platforms"*.
- **System V AMD64**: `x86-psABIs/x86-64-ABI` (GitLab).
- **Microsoft x64**: Microsoft Learn, *"x64 calling convention"*.

### 크레이트 및 로컬 도구 검증 출처 (2026-12-03 확인)
- `crates.io`: `cpp_demangle v0.6.0` (`MIT OR Apache-2.0`), `rustc-demangle v0.1.28` (`MIT/Apache-2.0`), `msvc-demangler v0.11.0` (`MIT/NCSA`), `symbolic-demangle v13.9.0` (`MIT`, `getsentry/symbolic/symbolic-demangle/build.rs`), `swift-demangle v0.0.2` (`MIT`, `eugenehp/swift-demangle/src/demangle.rs`), `gimli v0.34.0` (`MIT OR Apache-2.0`), `pdb2 v0.11.0` (`MIT OR Apache-2.0`).
- 로컬 바이너리/도구 문서: `/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless` 및 `analyzeHeadlessREADME.md`, `radare2 6.1.6`, `Apple clang 21.0.0`, `x86_64-linux-gnu-gcc 15.2.0`, Docker `rust:1.95`.
