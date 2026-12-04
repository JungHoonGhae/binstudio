# GPU 네이티브 3패널 UI 프레임워크 및 AI-First MCP/CLI 코어 경계 설계

- **Related Issue**: `JungHoonGhae/binstudio#4` (`wayfinder:research`)
- **Date**: `2026-12-03`
- **Target License**: `MIT OR Apache-2.0` (모든 직접·전이 런타임 의존성 호환성 검증 필수)
- **Primary Source Verification**: `crates.io` API v1 및 각 프로젝트 공식 GitHub 저장소의 `Cargo.toml` / `LICENSE` / 소스 코드 직접 조회(`2026-12-03` 기준)

---

## Executive Summary (핵심 결론 요약)

`hexveil` v0.1의 60fps GPU 네이티브 3패널 스튜디오(CFG 그래프, 1M+ 라인 가상화 디스어셈블리, C 의사코드 + 심볼 사이드바)와 동시 실행 AI-First MCP/CLI 백엔드를 위해 1차 소스를 검증한 최종 아키텍처 결정은 다음과 같다.

| 영역 | 최종 채택 기술 | 버전 / 라이선스 | 핵심 채택 근거 |
|---|---|---|---|
| **GPU UI 프레임워크** | **`eframe` + `egui` + `egui-wgpu`** (`wgpu` 백엔드, **`default_fonts` 비활성화**) | `0.38.0` / `MIT OR Apache-2.0` (`wgpu 30.0.2`) | 순수 `MIT OR Apache-2.0`, Metal/Vulkan/DX12 지원, `egui::Scene` + `Painter` 60fps 제어, `ScrollArea::show_rows` 기반 1M+ 라인 가상화, `harfrust`+`skrifa`+`vello_cpu`+`fontique` 한국어/CJK 폴백 및 `egui-winit` IME 완비. (※ `epaint_default_fonts`의 `Ubuntu-font-1.0` 배제를 위해 `default-features = false` 필수) |
| **패널 도킹** | **`egui_tiles`** | `0.19.0` / `MIT OR Apache-2.0` | Rerun 유지보수, `#[forbid(unsafe_code)]`, `egui ^0.38.0` 즉시 호환, N-way 분할·그리드·탭 레이아웃 및 `Behavior` 커스터마이징 지원 |
| **CFG 레이아웃 & 라우팅** | **자체 순수 Rust 모듈 `hexveil-cfg-layout`** (~500–700 LOC) | 내부 크레이트 (`MIT OR Apache-2.0`) | 기존 크레이트(`rust-sugiyama 0.4.0`, `layout-rs 0.1.3`)는 역방향 엣지 정보 손실 및 직교 포트/채널 라우팅 미지원. 전용 Sugiyama 5단계 + 직교 인터벌 채널 라우터 + 3단계 LOD로 500+ 노드 60fps 보장 |
| **공유 반응형 DB (`HexDb`)** | **`Arc<BinaryIndex>` + `ArcSwap<OverlaySnapshot>` + `parking_lot::Mutex` 라이터** | `arc-swap 1.9.5`, `parking_lot 0.13.0` (`MIT OR Apache-2.0`) | 60fps UI 스레드는 wait-free 스냅샷 읽기, MCP/UI 배치 쓰기는 단일 라이터 원자적 CoW 스왑 + `tokio::sync::broadcast` + `egui::Context::request_repaint()`로 <16.6ms 실시간 동기화 |
| **영속 프로젝트 포맷 (`.hxv`)** | **JSONL Append-Only WAL (`.hxv`)** (`SHA-256` + `RVA` 키) | `serde 1.0.229`, `serde_json 1.0.154`, `sha2 0.11.3` (`MIT OR Apache-2.0`) | v0.1 순수 Rust·무 C 의존성, ASLR 독립적 RVA 주소 지정, 원자적 배치 트랜잭션·언두·Git diff 용이 (v0.2 로컬 분석 캐시 `.hxv-cache`는 `redb 5.0.1` 선택) |
| **MCP 서버 SDK** | **`rmcp` + `rmcp-macros`** (+ `axum` Streamable HTTP) | `3.12.1` / `Apache-2.0` (`axum 0.8.9` / `MIT`) | 공식 Rust MCP SDK(MCP `2026-07-28` / `2025-11-25`), `#[tool]`/`schemars 1.2.3` 자동 스키마, 헤드리스 `stdio` 및 GUI 내장 `127.0.0.1` Streamable HTTP 동시 지원 |
| **CLI 파서 & 헤드리스 경계** | **`clap`** (`hexveil-db` / `hexveil-mcp` / `hexveil-cli` 무 GPU) | `4.6.10` / `MIT OR Apache-2.0` | 코어·MCP·CLI 크레이트에서 `wgpu`/`winit`/`eframe` 의존성을 완전히 분리해 SSH/CI 헤드리스 실행 및 빠른 컴파일 확보 |

### 라이선스 컴플라이언스 요약 (`MIT OR Apache-2.0` 정책 기준)

- `hexveil` 저장소 자체의 소스 코드는 `MIT OR Apache-2.0`으로 배포한다.
- Rust 생태계에서 `Apache-2.0` 단독 크레이트(`rmcp`, `winit`, `accesskit_winit`), `MIT` 단독 크레이트(`harfrust`, `axum`, `dashmap`, `schemars`), `Unlicense OR MIT`(`jiff`)는 **배포 바이너리 관점에서 `Apache-2.0` 조건을 준수하면 `MIT OR Apache-2.0` 프로젝트와 완전히 양립**한다(단, `hexveil` 소스 파일은 `MIT OR Apache-2.0` 유지).
- 반면 **카피레프트(`GPL-3.0`) 및 비-OSI 폰트 라이선스**는 절대 유입을 차단한다:
  1. **`slint 1.19.1`**: `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` → **부적격(Disqualified)**.
  2. **Zed UI/에디터 크레이트(`crates/ui`, `crates/editor`, `crates/workspace`, `crates/zed`)**: **`GPL-3.0-or-later`** → **사용 불가**. (`gpui` 프레임워크 코어는 `Apache-2.0`이나 패키징·안정성 문제로 기각, 1.2절 상세 감사 참조.)
  3. **`epaint_default_fonts 0.38.0`**: `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` — 번들된 `Ubuntu-Light.ttf`의 `Ubuntu-font-1.0`(비-OSI)이 `eframe`/`egui` 기본 피처(`default_fonts`)로 딸려 들어옴 → **`default-features = false`로 완전 배제 필수**.

---

## 1. GPU 네이티브 3패널 UI 프레임워크 비교 감사

### 1.1 `eframe 0.38` + `egui 0.38` + `egui_tiles 0.19` (`wgpu 30`)

#### 최신 버전·MSRV·GPU 백엔드 실태
- `egui`, `eframe`, `egui-wgpu`, `egui-winit`, `epaint`, `egui_extras`, `egui_system_font_provider`는 모두 **`0.38.0`** (`2026-12-01` 게시, `MIT OR Apache-2.0`, **MSRV `1.95`**)으로 버전이 동기화되어 있다.
- 로컬 환경 점검 결과 `1.95.0-aarch64-apple-darwin` 툴체인이 이미 설치되어 있으며, 기본 툴체인(`1.94.1`)이 아닌 `1.95.0`을 `rust-toolchain.toml`로 명시 고정하면 MSRV 이슈가 없다.
- `eframe`은 `wgpu` 피처 활성 시 `egui-wgpu 0.38.0` → **`wgpu 30.0.2`** (`MIT OR Apache-2.0`, 전이 의존성 `naga 30.0.2`, `wgpu-hal 30.0.2`, `ash 0.38.0+1.3.281` 모두 `MIT OR Apache-2.0`)를 사용한다.
  - macOS **Metal**, Linux **Vulkan** (`wayland` / `x11` 피처 포함), Windows **DX12/Vulkan**을 단일 코드베이스로 지원한다. OpenGL(`glow`) 피처는 비활성화해 GPU 파이프라인을 `wgpu`로 단일화한다.

#### 텍스트 셰이핑·한국어/CJK 폰트·IME 지원 (`2026` 0.38 기준)
과거 `egui`의 `ab_glyph` 한계는 `0.38.0`에서 완전히 교체되었다. `crates/epaint/Cargo.toml` 직접 확인 결과:
- **텍스트 셰이핑 & 래스터화**: `harfrust 0.16.2` (`MIT`, 순수 Rust HarfBuzz 포팅) + `skrifa 0.50.0` (`MIT OR Apache-2.0`, Google Fontations) + `font-types 0.12.7` (`MIT OR Apache-2.0`) + `vello_cpu 0.4.0` (`Apache-2.0 OR MIT`)를 기본 내장한다.
- **한국어/CJK 시스템 폰트 폴백**: `egui_system_font_provider 0.38.0` (`MIT OR Apache-2.0`)는 `fontique` (`0.13.0` in egui workspace / `0.14.0` latest, `Apache-2.0 OR MIT`, `features = ["system", "fontconfig-dlopen"]`), `sys-locale 0.3.2`, `unicode-script 0.5.9`, `poll-promise 0.3.0`을 사용한다.
  - 앱 시작 시 백그라운드 스레드에서 시스템 폰트를 열거하고, 누락 글리프(한국어·한자·일어·특수기호)가 등장하면 OS 네이티브 API(macOS CoreText, Windows DirectWrite, Linux `dlopen` fontconfig — 빌드 타임 `libfontconfig-dev` 헤더 불필요)로 폰트를 메모리 맵(`mmap`)해 복사 비용 없이 온디맨드 주입한다.
- **IME(한국어 입력기) 실태**: `crates/egui-winit/src/lib.rs`의 `on_ime` 및 `ViewportCommand::IMERect` 구현을 확인한 결과, `winit::event::Ime::{Enabled, Disabled, Preedit, Commit}` 처리와 함께 **macOS 내장 한국어 IME 조합(`Preedit`) 중 `active_range_bytes` 엣지케이스를 명시적으로 처리**하는 코드가 반영되어 있으며 `set_ime_cursor_area`로 후보창 위치도 추적한다.

#### [주의] `epaint_default_fonts` 라이선스 함정 및 제거 방법
`crates/epaint_default_fonts/Cargo.toml` 직접 확인 결과:
```toml
license = "(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0"
```
`default_fonts` 피처는 `Ubuntu-Light.ttf` (`Ubuntu-font-1.0`, 비-OSI 라이선스), `Hack-Regular.ttf`, `NotoEmoji-Regular.ttf`, `egui-icons.ttf` (`OFL-1.1`)를 `include_bytes!`로 바이너리에 포함한다.

**완화책(필수 적용)**: `eframe`, `egui`, `epaint`에 **`default-features = false`**를 적용해 `default_fonts`를 완전히 끄고, `system_fonts` 피처만 활성화한 뒤 필요 시 `Apache-2.0` 라이선스의 고정폭 폰트(예: `Roboto Mono`) 1종만 번들한다.

```toml
eframe = { version = "0.38.0", default-features = false, features = [
  "accesskit",
  "clipboard",
  "links",
  "system_fonts",
  "wayland",
  "wgpu",
  "x11",
] }
```

#### 패널 도킹: `egui_tiles` vs `egui_dock`
| 크레이트 | 최신 버전 (`crates.io`) | 라이선스 | `egui` 호환 | 특징 및 선택 |
|---|---|---|---|---|
| **`egui_tiles`** (`rerun-io/egui_crates`) | `0.19.0` (`2026-12-02`) | `MIT OR Apache-2.0` | `^0.38.0` | **v0.1 채택**. `#[forbid(unsafe_code)]`, 수평/수직/그리드/탭 타일 지원, `Behavior` 트레이트로 3패널+사이드바 동기화 및 툴바 제어 용이 |
| `egui_dock` (`anhosh/egui_dock`) | `0.23.0` (`2026-12-02`) | `MIT` | `^0.38` | 이진 분할 중심, 탭을 별도 OS 뷰포트로 분리(tear-off) 가능. v0.2 멀티모니터 분리 창 요구 시 전환/보완 후보 |

#### 디컴파일러 3패널 핵심 UX 구현 전략 (`egui` 한계 보완 포함)
1. **500+ 노드 CFG 캔버스 (`CfgCanvas`)**:
   - `egui 0.38` 내장 `egui::containers::scene::Scene` (`TSTransform` 기반 팬/줌·`fit_to_rect_in_scene` 제공) + `egui::Painter`에 직접 사각형·직교 폴리라인·화살촉·LOD 텍스트를 제출한다.
   - 참고: `egui-snarl 0.13.0` (`egui ^0.37`)과 `egui_graphs 0.32.0` (`egui ^0.36`)은 아직 `egui 0.38`에 미갱신되었고 각각 데이터플로우 노드-핀 / 힘-기반 그래프 목적이어서 RE용 직교 CFG에는 적합하지 않다.
2. **1M+ 라인 가상화 디스어셈블리 & C 의사코드 (`CodeView` 커스텀 위젯 ~350 LOC)**:
   - `egui::ScrollArea::show_rows(ui, row_height, total_rows, ...)`를 사용하면 1,000,000줄에서도 뷰포트 내 약 40~80줄만 레이아웃·드로잉하므로 O(viewport) 성능을 보장한다.
   - **[중요한 함정]** `egui 0.38` 기본 `Label::selectable(true)` (`LabelSelectionState`)는 렌더링된 `WidgetId`의 `Galley`에 의존한다. 가상화 스크롤에서 뷰포트 밖으로 나간 행은 위젯이 생성되지 않아 **스크롤을 넘기는 멀티라인 드래그 선택이 끊긴다**.
   - **해결 설계**: `Label` 위젯 나열 대신 커스텀 `CodeView` 위젯을 구현한다.
     - 보이는 행 범위만 `OverlaySnapshot`에서 심볼/타입/주석을 반영한 `LayoutJob` → `Arc<Galley>`로 생성하고 `(FuncId, overlay_rev, row_idx)` LRU 캐시에 저장.
     - 선택 상태는 `CodeSelection { anchor: Option<DocPos>, focus: Option<DocPos> }` (`DocPos { row: usize, char_col: usize }`)로 논리 데이터 모델에 보관하고, `Painter::rect_filled`로 선택 하이라이트를 직접 그린다.
     - `Event::Copy` (`Cmd+C`/`Ctrl+C`) 수신 시 `anchor..=focus` 논리 행 텍스트를 백엔드에서 직접 조합해 클립보드(`ctx.copy_text` / `arboard 3.7.0`)로 복사한다.
     - 행 클릭/호버/더블클릭 시 해당 행의 `RVA`를 공유 UI 상태(`SelectionSync { active_rva, hovered_rva }`)에 기록해 **CFG 노드 ↔ 디스어셈블리 ↔ C 의사코드 3패널이 1프레임 내 동기 하이라이트 및 점프**된다.

---

### 1.2 `gpui` (Zed) 정밀 라이선스·패키징 감사 (CRITICAL AUDIT)

`gpui`는 높은 GPU 성능으로 매력적인 후보였으나, `zed-industries/zed` 저장소 및 `crates.io`를 직접 감사한 결과 **`hexveil` (`MIT OR Apache-2.0`) v0.1에서는 채택 불가** 판정을 내렸다.

1. **Zed 저장소의 `Apache-2.0` vs `GPL-3.0-or-later` 이원화 구조 (직접 검증)**:
   - `zed-industries/zed/README.md` 및 `LICENSE-GPL` 명시: *"Zed source code is licensed primarily under GPL-3.0-or-later, with Apache-2.0 components where marked."*
   - 각 `Cargo.toml`의 `license` 필드를 전수 확인한 결과:
     - **`Apache-2.0` 크레이트**: `crates/gpui`, `crates/gpui_platform`, `crates/gpui_macos`, `crates/gpui_linux`, `crates/gpui_windows`, `crates/gpui_wgpu`, `crates/gpui_apple`, `crates/gpui_macros`, `crates/gpui_shared_string`, `crates/gpui_util`, `crates/http_client`, `crates/scheduler`, `crates/sum_tree`, `crates/refineable`.
     - **`GPL-3.0-or-later` 크레이트**: `crates/ui`, `crates/editor`, `crates/workspace`, `crates/zed`.
   - 즉 Zed의 강력한 코드 에디터(`editor`), 도킹/패인(`workspace`), 디자인 시스템(`ui`)은 전부 **`GPL-3.0-or-later`**이므로 `MIT OR Apache-2.0` 프로젝트인 `hexveil`은 단 한 줄도 가져다 쓸 수 없으며, 저수준 `gpui` 코어만으로 모든 위젯·스크롤·텍스트 선택·도킹을 새로 짜야 한다.

2. **`crates.io` 배포 파손 및 모노레포 커플링 실태**:
   - `crates.io`의 공식 `gpui` 크레이트는 **`0.2.2` (`2025-10-22` 게시)** 이후 13개월 이상 업데이트가 중단되어 있으며, 구버전 백엔드(`blade-graphics 0.7.0`, `naga 25.0`, `cosmic-text 0.14.0`, `zed-font-kit`, `zed-scap`, `zed-xim`)를 포함한 **109개 직접 의존성**에 묶여 있다.
   - 반면 Zed `main` 브랜치는 GPUI를 13개 크레이트(`gpui`, `gpui_platform`, `gpui_wgpu`, `gpui_macos`, `gpui_linux`, `gpui_windows`, `gpui_apple`, `gpui_shared_string`, `gpui_tokio`, `gpui_util`, `gpui_macros`, `gpui_web`, `gpui_ios`)로 분할하면서 루트 `Cargo.toml`에 `[workspace.package] publish = false`를 두었고, `gpui_platform`/`gpui_wgpu`/`gpui_linux`/`gpui_windows`/`gpui_apple`/`gpui_shared_string`은 `crates.io`에서 모두 **HTTP 404**이다. (`crates.io`의 `gpui_macos 0.1.1`은 `Rhein-Industries/gpui-macos`라는 무관한 제3자 크레이트다.)
   - 실제로 외부 최대 GPUI 컴포넌트 라이브러리인 `longbridge/gpui-kit` (`gpui-component 0.12.0`, `2026-11-30`)의 `Cargo.toml`을 확인하면, Zed 모노레포의 빈번한 API 파손(`#3156`) 때문에 비공식 제3자 주간 스냅샷 크레이트(`gpui-pre = "=0.3.15"`, `gpui-pre-platform = "=0.3.15"`, `gpui-fast = "0.1.20"`)를 **정확 일치(`=`) 핀**으로 고정하고 `script/check-gpui-pin.ts`로 CI 검증까지 강제하고 있다. 여기에 `gpui-ce 0.3.0` (`2026-10-20`) 포크까지 공존해 생태계가 분열되어 있다.

- **판정**: **v0.1 기각**. (향후 Zed가 `gpui` 계열 크레이트 전체를 공식 `crates.io` semver 패키지로 안정 배포할 경우 v0.3+에서 재검토.)

---

### 1.3 `iced 0.14.0` 및 기타 대안 (`vello`/`masonry`/`xilem`, `makepad`, `slint`, `floem`)

- **`iced 0.14.0` (`MIT`, `2025-12-07`, MSRV `1.88`)**:
  - `wgpu` + `vello-cpu` + `cosmic-text` 기반의 깔끔한 `MIT` 프레임워크로 `PaneGrid`, `Canvas`, `TextEditor`를 제공한다.
  - 그러나 `widget/src/text.rs` 직접 점검 결과 **텍스트 선택/클립보드 복사가 아예 구현되어 있지 않으며**(검색 결과 0건), `Scrollable` 역시 고정 높이 가상화(`show_rows`) 내장 API가 없다. 디컴파일러용 1M+ 라인 가상화 선택·복사 뷰와 탭 도킹을 직접 작성해야 하고, Elm MVU 메시지 루프가 마우스 호버 기반 실시간 3패널 동기화에서 보일러플레이트와 상태 업데이트 오버헤드를 키운다.
- **`vello 0.12.0` / `parley 0.14.0` / `masonry 0.5.0` / `xilem 0.5.0` (`Apache-2.0` / `MIT`, `2026-11`~`12`)**:
  - Linebender의 GPU 2D 벡터 렌더러(`vello`)는 향후 `egui-wgpu` 커스텀 패스로 결합할 가치가 있으나, `masonry`/`xilem 0.5.0`은 **MSRV `1.100`**을 요구하고 도킹·가상화 테이블·코드 뷰가 아직 v0.1 MVP 속도 요구에 못 미친다.
- **`makepad-widgets 1.0.0` (`MIT OR Apache-2.0`, `2025-05-13`)**: 독자 DSL과 거대한 모노레포 결합도가 높고 `crates.io` 생태계 활성도가 낮다(최근 다운로드 ~2.3k).
- **`floem 0.2.0` (`MIT`, `2024-11-14`)**: 2년 이상 릴리스 정체로 유지보수 리스크가 크다.
- **`slint 1.19.1` (`GPL-3.0-only` 또는 상용/로열티프리 독점 라이선스)**: **`MIT OR Apache-2.0` 오픈소스 목표와 비호환 → 즉시 실격**.

---

### 1.4 UI 프레임워크 종합 비교표

| 평가 항목 | **`eframe` + `egui 0.38` (`wgpu`)** | **`gpui` (Zed)** | **`iced 0.14`** | **`vello` + `masonry`/`xilem 0.5`** | **`slint 1.19`** |
|---|---|---|---|---|---|
| **라이선스 호환 (`MIT OR Apache-2.0`)** | **완전 호환** (`default_fonts` 제거 시 `MIT OR Apache-2.0` 순수 유지) | **주의 필요** (`gpui`는 `Apache-2.0`, **`ui`/`editor`/`workspace`는 `GPL-3.0-or-later`**) | **완전 호환** (`MIT`) | **완전 호환** (`Apache-2.0` / `MIT`) | **부적격 (`GPL-3.0` / 독점)** |
| **`crates.io` / 빌드 안정성** | **최상** (`0.38.0` 일괄 동기화) | **불안정** (`0.2.2` 정체, `gpui-pre = "=0.3.15"` 또는 git 의존 필요) | **상** (`0.14.0` 안정) | **중** (MSRV `1.100`, API 급변) | 상 |
| **Metal / Vulkan / DX12** | `wgpu 30.0.2` (단일 통합) | macOS Metal 자체 + Linux/Win `wgpu` 전환 중 | `wgpu` | `wgpu` | 자체/Skia/FemtoVG |
| **500+ 노드 직교 CFG 캔버스** | **최상** (`Scene` + `Painter` 직교 폴리라인·LOD 직접 제어) | 가능하나 캔버스 프리미티브 직접 구축 필요 | `Canvas`로 가능 (레이어링 수동) | `Vello` 고성능 벡터 가능 | 선언형 DSL 중심, 동적 대량 그래프 비효율 |
| **1M+ 라인 가상화 & 텍스트 선택·복사** | **`show_rows` + 커스텀 논리 선택으로 완성도 높음** | `editor` 크레이트가 GPL-3.0이라 직접 재구현 필요 | `widget::text` 선택 불가, `show_rows` 미내장 | 미성숙 | 코드 뷰/대용량 가상화 취약 |
| **한국어/CJK 폰트 & IME** | `harfrust` + `skrifa` + `fontique` 폴백 + `egui-winit` IME 검증됨 | macOS/Linux 우수 (`cosmic-text` 등) | `cosmic-text` 지원, IME/선택 커스텀 필요 | `parley` 우수 | 지원 |
| **도킹 / 3패널 레이아웃** | `egui_tiles 0.19` (`MIT OR Apache-2.0`) | `workspace` GPL-3.0 제외 시 자체 구현 | `PaneGrid` (탭 도킹 미지원) | 미제공 | 자체 분할 필요 |
| **v0.1 개발 속도** | **최고** | 낮음 (패키징·API 추종 비용) | 중간 | 낮음 | 실격 |

---

## 2. CFG 그래프 레이아웃 및 60fps 직교 엣지 라우팅 설계

### 2.1 기존 Rust 레이아웃 크레이트 감사

| 크레이트 | 최신 버전 | 라이선스 | CFG 적용 불가 사유 |
|---|---|---|---|
| **`rust-sugiyama`** | `0.4.0` (`2025-09-21`) | `MIT` | `src/algorithm/mod.rs`에서 `let _ = execute_phase_0(&mut graph);`로 **역방향 엣지 목록을 폐기**하며, 공개 API가 노드 중심 `(x, y)` 좌표만 반환한다. 더미 웨이포인트, 조건 분기 포트(좌/우 출구), 직교 채널 라우팅을 얻을 수 없다. |
| **`layout-rs`** | `0.1.3` (`2025-04-24`) | `MIT` | Edition 2018의 Graphviz DOT/SVG 렌더러(`VisualGraph`)로 스플라인 곡선 렌더링 중심이며 RE 스타일 포트 분리·직교 트랙 할당이 없다. |
| **`daggy`** | `0.9.0` (`2025-04-17`) | `MIT/Apache-2.0` | 비순환(DAG)만 허용해 루프 백엣지가 필수인 CFG를 바로 표현할 수 없다. |
| **`fdg-sim`** | `0.9.1` (`2022-12-17`) | `MIT` | 힘-기반 레이아웃으로 제어 흐름 방향성(위→아래)을 훼손하며 2022년 이후 미유지보수 상태다. |
| **`petgraph`** | `0.8.3` (`2025-09-30`) | `MIT OR Apache-2.0` | 지배자(dominator)·SCC 분석 보조로 유용하나, 레이아웃 엔진 자체는 compact `Vec<BasicBlock>` 인덱스 기반 구현이 훨씬 빠르고 단순하다. |

**결론**: UI 프레임워크와 완전히 분리된 순수 Rust 크레이트 **`hexveil-cfg-layout`** (~500–700 LOC)을 직접 구현한다. (`rstar 0.14.0`, `MIT OR Apache-2.0`는 >2,000 노드 초대형 그래프용 선택적 R-tree 인덱스로만 고려.)

### 2.2 `hexveil-cfg-layout` 5단계 순수 Rust 파이프라인

```mermaid
flowchart LR
    A["1. Entry-Rooted DFS (Reverse Back-Edges)"] --> B["2. Longest-Path & Compaction (Layers + Dummy Nodes)"]
    B --> C["3. Crossing Minimization (Locked Branch Ports)"]
    C --> D["4. Variable-Size X/Y (Brandes-Kopf Alignment)"]
    D --> E["5. Orthogonal Channel Router (Interval Track Allocation)"]
    E --> F["Viewport Culling & 3-Tier LOD (egui::Scene + Painter)"]
```

1. **Phase 1 — 엔트리 루트 DFS 역방향 엣지 반전 (Cycle Removal)**:
   - 함수 엔트리 블록(`block 0`)에서 DFS를 수행해 백엣지(`u -> v`, `v`가 현재 DFS 스택의 조상)를 식별한다.
   - 그래프 계산 시에만 임시로 반전하고 원본 방향(`is_back_edge: true`)을 보존해, 루프 헤더가 항상 루프 본문 위에 오도록 강제한다.
2. **Phase 2 — 레이어 배정 및 더미 정점 삽입 (Layering)**:
   - 위상 정렬 기반 Longest-path로 초기 레이어 `rank[u]`를 결정하고, 아래 방향 엣지 길이를 줄이는 간단한 상향/하향 수축(compaction) 패스를 적용한다.
   - `rank[v] - rank[u] > 1`인 엣지는 중간 레이어마다 폭 0(또는 레인 1칸)짜리 `DummyNode`를 삽입해 모든 세그먼트가 인접 레이어(`Δrank == 1`)만 연결되게 만든다.
3. **Phase 3 — 교차 최소화 및 분기 포트 고정 (Crossing Reduction)**:
   - Top-down / Bottom-up 스윕(4~6회 반복)으로 Barycenter/Weighted Median 정렬을 수행한다.
   - 조건 분기 블록(`br.cond` / `jcc`)은 하단 출구 포트를 고정 순서(**좌측: Fallthrough/False 또는 Taken, 우측: 반대 분기**)로 지정해 IDA/Binary Ninja 사용자 기대와 일치시킨다.
4. **Phase 4 — 가변 블록 크기 좌표 배정 (Brandes-Köpf 변형)**:
   - 각 기본 블록의 실제 텍스트 줄 수와 폭 `(width_px, height_px)`를 반영해 레이어 내 노드 간 최소 수평 간격(`node_gap = 28px`)을 보장하면서 부모-자식 수직 정렬을 맞춘다.
   - 각 레이어 `L`의 높이는 `max(block.height)`로 두고, 레이어 `L`과 `L+1` 사이의 수평 라우팅 채널 높이는 통과하는 간선 트랙 수(`track_count * 10px + 24px`)에 따라 동적으로 할당한다.
5. **Phase 5 — 직교 채널 라우터 (Orthogonal Channel Routing)**:
   - 레이어 `L` 하단 포트에서 출발해 채널 내 수평 트랙 `y_track`을 거쳐 레이어 `L+1` 상단 포트에 진입하는 3~5세그먼트 직교 폴리라인(`Vec<Pos2>`)을 생성한다.
   - **Left-Edge 인터벌 그래프 알고리즘**으로 수평 구간 `[min_x, max_x]`가 겹치는 엣지에 서로 다른 `track_idx`를 배정해 평행 선분이 겹치지 않게 한다.
   - `is_back_edge == true` 엣지는 블록 내부를 가로지르지 않고 루프 바운딩 박스 좌/우 외곽 레인(`outer_gutter`)을 따라 위로 귀환시켜 시인성을 극대화하고, 분기 유형별 색상(True=녹색, False=적색, Unconditional=청회색, Back-edge=황색)을 부여한다.

### 2.3 60fps 렌더링, 캐싱 및 초대형 함수 보호 장치

- **비동기 레이아웃 & 캐시**: CFG 레이아웃 계산은 `rayon 1.12.0` 워커 풀에서 수행해 UI 스레드 블로킹을 없앤다. 결과(`CfgLayoutResult`: 블록 AABB, 직교 폴리라인, 전체 월드 바운딩 박스)는 `(FuncId, func_overlay_rev)` 키로 LRU 캐시(예: 최근 64개 함수)에 보관한다.
- **뷰포트 프러스텀 컬링**: 매 프레임 현재 카메라 역변환(`scene_from_screen * clip_rect`)으로 보이는 뷰포트 사각형을 구하고, AABB 교차 판정으로 화면 밖 노드/엣지는 GPU 버텍스 생성에서 제외한다. (2,000노드 이하는 단순 `Vec` 스캔이 ~5μs로 R-tree보다 빠르고, 2,000노드 초과는 `rstar 0.14.0` 사용 가능.)
- **3단계 줌 LOD (Level of Detail)**:
  - **`zoom < 0.25`**: 블록 사각형 채우기 + 외곽선 + 엣지만 드로잉 (텍스트 셰이핑/글리프 드로잉 0).
  - **`0.25 <= zoom < 0.55`**: 블록 헤더(라벨/시작 주소)만 드로잉, 본문 명령어는 축약 바(skeleton lines)로 표시.
  - **`zoom >= 0.55`**: 블록별 캐시된 `Arc<Galley>` 구문 강조 텍스트 풀 렌더링.
- **미니맵 & 복잡도 보호 상한**: 우하단 180×140px 미니맵으로 전체 그래프 내 현재 뷰포트 이동 지원. `basic_blocks > 5,000` 또는 `edges > 15,000`인 비정상 함수(난독화/거대 디스패치 스위치)는 자동 그래프 레이아웃 대신 즉시 안내 배너와 함께 가상화 선형 디스어셈블리 뷰로 폴백하고 사용자가 명시적으로 강제 렌더링을 요청할 때만 계산한다.

---

## 3. 공유 반응형 `HexDb` (Base + Overlay) 및 Headless/GUI 경계 설계

### 3.1 Workspace 크레이트 경계 (완전한 Headless 분리)

```mermaid
flowchart TD
    IR["hexveil-ir: IR, CFG, SSA, Types"]
    LDR["hexveil-loader: Mach-O / ELF / PE"]
    DEC["hexveil-decompiler: Structuring & C Pseudocode"]
    DB["hexveil-db: HexDb (BinaryIndex + ArcSwap Overlay + .hxv WAL)"]
    MCP["hexveil-mcp: rmcp 3.12.1 (stdio + Streamable HTTP)"]
    CLI["hexveil-cli: clap 4.6.10 headless binary"]
    CFG["hexveil-cfg-layout: Pure-Rust Sugiyama + Orthogonal Router"]
    UI["hexveil-ui: eframe 0.38 + egui_tiles + CodeView + CfgCanvas"]
    APP["hexveil-studio: GUI binary (UI + embedded MCP)"]

    LDR --> IR
    DEC --> IR
    DB --> IR
    DB --> LDR
    DB --> DEC
    MCP --> DB
    CLI --> DB
    CLI --> MCP
    CFG --> IR
    UI --> DB
    UI --> CFG
    APP --> UI
    APP --> MCP
```

- **엄격한 의존성 불변식**: `hexveil-ir`, `hexveil-loader`, `hexveil-decompiler`, `hexveil-db`, `hexveil-mcp`, `hexveil-cli`에는 **`eframe`, `egui`, `wgpu`, `winit`, `accesskit`가 단 하나도 포함되지 않는다**. CI, Docker, SSH 원격 서버, AI 에이전트 헤드리스 실행 시 GPU 드라이버나 윈도우 서버 없이 `hexveil-cli` / `hexveil mcp`가 즉시 기동된다.

### 3.2 Lock-Free 읽기 + 원자적 배치 쓰기 모델 (`HexDb`)

외부 MCP 에이전트가 한 번에 20개 함수 이름을 바꾸거나 변수 타입을 수정해도 60fps UI 렌더 루프가 락 경합으로 멈추지 않아야 하므로, **불변 베이스 + Copy-on-Write `ArcSwap` 오버레이 + 단일 라이터 배치 커밋** 구조를 채택한다.

```rust
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use tokio::sync::broadcast;

pub type Rva = u64;
pub type FuncId = u32;

/// 불변 바이너리 베이스: 초기 인덱싱 완료 후 절대 변이되지 않음
pub struct BinaryIndex {
    pub binary_sha256: [u8; 32],
    pub image_base: u64,
    pub bytes: Arc<[u8]>, // 또는 memmap2::Mmap
    pub sections: Box<[SectionInfo]>,
    pub functions: Box<[FunctionMeta]>, // RVA 오름차순 정렬 -> 이진 탐색
    pub strings: StringTable,
    pub xrefs: CsrXrefIndex,            // Compressed Sparse Row (O(1) range)
}

/// 사용자 및 MCP 에이전트가 생성하는 가변 어노테이션 스냅샷
#[derive(Clone, Default)]
pub struct OverlaySnapshot {
    pub revision: u64,
    pub func_revs: Arc<HashMap<FuncId, u64>>, // 함수 단위 세분화 리비전
    pub func_names: Arc<BTreeMap<Rva, String>>,
    pub func_signatures: Arc<BTreeMap<Rva, String>>,
    pub var_overrides: Arc<BTreeMap<(Rva, VarKey), VarAnnotation>>,
    pub comments: Arc<BTreeMap<Rva, CommentEntry>>,
    pub bookmarks: Arc<BTreeMap<Rva, String>>,
    pub patches: Arc<BTreeMap<Rva, Vec<u8>>>, // 가상 패치 오버레이 (원본 바이너리 불변)
}

pub enum OverlayOp {
    RenameFunction { rva: Rva, name: String },
    RenameVariable { func_rva: Rva, var_id: String, new_name: String },
    SetVariableType { func_rva: Rva, var_id: String, c_type: String },
    SetComment { rva: Rva, text: Option<String>, kind: CommentKind },
    SetBookmark { rva: Rva, label: Option<String> },
}

#[derive(Clone, Debug)]
pub struct DbEvent {
    pub new_revision: u64,
    pub affected_funcs: Arc<[FuncId]>,
    pub affected_rvas: Arc<[Rva]>,
    pub author: ChangeAuthor, // User | McpAgent(String)
}

pub struct HexDb {
    pub base: Arc<BinaryIndex>,
    overlay: ArcSwap<OverlaySnapshot>,
    write_lock: Mutex<()>,
    wal: Mutex<Option<HxvWalWriter>>,
    events: broadcast::Sender<DbEvent>,
    repaint_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}
```

#### 동작 메커니즘 (60fps 실시간 동기화)
1. **UI 읽기 경로 (Wait-Free)**: 매 프레임 시작 시 `let snap = db.overlay.load();` (`arc-swap 1.9.5`)로 `Guard<Arc<OverlaySnapshot>>`를 락 없이 읽는다. 라이터가 배치 커밋 중이더라도 UI 스레드는 단 1나노초도 대기하지 않는다.
2. **배치 쓰기 경로 (원자적 CoW + 단일 트랜잭션)**:
   - `commit_batch(author, ops)`는 `write_lock`을 잡고 현재 `OverlaySnapshot`을 얕은 복제(도메인별 `Arc` 포인터 카운트만 증가)한 뒤, 실제 수정되는 도메인 테이블만 `Arc::make_mut`으로 복사해 모든 `ops`를 검증·적용한다.
   - `revision`과 영향받은 `FuncId`의 `func_revs`를 올린 뒤 `.hxv` WAL에 1개 트랜잭션 레코드로 기록·fsync하고, `overlay.store(Arc::new(next))`로 **원자적 교체**한다. (따라서 MCP 에이전트가 20개 함수를 수정할 때 GUI가 중간 반쪽 상태를 볼 일이 없다.)
3. **타겟 무효화 & 제로 폴링 리페인팅**:
   - `events.send(DbEvent { affected_funcs, ... })` 브로드캐스트 후, 등록된 `repaint_hook()`(`egui::Context::request_repaint()`)을 호출한다.
   - UI가 유휴 상태일 때는 GPU/CPU를 전혀 쓰지 않다가(0% idle), MCP 쓰기가 커밋되는 즉시 다음 VSync(≤16.6ms) 내에 **변경된 `FuncId`와 그 호출자(callers)의 디컴파일·CFG·코드 갈리 캐시만 선택적으로 무효화**하여 화면을 갱신한다.

### 3.3 선택적 영속 프로젝트 포맷 (`.hxv`)

| 단계 | 포맷 | 크레이트 | 설계 이유 |
|---|---|---|---|
| **v0.1 (채택)** | **Append-Only JSONL WAL (`.hxv`)** | `serde 1.0.229` + `serde_json 1.0.154` + `sha2 0.11.3` | 순수 Rust, C 의존성 없음, Git diff 가능, 크래시 안전 append, 트랜잭션 단위 undo/redo 직결, 바이너리 재배치(ASLR)에 무관한 `RVA` 키 사용 |
| **v0.2 (선택 캐시)** | **`.hxv-cache` (로컬 분석 캐시)** | `redb 5.0.1` (`MIT OR Apache-2.0`) | 순수 Rust ACID B-tree. 100MB 바이너리 재오픈 시 xref/함수 인덱스 스냅샷 캐싱용. (`rusqlite 0.43.0`은 C `libsqlite3`를 번들하므로 v0.1에서 회피) |

#### `.hxv` 파일 레이아웃 예시 (UTF-8 JSON Lines)
```json
{"kind":"header","format_version":1,"binary_sha256":"9f86d081...","arch":"aarch64-macho","image_base":"0x100000000","created_at":"2026-12-03T14:00:00Z"}
{"kind":"tx","rev":1,"ts":"2026-12-03T14:02:11Z","author":"mcp:claude","ops":[{"op":"rename_function","rva":"0x4120","name":"aes_gcm_decrypt"},{"op":"set_comment","rva":"0x415c","comment":"tag mismatch branch"}]}
```
- 다른 바이너리(SHA-256 불일치)에 `.hxv`를 열면 기본 거부하고 `--force-rebase` 시에만 경고를 띄운다.
- 프로젝트 닫기 또는 `hexveil compact` 시 최신 유효 상태만 남긴 스냅샷+트랜잭션으로 콤팩션한다.

---

## 4. AI-First MCP Server & CLI 인터페이스 설계

### 4.1 MCP SDK 선정: `rmcp 3.12.1` vs 직접 JSON-RPC 구현

`modelcontextprotocol/rust-sdk` (`crates/rmcp/Cargo.toml` & `examples/servers/` 직접 확인):
- **`rmcp` / `rmcp-macros 3.12.1`** (`2026-12-02` 게시, `Apache-2.0`, MSRV `1.88`)은 Model Context Protocol 공식 Rust SDK다.
- MCP **`2026-07-28`** 스펙을 기본 구현하면서 **`2025-11-25`** 및 이전 버전과 하위 호환된다.
- **내장 트랜스포트 완성도**:
  - `transport-io`: `stdio()` 기반 초고속 헤드리스 파이프 (표준 출력은 MCP JSON-RPC 전용, 로그는 `stderr`로 분리).
  - `transport-streamable-http-server`: `axum 0.8.9` (`MIT`) `Router::route_service("/mcp", StreamableHttpService::new(...))`와 `LocalSessionManager`를 공식 제공해 GUI 프로세스 내부 임베딩이 매우 간단하다.
- **자동 스키마 생성 & 전이 라이선스**: `#[tool_router]` + `#[tool]` + `Parameters<T>` + `schemars 1.2.3` (`MIT`)로 JSON Schema 2020-12가 자동 생성되며, 전이 의존성(`tokio`, `serde`, `indexmap`, `jiff`, `sha2`, `hyper`, `tower-service`, `sse-stream`) 모두가 `MIT` / `Apache-2.0` / `Unlicense`이다. (참고: `rmcp` 루트 `LICENSE`는 기존 MIT 기여분과 신규 Apache-2.0 기여분의 전환 공지를 포함하며, `Cargo.toml` SPDX는 `Apache-2.0`이다.)

**결론**: 프로토콜 협상, 세션 관리, Streamable HTTP, 취소 토큰, 스키마 생성을 직접 유지보수할 이유가 없으므로 **`rmcp 3.12.1`을 채택**한다.

### 4.2 듀얼 실행 토폴로지

1. **Headless CLI / stdio MCP 모드**:
   - `hexveil mcp /path/to/bin [--project foo.hxv] --stdio`
   - GUI 크레이트 없이 `hexveil-cli`가 `Arc<HexDb>`를 생성해 `rmcp` stdio 서버를 실행한다. CI/에이전트 자동 리버싱에 최적화된다.
2. **GUI 통합 Live Studio 모드 (Streamable HTTP)**:
   - `hexveil-studio /path/to/bin` 실행 시 GUI가 `Arc<HexDb>`를 생성하고 백그라운드 Tokio 태스크로 `rmcp` `StreamableHttpService`를 **`127.0.0.1:<ephemeral_port>/mcp`**에 바인딩한다.
   - 실행 시 `~/.hexveil/sessions/<pid>.json` (`chmod 0600`)에 `{ pid, binary_path, binary_sha256, mcp_url, bearer_token }`를 기록해 로컬 AI 에이전트가 현재 열린 GUI 세션에 즉시 붙어 함수를 리네이밍하면 화면 3패널이 실시간 갱신된다.
   - 보조 CLI 명령 `hexveil attach --pid <pid> ...` 또는 `hexveil mcp-bridge --latest`로 `stdio` 클라이언트(예: Claude Desktop)도 실행 중인 GUI의 Streamable HTTP 세션에 릴레이할 수 있다.

### 4.3 토큰 효율적 MCP 툴 표면(14종) & CLI 1:1 패리티

| 분류 | MCP 툴 이름 | 주요 입력 파라미터 (Bounded Defaults) | 출력 요약 | 1:1 CLI 서브커맨드 |
|---|---|---|---|---|
| **Read** | `open_binary` | `path`, `project_hxv?` | `binary_sha256`, `arch`, `image_base`, `section_count`, `func_count`, `string_count` | `hexveil info <bin> --json` |
| **Read** | `list_functions` | `filter?`, `sort_by?` (`size`/`xrefs`/`name`/`rva`), `cursor?`, `limit` (`50`, max `200`) | `items[{rva, name, size, callee_count, caller_count, has_strings}]` + pagination meta | `hexveil funcs <bin> --sort xrefs --limit 50 --json` |
| **Read** | `search_strings` | `pattern`, `regex?`, `section?`, `cursor?`, `limit` (`50`, max `200`) | `items[{rva, encoding, value_preview, xref_count}]` | `hexveil strings <bin> -q <pat> --json` |
| **Read** | `get_xrefs` | `target_rva`, `direction` (`to`/`from`/`both`), `cursor?`, `limit` (`50`, max `200`) | `items[{from_rva, to_rva, func_rva, func_name, kind}]` | `hexveil xrefs <bin> <rva> --json` |
| **Read** | `get_disasm` | `target` (RVA or func name), `max_insns` (`120`, max `400`), `cursor_rva?` | `blocks_or_insns[{rva, bytes_hex?, mnemonic, operands, comment?, xrefs_out?}]` | `hexveil disasm <bin> <target> -n 120 --json` |
| **Read** | `decompile_function` | `target`, `line_start?`, `max_lines` (`200`, max `600`), `include_line_map?` | `signature`, `c_code` (줄번호 포함), `line_to_rva[]`, `vars[{id, name, type}]`, `warnings[]` | `hexveil decompile <bin> <target> --json` |
| **Read** | `get_callgraph` | `root`, `depth` (`2`, max `4`), `direction` (`callees`/`callers`/`both`), `max_nodes` (`100`, max `250`) | 인접 리스트 `{nodes[{rva, name}], edges[{from, to}], truncated}` | `hexveil callgraph <bin> <root> --depth 2 --json` |
| **Read** | `get_overlay_status` | `since_rev?` | 현재 `revision`, 변경된 함수 요약, `.hxv` 경로, 미저장 변경 여부 | `hexveil overlay status <bin> --json` |
| **Write** | `rename_function` | `rva` (or `current_name`), `new_name` | `revision`, `old_name`, `new_name`, `rva` | `hexveil overlay rename-fn <bin> <rva> <name>` |
| **Write** | `rename_variable` | `func_rva`, `var_id`, `new_name` | `revision`, `func_rva`, `var_id`, `new_name` | `hexveil overlay rename-var <bin> <fn> <var> <name>` |
| **Write** | `set_variable_type` | `func_rva`, `var_id`, `c_type` | `revision`, `parsed_type`, `warnings?` | `hexveil overlay retype-var <bin> <fn> <var> <type>` |
| **Write** | `set_comment` | `rva`, `comment` (`null`이면 삭제), `kind?` (`line`/`plate`) | `revision`, `rva`, `comment` | `hexveil overlay comment <bin> <rva> <text>` |
| **Write** | `apply_patch_plan` | `operations[]` (최대 `100`개/배치: 위 write op 조합), `atomic?` (`true`) | 단일 `new_revision`, `applied_count`, `affected_funcs[]` (UI 1회 리페인트) | `hexveil overlay apply <bin> plan.json` |
| **Write** | `export_c_project` | `out_dir`, `filter_rvas?`, `max_functions?` | 생성된 `.c`/`.h` 파일 경로 목록 및 통계 (디컴파일 프로젝트 내보내기) | `hexveil export-c <bin> -o <dir>` |

#### `rmcp 3.12.1` 서버 핸들러 스케치
```rust
use std::sync::Arc;
use rmcp::{
    ErrorData as McpError, handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Content}, schemars, tool, tool_handler, tool_router, ServerHandler,
};

#[derive(Clone)]
pub struct HexveilMcp {
    db: Arc<HexDb>,
    tool_router: ToolRouter<Self>,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
pub struct RenameFunctionArgs {
    /// Target function RVA in hex (e.g. "0x100004120") or decimal
    pub rva: String,
    pub new_name: String,
}

#[tool_router]
impl HexveilMcp {
    pub fn new(db: Arc<HexDb>) -> Self {
        Self { db, tool_router: Self::tool_router() }
    }

    #[tool(description = "Rename a function in the live HexDb overlay and notify connected GUI panels.")]
    async fn rename_function(
        &self,
        Parameters(args): Parameters<RenameFunctionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let rva = parse_rva(&args.rva).map_err(|e| McpError::invalid_params(e, None))?;
        let rev = self.db
            .commit_batch(ChangeAuthor::McpAgent("mcp".into()), vec![
                OverlayOp::RenameFunction { rva, name: args.new_name.clone() },
            ])
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![Content::text(
            serde_json::json!({ "revision": rev, "rva": format!("{rva:#x}"), "new_name": args.new_name }).to_string(),
        )]))
    }
}
```

### 4.4 토큰 예산·결정적 잘림(Truncation)·보안 가드레일

- **무제한 덤프 금지**: 모든 목록/디스어셈블리/디컴파일/콜그래프 툴은 기본 상한(`50`~`200` 단위)과 하드 상한(`200`~`600`)을 강제하며, 직렬화된 응답이 **`32 KiB`**를 초과할 경우 중간에서 안전하게 자르고 아래 공통 메타데이터를 반드시 포함한다:
  ```json
  {
    "truncated": true,
    "total_count": 4820,
    "returned_count": 120,
    "next_cursor": "rva:0x10004520",
    "hint": "Use filter/sort_by or pass next_cursor to paginate; avoid full binary dumps."
  }
  ```
- **로컬 MCP 보안 경계**:
  1. Streamable HTTP 서버는 **`127.0.0.1` 루프백 전용** 바인딩 (`0.0.0.0` 기본 금지).
  2. 랜덤 256-bit Bearer 토큰 검증 + HTTP `Host` / `Origin` 헤더 화이트리스트 검사로 **DNS Rebinding 및 브라우저 CSRF 공격 차단**.
  3. `open_binary` 및 `export_c_project`는 `--workspace-root` allowlist 검증 및 심볼릭 링크 탈출 방지(`std::fs::canonicalize`).
  4. 대상 바이너리 파일은 항상 **읽기 전용(`O_RDONLY`)**으로만 열고, 패치는 `.hxv` 가상 오버레이에만 기록해 원본 바이너리를 변조하지 않는다.

---

## 5. 전체 의존성 · 라이선스 호환성 매트릭스 및 CI 정책

모든 항목은 `2026-12-03` 기준 `crates.io` API 및 공식 GitHub `Cargo.toml`/`LICENSE`에서 직접 검증한 값이다.

| 크레이트 | 최신 안정 버전 | 게시일 | SPDX 라이선스 | MSRV | `MIT OR Apache-2.0` 판정 및 용도 |
|---|---|---|---|---|---|
| `egui` / `eframe` / `egui-wgpu` / `egui-winit` / `epaint` / `egui_system_font_provider` | `0.38.0` | `2026-12-01` | `MIT OR Apache-2.0` | `1.95` | **채택** (UI 코어. 반드시 `default-features = false`로 `default_fonts` 제외!) |
| `epaint_default_fonts` | `0.38.0` | `2026-12-01` | `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` | `1.95` | **배제** (`Ubuntu-font-1.0` 비-OSI 포함 → `default_fonts` 피처 off로 차단) |
| `egui_tiles` | `0.19.0` | `2026-12-02` | `MIT OR Apache-2.0` | `1.95` | **채택** (3패널 도킹·탭) |
| `egui_dock` | `0.23.0` | `2026-12-02` | `MIT` | `1.95` | **대안** (v0.2 플로팅 분리 창 필요 시 고려) |
| `wgpu` / `naga` / `wgpu-hal` | `30.0.2` | `2026-11-12` | `MIT OR Apache-2.0` | `1.87` | **채택** (Metal/Vulkan/DX12 백엔드) |
| `winit` | `0.30.13` | `2026-03-02` | `Apache-2.0` | `1.70` | **채택** (`eframe` 전이, 호환) |
| `harfrust` | `0.16.2` | — | `MIT` | `1.85` | **채택** (`epaint` 전이 텍스트 셰이핑) |
| `skrifa` / `font-types` | `0.50.0` / `0.12.7` | `2026-11-10` | `MIT OR Apache-2.0` | `1.85` | **채택** (`epaint` / `system_font_provider` 전이) |
| `vello_cpu` | `0.4.0` | `2026-11-11` | `Apache-2.0 OR MIT` | `1.89` | **채택** (`epaint` 전이 글리프 래스터라이저) |
| `fontique` | `0.14.0` (`0.13.0` in egui) | `2026-12-02` | `Apache-2.0 OR MIT` | `1.96` (`0.13`은 `1.95`) | **채택** (`egui_system_font_provider` 전이 CJK/한국어 폴백) |
| `accesskit` / `accesskit_winit` | `0.25.2` / `0.34.2` | — | `MIT OR Apache-2.0` / `Apache-2.0` | `1.87` | **채택** (접근성) |
| `arboard` | `3.7.0` | `2026-10-15` | `MIT OR Apache-2.0` | `1.71` | **채택** (클립보드) |
| `petgraph` | `0.8.3` | `2025-09-30` | `MIT OR Apache-2.0` | `1.64` | **선택적** (SCC/도미네이터 알고리즘 보조) |
| `rstar` | `0.14.0` | `2026-11-01` | `MIT OR Apache-2.0` | `1.90` | **선택적** (>2,000노드 CFG 공간 인덱스) |
| `arc-swap` | `1.9.5` | `2026-11-09` | `MIT OR Apache-2.0` | — | **채택** (`HexDb` wait-free 오버레이 스냅샷) |
| `parking_lot` | `0.13.0` | `2026-10-21` | `MIT OR Apache-2.0` | `1.95` | **채택** (단일 라이터 뮤텍스) |
| `dashmap` | `6.2.1` | `2026-05-17` | `MIT` | `1.65` | **선택적** (디컴파일 결과 함수별 캐시) |
| `tokio` | `1.54.1` | `2026-10-21` | `MIT` | `1.85` | **채택** (`rmcp` + `broadcast` 이벤트 버스) |
| `rayon` | `1.12.0` | `2026-04-14` | `MIT OR Apache-2.0` | `1.80` | **채택** (인덱싱·CFG 레이아웃 병렬화) |
| `rmcp` / `rmcp-macros` | `3.12.1` | `2026-12-02` | `Apache-2.0` | `1.88` | **채택** (공식 MCP 서버 SDK, stdio + Streamable HTTP) |
| `schemars` | `1.2.3` | `2026-10-12` | `MIT` | `1.74` | **채택** (MCP JSON Schema 2020-12) |
| `axum` | `0.8.9` | `2026-04-14` | `MIT` | `1.80` | **채택** (로컬 `/mcp` HTTP 라우터) |
| `clap` | `4.6.10` | `2026-11-24` | `MIT OR Apache-2.0` | `1.85` | **채택** (CLI 인터페이스) |
| `serde` / `serde_json` | `1.0.229` / `1.0.154` | `2026-07` / `10` | `MIT OR Apache-2.0` | `1.56` / `1.71` | **채택** (`.hxv` JSONL + CLI `--json`) |
| `sha2` | `0.11.3` | `2026-11-30` | `MIT OR Apache-2.0` | `1.88` | **채택** (바이너리 SHA-256 키; `rmcp`가 이미 의존) |
| `redb` | `5.0.1` | `2026-12-02` | `MIT OR Apache-2.0` | `1.90` | **v0.2 후보** (`.hxv-cache` 로컬 분석 캐시) |
| `postcard` | `1.2.0` | `2026-11-21` | `MIT OR Apache-2.0` | `1.88` | **v0.2 후보** (고속 바이너리 스냅샷 직렬화) |
| `rusqlite` | `0.43.0` | `2026-11-15` | `MIT` | `1.89` | **회피 (v0.1)** (C `libsqlite3` 번들로 순수 Rust 빌드 복잡화) |
| `gpui` (Zed) | `0.2.2` (`gpui-pre 0.3.15`) | `2025-10-22` | `Apache-2.0` (`ui`/`editor`는 `GPL-3.0-or-later`) | — | **기각** (`crates.io` 정체·API 불안정·UI 크레이트 GPL-3.0) |
| `iced` | `0.14.0` | `2025-12-07` | `MIT` | `1.88` | **보류/기각** (`text` 선택 미지원·`show_rows` 부재) |
| `rust-sugiyama` / `layout-rs` | `0.4.0` / `0.1.3` | `2025-09` / `04` | `MIT` | — | **기각** (역방향 엣지 손실·직교 채널 라우팅 미지원) |
| `slint` | `1.19.1` | `2026-11-24` | `GPL-3.0-only` / 상용 | `1.95` | **실격 (Disqualified)** |

### 권장 CI 라이선스 가드 (`deny.toml`)
```toml
[licenses]
version = 2
allow = [
  "MIT",
  "Apache-2.0",
  "Apache-2.0 WITH LLVM-exception",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "Unicode-3.0",
  "Zlib",
  "CC0-1.0",
  "Unlicense",
]
# GPL, AGPL, LGPL, MPL-2.0, Ubuntu-font-1.0 은 명시적 미허용 (CI 즉시 실패)

[[licenses.clarify]]
name = "epaint_default_fonts"
# 절대 의존 트리 진입 금지; cargo tree -i epaint_default_fonts 가 0이어야 통과
expression = "(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0"
license-files = []
```

---

## 6. Ticket `#6` (`spikes/ui-mcp-spike/`) 인수인계 체크리스트

Ticket `#6` (*GPU CFG 그래프 60fps 렌더링 + 실시간 MCP 심볼 리네이밍 연동 스파이크*) 착수 시 아래 기준을 그대로 적용한다.

1. **툴체인 & 피처 고정**:
   - 저장소 루트에 `rust-toolchain.toml` (`channel = "1.95.0"`) 추가 (`egui 0.38` 및 `parking_lot 0.13` MSRV 충족).
   - `eframe 0.38.0`에서 반드시 `default-features = false` + `features = ["wgpu", "system_fonts", "accesskit", "clipboard", "links", "wayland", "x11"]` 사용.
   - `cargo tree -p hexveil-ui -i epaint_default_fonts` 결과가 **비어 있음(0건)**을 검증.
   - `cargo tree -p hexveil-cli` 및 `cargo tree -p hexveil-mcp`에 `wgpu`/`winit`/`eframe`이 **0건**임을 검증.
2. **스파이크 아티팩트 구조 (`spikes/ui-mcp-spike/`)**:
   - 워크스페이스 내 임시 스파이크 크레이트(또는 `crates/hexveil-db`, `crates/hexveil-cfg-layout`, `crates/hexveil-mcp`, `crates/hexveil-ui` 분리 골격)로 구성해 본 구현(`#1`)에 재사용 가능하게 설계.
3. **정량적 성능 및 UX 검증 항목**:
   - [ ] **CFG 레이아웃 시간**: 500개 노드 / 750개 엣지(루프 백엣지 포함) 합성 CFG 레이아웃 `< 15 ms`, 1,000개 노드 `< 50 ms`.
   - [ ] **60fps 팬/줌 프레임타임**: macOS Metal(Apple Silicon)에서 500+ 노드 CFG 팬/줌 중 `p95 < 8.0 ms`, `p99 < 16.6 ms` (3단계 LOD 전환 동작 실측).
   - [ ] **1M+ 라인 가상화 `CodeView`**: 1,000,000줄 더미 디스어셈블리 스크롤 시 프레임타임 `< 4.0 ms`, **뷰포트를 넘는 다중 행 드래그 선택 + `Cmd+C` 복사**, 더블클릭 주소 점프, 디스어셈블리 ↔ C 의사코드 동기 하이라이트 동작 확인.
   - [ ] **실시간 MCP 연동**: UI가 열린 상태에서 외부 MCP 클라이언트(`curl`/MCP Inspector/테스트 하네스)가 Streamable HTTP `/mcp`로 `rename_function`, `set_comment`, 그리고 20개 연산 `apply_patch_plan`을 호출했을 때 **≤ 2 프레임(33ms 이내)**에 CFG·디스어셈블리·C 의사코드·심볼 사이드바가 일제히 갱신되고 유휴 CPU가 <1%로 복귀함을 확인.
   - [ ] **한국어/CJK & IME**: 주석 입력창 및 코드 뷰 내 한글 주석(`"키 스케줄 초기화"`) 렌더링 및 macOS 한글 IME 조합(Preedit) 깨짐 없음 확인.
   - [ ] **라이선스 검사**: `cargo deny check licenses` 또는 `cargo metadata` 전수 감사에서 `GPL`/`AGPL`/`LGPL`/`MPL-2.0`/`Ubuntu-font-1.0` 0건 확인.

---

## 7. Primary Sources (1차 검증 출처)

- **egui / eframe / epaint / egui_system_font_provider (`0.38.0`)**:
  - https://github.com/emilk/egui (루트 `Cargo.toml`, `crates/eframe/Cargo.toml`, `crates/epaint/Cargo.toml`, `crates/epaint_default_fonts/Cargo.toml`, `crates/egui_system_font_provider/Cargo.toml` & `src/lib.rs`, `crates/egui-winit/src/lib.rs`, `crates/egui/src/containers/scene.rs`, `crates/egui/src/text_selection/label_text_selection.rs`)
  - https://crates.io/crates/egui / https://crates.io/crates/eframe
- **egui_tiles (`0.19.0`) & egui_dock (`0.23.0`)**:
  - https://github.com/rerun-io/egui_crates (`crates/egui_tiles/README.md`) / https://crates.io/crates/egui_tiles
  - https://github.com/anhosh/egui_dock / https://crates.io/crates/egui_dock
- **Zed / GPUI (`gpui 0.2.2` & `main` monorepo)**:
  - https://github.com/zed-industries/zed (`README.md`, `LICENSE-GPL`, `Cargo.toml`, `crates/gpui/Cargo.toml`, `crates/gpui_platform/Cargo.toml`, `crates/gpui_wgpu/Cargo.toml`, `crates/gpui_macos/Cargo.toml`, `crates/gpui_linux/Cargo.toml`, `crates/ui/Cargo.toml`, `crates/editor/Cargo.toml`, `crates/workspace/Cargo.toml`, `crates/zed/Cargo.toml`)
  - https://crates.io/crates/gpui / https://github.com/longbridge/gpui-kit (`Cargo.toml` `gpui-pre` 핀 확인) / https://crates.io/crates/gpui-ce
- **iced (`0.14.0`), Linebender (`vello`, `parley`, `masonry`, `xilem`), `makepad`, `slint`, `floem`**:
  - https://github.com/iced-rs/iced (`Cargo.toml`, `widget/Cargo.toml`, `widget/src/text.rs`, `widget/src/text_editor.rs`, `widget/src/scrollable.rs`)
  - https://crates.io/crates/vello / https://crates.io/crates/masonry / https://crates.io/crates/xilem / https://crates.io/crates/slint / https://crates.io/crates/floem / https://github.com/makepad/makepad
- **그래프 레이아웃 & 공간 인덱스**:
  - https://github.com/paddison/rust-sugiyama (`Cargo.toml`, `src/lib.rs`, `src/algorithm/mod.rs`)
  - https://github.com/nadavrot/layout (`Cargo.toml`, `layout/Cargo.toml`, `layout/src/topo/layout.rs`)
  - https://crates.io/crates/petgraph / https://crates.io/crates/daggy / https://crates.io/crates/fdg-sim / https://crates.io/crates/rstar
- **공식 Rust MCP SDK (`rmcp 3.12.1`) 및 동시성·스토리지 크레이트**:
  - https://github.com/modelcontextprotocol/rust-sdk (`Cargo.toml`, `LICENSE`, `crates/rmcp/Cargo.toml`, `examples/servers/src/counter_stdio.rs`, `examples/servers/src/counter_streamhttp.rs`, `examples/servers/src/common/counter.rs`)
  - https://crates.io/crates/rmcp / https://crates.io/crates/schemars / https://crates.io/crates/axum / https://crates.io/crates/arc-swap / https://crates.io/crates/parking_lot / https://crates.io/crates/redb / https://crates.io/crates/clap
