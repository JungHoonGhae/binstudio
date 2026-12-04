<!--
Title format: type(scope): lowercase summary, e.g. feat(ir): support aarch64 csetm
Enforced by .github/workflows/pr-title.yml.
Allowed types: feat, improvement, fix, docs, refactor, perf, test, build, ci, chore, revert.
-->

## What

<!-- What this change does, in one or two sentences. -->

## Why

<!-- The problem it solves. Link the issue: Refs #123 or Closes #123 -->

## How to test

<!-- Commands and steps a reviewer can run to verify this change. -->

## Checklist

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes
- [ ] `cargo test --workspace --locked` passes
- [ ] All 8 headless crates stay free of `wgpu`, `eframe`, `egui`, and `winit`
- [ ] `epaint_default_fonts` is absent from `Cargo.lock` and `parlance` remains pinned to `0.1.1`
- [ ] `binstudio-oracle compare benchmarks/oracle-report.v1.json ... --max-drop 0.002` passes (if loader, IR, or decompiler changed)
- [ ] Docs updated where user-facing behavior changed (`README.md`, `CONTRIBUTING.md`, or `docs/`)

## Screenshots

<!-- For binstudio-app changes, include before and after screenshots. -->
