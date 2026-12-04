# BinStudio: Agent Guide

## Mission

`BinStudio` is a zero-Java, pure-Rust, GPU-native binary decompiler and AI-first reverse engineering workbench targeting ARM64 Mach-O (macOS), x86_64/ARM64 ELF (Linux), and x86_64 PE (Windows), with sub-second load/indexing on large binaries, clean C pseudocode output, a fast CLI/MCP server, and a 60fps 3-panel native desktop UI.

## Licensing

Dual-licensed under `MIT OR Apache-2.0`. Every direct and transitive runtime dependency must be verified compatible with `MIT OR Apache-2.0` (flag any `GPL`, `AGPL`, `LGPL`, or `MPL-2.0` crate explicitly during research and design).

## Agent skills

### Issue tracker

Issues, specs, and Wayfinder maps live as GitHub Issues in `JungHoonGhae/binstudio`. See `docs/agents/issue-tracker.md`.

### Triage labels

Canonical five-role triage label mapping (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout: `GLOSSARY.md` at the repo root and `docs/adr/`, both created on first use. See `docs/agents/domain.md`.
