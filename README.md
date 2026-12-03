# hexveil

Zero-Java, pure-Rust, GPU-native binary decompiler and AI-first reverse engineering studio.

> Status: Early development (private until v0.1 MVP and Ghidra benchmarks are ready).

## Scope (v0.1 Target)

- Pure-Rust binary parsing, disassembly, CFG recovery, SSA lifting, and C pseudocode decompilation
- Targets: ARM64 Mach-O (macOS), x86_64/ARM64 ELF (Linux), x86_64 PE (Windows)
- High-speed CLI and built-in MCP server for AI-assisted symbol, type, and comment workflows
- GPU-native 3-panel desktop UI (CFG graph, virtualized disassembly, C pseudocode)

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
