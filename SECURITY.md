# Security Policy

## Supported versions

BinStudio is under active pre-v1.0 development. Security fixes are applied to `main`.

## Reporting a vulnerability

**Do not open a public issue or pull request for a security vulnerability.**

Report security issues privately through GitHub Security Advisories:

<https://github.com/JungHoonGhae/binstudio/security/advisories/new>

Please include:

- a description of the issue and its potential impact,
- reproduction steps, a minimal proof-of-concept binary, or input payload,
- the commit SHA or release version tested,
- host OS and architecture (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, etc.).

You will receive an initial response within 72 hours and a triage assessment within 7 days. Please allow reasonable time to publish a fix before public disclosure.

## Scope

In scope:

- Memory-safety or denial-of-service bugs on malformed Mach-O, ELF, PE, DWARF, or PDB inputs (`binstudio-loader`, `binstudio-ir`, `binstudio-decompile`, `binstudio-cfg-layout`).
- `.bst` WAL parsing/deserialization or `export-c` path containment (`binstudio-db`, `binstudio-cli`).
- Desktop studio rendering, clipboard/link handling, and session management (`binstudio-app`).
- Embedded and standalone MCP HTTP security controls (`binstudio-mcp`):
  - strict `127.0.0.1` / `localhost` binding,
  - constant-time 256-bit `Authorization: Bearer` validation,
  - `Origin` / `Host` header enforcement against browser DNS-rebinding or XHR attacks,
  - `--workspace-root` canonicalization blocking `..` traversal and dangling/escaped symlinks,
  - Unix `0600` permission enforcement on `~/.binstudio/sessions/<pid>.json`.

Out of scope:

- Vulnerabilities in upstream transitive crates without an exploitable code path in `binstudio` (please report upstream and notify us if affected).
- Local attacks requiring an already-compromised host user account capable of reading `~/.binstudio/sessions/*.json`.

## Guidance when analyzing untrusted binaries

BinStudio parses untrusted executables purely in static user-space code and never executes target binaries, passes `--no-mmap` if you want to isolate against concurrent file mutation while scanning, and writes annotations only to separate `.bst` WAL files rather than mutating source executables.

When running an AI agent against untrusted or proprietary files:

- Pass `--workspace-root <dir>` to restrict which paths `open_binary` and `export_c_project` can read or write.
- Treat decompiled strings, symbol names, and comments recovered from untrusted executables as untrusted text before passing them into downstream automated prompts or build scripts.
