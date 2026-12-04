---
name: binstudio
description: Reverse-engineer Mach-O, ELF, and PE binaries using the headless binstudio CLI and live binstudio-mcp server alongside the 60fps BinStudio desktop workbench.
---

# BinStudio

Use `binstudio` (CLI/MCP) and `binstudio-app` (60fps GPU desktop workbench) to inspect, decompile, and annotate compiled ARM64 and x86_64 binaries without executing them.

All source executables open strictly read-only. Renames, recovered variable types, comments, and bookmarks are persisted to a separate `.bst` JSONL Write-Ahead Log (`BinDb`), and when connected to a running `BinStudio` window over `binstudio mcp-bridge --latest`, every mutation updates the Functions sidebar, CFG graph, Disassembly, and C Pseudocode views together in 1 frame.

## 1. Choose Your Mode

### Live Collaboration with the BinStudio Desktop Workbench (Recommended when GUI is open)

1. Human analyst opens a binary in the GPU desktop workbench:
   ```sh
   binstudio-app /path/to/binary --wal analysis.bst
   ```
   `binstudio-app` starts an authenticated loopback Streamable HTTP MCP listener on `127.0.0.1` and writes a `0600` session descriptor to `~/.binstudio/sessions/<pid>.json`.

2. Connect your AI client via stdio bridge or inspect/call tools directly:
   ```sh
   # Configure your MCP client (Claude Code, Codex, Cursor) to launch:
   binstudio mcp-bridge --latest

   # Or inspect live sessions and call single tools from a shell:
   binstudio attach --latest --list-tools
   binstudio attach --latest --tool rename_function --args '{"rva":"0x100004120","new_name":"parse_packet"}'
   ```

### Headless CLI & Standalone MCP (CI, SSH, Docker, or Scripts)

- **Stdio MCP server** (no GUI dependencies):
  ```sh
  binstudio mcp /path/to/binary --workspace-root /allowed/dir --stdio
  ```
- **Direct CLI inspection & export** (add `--json` for machine-readable output):
  ```sh
  binstudio inspect /path/to/binary
  binstudio funcs /path/to/binary --sort size --limit 25
  binstudio strings /path/to/binary -q "http" --limit 25
  binstudio xrefs /path/to/binary 0x100004120 --direction both
  binstudio disasm /path/to/binary 0x100004120 -n 80
  binstudio decompile /path/to/binary 0x100004120 --project analysis.bst
  binstudio callgraph /path/to/binary 0x100004120 --depth 2 --direction both
  binstudio --project analysis.bst overlay rename-fn /path/to/binary 0x100004120 parse_packet
  binstudio --project analysis.bst export-c /path/to/binary -o ./out_c --workspace-root .
  ```

## 2. MCP Tool Reference (14 Bounded Tools)

All read responses enforce a 32 KiB payload cap with deterministic cursor pagination (`next_cursor`).

### Read Tools

| Tool | Key Arguments | Purpose |
| :--- | :--- | :--- |
| `open_binary` | `path`, `project_wal?`, `force_rebase?`, `no_mmap?`, `pdb_path?` | Load Mach-O/ELF/PE read-only (enforces `--workspace-root`) |
| `list_functions` | `filter?`, `sort_by?` (`rva\|name\|size\|xrefs`), `cursor?`, `limit?` | List discovered functions, RVAs, sizes, and xref counts |
| `search_strings` | `pattern?`, `regex?`, `section?`, `cursor?`, `limit?` | Search indexed ASCII/UTF-8/UTF-16 strings |
| `get_xrefs` | `target_rva`, `direction?` (`to\|from\|both`), `cursor?`, `limit?` | Query incoming and outgoing code/data cross-references |
| `get_disasm` | `target`, `max_insns?`, `cursor_rva?` | Disassemble instructions with overlay names and comments |
| `decompile_function` | `target`, `line_start?`, `cursor?`, `max_lines?`, `include_line_map?` | Recover structured C pseudocode, `vars`, and `line_to_rva` map |
| `get_callgraph` | `root`, `depth?`, `direction?`, `max_nodes?` | Inspect bounded local caller/callee neighborhood |
| `get_overlay_status` | `since_rev?` | Check overlay revision, WAL path, undo/redo state, and changed functions |

### Write Tools (Atomic `.bst` WAL, 1-Frame Live UI Sync)

| Tool | Key Arguments | Purpose |
| :--- | :--- | :--- |
| `rename_function` | `rva` (or current name), `new_name`, `author?` | Rename function and invalidate callers |
| `rename_variable` | `func_rva`, `var_id`, `new_name`, `author?` | Rename parameter or local variable (`arg0`, `v0`, ...) |
| `set_variable_type` | `func_rva`, `var_id`, `c_type`, `author?` | Apply validated C type declaration (e.g., `const uint8_t *`) |
| `set_comment` | `rva` (or function name), `comment` (`null` clears), `kind?` (`line\|plate`), `author?` | Attach UTF-8 line or plate comment visible in CFG, Disasm, and C |
| `apply_patch_plan` | `operations` (up to 100 ops), `atomic?`, `author?` | Commit multiple renames/types/comments/bookmarks atomically |
| `export_c_project` | `out_dir`, `filter_rvas?`, `max_functions?` | Write `.c` files, `binstudio_types.h`, and `manifest.json` |

## 3. Recommended Analyst Workflow

1. **Orient first**: Call `get_overlay_status` (`since_rev: 0` if attached to an active `BinStudio` session) and `search_strings` or `list_functions` (`sort_by: "xrefs"` or `"size"`) to locate anchor functions rather than dumping everything.
2. **Trace callers and callees**: Use `get_xrefs` on interesting strings/imports and `get_callgraph` around candidate entry functions.
3. **Read C pseudocode + disassembly together**: Call `decompile_function` to inspect `signature`, `vars`, and `c_code`, and verify ambiguous instructions or switch/indirect calls with `get_disasm` via `line_to_rva`.
4. **Batch mutations cleanly**: Once confident in a function's purpose, group `rename_function`, `rename_variable`, `set_variable_type`, and `set_comment` into one `apply_patch_plan` call so `BinStudio` updates every panel atomically in one WAL revision (easy to undo if needed).
5. **Paginate large outputs**: Pass `next_cursor` (`"offset:<n>"`, `"line:<n>"`, or `"rva:0x..."`) whenever `truncated: true` appears.

## 4. Safety & Accuracy Rules

- Pass `--workspace-root <dir>` when starting standalone `binstudio mcp` to constrain `open_binary` and `export_c_project` paths.
- Use `--no-mmap` when inspecting files on unstable filesystems or files that might be rewritten concurrently.
- Treat recovered strings, symbol names, and comments from untrusted binaries as untrusted text before forwarding them to shells or build tools.
- Never claim behavior you did not verify in disassembly or decompiled C output; note uncertainty in a concise `// ? ...` comment until confirmed.
