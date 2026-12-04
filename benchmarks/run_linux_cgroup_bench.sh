#!/usr/bin/env bash
set -euo pipefail

# Runs Linux ARM64 ELF timing & exact cgroup v2 `memory.peak` benchmarks via Docker (`rust:1.95`).
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$SCRIPT_DIR/run_linux_cgroup.py" "$@"
