#!/usr/bin/env python3
"""Run Linux cgroup v2 memory.peak & timing benchmarks inside Docker rust:1.95."""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = REPO_ROOT / "benchmarks"
WORK_TARGET = REPO_ROOT / "target" / "linux-bench"
OUT_JSON = WORK_TARGET / "linux-cgroup-results.json"
MANIFEST_PATH = BENCH_DIR / "bench-manifest.json"
DOCKER_IMAGE = "rust:1.95"


def docker_run(sh_cmd: str, *, mount_repo: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = ["docker", "run", "--rm"]
    if mount_repo:
        cmd.extend(["-v", f"{REPO_ROOT}:/work", "-w", "/work"])
    cmd.extend([DOCKER_IMAGE, "sh", "-c", sh_cmd])
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark binstudio inside Docker rust:1.95 with cgroup v2 memory.peak.")
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    WORK_TARGET.mkdir(parents=True, exist_ok=True)
    print("[1/3] Building Linux release binary inside rust:1.95...", flush=True)
    build = docker_run("CARGO_TARGET_DIR=/work/target/linux-bench cargo build --release --locked -p binstudio-cli")
    if build.returncode != 0:
        raise RuntimeError(f"Docker cargo build failed:\n{build.stderr}")

    print("[2/3] Discovering Linux ELF Tier 1-3 binaries inside rust:1.95...", flush=True)
    discover_script = (
        "TC=$(rustc --print sysroot); "
        "RUSTC_BIN=\"$TC/bin/rustc\"; "
        "CARGO_BIN=\"$TC/bin/cargo\"; "
        "RUSTC_DRV=$(ls \"$TC\"/lib/librustc_driver-*.so | head -n1); "
        "printf '%s\\n%s\\n%s\\n' \"$RUSTC_BIN\" \"$CARGO_BIN\" \"$RUSTC_DRV\"; "
        "sha256sum \"$RUSTC_BIN\" \"$CARGO_BIN\" \"$RUSTC_DRV\"; "
        "stat -L -c '%n %s' \"$RUSTC_BIN\" \"$CARGO_BIN\" \"$RUSTC_DRV\""
    )
    disc = docker_run(discover_script)
    if disc.returncode != 0:
        raise RuntimeError(f"Failed to discover Linux ELF targets:\n{disc.stderr}")
    lines = [ln.strip() for ln in disc.stdout.splitlines() if ln.strip()]
    rustc_elf, cargo_elf, rustc_drv_elf = lines[0], lines[1], lines[2]

    tier_defs = [
        ("tier1_elf_rustc", rustc_elf),
        ("tier2_elf_cargo", cargo_elf),
        ("tier3_elf_rustc_driver", rustc_drv_elf),
    ]

    # Parse sha256 & sizes
    sha_map: dict[str, str] = {}
    size_map: dict[str, int] = {}
    for ln in lines[3:6]:
        digest, path = ln.split(None, 1)
        sha_map[path.strip()] = digest.strip()
    for ln in lines[6:9]:
        path, sz = ln.rsplit(None, 1)
        size_map[path.strip()] = int(sz)

    hv = "/work/target/linux-bench/release/binstudio"
    results: dict[str, Any] = {
        "docker_image": DOCKER_IMAGE,
        "cgroup_metric": "/sys/fs/cgroup/memory.peak (fallback memory.max_usage_in_bytes)",
        "targets": [],
        "results": {},
    }

    print("[3/3] Measuring B1-B4 across Linux ELF binaries...", flush=True)
    for tid, bin_path in tier_defs:
        top50_rel = f"target/linux-bench/{tid}_top50.txt"
        prep = docker_run(
            f"{hv} --json funcs {bin_path} --sort size --limit 50 > /work/target/linux-bench/{tid}_funcs.json"
        )
        if prep.returncode != 0:
            raise RuntimeError(f"funcs failed on {bin_path}:\n{prep.stderr}")
        funcs_data = json.loads((WORK_TARGET / f"{tid}_funcs.json").read_text(encoding="utf-8"))
        top50_rvas = [fn["rva"] for fn in funcs_data.get("functions", [])]
        (WORK_TARGET / f"{tid}_top50.txt").write_text("\n".join(top50_rvas) + "\n", encoding="utf-8")

        sz = size_map.get(bin_path, 0)
        results["targets"].append(
            {
                "id": tid,
                "path": bin_path,
                "size_bytes": sz,
                "size_mib": round(sz / (1024.0 * 1024.0), 2),
                "sha256": sha_map.get(bin_path),
                "binstudio_function_count": funcs_data.get("total_count"),
                "top50_count": len(top50_rvas),
            }
        )

        stages = [
            ("B1_parse_only", f"{hv} --json bench-load {bin_path} --runs 1 --parse-only"),
            ("B2_index_1T", f"{hv} --json index {bin_path} --threads 1"),
            ("B2_index_16T", f"{hv} --json index {bin_path} --threads 16"),
            ("B3_top50_1T", f"{hv} --json decompile {bin_path} --addrs @/work/{top50_rel} --threads 1"),
            ("B3_top50_16T", f"{hv} --json decompile {bin_path} --addrs @/work/{top50_rel} --threads 16"),
        ]
        tier_res: dict[str, Any] = {}
        for stage_name, inner_cmd in stages:
            trials = []
            for idx in range(args.warmup + args.runs):
                t0_ns_sh = (
                    "T0=$(date +%s%N); "
                    f"{inner_cmd} > /tmp/hv_out.json; RC=$?; "
                    "T1=$(date +%s%N); "
                    "MEM=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || cat /sys/fs/cgroup/memory/memory.max_usage_in_bytes 2>/dev/null || echo 0); "
                    "echo \"BINSTUDIO_CGROUP wall_ns=$((T1-T0)) memory_peak_bytes=$MEM rc=$RC\"; "
                    "cat /tmp/hv_out.json; "
                    "exit $RC"
                )
                run_res = docker_run(t0_ns_sh)
                if idx < args.warmup:
                    continue
                if run_res.returncode != 0:
                    trials.append({"status": "error", "stderr": run_res.stderr[-400:]})
                    continue
                out_lines = run_res.stdout.splitlines()
                header = out_lines[0] if out_lines else ""
                body = "\n".join(out_lines[1:])
                wall_ms = 0.0
                mem_peak = 0
                for tok in header.split():
                    if tok.startswith("wall_ns="):
                        wall_ms = int(tok.split("=", 1)[1]) / 1_000_000.0
                    elif tok.startswith("memory_peak_bytes="):
                        mem_peak = int(tok.split("=", 1)[1])
                internal_ms = None
                try:
                    j = json.loads(body)
                    if "samples" in j:
                        internal_ms = j["samples"][0]["total_ms"]
                    elif "timings" in j:
                        internal_ms = j["timings"]["total_ms"]
                    elif "decompile_ms" in j:
                        internal_ms = j["decompile_ms"]
                except Exception:
                    pass
                trials.append(
                    {
                        "status": "ok",
                        "container_wall_ms": round(wall_ms, 3),
                        "internal_ms": internal_ms,
                        "cgroup_memory_peak_bytes": mem_peak,
                    }
                )
            ok = [t for t in trials if t.get("status") == "ok"]
            int_vals = sorted(t["internal_ms"] for t in ok if isinstance(t.get("internal_ms"), (int, float)))
            mem_vals = sorted(t["cgroup_memory_peak_bytes"] for t in ok if t.get("cgroup_memory_peak_bytes", 0) > 0)
            tier_res[stage_name] = {
                "status": "ok" if ok else "error",
                "runs_succeeded": len(ok),
                "internal_ms_median": round(statistics.median(int_vals), 3) if int_vals else None,
                "cgroup_memory_peak_bytes_max": max(mem_vals) if mem_vals else None,
                "cgroup_memory_peak_mib_max": round(max(mem_vals) / (1024.0 * 1024.0), 2) if mem_vals else None,
                "trials": trials,
            }
            print(
                f"  [linux] {tid} {stage_name}: internal_med={tier_res[stage_name]['internal_ms_median']} ms, cgroup_peak={tier_res[stage_name]['cgroup_memory_peak_mib_max']} MiB",
                flush=True,
            )
        results["results"][tid] = tier_res

    OUT_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Saved Linux cgroup results to {OUT_JSON}")
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        manifest["linux_cgroup_v2"] = results
        MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"Merged into {MANIFEST_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
