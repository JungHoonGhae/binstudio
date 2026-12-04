#!/usr/bin/env python3
"""Reproducible 3-tier x 4-stage benchmark runner for binstudio vs Ghidra 12.2 and radare2 6.1.6."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from measure_pgid import run_measured


REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = REPO_ROOT / "benchmarks"
BIN_CACHE_DIR = REPO_ROOT / "target" / "bench-bins"
GHIDRA_SCRIPTS_DIR = BENCH_DIR / "ghidra_scripts"
MANIFEST_PATH = BENCH_DIR / "bench-manifest.json"

DEFAULT_BINSTUDIO_BIN = REPO_ROOT / "target" / "release" / "binstudio"
DEFAULT_GHIDRA_HEADLESS = Path("/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless")
DEFAULT_JAVA_HOME = Path("/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home")
DEFAULT_R2_BIN = Path("/opt/homebrew/bin/r2")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def portable_path(path: str | Path) -> str:
    """Path for the published manifest: repo-relative or `~/`-relative, never the local home directory."""
    p = Path(path)
    for base, prefix in ((REPO_ROOT, ""), (Path.home(), "~/")):
        try:
            return prefix + p.relative_to(base).as_posix()
        except ValueError:
            continue
    return str(p)


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    idx = (len(sorted_vals) - 1) * p
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = idx - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def summarize_trials(trials: list[dict[str, Any]], *, internal_key: str | None = None) -> dict[str, Any]:
    ok_trials = [t for t in trials if t.get("status") == "ok"]
    wall_vals = sorted(float(t["wall_ms"]) for t in ok_trials)
    rss_vals = sorted(int(t["peak_rss_bytes"]) for t in ok_trials if t.get("peak_rss_bytes"))
    fp_vals = sorted(int(t["peak_footprint_bytes"]) for t in ok_trials if t.get("peak_footprint_bytes"))
    if not ok_trials and trials:
        rss_vals = sorted(int(t["peak_rss_bytes"]) for t in trials if t.get("peak_rss_bytes"))
        fp_vals = sorted(int(t["peak_footprint_bytes"]) for t in trials if t.get("peak_footprint_bytes"))

    statuses = [t.get("status", "error") for t in trials]
    if ok_trials:
        overall_status = "ok"
    elif "oom" in statuses:
        overall_status = "oom"
    elif "timeout" in statuses:
        overall_status = "timeout"
    else:
        overall_status = statuses[0] if statuses else "error"

    summary: dict[str, Any] = {
        "status": overall_status,
        "runs_attempted": len(trials),
        "runs_succeeded": len(ok_trials),
        "median_ms": round(statistics.median(wall_vals), 3) if wall_vals else None,
        "iqr_ms": round(percentile(wall_vals, 0.75) - percentile(wall_vals, 0.25), 3) if wall_vals else None,
        "p95_ms": round(percentile(wall_vals, 0.95), 3) if wall_vals else None,
        "min_ms": round(wall_vals[0], 3) if wall_vals else None,
        "max_ms": round(wall_vals[-1], 3) if wall_vals else None,
        "peak_rss_bytes_median": int(statistics.median(rss_vals)) if rss_vals else None,
        "peak_rss_bytes_max": max(rss_vals) if rss_vals else None,
        "peak_rss_mib_max": round(max(rss_vals) / (1024.0 * 1024.0), 2) if rss_vals else None,
        "peak_footprint_bytes_max": max(fp_vals) if fp_vals else None,
        "peak_footprint_mib_max": round(max(fp_vals) / (1024.0 * 1024.0), 2) if fp_vals else None,
    }

    if internal_key:
        int_vals = sorted(
            float(t[internal_key])
            for t in ok_trials
            if isinstance(t.get(internal_key), (int, float))
        )
        summary[f"{internal_key}_median"] = round(statistics.median(int_vals), 3) if int_vals else None
        summary[f"{internal_key}_iqr"] = (
            round(percentile(int_vals, 0.75) - percentile(int_vals, 0.25), 3) if int_vals else None
        )
        summary[f"{internal_key}_p95"] = round(percentile(int_vals, 0.95), 3) if int_vals else None

    for extra_key in ("function_count", "ghidra_ok_count", "ghidra_total_count", "c_bytes", "load_ms", "decompile_ms"):
        vals = [t[extra_key] for t in ok_trials if t.get(extra_key) is not None]
        if vals:
            if isinstance(vals[0], (int, float)) and extra_key.endswith("_ms"):
                summary[f"{extra_key}_median"] = round(statistics.median(float(v) for v in vals), 3)
            else:
                summary[extra_key] = vals[-1]

    summary["trials"] = trials
    return summary


def resolve_toolchain_bin(name: str) -> Path:
    res = subprocess.run(["rustup", "which", name], capture_output=True, text=True, check=True)
    return Path(res.stdout.strip())


def prepare_targets(binstudio_bin: Path, selected: set[str] | None) -> list[dict[str, Any]]:
    BIN_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    clippy_path = resolve_toolchain_bin("cargo-clippy")
    cargo_path = resolve_toolchain_bin("cargo")
    mise_path = Path("/opt/homebrew/Cellar/mise/2026.3.9/bin/mise")
    if not mise_path.exists():
        which_mise = shutil.which("mise")
        if which_mise:
            mise_path = Path(which_mise)

    universal_clang = Path("/Library/Developer/CommandLineTools/usr/bin/clang")
    thin_clang = BIN_CACHE_DIR / "clang-arm64"
    if not thin_clang.exists() or thin_clang.stat().st_size == 0:
        subprocess.run(
            ["lipo", "-thin", "arm64", str(universal_clang), "-output", str(thin_clang)],
            check=True,
        )

    candidates = [
        ("tier1_small_clippy", "Tier 1 (Small ~1 MB)", clippy_path),
        ("tier2_medium_cargo", "Tier 2 (Medium ~30 MB)", cargo_path),
        ("tier3_large_mise", "Tier 3a (Large ~81 MB)", mise_path),
        ("tier3_stress_clang_arm64", "Tier 3b (Stress ~135 MB)", thin_clang),
    ]

    targets: list[dict[str, Any]] = []
    for key, tier_label, bin_path in candidates:
        if selected and key not in selected:
            continue
        if not bin_path.exists():
            raise FileNotFoundError(f"Benchmark binary missing for {key}: {bin_path}")

        file_desc = subprocess.run(
            ["file", "-b", str(bin_path)], capture_output=True, text=True, check=True
        ).stdout.strip()
        size_bytes = bin_path.stat().st_size

        funcs_res = subprocess.run(
            [str(binstudio_bin), "--json", "funcs", str(bin_path), "--sort", "size", "--limit", "50"],
            capture_output=True,
            text=True,
            check=True,
        )
        funcs_json = json.loads(funcs_res.stdout)
        top50_vas = [fn["rva"] for fn in funcs_json.get("functions", [])]
        top50_path = BIN_CACHE_DIR / f"{key}_top50.txt"
        top50_path.write_text("\n".join(top50_vas) + "\n", encoding="utf-8")

        r2_script_path = BIN_CACHE_DIR / f"{key}_top50_pdc.r2"
        r2_lines = ["aa"]
        for va in top50_vas:
            r2_lines.append(f"s {va}")
            r2_lines.append("af")
            r2_lines.append("pdc")
        r2_lines.append("q")
        r2_script_path.write_text("\n".join(r2_lines) + "\n", encoding="utf-8")

        info_res = subprocess.run(
            [str(binstudio_bin), "--json", "info", str(bin_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        info_json = json.loads(info_res.stdout)

        targets.append(
            {
                "id": key,
                "tier_label": tier_label,
                "path": str(bin_path),
                "filename": bin_path.name,
                "size_bytes": size_bytes,
                "size_mib": round(size_bytes / (1024.0 * 1024.0), 2),
                "sha256": sha256_file(bin_path),
                "file_type": file_desc,
                "image_base": info_json.get("image_base"),
                "binstudio_function_count": funcs_json.get("total_count"),
                "top50_path": str(top50_path),
                "top50_count": len(top50_vas),
                "r2_pdc_script": str(r2_script_path),
            }
        )
    return targets


def _compact_trial(res: dict[str, Any], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out = {
        "status": res["status"],
        "returncode": res["returncode"],
        "wall_ms": round(res["wall_ms"], 3),
        "peak_rss_bytes": res["peak_rss_bytes"],
        "pgid_peak_rss_bytes": res["pgid_peak_rss_bytes"],
        "time_l_max_rss_bytes": res["time_l_max_rss_bytes"],
        "peak_footprint_bytes": res["peak_footprint_bytes"],
        "pgid_samples": res["pgid_samples"],
    }
    if extra:
        out.update(extra)
    if res["status"] != "ok":
        tail = (res.get("stderr") or res.get("stdout") or "").strip().splitlines()[-8:]
        out["error_tail"] = "\n".join(tail)
    return out


def run_binstudio_suite(
    binstudio_bin: Path, target: dict[str, Any], *, warmup: int, runs: int
) -> dict[str, Any]:
    bin_path = target["path"]
    top50_path = target["top50_path"]
    results: dict[str, Any] = {}

    # B1: Cold Load & Parse (--parse-only)
    b1_trials: list[dict[str, Any]] = []
    for i in range(warmup + runs):
        res = run_measured([str(binstudio_bin), "--json", "bench-load", bin_path, "--runs", "1", "--parse-only"])
        if i < warmup:
            continue
        extra: dict[str, Any] = {}
        if res["status"] == "ok":
            try:
                j = json.loads(res["stdout"])
                extra["internal_ms"] = j["samples"][0]["total_ms"]
                extra["function_count"] = j["stats"]["function_count"]
            except Exception:
                pass
        b1_trials.append(_compact_trial(res, extra))
    results["B1_parse_only"] = summarize_trials(b1_trials, internal_key="internal_ms")

    # B2 & B3 for threads=1 and threads=16
    for threads in (1, 16):
        b2_trials: list[dict[str, Any]] = []
        for i in range(warmup + runs):
            res = run_measured([str(binstudio_bin), "--json", "index", bin_path, "--threads", str(threads)])
            if i < warmup:
                continue
            extra = {}
            if res["status"] == "ok":
                try:
                    j = json.loads(res["stdout"])
                    extra["internal_ms"] = j["timings"]["total_ms"]
                    extra["function_count"] = j["stats"]["function_count"]
                except Exception:
                    pass
            b2_trials.append(_compact_trial(res, extra))
        results[f"B2_index_{threads}T"] = summarize_trials(b2_trials, internal_key="internal_ms")

        b3_trials: list[dict[str, Any]] = []
        for i in range(warmup + runs):
            res = run_measured(
                [
                    str(binstudio_bin),
                    "--json",
                    "decompile",
                    bin_path,
                    "--addrs",
                    f"@{top50_path}",
                    "--threads",
                    str(threads),
                ]
            )
            if i < warmup:
                continue
            extra = {}
            if res["status"] == "ok":
                try:
                    j = json.loads(res["stdout"])
                    extra["load_ms"] = j["load_ms"]
                    extra["decompile_ms"] = j["decompile_ms"]
                    extra["internal_ms"] = j["decompile_ms"]
                    extra["c_bytes"] = sum(item.get("c_bytes", 0) for item in j.get("results", []))
                except Exception:
                    pass
            b3_trials.append(_compact_trial(res, extra))
        results[f"B3_top50_{threads}T"] = summarize_trials(b3_trials, internal_key="internal_ms")

    return results


def _adaptive_loop(
    fn_run,
    *,
    warmup: int,
    base_runs: int,
    label: str,
) -> list[dict[str, Any]]:
    trials: list[dict[str, Any]] = []
    first = fn_run()
    effective_runs = base_runs
    if first["status"] != "ok" or first["wall_ms"] >= 90_000.0:
        # Either failed/timed out/OOM or >90s single run: record 1 trial cleanly without wasting >10m.
        return [first]
    if first["wall_ms"] >= 20_000.0:
        effective_runs = min(base_runs, 3)

    if warmup == 0:
        trials.append(first)
        remaining = max(0, effective_runs - 1)
    else:
        remaining = effective_runs

    for _ in range(remaining):
        t = fn_run()
        trials.append(t)
        if t["status"] != "ok":
            break
    print(f"  [ok] {label}: {len(trials)} trial(s), median wall={trials[0]['wall_ms']:.1f}ms+", flush=True)
    return trials


def _mask_ghidra_footprint(summary: dict[str, Any]) -> dict[str, Any]:
    summary["peak_footprint_bytes_max"] = None
    summary["peak_footprint_mib_max"] = None
    summary["peak_footprint_note"] = (
        "macOS /usr/bin/time -l footprint tracks direct bash wrapper only; "
        "use peak_rss_bytes_max (20ms PGID polling) for JVM + native C++ decompile child."
    )
    return summary


def run_ghidra_suite(
    ghidra_headless: Path,
    java_home: Path,
    target: dict[str, Any],
    *,
    maxmem: str,
    warmup: int,
    runs: int,
    timeout_s: float,
) -> dict[str, Any]:
    bin_path = target["path"]
    prog_name = target["filename"]
    top50_path = target["top50_path"]
    env = {
        "JAVA_HOME": str(java_home),
        "GHIDRA_HEADLESS_MAXMEM": maxmem,
    }
    results: dict[str, Any] = {"maxmem": maxmem}

    # B1: -noanalysis -readOnly -deleteProject
    def run_b1() -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="hv_gh_b1_") as tmp:
            res = run_measured(
                [
                    str(ghidra_headless),
                    tmp,
                    "Bench",
                    "-import",
                    bin_path,
                    "-noanalysis",
                    "-readOnly",
                    "-deleteProject",
                ],
                env=env,
                timeout_s=timeout_s,
            )
            return _compact_trial(res)

    b1_trials = _adaptive_loop(run_b1, warmup=warmup, base_runs=runs, label=f"ghidra {maxmem} {target['id']} B1")
    results["B1_parse_only"] = _mask_ghidra_footprint(summarize_trials(b1_trials))

    # B2: full default auto-analysis + DumpStats.java (no analyzer cherry-picking)
    stats_re = re.compile(r"BINSTUDIO_GHIDRA_STATS\s+functions=(\d+)\s+instructions=(\d+)")

    def run_b2() -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="hv_gh_b2_") as tmp:
            res = run_measured(
                [
                    str(ghidra_headless),
                    tmp,
                    "Bench",
                    "-import",
                    bin_path,
                    "-readOnly",
                    "-deleteProject",
                    "-scriptPath",
                    str(GHIDRA_SCRIPTS_DIR),
                    "-postScript",
                    "DumpStats.java",
                ],
                env=env,
                timeout_s=timeout_s,
            )
            extra: dict[str, Any] = {}
            m = stats_re.search(res["stdout"] + "\n" + res["stderr"])
            if m:
                extra["function_count"] = int(m.group(1))
            return _compact_trial(res, extra)

    b2_trials = _adaptive_loop(run_b2, warmup=warmup, base_runs=runs, label=f"ghidra {maxmem} {target['id']} B2")
    results["B2_auto_analysis"] = _mask_ghidra_footprint(summarize_trials(b2_trials))

    # B3: Prepare one analyzed project (if B2 succeeded), then time -process -noanalysis -readOnly BenchTop50.java
    if results["B2_auto_analysis"]["status"] != "ok":
        results["B3_top50"] = {
            "status": f"skipped_b2_{results['B2_auto_analysis']['status']}",
            "runs_attempted": 0,
            "runs_succeeded": 0,
            "median_ms": None,
            "peak_footprint_bytes_max": None,
            "peak_footprint_mib_max": None,
            "peak_footprint_note": (
                "macOS /usr/bin/time -l footprint tracks direct bash wrapper only; "
                "use peak_rss_bytes_max (20ms PGID polling) for JVM + native C++ decompile child."
            ),
            "trials": [],
        }
        return results

    top50_re = re.compile(
        r"BINSTUDIO_GHIDRA_TOP50\s+ok=(\d+)\s+missing=(\d+)\s+total=(\d+)\s+c_bytes=(\d+)\s+setup_ms=([0-9.]+)\s+decompile_ms=([0-9.]+)"
    )
    with tempfile.TemporaryDirectory(prefix="hv_gh_b3_") as proj_dir:
        prep = run_measured(
            [
                str(ghidra_headless),
                proj_dir,
                "BenchProj",
                "-import",
                bin_path,
            ],
            env=env,
            timeout_s=timeout_s,
        )
        if prep["status"] != "ok":
            results["B3_top50"] = _mask_ghidra_footprint(summarize_trials([_compact_trial(prep)]))
            return results

        def run_b3() -> dict[str, Any]:
            res = run_measured(
                [
                    str(ghidra_headless),
                    proj_dir,
                    "BenchProj",
                    "-process",
                    prog_name,
                    "-noanalysis",
                    "-readOnly",
                    "-scriptPath",
                    str(GHIDRA_SCRIPTS_DIR),
                    "-postScript",
                    "BenchTop50.java",
                    top50_path,
                ],
                env=env,
                timeout_s=timeout_s,
            )
            extra: dict[str, Any] = {}
            m = top50_re.search(res["stdout"] + "\n" + res["stderr"])
            if m:
                extra["ghidra_ok_count"] = int(m.group(1))
                extra["ghidra_total_count"] = int(m.group(3))
                extra["c_bytes"] = int(m.group(4))
                extra["internal_ms"] = float(m.group(6))
                extra["decompile_ms"] = float(m.group(6))
            return _compact_trial(res, extra)

        b3_trials = _adaptive_loop(
            run_b3,
            warmup=warmup,
            base_runs=runs,
            label=f"ghidra {maxmem} {target['id']} B3",
        )
        results["B3_top50"] = _mask_ghidra_footprint(
            summarize_trials(b3_trials, internal_key="internal_ms")
        )

    return results


def run_r2_suite(
    r2_bin: Path, target: dict[str, Any], *, warmup: int, runs: int, timeout_s: float
) -> dict[str, Any]:
    bin_path = target["path"]
    pdc_script = target["r2_pdc_script"]
    results: dict[str, Any] = {}

    def _run(c_cmd: str, *, extra_flags: list[str] | None = None, parse_aflc: bool = False) -> dict[str, Any]:
        cmd = [str(r2_bin)]
        if extra_flags:
            cmd.extend(extra_flags)
        cmd.extend(["-q", "-c", c_cmd, bin_path])
        res = run_measured(cmd, timeout_s=timeout_s)
        extra: dict[str, Any] = {}
        if parse_aflc and res["status"] == "ok":
            for line in reversed(res["stdout"].splitlines()):
                line = line.strip()
                if line.isdigit():
                    extra["function_count"] = int(line)
                    break
        return _compact_trial(res, extra)

    results["B1_parse_only"] = summarize_trials(
        _adaptive_loop(
            lambda: _run("iI;iS;is;q", extra_flags=["-e", "bin.cache=true"]),
            warmup=warmup,
            base_runs=runs,
            label=f"r2 {target['id']} B1",
        )
    )
    results["B2_aa"] = summarize_trials(
        _adaptive_loop(
            lambda: _run("aa;aflc;q", parse_aflc=True),
            warmup=warmup,
            base_runs=runs,
            label=f"r2 {target['id']} B2_aa",
        )
    )
    results["B2_aaa"] = summarize_trials(
        _adaptive_loop(
            lambda: _run("aaa;aflc;q", parse_aflc=True),
            warmup=warmup,
            base_runs=runs,
            label=f"r2 {target['id']} B2_aaa",
        )
    )
    def _run_pdc() -> dict[str, Any]:
        res = run_measured([str(r2_bin), "-q", "-i", pdc_script, bin_path], timeout_s=timeout_s)
        extra: dict[str, Any] = {}
        if res["status"] == "ok":
            extra["c_bytes"] = len(res["stdout"].encode("utf-8"))
        return _compact_trial(res, extra)

    b3_summary = summarize_trials(
        _adaptive_loop(
            _run_pdc,
            warmup=warmup,
            base_runs=runs,
            label=f"r2 {target['id']} B3_pdc",
        )
    )
    b3_summary["note"] = "pdc is non-SSA pseudo-disassembly (includes aa analysis + top-50 pdc; not directly comparable to SSA C decompilers)"
    results["B3_top50_pdc"] = b3_summary
    return results


def collect_host_info(binstudio_bin: Path, ghidra_headless: Path, java_home: Path, r2_bin: Path) -> dict[str, Any]:
    def out(cmd: list[str], env: dict[str, str] | None = None) -> str:
        e = os.environ.copy()
        if env:
            e.update(env)
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=e, check=False)
        return p.stdout.strip()

    cpu_brand = out(["sysctl", "-n", "machdep.cpu.brand_string"]) or platform.processor()
    ncpu = int(out(["sysctl", "-n", "hw.ncpu"]) or os.cpu_count() or 1)
    mem_bytes = int(out(["sysctl", "-n", "hw.memsize"]) or 0)
    sw_vers = out(["sw_vers"]).replace("\n", ", ")
    hv_ver = out([str(binstudio_bin), "--version"])
    r2_ver = out([str(r2_bin), "-v"]).splitlines()[0] if r2_bin.exists() else "missing"
    java_ver = out([str(java_home / "bin" / "java"), "-version"]).splitlines()[0]
    ghidra_props = ""
    props_file = ghidra_headless.parent.parent / "Ghidra" / "application.properties"
    if props_file.exists():
        for line in props_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.version="):
                ghidra_props = line.split("=", 1)[1].strip()
                break

    return {
        "cpu": cpu_brand,
        "logical_cpus": ncpu,
        "ram_bytes": mem_bytes,
        "ram_gib": round(mem_bytes / (1024.0**3), 1) if mem_bytes else None,
        "os": sw_vers,
        "arch": platform.machine(),
        "tools": {
            "binstudio": hv_ver,
            "ghidra": f"Ghidra {ghidra_props or '12.2'} ({portable_path(ghidra_headless)})",
            "java": java_ver,
            "radare2": r2_ver,
        },
        "rss_methodology": "macOS /usr/bin/time -l maximum resident set size + peak memory footprint (bytes) combined with 20 ms PGID ps -o rss= polling (KiB * 1024) capturing parent JVM and native C++ decompile child.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 3-tier binstudio vs Ghidra vs radare2 benchmarks.")
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--tiers", type=str, default="", help="Comma-separated tier ids to run")
    parser.add_argument("--out", type=Path, default=MANIFEST_PATH)
    parser.add_argument("--merge-linux", type=Path, default=None, help="Merge Linux cgroup JSON into existing manifest and exit")
    args = parser.parse_args()

    if args.merge_linux:
        manifest = json.loads(args.out.read_text(encoding="utf-8"))
        manifest["linux_cgroup_v2"] = json.loads(args.merge_linux.read_text(encoding="utf-8"))
        args.out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"Merged {args.merge_linux} into {args.out}")
        return 0

    binstudio_bin = DEFAULT_BINSTUDIO_BIN
    if not binstudio_bin.exists():
        raise FileNotFoundError(f"Build release binary first: {binstudio_bin}")

    existing_linux = None
    if args.out.exists():
        try:
            old = json.loads(args.out.read_text(encoding="utf-8"))
            existing_linux = old.get("linux_cgroup_v2")
        except Exception:
            pass

    selected = {s.strip() for s in args.tiers.split(",") if s.strip()} or None
    targets = prepare_targets(binstudio_bin, selected)
    commit = subprocess.run(
        ["git", "rev-parse", "--short=8", "HEAD"], capture_output=True, text=True, cwd=REPO_ROOT, check=True
    ).stdout.strip()

    manifest: dict[str, Any] = {
        "schema_version": "bench-manifest.v1",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": commit,
        "warmup": args.warmup,
        "runs": args.runs,
        "host": collect_host_info(binstudio_bin, DEFAULT_GHIDRA_HEADLESS, DEFAULT_JAVA_HOME, DEFAULT_R2_BIN),
        "targets": [],
        "results": {},
    }
    if existing_linux is not None:
        manifest["linux_cgroup_v2"] = existing_linux

    for target in targets:
        tid = target["id"]
        is_large = target["size_bytes"] >= 60 * 1024 * 1024
        timeout_s = 300.0 if is_large else 180.0
        print(f"\n=== Benchmarking {tid} ({target['size_mib']} MiB) ===", flush=True)

        manifest["targets"].append(
            {**target, **{key: portable_path(target[key]) for key in ("path", "top50_path", "r2_pdc_script")}}
        )
        tier_res: dict[str, Any] = {}

        print("  -> binstudio (1T & 16T)...", flush=True)
        tier_res["binstudio"] = run_binstudio_suite(binstudio_bin, target, warmup=args.warmup, runs=args.runs)

        print("  -> Ghidra 12.2 (2G default)...", flush=True)
        tier_res["ghidra_2g"] = run_ghidra_suite(
            DEFAULT_GHIDRA_HEADLESS,
            DEFAULT_JAVA_HOME,
            target,
            maxmem="2G",
            warmup=args.warmup,
            runs=args.runs,
            timeout_s=timeout_s,
        )

        print("  -> Ghidra 12.2 (8G)...", flush=True)
        tier_res["ghidra_8g"] = run_ghidra_suite(
            DEFAULT_GHIDRA_HEADLESS,
            DEFAULT_JAVA_HOME,
            target,
            maxmem="8G",
            warmup=args.warmup,
            runs=args.runs,
            timeout_s=timeout_s,
        )

        print("  -> radare2 6.1.6 (aa, aaa, pdc)...", flush=True)
        tier_res["radare2"] = run_r2_suite(
            DEFAULT_R2_BIN,
            target,
            warmup=args.warmup,
            runs=args.runs,
            timeout_s=timeout_s,
        )

        manifest["results"][tid] = tier_res
        args.out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(f"\nSaved benchmark manifest to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
