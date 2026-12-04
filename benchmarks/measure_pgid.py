#!/usr/bin/env python3
"""Process-group memory & wall-clock sampler for binstudio benchmarks.

Runs a command wrapped in `/usr/bin/time -l` (macOS, byte units) inside a dedicated
process group (`setsid`), polling `ps -o rss= -g <pgid>` every 20 ms to capture
all descendant processes (including Ghidra's native C++ `decompile` child).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import signal
import subprocess
import sys
import threading
import time
from typing import Any


_MAC_MAX_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size\s*$", re.MULTILINE)
_MAC_FOOTPRINT_RE = re.compile(r"^\s*(\d+)\s+peak memory footprint\s*$", re.MULTILINE)
_LINUX_MAX_RSS_RE = re.compile(r"Maximum resident set size \(kbytes\):\s*(\d+)")


def _sample_pgid_rss_bytes(pgid: int) -> int:
    """Return current total RSS in bytes across all processes in `pgid`."""
    try:
        res = subprocess.run(
            ["ps", "-o", "rss=", "-g", str(pgid)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=1.0,
            check=False,
        )
    except Exception:
        return 0
    total_kib = 0
    for tok in res.stdout.split():
        try:
            total_kib += int(tok)
        except ValueError:
            pass
    return total_kib * 1024


def run_measured(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    timeout_s: float = 300.0,
    poll_interval_s: float = 0.02,
) -> dict[str, Any]:
    """Execute `cmd` with wall-clock timing and full PGID RSS / footprint measurement."""
    system = platform.system()
    use_mac_time = system == "Darwin" and os.path.exists("/usr/bin/time")
    use_linux_time = system == "Linux" and os.path.exists("/usr/bin/time")

    if use_mac_time:
        full_cmd = ["/usr/bin/time", "-l", *cmd]
    elif use_linux_time:
        full_cmd = ["/usr/bin/time", "-v", *cmd]
    else:
        full_cmd = list(cmd)

    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    t0 = time.monotonic()
    proc = subprocess.Popen(
        full_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=merged_env,
        start_new_session=True,
        text=True,
        errors="replace",
    )
    pgid = proc.pid

    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []

    def _drain(pipe: Any, dst: list[str]) -> None:
        try:
            for chunk in iter(lambda: pipe.read(65536), ""):
                dst.append(chunk)
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_chunks), daemon=True)
    t_out.start()
    t_err.start()

    pgid_peak_rss_bytes = 0
    pgid_samples = 0
    timed_out = False

    while proc.poll() is None:
        rss_bytes = _sample_pgid_rss_bytes(pgid)
        if rss_bytes > 0:
            pgid_samples += 1
            if rss_bytes > pgid_peak_rss_bytes:
                pgid_peak_rss_bytes = rss_bytes
        if time.monotonic() - t0 > timeout_s:
            timed_out = True
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            break
        time.sleep(poll_interval_s)

    returncode = proc.wait()
    wall_ms = (time.monotonic() - t0) * 1000.0
    t_out.join(timeout=5.0)
    t_err.join(timeout=5.0)

    stdout = "".join(stdout_chunks)
    stderr = "".join(stderr_chunks)

    time_l_max_rss_bytes: int | None = None
    peak_footprint_bytes: int | None = None
    if use_mac_time:
        m_rss = _MAC_MAX_RSS_RE.search(stderr)
        if m_rss:
            # macOS /usr/bin/time -l reports maximum resident set size in BYTES.
            time_l_max_rss_bytes = int(m_rss.group(1))
        m_fp = _MAC_FOOTPRINT_RE.search(stderr)
        if m_fp:
            # macOS /usr/bin/time -l reports peak memory footprint in BYTES.
            peak_footprint_bytes = int(m_fp.group(1))
    elif use_linux_time:
        m_rss = _LINUX_MAX_RSS_RE.search(stderr)
        if m_rss:
            # GNU time -v reports Maximum resident set size in KiB.
            time_l_max_rss_bytes = int(m_rss.group(1)) * 1024

    peak_rss_bytes = max(pgid_peak_rss_bytes, time_l_max_rss_bytes or 0)

    combined = stdout + "\n" + stderr
    if timed_out:
        status = "timeout"
    elif "OutOfMemoryError" in combined or "Java heap space" in combined:
        status = "oom"
    elif returncode == 0:
        status = "ok"
    else:
        status = "error"

    return {
        "status": status,
        "returncode": returncode,
        "wall_ms": wall_ms,
        "peak_rss_bytes": peak_rss_bytes,
        "pgid_peak_rss_bytes": pgid_peak_rss_bytes,
        "time_l_max_rss_bytes": time_l_max_rss_bytes,
        "peak_footprint_bytes": peak_footprint_bytes,
        "pgid_samples": pgid_samples,
        "stdout": stdout,
        "stderr": stderr,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure wall time and PGID peak RSS.")
    parser.add_argument("--timeout", type=float, default=300.0, help="Timeout in seconds")
    parser.add_argument("--cwd", type=str, default=None, help="Working directory")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command after --")
    args = parser.parse_args()
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("provide a command after --")
    res = run_measured(cmd, cwd=args.cwd, timeout_s=args.timeout)
    out = dict(res)
    out["stdout_tail"] = res["stdout"][-500:]
    out["stderr_tail"] = res["stderr"][-500:]
    out.pop("stdout", None)
    out.pop("stderr", None)
    print(json.dumps(out, indent=2))
    return 0 if res["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
