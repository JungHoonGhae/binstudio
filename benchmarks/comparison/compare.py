#!/usr/bin/env python3
"""Regenerate the BinStudio vs Ghidra vs Kuna same-function comparison (docs/comparison.md).

Subcommands (run from the repository root):

  fetch      download the public binaries listed in the cases file and verify their SHA-256
  fetch-kuna download the pinned Kuna release for this host and verify its SHA-256
  locate     check every function address with objdump and the unwind tables only
  decompile  run the three decompilers and write raw outputs to target/comparison/out
  time       measure wall time and peak memory for the same workload on all three tools
  all        fetch, locate, decompile, time

The cases file is benchmarks/comparison/cases.json unless --cases names another one (for example
heldout-cases.json); results go to --results (default results.json). Nothing here downloads or runs
anything that is not named in the cases file or below.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "benchmarks"))
from measure_pgid import run_measured  # noqa: E402

CASES_PATH = REPO_ROOT / "benchmarks" / "comparison" / "cases.json"
RESULTS_PATH = REPO_ROOT / "benchmarks" / "comparison" / "results.json"
WORK_DIR = REPO_ROOT / "target" / "comparison"
BIN_DIR = WORK_DIR / "bins"
OUT_DIR = WORK_DIR / "out"
GHIDRA_SCRIPTS_DIR = REPO_ROOT / "benchmarks" / "ghidra_scripts"

KUNA_VERSION = "1.1014"
KUNA_ASSETS = {
    ("Darwin", "arm64"): ("macos-arm64", "f1c7da24b31f4090c67a5628e6039701f2ad6d0e25bc57ab8b6fcc7bf1d60595"),
    ("Darwin", "x86_64"): ("macos-x86_64", "6a6bb79358df12297d6f62ada03cc123e2d7ad5eada0f7b35facbd3681f54a72"),
    ("Linux", "x86_64"): ("linux-x86_64", "718c936c158d546f8184ab54e6082c62d720ca2f280239dde01582735ebf88ae"),
    ("Linux", "aarch64"): ("linux-arm64", "c1a04da351e4659c408aa51857fbc3719e44bf5e66094d56c7ab9691c6cb0b2c"),
}

DEFAULT_BINSTUDIO = REPO_ROOT / "target" / "release" / "binstudio"
DEFAULT_KUNA = WORK_DIR / "tools" / f"kuna-{KUNA_VERSION}" / "kuna"
DEFAULT_GHIDRA_HEADLESS = Path("/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless")
DEFAULT_JAVA_HOME = Path("/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home")


# ---------------------------------------------------------------- helpers


def load_cases() -> dict[str, Any]:
    return json.loads(CASES_PATH.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path, sha256: str) -> None:
    if dest.exists() and sha256_file(dest) == sha256:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(url) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out)
    got = sha256_file(tmp)
    if got != sha256:
        tmp.unlink()
        raise SystemExit(f"sha256 mismatch for {url}: expected {sha256}, got {got}")
    tmp.replace(dest)


def bin_path(binary: dict[str, Any]) -> Path:
    return BIN_DIR / binary["id"]


def portable(path: Path | str) -> str:
    """Repo-relative or `~/`-relative spelling, so published results never carry a local home path."""
    text = str(path)
    if text.startswith("@"):
        return "@" + portable(text[1:])
    p = Path(text)
    for base, prefix in ((REPO_ROOT, ""), (Path.home(), "~/")):
        try:
            return prefix + p.relative_to(base).as_posix()
        except ValueError:
            continue
    return text


def show_cmd(cmd: list[str]) -> str:
    return " ".join(portable(c) if "/" in c else c for c in cmd)


def count_messages(messages: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for m in messages:
        counts[m] = counts.get(m, 0) + 1
    return counts


def load_averages() -> list[float]:
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except OSError:
        return []


def machine_info() -> dict[str, Any]:
    info: dict[str, Any] = {"os": platform.platform(), "machine": platform.machine(), "cpus": os.cpu_count()}
    if platform.system() == "Darwin":
        def sysctl(key: str) -> str:
            return subprocess.run(["sysctl", "-n", key], capture_output=True, text=True).stdout.strip()
        info["cpu"] = sysctl("machdep.cpu.brand_string")
        info["mem_gib"] = round(int(sysctl("hw.memsize") or 0) / (1 << 30), 1)
        info["macos"] = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True).stdout.strip()
    return info


# ---------------------------------------------------------------- fetch


def cmd_fetch(_args: argparse.Namespace) -> None:
    cases = load_cases()
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    for b in cases["binaries"]:
        f = b["fetch"]
        dest = bin_path(b)
        if f["kind"] == "local":
            src = Path(f["path"])
            if not src.exists():
                print(f"[skip] {b['id']}: {src} not present on this machine")
                continue
            got = sha256_file(src)
            if got != f["sha256"]:
                print(f"[skip] {b['id']}: {src} has sha256 {got}, the cases file pins {f['sha256']} (different OS build)")
                continue
            if f.get("lipo_thin"):
                subprocess.run(["lipo", "-thin", f["lipo_thin"], str(src), "-output", str(dest)], check=True)
            else:
                shutil.copyfile(src, dest)
        else:
            archive = WORK_DIR / "downloads" / f["url"].rsplit("/", 1)[1]
            download(f["url"], archive, f["sha256"])
            if f["kind"] == "url":
                shutil.copyfile(archive, dest)
            elif f["kind"] == "zip":
                with zipfile.ZipFile(archive) as z, z.open(f["member"]) as src_f, dest.open("wb") as out:
                    shutil.copyfileobj(src_f, out)
            elif f["kind"] == "tar.gz":
                with tarfile.open(archive, "r:gz") as t:
                    member = t.extractfile(f["member"])
                    if member is None:
                        raise SystemExit(f"{f['member']} missing from {archive}")
                    with dest.open("wb") as out:
                        shutil.copyfileobj(member, out)
            else:
                raise SystemExit(f"unknown fetch kind {f['kind']}")
        got = sha256_file(dest)
        if got != b["sha256"]:
            raise SystemExit(f"{b['id']}: analyzed file sha256 {got} does not match the cases file ({b['sha256']})")
        dest.chmod(0o755)
        print(f"[ok] {b['id']}: {portable(dest)} sha256={got}")


def cmd_fetch_kuna(_args: argparse.Namespace) -> None:
    key = (platform.system(), platform.machine())
    if key not in KUNA_ASSETS:
        raise SystemExit(f"no pinned Kuna {KUNA_VERSION} asset for {key}")
    suffix, sha = KUNA_ASSETS[key]
    name = f"kuna-v{KUNA_VERSION}-{suffix}.tar.gz"
    url = f"https://github.com/Noelo-Lab/kuna/releases/download/v{KUNA_VERSION}/{name}"
    archive = WORK_DIR / "downloads" / name
    download(url, archive, sha)
    DEFAULT_KUNA.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as t:
        member = t.extractfile(f"kuna-v{KUNA_VERSION}-{suffix}/kuna")
        if member is None:
            raise SystemExit("kuna binary missing from release archive")
        with DEFAULT_KUNA.open("wb") as out:
            shutil.copyfileobj(member, out)
    DEFAULT_KUNA.chmod(0o755)
    print(f"[ok] kuna {KUNA_VERSION}: {portable(DEFAULT_KUNA)}")


# ---------------------------------------------------------------- locate (objdump + unwind tables only)


def parse_sections(data: bytes) -> tuple[str, list[tuple[int, int, int]], int]:
    """Return (format, [(va, file_offset, size)], pe_image_base) for ELF64, Mach-O 64, or PE32+."""
    secs: list[tuple[int, int, int]] = []
    if data[:4] == b"\x7fELF":
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
        for i in range(shnum):
            h = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
            if h[1] != 8 and h[3]:  # skip SHT_NOBITS and unmapped sections
                secs.append((h[3], h[4], h[5]))
        return "elf", secs, 0
    if data[:4] == b"\xcf\xfa\xed\xfe":
        ncmds = struct.unpack_from("<I", data, 16)[0]
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", data, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                for i in range(nsects):
                    s = off + 72 + i * 80
                    addr, ssize, soff = struct.unpack_from("<QQI", data, s + 32)
                    if soff:
                        secs.append((addr, soff, ssize))
            off += size
        return "macho", secs, 0
    if data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        optsz = struct.unpack_from("<H", data, pe + 20)[0]
        base = struct.unpack_from("<Q", data, pe + 24 + 24)[0]
        for i in range(nsec):
            s = pe + 24 + optsz + i * 40
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, s + 8)
            secs.append((base + va, rawptr, min(vsize, rawsize)))
        return "pe", secs, base
    raise SystemExit("unsupported container")


def string_vas(data: bytes, secs: list[tuple[int, int, int]], anchor: str) -> list[int]:
    raw = anchor.startswith("raw:")  # Rust literals are not NUL-terminated
    text = anchor[4:] if raw else anchor
    needle = text.encode() if raw else text.encode() + b"\0"
    out: list[int] = []
    i = data.find(needle)
    while i >= 0:
        if raw or i == 0 or data[i - 1] == 0:
            out += [va + i - off for va, off, size in secs if off <= i < off + size]
        i = data.find(needle, i + 1)
    return out


def pe_chain_roots(data: bytes, secs: list[tuple[int, int, int]], base: int) -> dict[int, int]:
    """Map the start of each chained .pdata entry (UNW_FLAG_CHAININFO) to the start of the function it belongs to.

    MSVC splits one function into several RUNTIME_FUNCTION entries; a chained entry's UNWIND_INFO ends with
    the RUNTIME_FUNCTION it continues. objdump prints the flag but not that parent, so .pdata is read here.
    """
    def off(rva: int) -> int:
        va = base + rva
        for sva, soff, ssize in secs:
            if sva <= va < sva + ssize:
                return soff + va - sva
        raise SystemExit(f"RVA {rva:#x} is not inside a section")

    pe = struct.unpack_from("<I", data, 0x3C)[0]
    rva, size = struct.unpack_from("<II", data, pe + 24 + 112 + 3 * 8)  # PE32+ data directory 3: exception table
    unwind = {}
    for i in range(size // 12):
        begin, _end, info = struct.unpack_from("<III", data, off(rva) + 12 * i)
        unwind[begin] = info

    def parent(begin: int) -> int | None:
        o = off(unwind[begin])
        if not (data[o] >> 3) & 0x4:  # UNW_FLAG_CHAININFO
            return None
        codes = data[o + 2]
        return struct.unpack_from("<I", data, o + 4 + 2 * (codes + (codes & 1)))[0]

    roots: dict[int, int] = {}
    for begin in unwind:
        root, hops = begin, 0
        while (up := parent(root)) is not None and up in unwind and hops < 64:
            root, hops = up, hops + 1
        if root != begin:
            roots[base + begin] = base + root
    return roots


def unwind_ranges(path: Path, fmt: str, base: int) -> list[tuple[int, int]]:
    if fmt == "elf":
        txt = subprocess.run(["dwarfdump", "--eh-frame", str(path)], capture_output=True, text=True).stdout
        found = re.findall(r"FDE cie=\w+ pc=([0-9a-f]+)\.\.\.([0-9a-f]+)", txt)
        ranges = [(int(a, 16), int(b, 16)) for a, b in found]
    elif fmt == "pe":
        txt = subprocess.run(["objdump", "--unwind-info", str(path)], capture_output=True, text=True).stdout
        found = re.findall(r"Start Address: (0x[0-9a-f]+)\s+End Address: (0x[0-9a-f]+)", txt)
        ranges = [(base + int(a, 16), base + int(b, 16)) for a, b in found]
    else:
        txt = subprocess.run(["objdump", "--macho", "--function-starts", str(path)], capture_output=True, text=True).stdout
        starts = sorted(int(x, 16) for x in re.findall(r"^([0-9a-f]{8,16})$", txt, re.M))
        ranges = list(zip(starts, starts[1:]))
    return sorted(set(ranges))


def code_refs(path: Path, fmt: str, targets: set[int]) -> list[int]:
    args = ["objdump", "-d", "--no-show-raw-insn"] + ([] if fmt == "macho" else ["-M", "intel"])
    hits: list[int] = []
    adrp: dict[str, int] = {}
    proc = subprocess.run(args + [str(path)], capture_output=True, text=True, check=True)
    for line in proc.stdout.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(\S+)\s*(.*)", line)
        if not m:
            continue
        addr, mnem, ops = int(m.group(1), 16), m.group(2), m.group(3)
        if fmt == "macho":  # arm64: adrp page + add offset
            if mnem == "adrp" and (mm := re.match(r"(x\d+),\s*0x([0-9a-f]+)", ops)):
                adrp[mm.group(1)] = int(mm.group(2), 16)
                continue
            if mnem == "add" and (mm := re.match(r"(x\d+),\s*(x\d+),\s*#0x([0-9a-f]+)", ops)):
                if mm.group(2) in adrp and adrp[mm.group(2)] + int(mm.group(3), 16) in targets:
                    hits.append(addr)
            # Forget a page once its register is overwritten, so a later `add` on it is not counted.
            if mnem.startswith("bl"):  # bl, blr, blraa...: a call clobbers x0-x18
                for r in range(19):
                    adrp.pop(f"x{r}", None)
            elif not re.fullmatch(r"b(\.\w+)?|br\w*|bti|cbn?z|tbn?z|ret\w*|st\w*|cmp|cmn|tst|ccm[np]|fcmp\w*|prfm\w*",
                                  mnem) and (mm := re.match(r"[xw](\d+)\b", ops)):
                adrp.pop(f"x{mm.group(1)}", None)
        elif any(int(v, 16) in targets for v in re.findall(r"0x([0-9a-f]+)", ops)):
            hits.append(addr)
    return hits


def cmd_locate(_args: argparse.Namespace) -> None:
    cases = load_cases()
    binaries = {b["id"]: b for b in cases["binaries"]}
    failures = 0
    for bid in dict.fromkeys(f["binary"] for f in cases["functions"]):
        path = bin_path(binaries[bid])
        if not path.exists():
            print(f"[skip] {bid}: run `fetch` first")
            continue
        data = path.read_bytes()
        fmt, secs, base = parse_sections(data)
        ranges = unwind_ranges(path, fmt, base)
        starts = [a for a, _ in ranges]
        primary = dict(ranges)
        roots = pe_chain_roots(data, secs, base) if fmt == "pe" else {}
        extent: dict[int, int] = {}  # function start -> bytes covered by its own entry plus its chained entries
        for a, b in ranges:
            extent[roots.get(a, a)] = extent.get(roots.get(a, a), 0) + b - a
        for fn in (f for f in cases["functions"] if f["binary"] == bid):
            want = int(fn["address"], 16)
            vas = string_vas(data, secs, fn["anchor"])
            hits = code_refs(path, fmt, set(vas)) if vas else []
            owners = set()
            for h in hits:
                i = bisect.bisect_right(starts, h) - 1
                if i >= 0 and ranges[i][0] <= h < ranges[i][1]:
                    owners.add(roots.get(ranges[i][0], ranges[i][0]))  # a chained entry counts for its function
            # unwind_size is the function's own (first) entry, as in round 1; function_size, when a cases file
            # gives it, also counts the chained entries that continue the function.
            ok = (want in owners and primary[want] - want == fn["unwind_size"]
                  and extent[want] == fn.get("function_size", extent[want]))
            failures += 0 if ok else 1

            def show(a: int) -> str:
                chained = f" (+chained = {extent[a]})" if extent[a] != primary[a] - a else ""
                return f"{a:#x}+{primary[a] - a}{chained}"

            print(f"[{'ok' if ok else 'MISMATCH'}] {fn['id']}: {fn['address']} size {fn['unwind_size']}"
                  f"{' function ' + str(fn['function_size']) if 'function_size' in fn else ''}; "
                  f"anchor {fn['anchor']!r} is referenced from {', '.join(map(show, sorted(owners))) or 'nothing'}")
    if failures:
        raise SystemExit(f"{failures} function(s) did not match {portable(CASES_PATH)}")


# ---------------------------------------------------------------- decompile


def tool_versions(args: argparse.Namespace) -> dict[str, str]:
    out: dict[str, str] = {}
    out["binstudio"] = subprocess.run([str(args.binstudio), "--version"], capture_output=True, text=True).stdout.strip()
    out["kuna"] = subprocess.run([str(args.kuna), "--version"], capture_output=True, text=True).stdout.strip()
    props = args.ghidra_headless.parent.parent / "Ghidra" / "application.properties"
    if props.exists():
        m = re.search(r"application.version=(\S+)", props.read_text())
        out["ghidra"] = f"Ghidra {m.group(1) if m else '?'}"
    jv = subprocess.run([str(args.java_home / "bin" / "java"), "-version"], capture_output=True, text=True).stderr
    out["java"] = jv.splitlines()[0] if jv else "?"
    return out


def ghidra_env(args: argparse.Namespace) -> dict[str, str]:
    return {"JAVA_HOME": str(args.java_home)}


def ghidra_loader_args(binary: Path) -> list[str]:
    """Keep a position-independent ELF at its own addresses (Ghidra rebases a zero-based PIE to 0x100000)."""
    data = binary.read_bytes()
    if data[:4] != b"\x7fELF" or struct.unpack_from("<H", data, 16)[0] != 3:  # ET_DYN only
        return []
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    loads = [struct.unpack_from("<IIQQ", data, phoff + i * phentsize) for i in range(phnum)]
    base = min(p[3] for p in loads if p[0] == 1)  # lowest PT_LOAD p_vaddr
    return ["-loader", "ElfLoader", "-loader-imagebase", f"{base:x}"]


def ghidra_cmd(args: argparse.Namespace, binary: Path, project_dir: str, addr_file: Path, out_dir: Path,
               *, with_containing: bool = False, no_analysis: bool = False) -> list[str]:
    return [
        str(args.ghidra_headless), project_dir, "Compare", "-import", str(binary), *ghidra_loader_args(binary),
        "-readOnly", "-deleteProject", *(["-noanalysis"] if no_analysis else []),
        "-scriptPath", str(GHIDRA_SCRIPTS_DIR), "-postScript", "DecompileAddrs.java", str(addr_file), str(out_dir),
    ] + (["with-containing"] if with_containing else [])


def binstudio_batch_cmd(args: argparse.Namespace, binary: Path, addr_file: Path) -> list[str]:
    return [str(args.binstudio), "--json", "decompile", str(binary), "--addrs", f"@{addr_file}"]


def kuna_cmd(args: argparse.Namespace, binary: Path, addr_file: Path) -> list[str]:
    return [str(args.kuna), "decompile-all", str(binary), "--addr", f"@{addr_file}", "--json"]


def addr_list(binary_id: str, functions: list[dict[str, Any]]) -> Path:
    path = WORK_DIR / "addrs" / f"{binary_id}.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f["address"] + "\n" for f in functions if f["binary"] == binary_id))
    return path


def cmd_decompile(args: argparse.Namespace) -> None:
    cases = load_cases()
    previous = json.loads(RESULTS_PATH.read_text()).get("decompile", {}) if RESULTS_PATH.exists() else {}
    record: dict[str, Any] = {"versions": tool_versions(args),
                              "functions": previous.get("functions", {}) if args.only else {},
                              "commands": previous.get("commands", {}) if args.only else {}}
    for b in cases["binaries"]:
        path = bin_path(b)
        fns = [f for f in cases["functions"] if f["binary"] == b["id"]]
        if not fns or (args.only and b["id"] not in args.only):
            continue
        if not path.exists():
            print(f"[skip] {b['id']}: run `fetch` first")
            continue
        addr_file = addr_list(b["id"], fns)
        cmds = record["commands"].setdefault(b["id"], {})

        # BinStudio: one process per function so the full C text is printed.
        for fn in fns:
            cmd = [str(args.binstudio), "--json", "decompile", str(path), fn["address"],
                   "--max-lines", "1000000", "--no-line-map"]
            cmds["binstudio"] = show_cmd(cmd[:4]) + " <address> --max-lines 1000000 --no-line-map"
            res = subprocess.run(cmd, capture_output=True, text=True)
            dest = OUT_DIR / fn["id"] / "binstudio.c"
            dest.parent.mkdir(parents=True, exist_ok=True)
            entry = record["functions"].setdefault(fn["id"], {})
            if res.returncode == 0:
                j = json.loads(res.stdout)
                dest.write_text(j["c_code"].rstrip() + "\n")
                entry["binstudio"] = {"status": "ok", "rva": j["rva"], "name": j["name"],
                                      "warnings": j.get("warnings", []), "lines": len(j["c_code"].splitlines())}
            else:
                dest.write_text(f"/* binstudio failed: {res.stderr.strip()} */\n")
                entry["binstudio"] = {"status": "error", "stderr": res.stderr.strip()[-500:]}

        # Ghidra: import + default auto-analysis + DecompileAddrs.java over the same list.
        gdir = OUT_DIR / "_ghidra" / b["id"]
        shutil.rmtree(gdir, ignore_errors=True)
        with tempfile.TemporaryDirectory(prefix="cmp_gh_") as proj:
            cmd = ghidra_cmd(args, path, proj, addr_file, gdir, with_containing=True)
            cmds["ghidra"] = show_cmd(cmd).replace(proj, "<tmpdir>")
            res = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **ghidra_env(args)})
        statuses = dict(re.findall(r"BINSTUDIO_COMPARE_GHIDRA addr=(\S+) status=(\S+)", res.stdout + res.stderr))
        for fn in fns:
            entry = record["functions"].setdefault(fn["id"], {})
            src = gdir / f"{fn['address']}.c"
            dest = OUT_DIR / fn["id"] / "ghidra.c"
            outer = gdir / f"{fn['address']}.containing.c"
            containing = OUT_DIR / fn["id"] / "ghidra-containing.c"
            if outer.exists():
                containing.write_text(outer.read_text().strip() + "\n")
            else:
                containing.unlink(missing_ok=True)
            if src.exists():
                text = src.read_text().strip() + "\n"
                dest.write_text(text)
                entry["ghidra"] = {"status": statuses.get(fn["address"], "?"), "lines": len(text.splitlines())}
            else:
                dest.write_text("/* ghidra produced no output; see stderr in results.json */\n")
                entry["ghidra"] = {"status": "error", "returncode": res.returncode,
                                   "stderr": (res.stderr or res.stdout).strip()[-800:]}

        # Kuna: one in-process run over the same list, default (auto) mode.
        cmd = kuna_cmd(args, path, addr_file)
        cmds["kuna"] = show_cmd(cmd)
        res = subprocess.run(cmd, capture_output=True, text=True)
        by_addr: dict[int, dict[str, Any]] = {}
        try:
            for item in json.loads(res.stdout).get("functions", []):
                by_addr[int(item["address"])] = item
        except (json.JSONDecodeError, KeyError, ValueError):
            pass
        for fn in fns:
            entry = record["functions"].setdefault(fn["id"], {})
            item = by_addr.get(int(fn["address"], 16))
            dest = OUT_DIR / fn["id"] / "kuna.c"
            if item and item.get("code"):
                text = item["code"].strip() + "\n"
                dest.write_text(text)
                entry["kuna"] = {"status": "ok" if not item.get("error") else "error", "name": item.get("name"),
                                 "warnings": count_messages([w.get("message") for w in item.get("warnings", [])]),
                                 "interior_to": item.get("interior_to"), "lines": len(text.splitlines())}
            else:
                dest.write_text(f"/* kuna produced no output: {(item or {}).get('error') or res.stderr.strip()[-300:]} */\n")
                entry["kuna"] = {"status": "error", "returncode": res.returncode,
                                 "error": (item or {}).get("error"), "stderr": res.stderr.strip()[-800:]}
        print(f"[ok] {b['id']}: {len(fns)} function(s) -> {portable(OUT_DIR)}")

    merged = json.loads(RESULTS_PATH.read_text()) if RESULTS_PATH.exists() else {}
    merged.update({"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "machine": machine_info(), "decompile": record})
    RESULTS_PATH.write_text(json.dumps(merged, indent=2) + "\n")


# ---------------------------------------------------------------- time


def cmd_time(args: argparse.Namespace) -> None:
    cases = load_cases()
    rows: list[dict[str, Any]] = []
    for b in cases["binaries"]:
        path = bin_path(b)
        fns = [f for f in cases["functions"] if f["binary"] == b["id"]]
        if not fns or not path.exists() or (args.only and b["id"] not in args.only):
            continue
        addr_file = addr_list(b["id"], fns)
        for tool in ("binstudio", "ghidra", "ghidra-noanalysis", "kuna"):
            trials = []
            for i in range(args.warmup + args.runs):
                load_before = load_averages()
                with tempfile.TemporaryDirectory(prefix="cmp_t_") as tmp:
                    if tool == "binstudio":
                        res = run_measured(binstudio_batch_cmd(args, path, addr_file), timeout_s=args.timeout)
                    elif tool == "kuna":
                        res = run_measured(kuna_cmd(args, path, addr_file), timeout_s=args.timeout)
                    else:
                        cmd = ghidra_cmd(args, path, tmp, addr_file, Path(tmp) / "out",
                                         no_analysis=tool == "ghidra-noanalysis")
                        res = run_measured(cmd, env=ghidra_env(args), timeout_s=args.timeout)
                if i < args.warmup:
                    continue
                trial = {"status": res["status"], "wall_ms": round(res["wall_ms"], 1),
                         "peak_rss_mib": round(res["peak_rss_bytes"] / (1 << 20), 1),
                         "load_before": load_before, "load_after": load_averages()}
                if tool.startswith("ghidra"):
                    m = re.search(r"BINSTUDIO_COMPARE_GHIDRA_DONE ok=(\d+) total=(\d+) decompile_ms=([0-9.]+)",
                                  res["stdout"] + res["stderr"])
                    if m:
                        trial["decompiled"] = f"{m.group(1)}/{m.group(2)}"
                        trial["decompile_only_ms"] = float(m.group(3))
                if tool == "binstudio" and res["status"] == "ok":
                    j = json.loads(res["stdout"])
                    trial["decompiled"] = f"{j['count']}/{len(fns)}"
                    trial["load_ms"] = round(j["load_ms"], 1)
                    trial["decompile_only_ms"] = round(j["decompile_ms"], 1)
                if tool == "kuna" and res["status"] == "ok":
                    j = json.loads(res["stdout"])
                    good = sum(1 for f in j.get("functions", []) if f.get("code") and not f.get("error"))
                    trial["decompiled"] = f"{good}/{len(fns)}"
                trials.append(trial)
            walls = [t["wall_ms"] for t in trials if t["status"] == "ok"]
            rss = [t["peak_rss_mib"] for t in trials if t["status"] == "ok"]
            rows.append({
                "binary": b["id"], "tool": tool, "functions": len(fns),
                "median_wall_ms": round(statistics.median(walls), 1) if walls else None,
                "max_peak_rss_mib": max(rss) if rss else None,
                "trials": trials,
            })
            print(f"[ok] {b['id']} {tool}: median {rows[-1]['median_wall_ms']} ms, peak {rows[-1]['max_peak_rss_mib']} MiB")

    merged = json.loads(RESULTS_PATH.read_text()) if RESULTS_PATH.exists() else {}
    if args.only:  # keep the rows of the binaries that were not re-run, in cases.json order
        order = [b["id"] for b in cases["binaries"]]
        kept = [r for r in merged.get("timing", {}).get("rows", []) if r["binary"] not in args.only]
        rows = sorted(kept + rows, key=lambda r: order.index(r["binary"]))
    merged["timing"] = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "machine": machine_info(),
        "workload": "cold start, then decompile the listed functions of one binary (whatever analysis each tool runs by default to get there)",
        "warmup": args.warmup, "runs": args.runs,
        "commands": {
            "binstudio": "binstudio --json decompile <binary> --addrs @<list>",
            "ghidra": "analyzeHeadless <tmp> Compare -import <binary> -readOnly -deleteProject -postScript DecompileAddrs.java <list> <out>",
            "ghidra-noanalysis": "the ghidra command plus -noanalysis: JVM start, import, and decompile only (not a normal way to use Ghidra; it shows the floor under the ghidra row)",
            "kuna": "kuna decompile-all <binary> --addr @<list> --json",
        },
        "notes": "PIE ELF files also get -loader ElfLoader -loader-imagebase <lowest PT_LOAD address> so Ghidra uses the same addresses as the other tools.",
        "rows": rows,
    }
    RESULTS_PATH.write_text(json.dumps(merged, indent=2) + "\n")


# ---------------------------------------------------------------- main


def main() -> None:
    global CASES_PATH, RESULTS_PATH
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["fetch", "fetch-kuna", "locate", "decompile", "time", "all"])
    p.add_argument("--binstudio", type=Path, default=DEFAULT_BINSTUDIO)
    p.add_argument("--kuna", type=Path, default=Path(os.environ.get("KUNA", DEFAULT_KUNA)))
    p.add_argument("--ghidra-headless", type=Path,
                   default=Path(os.environ.get("GHIDRA_HEADLESS", DEFAULT_GHIDRA_HEADLESS)))
    p.add_argument("--java-home", type=Path, default=Path(os.environ.get("JAVA_HOME_25", DEFAULT_JAVA_HOME)))
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--timeout", type=float, default=900.0)
    p.add_argument("--only", nargs="*", default=[], help="binary ids from the cases file (default: all)")
    p.add_argument("--cases", type=Path, default=CASES_PATH, help="cases file (default: %(default)s)")
    p.add_argument("--results", type=Path, default=RESULTS_PATH, help="results file to update (default: %(default)s)")
    args = p.parse_args()
    CASES_PATH, RESULTS_PATH = args.cases.resolve(), args.results.resolve()
    steps = {
        "fetch": [cmd_fetch], "fetch-kuna": [cmd_fetch_kuna], "locate": [cmd_locate],
        "decompile": [cmd_decompile], "time": [cmd_time],
        "all": [cmd_fetch, cmd_fetch_kuna, cmd_locate, cmd_decompile, cmd_time],
    }[args.command]
    for step in steps:
        step(args)


if __name__ == "__main__":
    main()
