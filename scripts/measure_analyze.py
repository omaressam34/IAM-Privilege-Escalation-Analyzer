#!/usr/bin/env python3
"""Measure wall-clock runtime and peak memory of an iam-pe analyze run.

Usage:

    python scripts/measure_analyze.py large-snapshot.json --format json

Peak memory is sampled from the OS process counters (Windows
``PeakWorkingSetSize`` via ``GetProcessMemoryInfo`` or Linux ``VmHWM``) and is
reported in MiB. This is a local benchmark helper; it never calls AWS.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable


def _windows_memory_sampler(pid: int) -> tuple[Callable[[], int | None], Callable[[], None] | None, str]:
    import ctypes.wintypes as wintypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(ProcessMemoryCounters),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
    if not handle:
        handle = kernel32.OpenProcess(0x1000 | 0x0010, False, pid)
    if not handle:
        return (lambda: None), None, "unavailable (OpenProcess failed)"

    def sample() -> int | None:
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(ProcessMemoryCounters)
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return int(counters.PeakWorkingSetSize)
        return None

    def close() -> None:
        kernel32.CloseHandle(handle)

    return sample, close, "PeakWorkingSetSize sampled via GetProcessMemoryInfo (Windows)"


def _proc_memory_sampler(
    pid: int,
) -> tuple[Callable[[], int | None], Callable[[], None] | None, str]:
    status_path = Path(f"/proc/{pid}/status")

    def sample() -> int | None:
        try:
            for line in status_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("VmHWM:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) * 1024
        except OSError:
            return None
        return None

    return sample, None, "VmHWM sampled from /proc/<pid>/status (Linux)"


def _snapshot_stats(path: Path) -> dict[str, int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "users": len(data.get("users") or {}),
        "groups": len(data.get("groups") or {}),
        "roles": len(data.get("roles") or {}),
        "managed_policies": len(data.get("managed_policies") or {}),
    }


def measure(
    snapshot: Path,
    *,
    format_name: str = "json",
    max_paths: int = 50,
    context: list[str] | None = None,
    context_file: str | None = None,
    repeat: int = 1,
) -> dict[str, Any]:
    if repeat < 1:
        raise ValueError("repeat must be >= 1")
    command = [
        sys.executable,
        "-m",
        "iam_pe",
        "analyze",
        str(snapshot),
        "--format",
        format_name,
        "--max-paths",
        str(max_paths),
    ]
    for item in context or []:
        command.extend(["--context", item])
    if context_file:
        command.extend(["--context-file", context_file])

    runs: list[dict[str, Any]] = []
    measured_method = ""
    for _ in range(repeat):
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            started = time.perf_counter()
            process = subprocess.Popen(
                command,
                stdout=stdout_file,
                stderr=stderr_file,
            )
            if os.name == "nt":
                sampler_obj, close_fn, measured_method = _windows_memory_sampler(process.pid)
            elif Path(f"/proc/{process.pid}/status").exists():
                sampler_obj, close_fn, measured_method = _proc_memory_sampler(process.pid)
            else:
                sampler_obj = lambda: None  # noqa: E731
                close_fn = None
                measured_method = "unavailable"
            peak_bytes: int | None = None
            while True:
                value = sampler_obj()
                if value is not None and (peak_bytes is None or value > peak_bytes):
                    peak_bytes = value
                if process.poll() is not None:
                    break
                time.sleep(0.005)
            elapsed = time.perf_counter() - started
            if close_fn is not None:
                close_fn()
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout_text = stdout_file.read().decode("utf-8", errors="replace")
            stderr_text = stderr_file.read().decode("utf-8", errors="replace")
            runs.append(
                {
                    "seconds": round(elapsed, 4),
                    "peak_memory_mib": round(peak_bytes / (1024 * 1024), 2)
                    if peak_bytes is not None
                    else None,
                    "exit_code": process.returncode,
                    "stdout_bytes": len(stdout_text.encode("utf-8")),
                    "stderr_tail": stderr_text[-1000:],
                }
            )
            if process.returncode != 0:
                break

    return {
        "snapshot": str(snapshot),
        "snapshot_bytes": snapshot.stat().st_size,
        "snapshot_stats": _snapshot_stats(snapshot),
        "command": command,
        "format": format_name,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "method": measured_method,
        "runs": runs,
        "seconds_min": min(run["seconds"] for run in runs),
        "seconds_median": round(statistics.median(run["seconds"] for run in runs), 4),
        "peak_memory_mib_max": max(
            (run["peak_memory_mib"] for run in runs if run["peak_memory_mib"] is not None),
            default=None,
        ),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Measure runtime and peak memory of iam-pe analyze"
    )
    parser.add_argument("snapshot", help="path to a snapshot JSON file")
    parser.add_argument("--format", choices=("text", "json", "mermaid"), default="json")
    parser.add_argument("--max-paths", type=int, default=50)
    parser.add_argument("--context", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--context-file", metavar="PATH")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--output", metavar="PATH", help="also write the result JSON to PATH")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = measure(
            Path(args.snapshot),
            format_name=args.format,
            max_paths=args.max_paths,
            context=args.context,
            context_file=args.context_file,
            repeat=args.repeat,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    if any(run["exit_code"] != 0 for run in result["runs"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
