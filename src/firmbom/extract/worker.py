"""Child-process entry point: run one handler in isolation and write its entries as JSON.

Usage: python -m firmbom.extract.worker JOB.json      (one job; result written to job["result"])
       python -m firmbom.extract.worker --serve MEMORY [PARENT_PID]  (jobs as JSON lines on stdin; see pool.py)
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from dataclasses import asdict
from pathlib import Path

from .base import BlobStore, ExtractContext, LimitExceeded, Limits, Match
from .registry import by_name


def cap_memory(limit: int) -> bool:
    """Cap the memory this process may commit, so a handler fed a hostile length fails with MemoryError in
    its own process instead of exhausting the machine: a job object on Windows (nested jobs are allowed),
    RLIMIT_DATA elsewhere. Returns whether a cap is in force."""
    if limit <= 0:
        return False
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("Io", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return False
        info = Extended()
        info.Basic.LimitFlags = 0x100  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.ProcessMemoryLimit = limit
        if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):  # Extended limits
            return False
        return bool(k32.AssignProcessToJobObject(job, wintypes.HANDLE(-1)))  # the job lives as long as we do
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_DATA)
        want = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        resource.setrlimit(resource.RLIMIT_DATA, (want, hard))
        return True
    except (ImportError, ValueError, OSError):
        return False


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--serve":
        if len(argv) > 2:
            exit_with(int(argv[2]))
        return serve(int(argv[1]) if len(argv) > 1 else 0)
    job = json.loads(Path(argv[0]).read_text())  # one job from a file, its result to job["result"]
    limits = Limits(**job["limits"])
    _note_cap(limits.worker_memory_bytes, cap_memory(limits.worker_memory_bytes))
    out = run_job(job)
    tmp = Path(job["result"] + ".part")
    tmp.write_text(json.dumps(out))
    tmp.replace(job["result"])
    return 0


EXIT_PARENT_GONE = 3


def exit_with(pid: int, poll_s: float = 2.0) -> bool:
    """End this process when process ``pid`` (the scan that started the worker) ends, from a daemon thread. When a
    scan is killed while a handler is stuck in a loop, the worker never reads end of input, and on Windows nothing
    ends a child with its parent: without this the worker outlives its scan and keeps a core busy (seen: three
    workers for eight hours). Windows waits on a process handle (opened now, so a
    reused process id cannot stand in for the scan); elsewhere the parent id is polled. Returns whether it watches."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return False

        def wait() -> None:
            kernel32.WaitForSingleObject(ctypes.c_void_p(handle), 0xFFFFFFFF)
            os._exit(EXIT_PARENT_GONE)
    else:
        def wait() -> None:
            while True:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    os._exit(EXIT_PARENT_GONE)
                except PermissionError:
                    pass  # it exists, owned by someone else
                time.sleep(poll_s)
    threading.Thread(target=wait, name="exit-with-parent", daemon=True).start()
    return True


# set when a memory cap was asked for and could not be put in force: every job result then says so, so the scan
# records that its isolation was degraded instead of assuming a protection it does not have
_CAP_FAILED: str | None = None


def _note_cap(limit: int, in_force: bool) -> None:
    global _CAP_FAILED
    _CAP_FAILED = (f"worker memory cap of {limit >> 20} MiB could not be set: a hostile input can use more memory "
                   f"than configured") if limit > 0 and not in_force else None


RESULT = "firmbom-result "  # protocol prefix: anything else on stdout (a C library writing to fd 1) is skipped


def serve(memory: int) -> int:
    """Long-lived worker: one JSON job per stdin line, one RESULT line with the JSON result on stdout. Files
    are avoided on purpose: on Windows each open costs milliseconds (on-access scanning), per container.
    Exits at end of input. The parent restarts it when it dies, hangs or has run its share of jobs."""
    _note_cap(memory, cap_memory(memory))
    proto = sys.stdout
    sys.stdout = sys.stderr  # whatever a handler or library prints must not reach the protocol channel
    for line in sys.stdin:
        if not line.strip():
            continue
        out = run_job(json.loads(line))
        proto.write(RESULT + json.dumps(out) + "\n")
        proto.flush()
    return 0


def run_job(job: dict) -> dict:
    """Run one handler job; the result (entries, meta, warnings, error, limit, consumed) as a JSON-able dict."""
    sys.setrecursionlimit(20000)
    limits = Limits(**job["limits"])
    store = BlobStore(Path(job["store"]))
    workdir = Path(job["workdir"])
    workdir.mkdir(parents=True, exist_ok=True)
    ctx = ExtractContext(store, limits, workdir, deadline=time.monotonic() + limits.wall_seconds(job.get("source_length")),
                         budget_bytes=job["budget"], source_length=job.get("source_length"))
    h = by_name(job["handler"])
    m = Match(job["handler"], job["offset"], job["length"], job["fmt"], job.get("info") or {})
    out: dict = {"entries": [], "meta": {}, "warnings": [], "error": None, "limit": None, "consumed": None}
    try:
        length = m.length if m.length is not None else m.info.get("region_len")
        h.extract(Path(job["src"]), m.offset, length, ctx, m)
    except LimitExceeded as e:
        out["limit"] = str(e)
    except MemoryError:
        out["limit"] = f"handler memory limit ({limits.worker_memory_bytes >> 20} MiB) reached"
    except BaseException as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"[:1000]
    finally:
        ctx.cleanup()
    out["entries"] = [asdict(ctx.entries[r]) for r in ctx.order]
    out["meta"] = _safe(ctx.meta)
    out["warnings"] = ctx.warnings + ([_CAP_FAILED] if _CAP_FAILED else [])
    out["consumed"] = ctx.consumed
    out["small"] = {sha: data.hex() for sha, data in ctx.small.items()}  # small files, so the engine need not reopen them
    return out


def _safe(obj):
    try:
        json.dumps(obj)
        return obj
    except TypeError:
        if isinstance(obj, dict):
            return {str(k): _safe(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [_safe(v) for v in obj]
        return str(obj)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
