"""Optional, bounded CLI calls for the recursive extractor."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .base import Entry, ExtractContext, LimitExceeded

REPORT_LIMIT = 16 << 20


@dataclass(frozen=True)
class Tool:
    command: tuple[str, ...]
    version: str


@dataclass
class Recovery:
    start: int
    end: int
    format: str
    entries: list[Entry]


def discover() -> tuple[dict[str, Tool], dict[str, str]]:
    tools, unavailable = {}, {}
    for name in ("unblob", "binwalk"):
        exe = shutil.which(name)
        if not exe:
            unavailable[name] = "not on PATH"
            continue
        exe = str(Path(exe).absolute())
        try:
            result = subprocess.run([exe, "--version"], capture_output=True, text=True,
                                    errors="replace", timeout=5, check=True)
            version = (result.stdout or result.stderr).strip().splitlines()[0][:100]
            if name == "binwalk" and not re.search(r"\b3\.\d+\.", version):
                unavailable[name] = "requires Binwalk v3"
                continue
            tools[name] = Tool((exe,), version)
        except subprocess.TimeoutExpired:
            if name == "unblob":
                # A slow Python startup does not rule out the CLI's report protocol.
                tools[name] = Tool((exe,), "version unavailable")
            else:
                unavailable[name] = "version check timed out"
        except (OSError, subprocess.SubprocessError, IndexError):
            unavailable[name] = "version check failed"
    return tools, unavailable


def stage(src: Path, dst: Path, offset: int, size: int, deadline: float) -> str:
    """Copy only the region requested and keep the original outside the helper's scratch tree."""
    digest = hashlib.sha256()
    with src.open("rb") as inp, dst.open("wb") as out:
        inp.seek(offset)
        while size:
            if time.monotonic() >= deadline:
                raise LimitExceeded("staging the input timed out")
            data = inp.read(min(size, 1 << 20))
            if not data:
                raise OSError("input ended while staging the extraction region")
            out.write(data)
            digest.update(data)
            size -= len(data)
    return digest.hexdigest()


def _check_scratch(work: Path, source: Path, byte_limit: int, entry_limit: int, deadline: float) -> None:
    total = count = 0
    pending = [work]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                if time.monotonic() >= deadline:
                    raise LimitExceeded("external tool timed out")
                if entry.path == str(source):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue  # the tool can remove scratch files while it is running
                count += 1
                if stat.S_ISREG(info.st_mode):
                    total += info.st_size
                elif stat.S_ISDIR(info.st_mode):
                    if _reparse(info):
                        raise ValueError("external tool produced a directory reparse point")
                    pending.append(entry.path)
                if total > byte_limit or count > entry_limit:
                    raise LimitExceeded("external tool exceeded its scratch budget")


def _reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _stop(proc: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif proc.poll() is None:
        try:
            subprocess.run(["taskkill", "/pid", str(proc.pid), "/t", "/f"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def _run(tool: Tool, args: list[str], source: Path, ctx: ExtractContext, deadline: float) -> int:
    work = source.parent
    env = {**os.environ, "TMPDIR": str(work), "TMP": str(work), "TEMP": str(work)}
    proc = subprocess.Popen([*tool.command, *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=os.name == "posix")
    try:
        while proc.poll() is None:
            try:
                _check_scratch(work, source, ctx.budget_bytes, ctx.limits.max_entries_per_container + 32, deadline)
            except FileNotFoundError:
                pass
            time.sleep(0.1)
    finally:
        _stop(proc)
    _check_scratch(work, source, ctx.budget_bytes, ctx.limits.max_entries_per_container + 32, deadline)
    return proc.returncode


def _report(path: Path) -> list:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or _reparse(info) or info.st_size > REPORT_LIMIT:
        raise ValueError("invalid or oversized JSON report")
    data = json.loads(path.read_bytes())
    if not isinstance(data, list):
        raise ValueError("unsupported JSON report")
    return data


def _output_dir(path: str, root: Path) -> Path | None:
    """Resolve only ordinary directories in the output tree."""
    try:
        out = Path(path)
        parts = out.relative_to(root).parts
        if not parts or ".." in parts or not stat.S_ISDIR(root.lstat().st_mode) or _reparse(root.lstat()):
            return None
        current = root
        for part in parts:
            current /= part
            info = current.lstat()
            if not stat.S_ISDIR(info.st_mode) or _reparse(info):
                return None
        return current
    except (OSError, ValueError):
        return None


def unblob(tool: Tool, source: Path, size: int, digest: str, ctx: ExtractContext,
           deadline: float) -> tuple[list[Recovery], str | None]:
    report = source.with_name("report.json")
    out = source.with_name("output")
    code = _run(tool, ["--depth", "1", "--process-num", "1", "--randomness-depth", "0",
                       "--extract-dir", str(out), "--report", str(report), str(source)], source, ctx, deadline)
    if code and not report.exists():
        raise ValueError(f"unblob exited with status {code}")
    tasks = _report(report)
    # unblob emits task results in completion order. The root task can follow its children.
    task = next((item for item in tasks
                 if isinstance(item, dict) and isinstance(item.get("task"), dict)
                 and item["task"].get("depth") == 0 and item["task"].get("path") == str(source)), None)
    if task is None:
        raise ValueError("missing unblob root task")
    reports, subtasks = task.get("reports"), task.get("subtasks")
    if not isinstance(reports, list) or not isinstance(subtasks, list):
        raise ValueError("invalid unblob root task")
    paths = {s["blob_id"]: s["path"] for s in subtasks if isinstance(s, dict)
             and isinstance(s.get("blob_id"), str) and isinstance(s.get("path"), str)}
    recovered = []
    remaining = ctx.budget_bytes
    entry_count = 0
    used_paths = set()
    for chunk in reports:
        if not isinstance(chunk, dict) or not isinstance(chunk.get("id"), str):
            continue
        start, end, fmt = chunk.get("start_offset"), chunk.get("end_offset"), chunk.get("handler_name")
        path = paths.get(chunk["id"])
        if (type(start) is not int or type(end) is not int or not 0 <= start < end <= size
                or not isinstance(fmt, str) or fmt == "padding" or path is None):
            continue
        notes = chunk.get("extraction_reports")
        if not isinstance(notes, list) or any(isinstance(n, dict) and n.get("severity") == "ERROR" for n in notes):
            continue
        directory = _output_dir(path, out)
        if directory is None or directory in used_paths:
            continue
        used_paths.add(directory)
        payload = ExtractContext(ctx.store, ctx.limits, ctx.workdir, deadline, remaining,
                                 source_length=ctx.source_length)
        payload.ingest_tree(directory)
        entries = [e for e in payload.entries.values() if e.sha256 != digest]
        remaining -= payload.bytes_written
        entry_count += len(entries)
        if entry_count > ctx.limits.max_entries_per_container:
            raise LimitExceeded("too many recovered entries")
        if payload.warnings:
            code = code or 1
            continue
        if any(e.kind == "file" for e in entries):
            recovered.append(Recovery(start, end, re.sub(r"[^a-zA-Z0-9_.-]", "_", fmt)[:64], entries))
    return recovered, "unblob reported a failed extraction" if code else None


def binwalk(tool: Tool, source: Path, ctx: ExtractContext, deadline: float) -> list[dict]:
    report = source.with_name("report.json")
    code = _run(tool, ["--quiet", "--threads", "1", "--log", str(report), str(source)], source, ctx, deadline)
    if code:
        raise ValueError(f"Binwalk exited with status {code}")
    records = _report(report)
    analysis = records[0].get("Analysis") if len(records) == 1 and isinstance(records[0], dict) else None
    if not isinstance(analysis, dict) or not isinstance(analysis.get("file_map"), list):
        raise ValueError("invalid Binwalk v3 analysis")
    return [hit for hit in analysis["file_map"] if isinstance(hit, dict)]
