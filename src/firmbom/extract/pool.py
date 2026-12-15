"""A long-lived handler process, so every handler can run isolated without a process start per container.

The worker (``python -m firmbom.extract.worker --serve MEMORY``) reads one JSON job per line and answers with
one result line (worker.RESULT + JSON). It caps its own memory. When it dies (a crash in a native
parser, the memory cap), hangs past the container timeout or has served ``max_jobs`` jobs, it is replaced.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any


class WorkerDied(Exception):
    def __init__(self, msg: str, timed_out: bool = False):
        super().__init__(msg)
        self.timed_out = timed_out


class WorkerPool:
    def __init__(self, workdir: Path, memory: int, max_jobs: int = 200):
        self.workdir = Path(workdir)
        self.memory = memory
        self.max_jobs = max_jobs
        self.proc: subprocess.Popen | None = None
        self.lines: queue.Queue[str | None] = queue.Queue()
        self.jobs = 0
        self.log: Path | None = None
        self.started = 0  # processes started, for tests and timings

    def _start(self) -> None:
        env = dict(os.environ)
        src = str(Path(__file__).resolve().parents[2])
        env["PYTHONPATH"] = os.pathsep.join([src] + [p for p in [env.get("PYTHONPATH")] if p])
        env["PYTHONIOENCODING"] = "utf-8"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.started += 1
        self.log = self.workdir / f"worker-{os.getpid()}-{self.started}.log"
        err = open(self.log, "wb")
        try:
            # the worker ends itself when this process ends (worker.exit_with): when a scan is killed while a handler
            # is stuck in a loop, the worker never reads the end of its input, and on Windows nothing ends it
            self.proc = subprocess.Popen([sys.executable, "-m", "firmbom.extract.worker", "--serve", str(self.memory),
                                          str(os.getpid())],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                                         env=env, cwd=str(self.workdir), text=True, encoding="utf-8",
                                         # a native library's raw bytes on fd 1 must not end the reader thread
                                         errors="replace", bufsize=1)
        finally:
            err.close()
        self.lines = queue.Queue()
        self.jobs = 0
        t = threading.Thread(target=self._read, args=(self.proc, self.lines), daemon=True)
        t.start()

    @staticmethod
    def _read(proc: subprocess.Popen, q: queue.Queue) -> None:
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                q.put(line.rstrip("\n"))
        except (OSError, ValueError):
            pass
        q.put(None)  # end of output: the process is gone

    def run(self, job: dict[str, Any], timeout: float) -> dict[str, Any]:
        """Run one job and return its result; raise WorkerDied when the worker crashed or did not answer within
        ``timeout``."""
        from .worker import RESULT

        if self.proc is None or self.proc.poll() is not None:
            self._start()
        assert self.proc is not None and self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(job) + "\n")
            self.proc.stdin.flush()
        except OSError:
            self._kill()
            raise WorkerDied(f"worker exited before the job started: {self._tail()}") from None
        while True:
            try:
                line = self.lines.get(timeout=timeout)
            except queue.Empty:
                self._kill()
                raise WorkerDied(f"timed out after {timeout:.0f}s", timed_out=True) from None
            if line is None:
                try:
                    code = self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:  # output closed but the process lives on: end it
                    code = "still running"
                    self._kill()
                tail = self._tail()
                self.proc = None
                raise WorkerDied(f"worker exited {code}: {tail}")
            if line.startswith(RESULT):
                try:
                    result = json.loads(line[len(RESULT):])
                except ValueError:
                    continue  # a C library's output collided with ours mid-line; keep waiting
                break
        self.jobs += 1
        if self.jobs >= self.max_jobs:
            self.close()
        return result

    def _tail(self) -> str:
        try:
            return self.log.read_bytes()[-600:].decode("utf-8", "replace").strip() if self.log else ""
        except OSError:
            return ""

    def _kill(self) -> None:
        if self.proc is not None:
            try:
                self.proc.kill()
                self.proc.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                pass
            self.proc = None

    def close(self) -> None:
        """End the worker: close its input (it exits at end of input), kill it if it does not."""
        if self.proc is None:
            return
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            self._kill()
        self.proc = None
        if self.log is not None:
            try:
                self.log.unlink(missing_ok=True)
            except OSError:
                # on Windows a tool the worker started can outlive it and still hold the log as its stderr; the
                # log is scratch in the scan's work dir, so leaving it must not fail a scan that has finished
                pass
