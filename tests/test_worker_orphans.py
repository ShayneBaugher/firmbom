"""A handler worker never outlives the scan that started it: it ends itself when that process ends (a worker stuck
in a handler loop when its scan is killed never reads the end of its input)."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from firmbom.extract.pool import WorkerPool
from firmbom.extract.worker import EXIT_PARENT_GONE


def test_worker_ends_when_the_scan_process_ends():
    parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"])
    # stdin stays open: the worker would wait for jobs forever without the watch on its parent
    worker = subprocess.Popen([sys.executable, "-m", "firmbom.extract.worker", "--serve", "0", str(parent.pid)],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert worker.wait(timeout=60) == EXIT_PARENT_GONE
    finally:
        parent.wait(timeout=30)
        if worker.poll() is None:
            worker.kill()
        worker.stdin.close()


def test_worker_without_a_parent_id_serves_until_end_of_input():
    worker = subprocess.Popen([sys.executable, "-m", "firmbom.extract.worker", "--serve", "0"],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    assert worker.poll() is None
    worker.stdin.close()
    assert worker.wait(timeout=60) == 0


def test_pool_names_itself_as_the_parent(tmp_path, monkeypatch):
    seen = {}

    class FakePopen:
        def __init__(self, args, **kw):
            seen["args"] = args
            raise OSError("not started in this test")

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    pool = WorkerPool(tmp_path, memory=0)
    with pytest.raises(OSError):
        pool._start()
    assert seen["args"][-3:] == ["--serve", "0", str(os.getpid())]
