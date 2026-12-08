"""The long-lived isolated handler process: jobs run, a crash or a hang replaces it, the next job still runs."""

import gzip
import json
from dataclasses import asdict
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, Limits
from firmbom.extract.pool import WorkerDied, WorkerPool


def _job(tmp: Path, name: str, handler: str, src: Path) -> Path:
    job = tmp / f"{name}.json"
    job.write_text(json.dumps({
        "handler": handler, "src": str(src), "offset": 0, "length": None, "info": {}, "fmt": handler,
        "store": str(tmp / "blobs"), "workdir": str(tmp / "tmp"), "limits": asdict(Limits()),
        "budget": 1 << 30, "result": str(tmp / f"{name}.result.json")}))
    return job


def test_jobs_share_one_process_and_a_crash_is_replaced(tmp_path: Path):
    BlobStore(tmp_path / "blobs")
    src = tmp_path / "acme.gz"
    src.write_bytes(gzip.compress(b"acme\n" * 100))
    pool = WorkerPool(tmp_path, 0)
    try:
        for i in range(3):
            pool.run(_job(tmp_path, f"ok{i}", "gzip", src), 120)
            res = json.loads((tmp_path / f"ok{i}.result.json").read_text())
            assert res["entries"] and not res["error"]
        assert pool.started == 1
        # an unknown handler makes the worker raise outside the job's own error handling: the process dies
        with pytest.raises(WorkerDied) as e:
            pool.run(_job(tmp_path, "bad", "no-such-handler", src), 120)
        assert not e.value.timed_out
        pool.run(_job(tmp_path, "after", "gzip", src), 120)
        assert pool.started == 2
    finally:
        pool.close()
    assert pool.proc is None


def test_a_hung_job_times_out_and_the_worker_is_replaced(tmp_path: Path):
    BlobStore(tmp_path / "blobs")
    src = tmp_path / "acme.gz"
    src.write_bytes(gzip.compress(b"acme\n" * 100))
    pool = WorkerPool(tmp_path, 0)
    try:
        with pytest.raises(WorkerDied) as e:
            pool.run(_job(tmp_path, "slow", "gzip", src), 0.001)  # no answer can come this fast
        assert e.value.timed_out and pool.proc is None
        pool.run(_job(tmp_path, "next", "gzip", src), 120)
        assert json.loads((tmp_path / "next.result.json").read_text())["entries"]
    finally:
        pool.close()


def test_worker_recycles_after_max_jobs(tmp_path: Path):
    BlobStore(tmp_path / "blobs")
    src = tmp_path / "acme.gz"
    src.write_bytes(gzip.compress(b"acme\n"))
    pool = WorkerPool(tmp_path, 0, max_jobs=2)
    try:
        for i in range(5):
            pool.run(_job(tmp_path, f"j{i}", "gzip", src), 120)
        assert pool.started == 3
    finally:
        pool.close()
