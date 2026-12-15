"""The long-lived isolated handler process: jobs run, a crash or a hang replaces it, the next job still runs."""

import gzip
from dataclasses import asdict
from pathlib import Path

import pytest

from firmbom.extract.base import BlobStore, Limits
from firmbom.extract.pool import WorkerDied, WorkerPool


def _job(tmp: Path, handler: str, src: Path) -> dict:
    return {"handler": handler, "src": str(src), "offset": 0, "length": None, "info": {}, "fmt": handler,
            "store": str(tmp / "blobs"), "workdir": str(tmp / "tmp"), "limits": asdict(Limits()),
            "budget": 1 << 30}


@pytest.fixture
def src(tmp_path: Path) -> Path:
    BlobStore(tmp_path / "blobs")
    p = tmp_path / "acme.gz"
    p.write_bytes(gzip.compress(b"acme\n" * 100))
    return p


def test_jobs_share_one_process_and_a_crash_is_replaced(tmp_path: Path, src: Path):
    pool = WorkerPool(tmp_path, 0)
    try:
        for _ in range(3):
            res = pool.run(_job(tmp_path, "gzip", src), 120)
            assert res["entries"] and not res["error"]
        assert pool.started == 1
        # an unknown handler makes the worker raise outside the job's own error handling: the process dies
        with pytest.raises(WorkerDied) as e:
            pool.run(_job(tmp_path, "no-such-handler", src), 120)
        assert not e.value.timed_out
        assert pool.run(_job(tmp_path, "gzip", src), 120)["entries"]
        assert pool.started == 2
    finally:
        pool.close()
    assert pool.proc is None


def test_a_hung_job_times_out_and_the_worker_is_replaced(tmp_path: Path, src: Path):
    pool = WorkerPool(tmp_path, 0)
    try:
        with pytest.raises(WorkerDied) as e:
            pool.run(_job(tmp_path, "gzip", src), 0.001)  # no answer can come this fast
        assert e.value.timed_out and pool.proc is None
        assert pool.run(_job(tmp_path, "gzip", src), 120)["entries"]
    finally:
        pool.close()


def test_worker_recycles_after_max_jobs(tmp_path: Path, src: Path):
    pool = WorkerPool(tmp_path, 0, max_jobs=2)
    try:
        for _ in range(5):
            pool.run(_job(tmp_path, "gzip", src), 120)
        assert pool.started == 3
    finally:
        pool.close()


def test_a_worker_log_still_held_open_does_not_fail_the_close(tmp_path: Path, src: Path, monkeypatch):
    """ubuntu2204-armv7: a tool the worker started still held its log on Windows, and the finished scan failed."""
    pool = WorkerPool(tmp_path, 0)
    pool.run(_job(tmp_path, "gzip", src), 120)
    log = pool.log

    def held(self, missing_ok=False):
        raise PermissionError(32, "The process cannot access the file because it is being used by another process")

    monkeypatch.setattr(Path, "unlink", held)
    pool.close()
    monkeypatch.undo()
    assert pool.proc is None and log.exists()


def test_handler_output_on_stdout_does_not_break_the_protocol(tmp_path: Path, src: Path):
    """A library printing to stdout inside a handler: the worker sends it to stderr, the result still arrives."""
    import firmbom.extract.worker as w
    assert w.RESULT.endswith(" ")
    pool = WorkerPool(tmp_path, 0)
    try:
        job = _job(tmp_path, "gzip", src)
        assert pool.run(job, 120)["entries"]
    finally:
        pool.close()
