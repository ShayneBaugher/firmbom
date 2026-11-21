"""Child-process entry point: run one handler in isolation and write its entries as JSON.

Usage: python -m firmbom.extract.worker JOB.json
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

from .base import BlobStore, ExtractContext, LimitExceeded, Limits, Match
from .registry import by_name


def main(argv: list[str]) -> int:
    job = json.loads(Path(argv[0]).read_text())
    sys.setrecursionlimit(20000)
    limits = Limits(**job["limits"])
    store = BlobStore(Path(job["store"]))
    workdir = Path(job["workdir"])
    workdir.mkdir(parents=True, exist_ok=True)
    ctx = ExtractContext(store, limits, workdir, deadline=time.monotonic() + limits.container_timeout_s,
                         budget_bytes=job["budget"])
    h = by_name(job["handler"])
    m = Match(job["handler"], job["offset"], job["length"], job["fmt"], job.get("info") or {})
    out: dict = {"entries": [], "meta": {}, "warnings": [], "error": None, "limit": None, "consumed": None}
    try:
        length = m.length if m.length is not None else m.info.get("region_len")
        h.extract(Path(job["src"]), m.offset, length, ctx, m)
    except LimitExceeded as e:
        out["limit"] = str(e)
    except BaseException as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"[:1000]
    finally:
        ctx.cleanup()
    out["entries"] = [asdict(ctx.entries[r]) for r in ctx.order]
    out["meta"] = _safe(ctx.meta)
    out["warnings"] = ctx.warnings
    out["consumed"] = ctx.consumed
    tmp = Path(job["result"] + ".part")
    tmp.write_text(json.dumps(out))
    tmp.replace(job["result"])
    return 0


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
