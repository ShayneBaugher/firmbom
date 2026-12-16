"""Curate captured probe inputs (``capture.py``) into the committed seed fixtures.

    python -m bench.fuzzall.mkseeds CAPTURE_DIR [CAPTURE_DIR ...] --handlers NAME [NAME ...]

For each handler: the (at most) ``--per`` smallest distinct captured regions that the handler's probe accepts at offset
0 are written to tests/fixtures/hard/seeds/<handler>/<n>.bin, or ``.bin.gz`` when the region is above 64 KiB (zeros
and padding inside file system images compress to nothing). Existing files of the handler are replaced."""

from __future__ import annotations

import argparse
import gzip
import io
import shutil
import sys
from pathlib import Path

from bench import fuzz as F

RAW_MAX = 64 << 10
GZ_MAX = 280 << 10


def accepts(h, data: bytes) -> bool:
    try:
        m = h.probe(io.BytesIO(data), 0, len(data))
    except Exception:  # noqa: BLE001
        return False
    return m is not None and m.offset == 0 and (m.length is None or m.length > 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench.fuzzall.mkseeds")
    ap.add_argument("captures", nargs="+")
    ap.add_argument("--handlers", nargs="+", required=True)
    ap.add_argument("--per", type=int, default=2)
    a = ap.parse_args(argv)
    from .driver import SEED_FIXTURES

    for name in a.handlers:
        h = F.resolve_handler(name)
        regions: dict[bytes, None] = {}
        for c in a.captures:
            d = Path(c) / name
            for p in sorted(d.glob("*.bin")) if d.is_dir() else []:
                regions[p.read_bytes()] = None
        good = sorted((r for r in regions if accepts(h, r)), key=lambda r: (len(r), r))
        out = SEED_FIXTURES / name
        shutil.rmtree(out, ignore_errors=True)
        kept = 0
        for r in good:
            if kept >= a.per:
                break
            if len(r) <= RAW_MAX:
                out.mkdir(parents=True, exist_ok=True)
                (out / f"{kept}.bin").write_bytes(r)
            else:
                z = gzip.compress(r, 9, mtime=0)
                if len(z) > GZ_MAX:
                    continue
                out.mkdir(parents=True, exist_ok=True)
                (out / f"{kept}.bin.gz").write_bytes(z)
            kept += 1
        print(f"{name:24} captured={len(regions)} accepted={len(good)} kept={kept}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
