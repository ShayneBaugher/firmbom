"""fuzzfs.py <handler-module> <HandlerClass> <fixture> <seconds> <seed> [loader=load|load_xz]

In-process mutation fuzzing of one file-system handler on a committed fixture (bench fuzz cannot seed formats whose
reference images are not raw files in tests/fixtures). Mutates 1-8 bytes of 1-3 random populated blocks of the image,
then probes and extracts with a 64 MiB output budget. Findings: any exception other than NotThisFormat /
LimitExceeded, an extraction over 20 s, or a path that is absolute / has "..", "\\" or NUL.
Run with PYTHONPATH=src;tests and python -I is NOT used (it must import the repository).
"""
import importlib
import random
import sys
import tempfile
import time
import traceback
from pathlib import Path

import test_fs_sparse as S
from firmbom.extract.base import BlobStore, ExtractContext, Limits, LimitExceeded, NotThisFormat

mod_name, cls_name, fixture, seconds, seed = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4]), int(sys.argv[5])
import lzma
S.xzfile = lambda p: S.from_bytes(lzma.decompress(Path(p).read_bytes()))
S.rawfile = lambda p: S.from_bytes(Path(p).read_bytes())
loader = getattr(S, sys.argv[6] if len(sys.argv) > 6 else "load")
mod = importlib.import_module(mod_name)
handler = getattr(mod, cls_name)()
base = loader(fixture)
rnd = random.Random(seed)
tmp = Path(tempfile.mkdtemp(dir="D:/firmbom-work/tmp/t"))
mod.open = lambda *a, **k: cur.copy(cur.size)
keys = sorted(base.blocks)
end = time.time() + seconds
runs = findings = 0
seen = set()
while time.time() < end:
    cur = base.copy()
    for _ in range(rnd.randint(1, 3)):
        k = rnd.choice(keys[:8]) if rnd.random() < 0.5 else rnd.choice(keys)
        for _ in range(rnd.randint(1, 8)):
            off = k * S.BLK + rnd.randrange(S.BLK)
            cur.patch(off, bytes([rnd.choice((0, 0xFF, rnd.randrange(256)))]))
    if rnd.random() < 0.05:
        cur = cur.copy(rnd.randrange(1, cur.size))
    runs += 1
    t0 = time.time()
    try:
        m = handler.probe(cur.copy(cur.size), 0, cur.size)
        if m is not None:
            ctx = ExtractContext(BlobStore(tmp / "bs"), Limits(), tmp / "w", budget_bytes=64 << 20)
            handler.extract(tmp / "x", 0, m.length, ctx, m)
            for rel, e in ctx.entries.items():
                if rel.startswith("/") or ".." in rel.split("/") or "\\" in rel or "\0" in rel:
                    raise AssertionError(f"bad path {rel!r}")
                if e.kind == "symlink" and e.target is not None and "\0" in e.target:
                    raise AssertionError("NUL in link target")
    except (NotThisFormat, LimitExceeded):
        pass
    except BaseException as ex:  # noqa: BLE001
        sig = (type(ex).__name__, traceback.extract_tb(ex.__traceback__)[-1][1:3])
        if sig not in seen:
            seen.add(sig)
            findings += 1
            print("FINDING", sig, repr(ex)[:200])
            traceback.print_exc(limit=4)
    if time.time() - t0 > 20:
        print("SLOW", time.time() - t0)
        findings += 1
print(f"{mod_name}: runs={runs} findings={findings} seed={seed}")
