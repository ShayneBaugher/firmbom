import lzma, random, subprocess, sys, tempfile, time
from pathlib import Path

fx = Path(r"D:\firmbom-work\u10\fs\tests\fixtures\fs10")
name = sys.argv[1]; seed = int(sys.argv[2]); count = int(sys.argv[3])
rnd = random.Random(seed)
base = lzma.decompress((fx / f"{name}.img.xz").read_bytes())
pages = [p for p in range(0, len(base), 1024) if any(base[p:p + 1024])]
child = r"""
import sys
from pathlib import Path
from firmbom.extract.engine import Extractor
d = Path(sys.argv[1]).parent
Extractor(d / "w", isolate=False).scan(Path(sys.argv[1]))
"""
Path(r"D:\firmbom-work\u10\dl\fs\one.py").write_text(child)
keep = Path(r"D:\firmbom-work\u10\dl\fs\fuzz\ext_hangs"); keep.mkdir(exist_ok=True, parents=True)
bad = 0
for i in range(count):
    b = bytearray(base)
    for _ in range(rnd.randrange(1, 12)):
        p = rnd.choice(pages) + rnd.randrange(1024)
        k = rnd.randrange(3)
        if k == 0: b[p] = rnd.randrange(256)
        elif k == 1: b[p:p + 4] = rnd.randrange(1 << 32).to_bytes(4, "little")
        else: b[p:p + 8] = b"\xff" * 8
    d = Path(tempfile.mkdtemp(dir="D:/firmbom-work/tmp/t"))
    (d / "v.img").write_bytes(bytes(b))
    t = time.time()
    try:
        r = subprocess.run([r"D:\firmbom\.venv\Scripts\python.exe", r"D:\firmbom-work\u10\dl\fs\one.py", str(d / "v.img")],
                           capture_output=True, text=True, timeout=120, cwd=r"D:\firmbom-work\u10\fs",
                           env={**__import__("os").environ, "PYTHONPATH": "src;tests;tools;."})
        if r.returncode:
            bad += 1; (keep / f"{name}_{seed}_{i}.img").write_bytes(bytes(b)); print("CRASH", i, r.stderr[-300:])
    except subprocess.TimeoutExpired:
        bad += 1; (keep / f"{name}_{seed}_{i}.img").write_bytes(bytes(b)); print("HANG", i)
    print(i, "%.1fs" % (time.time() - t), flush=True)
print("done", name, "bad", bad)
