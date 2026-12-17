"""Build the committed COW fixtures with AOSP's CowWriter (cowmake) and write the expected raw image of each."""
import hashlib
import json
import lzma
import os
import random
import subprocess

W = "/mnt/d/firmbom-work/u9/dl/codec/cow/work2"
F = "/mnt/d/firmbom-work/u9/codec/tests/fixtures/cod9/cow"
os.makedirs(W, exist_ok=True)
os.makedirs(F, exist_ok=True)
lib = open("/lib/x86_64-linux-gnu/libz.so.1", "rb").read()
gpl = open("/usr/share/common-licenses/GPL-3", "rb").read()
rnd = random.Random(9)
a = lib[:8 * 4096]
t = (gpl * 4)[:24 * 4096]
r = bytes(rnd.randrange(256) for _ in range(4 * 4096))
x = bytes(rnd.randrange(3) for _ in range(2 * 4096))
for n, d in (("a", a), ("t", t), ("r", r), ("x", x)):
    open(f"{W}/{n}.bin", "wb").write(d)
script = f"""raw 0 {W}/a.bin
copy 20 100 4
zero 30 8
raw 40 {W}/r.bin
xor 50 {W}/x.bin 7 0
label 1
raw 64 {W}/t.bin
copy 120 300 1
label 2
"""
open(f"{W}/script.txt", "w").write(script)
img = bytearray(121 * 4096)
img[0:len(a)] = a
img[40 * 4096:40 * 4096 + len(r)] = r
img[64 * 4096:64 * 4096 + len(t)] = t
expected = hashlib.sha256(bytes(img)).hexdigest()
cases = [(2, "gz", 4096), (2, "lz4", 4096), (3, "zstd", 65536), (3, "lz4", 16384), (3, "brotli", 4096), (3, "none", 4096),
         (3, "gz", 16384)]
meta = {"expected_image_sha256": expected, "image_blocks": 121, "files": {}}
for v, comp, fac in cases:
    name = f"v{v}_{comp}_{fac}.cow"
    out = f"{W}/{name}"
    r_ = subprocess.run(["/root/cb/cowmake", str(v), comp, str(fac), out, f"{W}/script.txt"], capture_output=True, text=True)
    assert r_.returncode == 0, r_.stderr
    d = subprocess.run(["/root/cb/cowdump", out], capture_output=True, text=True)
    assert d.returncode == 0, d.stderr
    open(f"{F}/{name}.dump.txt", "w").write(d.stdout)
    raw = open(out, "rb").read()
    open(f"{F}/{name}.xz", "wb").write(lzma.compress(raw, preset=9))
    meta["files"][name] = {"size": len(raw), "dump_lines": len(d.stdout.splitlines())}
json.dump(meta, open(f"{F}/expected.json", "w"), indent=1)
print(json.dumps(meta)[:400])
