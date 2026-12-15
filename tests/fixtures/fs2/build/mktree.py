#!/usr/bin/env python3
"""Populate a directory with a deterministic Acme test tree (run as root inside WSL)."""
import os
import random
import stat
import sys

root = sys.argv[1]
SMALL = os.environ.get("SMALL") == "1"
rnd = random.Random(1234)


def blob(n):
    return bytes(rnd.getrandbits(8) for _ in range(n))


def w(rel, data, mode=0o644):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.chmod(p, mode)


w("README.txt", b"Acme Roadrunner firmware tree\n")
w("bin/acme-tool", blob(7000 if SMALL else 70000), 0o755)
w("etc/acme.conf", b"mode=roadrunner\nspeed=fast\n")
w("etc/empty", b"")
w("lib/libacme.so.1.2.3", blob(20000 if SMALL else 300000), 0o755)
w("data/zeros.bin", bytes(20000 if SMALL else 100000))
w("data/text.log", b"".join(b"line %d of the acme log\n" % i for i in range(300 if SMALL else 5000)))
w("data/unicode-éè.txt", "café\n".encode())
# sparse: hole in the middle
with open(os.path.join(root, "data/sparse.bin"), "wb") as f:
    f.write(b"HEAD" * 1024)
    f.seek(1 << (16 if SMALL else 20))
    f.write(b"TAIL" * 1024)
# fragmented (many extents): one block, one hole, repeat
with open(os.path.join(root, "data/fragmented.bin"), "wb") as f:
    for i in range(30 if SMALL else 60):
        f.seek(i * 8192)
        f.write(bytes([i]) * 4096)
# big file (several extents, written in one go)
w("data/big.bin", blob(40000 if SMALL else 3_000_000))
# directories of different formats
for n, name in ((3, "short"), (40 if SMALL else 120, "block"), (450 if SMALL else 2500, "node")):
    for i in range(n):
        w(f"dirs/{name}/file-with-a-moderately-long-name-{i:05d}.txt", b"entry %d\n" % i)
w("dirs/nested/a/b/c/d/deep.txt", b"deep\n")
os.symlink("README.txt", os.path.join(root, "link-short"))
os.symlink("x" * 200 + "/target", os.path.join(root, "link-mid"))
os.symlink(("segment/" * 120).rstrip("/"), os.path.join(root, "link-long"))
os.link(os.path.join(root, "README.txt"), os.path.join(root, "etc/README.hard"))
os.mkfifo(os.path.join(root, "run-fifo"))
os.mknod(os.path.join(root, "tty0"), 0o20600 | stat.S_IFCHR, os.makedev(4, 0))
