#!/usr/bin/env python3
"""Deterministic Acme tree with names of at most 14 characters (for Minix); run as root inside WSL."""
import os
import random
import stat
import sys

root = sys.argv[1]
rnd = random.Random(99)


def blob(n):
    return bytes(rnd.getrandbits(8) for _ in range(n))


def pat(n):
    return b"".join(b"%08d acme roadrunner block\n" % i for i in range(n // 30 + 1))[:n]


def w(rel, data, mode=0o644):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.chmod(p, mode)


w("README.txt", b"Acme Roadrunner\n")
w("bin/tool", blob(5000), 0o755)
w("etc/acme.conf", b"mode=fast\n")
w("etc/empty", b"")
w("lib/libacme.so", blob(30000), 0o755)
w("data/zeros.bin", bytes(9000))
with open(os.path.join(root, "data/sparse.bin"), "wb") as f:
    f.write(b"HEAD" * 300)
    f.seek(300 * 1024)
    f.write(b"TAIL" * 300)
w("data/big.bin", pat(700_000))
w("data/mid.bin", pat(200_000))
for i in range(100):
    w(f"many/f{i:05d}", b"entry %d\n" % i)
w("a/b/c/d/deep.txt", b"deep\n")
os.symlink("README.txt", os.path.join(root, "lnk"))
os.symlink("../" * 40 + "x", os.path.join(root, "lnk-long"))
os.link(os.path.join(root, "README.txt"), os.path.join(root, "etc/hard"))
os.mkfifo(os.path.join(root, "fifo"))
os.mknod(os.path.join(root, "tty0"), 0o20600 | stat.S_IFCHR, os.makedev(4, 0))