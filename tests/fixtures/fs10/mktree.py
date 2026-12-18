#!/usr/bin/env python3
"""mktree.py populate DIR  |  mktree.py manifest DIR OUT.json  (WSL side; deterministic source tree)"""
import hashlib, json, os, random, stat, sys


def populate(d):
    r = random.Random(7)
    os.makedirs(d + "/dir/sub", exist_ok=True)
    def w(p, data):
        p = d + "/" + p
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data)
    w("empty.txt", b"")
    w("tiny.txt", b"hi\n")
    w("small60.txt", b"s" * 59 + b"\n")
    w("small150.txt", bytes(r.randrange(32, 127) for _ in range(150)))
    w("mid5000.bin", bytes(r.randrange(256) for _ in range(5000)))
    w("dir/text.txt", (b"line of text\n" * 3000))
    w("dir/sub/deep.bin", bytes(r.randrange(256) for _ in range(70000)))
    w("big.bin", bytes(r.randrange(256) for _ in range(1500000)))
    w("zeros.bin", bytes(300000))
    with open(d + "/sparse.bin", "wb") as f:
        f.seek(3000000)
        f.write(b"tail-data" * 100)
    for i in range(400):
        w(f"many/file_{i:04d}_" + "n" * (i % 40), b"%d\n" % i * (i % 7 + 1))
    w("long_" + "L" * 200 + ".txt", b"long name\n")
    w("café/über.txt".encode().decode(), b"unicode\n")
    os.symlink("tiny.txt", d + "/link_short")
    os.symlink("dir/sub/" + "x" * 150, d + "/link_long")
    os.link(d + "/tiny.txt", d + "/hard_tiny")
    os.mkfifo(d + "/fifo")
    os.chmod(d + "/tiny.txt", 0o640)
    try:
        os.setxattr(d + "/tiny.txt", "user.note", b"v" * 20)
        os.setxattr(d + "/small150.txt", "user.big", b"B" * 1500)
    except OSError:
        pass


def manifest(d, out):
    m = {}
    for root, dirs, files in os.walk(d):
        dirs.sort()
        for n in sorted(dirs + files):
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d)
            if rel == "lost+found":
                continue
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                m[rel] = ["link", os.readlink(p)]
            elif stat.S_ISREG(st.st_mode):
                m[rel] = ["file", hashlib.sha256(open(p, "rb").read()).hexdigest(), st.st_size]
            elif stat.S_ISDIR(st.st_mode):
                m[rel] = ["dir"]
            else:
                m[rel] = ["other"]
    json.dump(m, open(out, "w"), indent=0, sort_keys=True)


if __name__ == "__main__":
    if sys.argv[1] == "populate":
        populate(sys.argv[2])
    else:
        manifest(sys.argv[2], sys.argv[3])
