#!/usr/bin/env python3
"""Write `kind<TAB>path<TAB>size<TAB>sha256-or-target` for every entry under a directory, sorted."""
import hashlib
import os
import stat
import sys

root = sys.argv[1]
rows = []
for dp, dn, fn in os.walk(root):
    for n in dn + fn:
        p = os.path.join(dp, n)
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        if rel.split("/")[0] in ("lost+found",):
            continue
        st = os.lstat(p)
        m = stat.S_IFMT(st.st_mode)
        if m == stat.S_IFDIR:
            rows.append(("dir", rel, 0, ""))
        elif m == stat.S_IFLNK:
            rows.append(("symlink", rel, 0, os.readlink(p)))
        elif m == stat.S_IFREG:
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for c in iter(lambda: f.read(1 << 20), b""):
                    h.update(c)
            rows.append(("file", rel, st.st_size, h.hexdigest()))
        else:
            rows.append(("other", rel, 0, ""))
for r in sorted(rows, key=lambda r: r[1]):
    print("\t".join(map(str, r)))
