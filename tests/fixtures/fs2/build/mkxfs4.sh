#!/bin/bash
# usage: mkxfs4.sh <name> <size> <mkfs options...>  : v4 images populated with a protofile (this kernel cannot mount v4)
set -e
name=$1; size=$2; shift 2
out=/mnt/d/firmbom-work/ux/dl/fs/xfs
tree=/root/xfs4tree
rm -rf $tree; mkdir -p $tree
python3 /mnt/d/firmbom-work/ux/dl/fs/sh/mktree.py $tree
python3 - <<'EOF' > /root/xfs4.proto
import os, stat
root = "/root/xfs4tree"
print("/dev/null")
print("0 0")
print("d--755 0 0")
def walk(d, ind):
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        st = os.lstat(p)
        m = stat.S_IFMT(st.st_mode)
        pm = "%03o" % (st.st_mode & 0o777)
        if m == stat.S_IFDIR:
            print(f"{ind}{n} d--{pm} 0 0")
            walk(p, ind + " ")
            print(f"{ind}$")
        elif m == stat.S_IFLNK:
            print(f"{ind}{n} l--{pm} 0 0 {os.readlink(p)}")
        elif m == stat.S_IFREG:
            print(f"{ind}{n} ---{pm} 0 0 {p}")
        elif m == stat.S_IFIFO:
            print(f"{ind}{n} p--{pm} 0 0")
        elif m == stat.S_IFCHR:
            print(f"{ind}{n} c--{pm} 0 0 4 0")
walk(root, " ")
print("$")
EOF
img=/root/xfs-$name.img
rm -f $img; truncate -s $size $img
mkfs.xfs -q -f "$@" -p /root/xfs4.proto $img
python3 /mnt/d/firmbom-work/ux/dl/fs/sh/manifest.py $tree > $out/$name.manifest
xfs_db -r -c "sb 0" -c "p" $img > $out/$name.sb.txt 2>&1 || true
cp $img $out/$name.img
ls -ls $out/$name.img
