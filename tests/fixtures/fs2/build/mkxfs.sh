#!/bin/bash
# usage: mkxfs.sh <name> <size> <mkfs options...>   -> /mnt/d/firmbom-work/ux/dl/fs/xfs/<name>.img + .manifest
set -e
name=$1; size=$2; shift 2
out=/mnt/d/firmbom-work/ux/dl/fs/xfs
mkdir -p $out
img=/root/xfs-$name.img
rm -f $img
truncate -s $size $img
mkfs.xfs -q -f "$@" $img
mkdir -p /mnt/xfsref
mount -o loop $img /mnt/xfsref
python3 /mnt/d/firmbom-work/ux/dl/fs/sh/mktree.py /mnt/xfsref
sync
python3 /mnt/d/firmbom-work/ux/dl/fs/sh/manifest.py /mnt/xfsref > $out/$name.manifest
umount /mnt/xfsref
xfs_db -r -c "sb 0" -c "p" $img > $out/$name.sb.txt 2>&1 || true
cp --sparse=always $img $out/$name.img
ls -ls $out/$name.img
