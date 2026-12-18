#!/bin/bash
# mkinline.sh OUTDIR : small ext4 images (inline_data / bigalloc) written by the WSL kernel; manifests from the mount
OUT=${1:-/mnt/d/firmbom-work/u10/dl/fs/fx}
mkdir -p $OUT /root/w10; cd /root/w10
T=/mnt/d/firmbom-work/u10/dl/fs/mktree.py
fill() {
  d=$1
  mkdir -p $d/a $d/b $d/c $d/wide $d/p/q/r
  echo one > $d/a/x1; echo two > $d/a/x2           # directory held in i_block
  for i in 1 2 3 4 5 6; do echo "file $i" > $d/b/f$i; done   # spills into system.data
  for i in $(seq 1 14); do echo "wide $i" > $d/wide/entry_number_$i; done   # no longer inline
  echo deep > $d/p/q/r/deep.txt
  python3 -c "
import os,random
r=random.Random(3)
open('$d/c/s60','wb').write(b'x'*60)
open('$d/c/s61','wb').write(b'y'*61)
open('$d/c/s100','wb').write(bytes(r.randrange(256) for _ in range(100)))
open('$d/c/s160','wb').write(bytes(r.randrange(256) for _ in range(160)))
open('$d/c/s5000','wb').write(bytes(r.randrange(256) for _ in range(5000)))
open('$d/c/big','wb').write(bytes(r.randrange(256) for _ in range(60000)))
"
  ln -s short $d/c/ls1; ln -s $(printf 'z%.0s' $(seq 1 90)) $d/c/ls2
}
mk() { # name size mkfs-opts...
  n=$1; sz=$2; shift 2
  rm -f $n.img; truncate -s $sz $n.img
  mkfs.ext4 -q -F -O ^has_journal "$@" $n.img || return
  mkdir -p m_$n; mount -o loop $n.img m_$n || return
  fill m_$n; sync
  python3 $T manifest m_$n $OUT/$n.json
  umount m_$n; cp $n.img $OUT/$n.img; echo ok $n
}
mk ext4_inline 4M -O inline_data
mk ext4_inline_1k 4M -O inline_data -b 1024
mk ext4_inline_128 4M -O inline_data -I 256 -b 2048
mk ext4_bigalloc 8M -O bigalloc -C 16384
mk ext4_bigalloc_1k 8M -O bigalloc -b 1024 -C 8192
mk ext4_bigalloc_inline 8M -O bigalloc,inline_data -C 8192
