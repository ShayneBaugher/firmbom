set -e
S=/mnt/d/firmbom-work/ux/dl/fs
out=$S/minix
rm -rf /root/mtree; mkdir -p /root/mtree
python3 $S/sh/mktree_old.py /root/mtree
python3 $S/sh/manifest.py /root/mtree > $out/tree.manifest
for v in "1 14" "2 30" "3 60"; do set -- $v
  img=/root/minix-v$1.img; rm -f $img; truncate -s 4M $img
  if [ $1 = 3 ]; then mkfs.minix -3 $img >/dev/null; else mkfs.minix -$1 -n $2 $img >/dev/null; fi
  bash $S/sh/vmpop.sh minix minix.ko.zst $img /root/mtree
  cp $img $out/pop-v$1-n$2.img
done
ls -l $out