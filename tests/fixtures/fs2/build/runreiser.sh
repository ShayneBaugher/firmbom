set -e
S=/mnt/d/firmbom-work/ux/dl/fs
out=$S/reiser
rm -rf /root/rtree; mkdir -p /root/rtree
SMALL=1 python3 $S/sh/mktree.py /root/rtree
python3 $S/sh/manifest.py /root/rtree > $out/tree.manifest
for fmt in 3.6 3.5; do
  img=/root/reiser-$fmt.img; rm -f $img; truncate -s 48M $img
  mkreiserfs -f -f -q --format $fmt -l ACMEVOL $img </dev/null >/dev/null 2>&1
  bash $S/sh/vmpop.sh reiserfs reiserfs.ko.zst $img /root/rtree
  cp $img $out/pop-$fmt.img
done
ls -l $out