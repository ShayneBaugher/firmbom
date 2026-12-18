OUT=/mnt/d/firmbom-work/u10/dl/fs/clus; mkdir -p $OUT; cd /root/w10
rm -f g.img; truncate -s 96M g.img; mkfs.gfs2 -O -q -p lock_nolock -j 1 -t acme:vol1 g.img 2>&1 | tail -2; cp g.img $OUT/gfs2_a.img
rm -f g2.img; truncate -s 96M g2.img; mkfs.gfs2 -O -q -p lock_nolock -j 1 -b 1024 g2.img 2>&1 | tail -2; cp g2.img $OUT/gfs2_b.img
for bs in 512 1024 4096; do
rm -f o.img; truncate -s 64M o.img; mkfs.ocfs2 -F -q -M local -N 1 -b $bs -C 4096 -L acmevol o.img 2>&1 | tail -2; cp o.img $OUT/ocfs2_$bs.img
done
ls -la $OUT
