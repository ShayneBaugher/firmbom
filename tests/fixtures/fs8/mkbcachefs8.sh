#!/bin/bash
# bcachefs reference image of a volume that was NOT shut down cleanly, written by the Ubuntu 6.8 kernel's bcachefs
# module (QEMU/TCG). The guest populates the volume from TREEDIR, syncs, runs MODS (a shell script, working directory
# = the volume root: overwrites, removals, new files, renames, a new subtree; its last command is an fsync, which
# flushes the journal but not the B-tree nodes) and powers off without unmounting. usage: mkbcachefs8.sh OUTDIR TREEDIR MODSFILE "FORMAT OPTIONS"
#   writes OUTDIR/disk.img and OUTDIR/tree.json (the source tree with MODS applied on the host, hashes taken from it).
set -e
OUT=$1; TREE=$2; MODS=$3; FOPTS=${4//,/ }
K=/root/vmk/out; kver=$(ls $K/lib/modules | head -1); W=/root/vmw/bcachefs8
rm -rf $OUT $W; mkdir -p $OUT $W/rd/{bin,sbin,usr/sbin,usr/bin,proc,sys,dev,tmp,mnt,etc,lib/modules}
truncate -s 128M $OUT/disk.img
bcachefs format -f $FOPTS $OUT/disk.img > $OUT/format.log 2>&1 || { cat $OUT/format.log; exit 1; }
cp /bin/busybox $W/rd/bin/busybox
cp /usr/bin/mount /usr/bin/umount $W/rd/usr/bin/ 2>/dev/null || true
for b in /usr/bin/mount; do
  for l in $(ldd $b 2>/dev/null | grep -o '/[^ ]*'); do mkdir -p $W/rd$(dirname $l); cp -Ln $l $W/rd$l 2>/dev/null || true; done
done
M=$K/lib/modules/$kver/kernel
i=0
for m in lib/raid6/raid6_pq lib/xor lib/lz4/lz4_compress lib/lz4/lz4hc_compress lib/libcrc32c crypto/xor 'fs/bcachefs/bcachefs'; do
  f=$M/$m.ko.zst
  [ -f $f ] || continue
  i=$((i+1)); zstd -dqf $f -o $W/rd/lib/modules/$(printf %02d $i)_$(basename $m).ko
done
tar --numeric-owner -cf $W/rd/tree.tar -C $TREE .
cp $MODS $W/rd/mods.sh
cat > $W/rd/init <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
rm -f /bin/mount /bin/umount; cp /usr/bin/mount /bin/mount; cp /usr/bin/umount /bin/umount
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
export PATH=/usr/sbin:/sbin:/bin:/usr/bin
for m in /lib/modules/*.ko; do insmod $m || echo INSMOD-FAILED-$m; done
mount -t bcachefs /dev/vda /mnt || echo MOUNT-FAILED
tar -xf /tree.tar -C /mnt || echo TAR-FAILED
sync
cd /mnt && sh /mods.sh || echo MODS-FAILED
cd /
echo POPULATED-NOT-UNMOUNTED
poweroff -f
EOF
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
timeout 520 qemu-system-x86_64 -accel tcg -m 1200 -display none -monitor none -serial file:$OUT/qemu.log -no-reboot -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz -drive file=$OUT/disk.img,format=raw,if=virtio -append "console=ttyS0 panic=-1 loglevel=6" < /dev/null > /dev/null 2>&1 || true
tr -d '\r' < $OUT/qemu.log | grep -E 'POPULATED|FAILED|bcachefs|Power down' | tail -20 || true
# the expected tree: the same steps on the host
rm -rf $OUT/exp; mkdir $OUT/exp; cp -a $TREE/. $OUT/exp/
(cd $OUT/exp && sh $MODS)
cat > $W/hash.py <<'PY'
import os, json, hashlib, sys
want = {}
for root, dirs, files in os.walk("."):
    for d in dirs:
        p = os.path.join(root, d)[2:]
        want[p] = ["link", os.readlink(p)] if os.path.islink(p) else ["dir", "-"]
    for fn in files:
        p = os.path.join(root, fn)[2:]
        want[p] = (["link", os.readlink(p)] if os.path.islink(p) else ["file", hashlib.sha256(open(p, "rb").read()).hexdigest()]
                   if os.path.isfile(p) else ["other", "-"])
json.dump(want, open(sys.argv[1], "w"), indent=0, sort_keys=True)
PY
(cd $OUT/exp && python3 $W/hash.py $OUT/tree.json)
rm -rf $OUT/exp
echo DONE
