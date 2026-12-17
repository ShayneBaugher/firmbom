#!/bin/bash
# ZFS reference pool written by the Ubuntu 6.8 kernel's OpenZFS module (QEMU/TCG), populated through the ZPL.
# usage: mkzfs.sh OUTDIR "off:compression=off gz:compression=gzip-9" [nested]   (writes OUTDIR/pool.img, OUTDIR/tree)
set -e
OUT=$1; SPECS=$2; NESTED=${3:-}; K=/root/vmk/out; kver=$(ls $K/lib/modules | head -1); W=/root/vmw/zfs
rm -rf $OUT $W; mkdir -p $OUT/tree $W/rd/{bin,sbin,usr/sbin,usr/bin,proc,sys,dev,tmp,mnt,etc/zfs,lib/modules}
cd $OUT/tree
python3 - <<'PY'
import os
os.makedirs("dir/sub", exist_ok=True); os.makedirs("many", exist_ok=True); os.makedirs("empty_dir", exist_ok=True)
open("hello.txt", "w").write("hello zfs\n")
open("tiny.txt", "w").write("0123456789abcdefghij")
open("empty.bin", "w").close()
open("big.txt", "w").write("".join(f"line {i} of the big compressible file\n" for i in range(18000)))
import random
r = random.Random(7)
open("rnd.bin", "wb").write(bytes(r.getrandbits(8) for _ in range(4000)))
with open("sparse.bin", "wb") as f:
    f.truncate(1 << 20); f.seek(600000); f.write(b"S" * 4096)
open("dir/sub/deep.txt", "w").write("deep file\n")
for i in range(100):
    open(f"many/file_{i:04d}_with_a_rather_long_name_to_push_the_directory_into_a_fat_zap", "w").write(f"content {i}\n")
os.symlink("hello.txt", "link")
os.symlink("dir/sub/" + "x" * 200, "longlink")
os.link("hello.txt", "hl.txt")
os.mkfifo("pipe")
PY
cd $OUT
cp /sbin/mount.zfs $W/rd/sbin/ 2>/dev/null || cp /usr/sbin/mount.zfs $W/rd/sbin/
cp /usr/sbin/zpool /usr/sbin/zfs $W/rd/usr/sbin/
cp /bin/busybox $W/rd/bin/busybox
cp /usr/bin/mount /usr/bin/umount $W/rd/usr/bin/ 2>/dev/null || cp /bin/mount /bin/umount $W/rd/usr/bin/
for b in /usr/sbin/zpool /usr/sbin/zfs /usr/sbin/mount.zfs /bin/mount /bin/umount; do
  for l in $(ldd $b 2>/dev/null | grep -o '/[^ ]*'); do mkdir -p $W/rd$(dirname $l); cp -Ln $l $W/rd$l 2>/dev/null || true; done
done
zstd -dqf $K/lib/modules/$kver/kernel/zfs/spl.ko.zst -o $W/rd/lib/modules/spl.ko
zstd -dqf $K/lib/modules/$kver/kernel/zfs/zfs.ko.zst -o $W/rd/lib/modules/zfs.ko
tar --numeric-owner -cf $W/rd/tree.tar -C $OUT/tree .
echo "SPECS='$SPECS' NESTED='$NESTED'" > $W/rd/vars.sh
cat > $W/rd/init <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
rm -f /bin/mount /bin/umount; cp /usr/bin/mount /bin/mount; cp /usr/bin/umount /bin/umount
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
export PATH=/usr/sbin:/sbin:/bin:/usr/bin
. /vars.sh
insmod /lib/modules/spl.ko || echo SPL-FAILED
insmod /lib/modules/zfs.ko || echo ZFS-FAILED
mount -t tmpfs -o size=400m tmp /tmp
truncate -s 64M /tmp/vdev
zpool create -f -o ashift=12 -O compression=lz4 -m /mnt/tank tank /tmp/vdev || echo CREATE-FAILED
for spec in $SPECS; do
  zfs create -o ${spec#*:} tank/${spec%%:*} || echo CREATE-DS-FAILED
done
DIRS=""; for spec in $SPECS; do DIRS="$DIRS /${spec%%:*}"; done
if [ -n "$NESTED" ]; then zfs create tank/nested; zfs create tank/nested/inner; DIRS="$DIRS /nested/inner"; fi
for d in "" $DIRS; do tar -xf /tree.tar -C /mnt/tank$d || echo TAR-FAILED-$d; done
zfs list -r -o name,compression,mountpoint
sync
zpool export tank || echo EXPORT-FAILED
dd if=/tmp/vdev of=/dev/vda bs=1M
echo POPULATED
poweroff -f
EOF
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
truncate -s 64M $OUT/pool.img
timeout 520 qemu-system-x86_64 -accel tcg -m 1200 -nographic -no-reboot -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz -drive file=$OUT/pool.img,format=raw,if=virtio -append "console=ttyS0 quiet panic=-1 loglevel=4" 2>&1 | tr -d '\r' | tail -40