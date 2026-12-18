#!/bin/bash
# mkuncl.sh NAME mke2fs-args... : ext journal replay test. Host mke2fs, guest (kernel 6.8) mounts, untars, fsyncs one file (journal
# commit without checkpoint) and powers off without unmounting.
set -e
NAME=$1; shift
OUT=/mnt/d/firmbom-work/u10/dl/fs/vm; mkdir -p $OUT
K=/root/vmk/out; kver=$(ls $K/lib/modules | head -1); W=/root/vmw/vm_$NAME
T=/mnt/d/firmbom-work/u10/dl/fs/mktree.py; SRC=${SRC:-/root/w10/srctree}
rm -rf $W; mkdir -p $W/rd/{bin,sbin,usr/sbin,usr/bin,proc,sys,dev,tmp,mnt,etc,lib/modules}
IMG=$W/disk.img; truncate -s ${SIZE:-24M} $IMG
mke2fs -q -F "$@" $IMG
cp /bin/busybox $W/rd/bin/busybox
cp /usr/bin/mount /usr/bin/umount $W/rd/usr/bin/
for l in $(ldd /usr/bin/mount | grep -o '/[^ ]*'); do mkdir -p $W/rd$(dirname $l); cp -Ln $l $W/rd$l 2>/dev/null || true; done
tar --numeric-owner -cf $W/rd/tree.tar -C $SRC .
cat > $W/rd/init <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
rm -f /bin/mount /bin/umount; cp /usr/bin/mount /bin/mount; cp /usr/bin/umount /bin/umount
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mount -t ext4 -o commit=600 /dev/vda /mnt || echo MOUNT-FAILED
tar -xf /tree.tar -C /mnt || echo TAR-FAILED
echo late > /mnt/late.txt
dd if=/dev/zero of=/mnt/fsyncme bs=4096 count=1 conv=fsync 2>/dev/null
echo POPULATED-NOT-UNMOUNTED
poweroff -f
EOF
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
timeout 300 qemu-system-x86_64 -accel tcg -m 800 -display none -monitor none -serial file:$W/qemu.log -no-reboot -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz -drive file=$IMG,format=raw,if=virtio -append "console=ttyS0 panic=-1 loglevel=6" < /dev/null > /dev/null 2>&1 || true
tr -d '\r' < $W/qemu.log | grep -E 'POPULATED|FAILED|Power down|EXT4' | tail -6 || true
rm -rf $W/exp; mkdir $W/exp; tar -xf $W/rd/tree.tar -C $W/exp; echo late > $W/exp/late.txt; : > $W/exp/fsyncme; head -c 4096 /dev/zero > $W/exp/fsyncme
python3 $T manifest $W/exp $OUT/$NAME.json
cp $IMG $OUT/$NAME.img
echo "DONE $NAME"
