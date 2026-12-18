#!/bin/bash
# mkvm.sh NAME FSTYPE SIZE "MKFS command with IMG" "kernel module paths (under kernel/, no suffix) space separated" [MOUNTOPTS] [SRCTREE]
#   Host formats disk.img, the Ubuntu 6.8 kernel (QEMU/TCG) mounts it, untars the tree, unmounts cleanly.
#   writes OUTDIR/NAME.img + NAME.json (manifest of the tree.tar as unpacked on the host).
set -e
NAME=$1; FST=$2; SIZE=$3; MKFS=$4; MODS=$5; MOPT=${6:-defaults}; SRC=${7:-/root/w10/srctree}
OUT=/mnt/d/firmbom-work/u10/dl/fs/vm; mkdir -p $OUT
K=/root/vmk/out; kver=$(ls $K/lib/modules | head -1); W=/root/vmw/vm_$NAME
T=/mnt/d/firmbom-work/u10/dl/fs/mktree.py
if [ ! -d $SRC ]; then mkdir -p $SRC; python3 $T populate $SRC; fi
rm -rf $W; mkdir -p $W/rd/{bin,sbin,usr/sbin,usr/bin,proc,sys,dev,tmp,mnt,etc,lib/modules}
IMG=$W/disk.img; truncate -s $SIZE $IMG
eval "${MKFS//IMG/$IMG}" > $W/mkfs.log 2>&1 || { cat $W/mkfs.log; exit 1; }
cp /bin/busybox $W/rd/bin/busybox
cp /usr/bin/mount /usr/bin/umount $W/rd/usr/bin/
for b in /usr/bin/mount; do
  for l in $(ldd $b 2>/dev/null | grep -o '/[^ ]*'); do mkdir -p $W/rd$(dirname $l); cp -Ln $l $W/rd$l 2>/dev/null || true; done
done
M=$K/lib/modules/$kver/kernel
i=0
for m in $MODS; do
  f=$M/$m.ko.zst
  [ -f $f ] || { echo "no module $m"; continue; }
  i=$((i+1)); zstd -dqf $f -o $W/rd/lib/modules/$(printf %02d $i)_$(basename $m).ko
done
tar --numeric-owner -cf $W/rd/tree.tar -C $SRC .
cat > $W/rd/init <<EOF
#!/bin/busybox sh
/bin/busybox --install -s /bin
rm -f /bin/mount /bin/umount; cp /usr/bin/mount /bin/mount; cp /usr/bin/umount /bin/umount
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
export PATH=/usr/sbin:/sbin:/bin:/usr/bin
for m in /lib/modules/*.ko; do insmod \$m || echo INSMOD-FAILED-\$m; done
mount -t $FST -o $MOPT /dev/vda /mnt || echo MOUNT-FAILED
tar -xf /tree.tar -C /mnt || echo TAR-FAILED
sync
umount /mnt || echo UMOUNT-FAILED
echo POPULATED
poweroff -f
EOF
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
timeout 500 qemu-system-x86_64 -accel tcg -m 1200 -display none -monitor none -serial file:$W/qemu.log -no-reboot -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz -drive file=$IMG,format=raw,if=virtio -append "console=ttyS0 panic=-1 loglevel=6" < /dev/null > /dev/null 2>&1 || true
tr -d '\r' < $W/qemu.log | grep -E 'POPULATED|FAILED|Power down' | tail -10 || true
rm -rf $W/exp; mkdir $W/exp; tar -xf $W/rd/tree.tar -C $W/exp
python3 $T manifest $W/exp $OUT/$NAME.json
cp $IMG $OUT/$NAME.img
rm -rf $W/exp
echo "DONE $NAME"
