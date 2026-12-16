#!/bin/bash
# usage: vmpop.sh <fstype> "<module files relative to /root/vmk/out/lib/modules/*/ separated by spaces>" <image> <tree-dir> [mount-opts]
# Boots the stock Ubuntu 6.8 kernel under QEMU (TCG) with a tiny initramfs, loads the file-system module, mounts the
# (already mkfs'ed) image on /dev/vda, extracts a tar of <tree-dir> into it as root, syncs, unmounts, powers off.
set -e
fstype=$1; mods=$2; img=$3; tree=$4; mopts=${5:-}
K=/root/vmk/out
kver=$(ls $K/lib/modules | head -1)
W=/root/vmw/$fstype
rm -rf $W; mkdir -p $W/rd/{bin,proc,sys,dev,mnt,lib/modules}
cp /bin/busybox $W/rd/bin/busybox
for m in $mods; do
  src=$(find $K/lib/modules/$kver -name "$m" | head -1)
  [ -n "$src" ] || { echo "module $m not found"; exit 1; }
  b=$(basename $src)
  case $b in
    *.zst) zstd -dqf $src -o $W/rd/lib/modules/${b%.zst} ;;
    *.xz) xz -dc $src > $W/rd/lib/modules/${b%.xz} ;;
    *) cp $src $W/rd/lib/modules/$b ;;
  esac
done
tar --numeric-owner -cf $W/rd/tree.tar -C $tree .
{
echo '#!/bin/busybox sh'
echo '/bin/busybox --install -s /bin'
echo 'mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev'
for m in $mods; do b=$(basename $m); b=${b%.zst}; b=${b%.xz}; echo "insmod /lib/modules/$b || echo insmod-failed-$b"; done
echo "mount -t $fstype ${mopts:+-o $mopts} /dev/vda /mnt || { echo MOUNT-FAILED; poweroff -f; }"
echo 'tar -xf /tree.tar -C /mnt || echo TAR-FAILED'
echo 'sync; umount /mnt; echo POPULATED'
echo 'poweroff -f'
} > $W/rd/init
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
timeout 900 qemu-system-x86_64 -accel tcg -m 768 -nographic -no-reboot \
  -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz \
  -drive file=$img,format=raw,if=virtio \
  -append "console=ttyS0 quiet panic=-1 loglevel=4" 2>&1 | tr -d '\r' | tail -30
