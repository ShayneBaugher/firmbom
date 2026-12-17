#!/bin/bash
# bcachefs reference image written by the Ubuntu 6.8 kernel's bcachefs module (QEMU/TCG), populated through the VFS.
# usage: mkbcachefs.sh OUTDIR TREEDIR "FORMAT OPTIONS" [extras]    (writes OUTDIR/disk.img)
#   format options are passed to `bcachefs format` (bcachefs-tools 1.3.x); extras = "snap" adds subvolumes, a
#   snapshot, a reflink copy and xattrs inside the guest.
set -e
OUT=$1; TREE=$2; FOPTS=${3//,/ }; EXTRA=${4:-}   # options are comma separated on the command line
K=/root/vmk/out; kver=$(ls $K/lib/modules | head -1); W=/root/vmw/bcachefs
rm -rf $OUT $W; mkdir -p $OUT $W/rd/{bin,sbin,usr/sbin,usr/bin,proc,sys,dev,tmp,mnt,etc,lib/modules}
truncate -s 128M $OUT/disk.img
bcachefs format -f $FOPTS $OUT/disk.img > $OUT/format.log 2>&1 || { cat $OUT/format.log; exit 1; }
cp /bin/busybox $W/rd/bin/busybox
cp /usr/bin/mount /usr/bin/umount /bin/cp /usr/bin/setfattr $W/rd/usr/bin/ 2>/dev/null || true
cp /usr/sbin/bcachefs $W/rd/usr/sbin/
for b in /usr/sbin/bcachefs /usr/bin/mount /bin/cp /usr/bin/setfattr; do
  for l in $(ldd $b 2>/dev/null | grep -o '/[^ ]*'); do mkdir -p $W/rd$(dirname $l); cp -Ln $l $W/rd$l 2>/dev/null || true; done
done
M=$K/lib/modules/$kver/kernel
i=0
for m in lib/raid6/raid6_pq lib/xor lib/lz4/lz4_compress lib/lz4/lz4hc_compress lib/libcrc32c crypto/xor 'fs/bcachefs/bcachefs'; do
  f=$M/$m.ko.zst
  [ -f $f ] || continue
  i=$((i+1)); zstd -dqf $f -o $W/rd/lib/modules/$(printf %02d $i)_$(basename $m).ko
done
[ -f $M/arch/x86/lib/xor.ko.zst ] || true
tar --numeric-owner -cf $W/rd/tree.tar -C $TREE .
echo "EXTRA='$EXTRA'" > $W/rd/vars.sh
cat > $W/rd/init <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
rm -f /bin/mount /bin/umount /bin/cp; cp /usr/bin/mount /bin/mount; cp /usr/bin/umount /bin/umount
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
export PATH=/usr/sbin:/sbin:/bin:/usr/bin
. /vars.sh
for m in /lib/modules/*.ko; do insmod $m || echo INSMOD-FAILED-$m; done
mount -t bcachefs /dev/vda /mnt || echo MOUNT-FAILED
tar -xf /tree.tar -C /mnt || echo TAR-FAILED
if [ -n "$EXTRA" ]; then
  /usr/sbin/bcachefs subvolume create /mnt/subv1 || echo SUBV-FAILED
  echo "inside subvolume" > /mnt/subv1/inner.txt
  mkdir -p /mnt/subv1/d; echo "nested file" > /mnt/subv1/d/n.txt
  /usr/sbin/bcachefs subvolume snapshot /mnt/subv1 /mnt/snap1 || echo SNAP-FAILED
  echo "changed after snapshot" > /mnt/subv1/inner.txt
  echo "only in live" > /mnt/subv1/new.txt
  rm /mnt/snap1/d/n.txt
  /usr/bin/cp --reflink=always /mnt/big.txt /mnt/big_reflink.txt || echo REFLINK-FAILED
  /usr/bin/setfattr -n user.comment -v "hello xattr" /mnt/hello.txt || echo XATTR-FAILED
  /usr/bin/setfattr -n user.dirattr -v "dir value" /mnt/dir || echo XATTR2-FAILED
fi
sync
umount /mnt || echo UMOUNT-FAILED
echo POPULATED
poweroff -f
EOF
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
timeout 520 qemu-system-x86_64 -accel tcg -m 1200 -nographic -no-reboot -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz -drive file=$OUT/disk.img,format=raw,if=virtio -append "console=ttyS0 panic=-1 loglevel=6" 2>&1 | tr -d '\r' | grep -v -E '^\[ +[0-9.]+\] (ACPI|PCI|pci|acpi|clocksource|x86|ima|Key|usb|input|hub|rtc|serio|i8042|tsc|NET|TCP|UDP|workingset|pnp|PnP|vgaarb|SCSI|cryptd|alg|fb|Console)' | tail -60
