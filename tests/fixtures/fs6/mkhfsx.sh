#!/bin/bash
# build a HFS+ reference image with extended attributes written by the Linux hfsplus driver (Ubuntu 6.8 kernel, QEMU)
set -e
OUT=/mnt/d/firmbom-work/u6/dl/fs/hfsx
rm -rf $OUT; mkdir -p $OUT/tree/docs/sub
cd $OUT/tree
echo "hello acme" > a.txt
echo "second file" > docs/b.txt
head -c 20000 /dev/urandom > docs/sub/blob.bin
ln -s a.txt link
mkdir emptydir
cat > $OUT/attrs.sh <<'EOF'
setfattr -n user.comment -v "first note" /mnt/a.txt
setfattr -n user.second -v "two" /mnt/a.txt
setfattr -n osx.com.apple.quarantine -v "0083;5f000000;Acme;" /mnt/docs/b.txt
setfattr -n user.dirnote -v "on a directory" /mnt/docs
setfattr -n user.empty -v "" /mnt/emptydir
setfattr -n user.big -v "$(head -c 3000 /dev/zero | tr '\0' 'x')" /mnt/docs/sub/blob.bin
EOF
cd $OUT
truncate -s 8M img.hfs
mkfs.hfsplus -v AcmeVol img.hfs | tail -2
# initramfs with setfattr
K=/root/vmk/out; kver=$(ls $K/lib/modules | head -1); W=/root/vmw/hfsx
rm -rf $W; mkdir -p $W/rd/{bin,proc,sys,dev,mnt,lib/modules,lib64,lib/x86_64-linux-gnu}
cp /bin/busybox $W/rd/bin/busybox; cp /usr/bin/setfattr $W/rd/bin/setfattr
for l in $(ldd /usr/bin/setfattr | grep -o '/[^ ]*'); do mkdir -p $W/rd$(dirname $l); cp -L $l $W/rd$l; done
zstd -dqf $K/lib/modules/$kver/kernel/fs/hfsplus/hfsplus.ko.zst -o $W/rd/lib/modules/hfsplus.ko; zstd -dqf $K/lib/modules/$kver/kernel/fs/nls/nls_utf8.ko.zst -o $W/rd/lib/modules/nls_utf8.ko; cp /usr/bin/getfattr $W/rd/bin/getfattr; for l in $(ldd /usr/bin/getfattr | grep -o "/[^ ]*"); do mkdir -p $W/rd$(dirname $l); cp -L $l $W/rd$l; done
tar --numeric-owner -cf $W/rd/tree.tar -C $OUT/tree .
cp $OUT/attrs.sh $W/rd/attrs.sh
cat > $W/rd/init <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
insmod /lib/modules/nls_utf8.ko; insmod /lib/modules/hfsplus.ko || echo insmod-failed
mount -t hfsplus /dev/vda /mnt || { echo MOUNT-FAILED; poweroff -f; }
tar -xf /tree.tar -C /mnt || echo TAR-FAILED
sh /attrs.sh || echo ATTRS-FAILED
for f in /mnt/a.txt /mnt/docs /mnt/docs/b.txt /mnt/emptydir /mnt/docs/sub/blob.bin; do echo "== $f"; /bin/getfattr -d -m - -e hex $f | cut -c1-90; done
sync; umount /mnt; echo POPULATED
poweroff -f
EOF
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
timeout 500 qemu-system-x86_64 -accel tcg -m 768 -nographic -no-reboot -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz -drive file=$OUT/img.hfs,format=raw,if=virtio -append "console=ttyS0 quiet panic=-1 loglevel=4" 2>&1 | tr -d '\r' | tail -30