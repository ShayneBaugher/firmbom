#!/bin/bash
# ZFS reference pools on several devices, written by the Ubuntu 6.8 kernel's OpenZFS module (QEMU/TCG).
# usage: mkzfs7.sh OUTDIR NDEV "VDEVTYPE" [gang]
#   VDEVTYPE: raidz | raidz2 | raidz3 | mirror | stripe (several top-level devices) | single
#   writes OUTDIR/dev1.img .. devN.img and OUTDIR/tree.json (taken from the source tree, not from firmbom).
#   "gang" forces every block of 8 KiB or more to be a gang block (metaslab_force_ganging).
set -e
OUT=$1; N=$2; TYPE=$3; GANG=${4:-}
K=/root/vmk/out; kver=$(ls $K/lib/modules | head -1); W=/root/vmw/zfs7
rm -rf $OUT $W; mkdir -p $OUT/tree $W/rd/{bin,sbin,usr/sbin,usr/bin,proc,sys,dev,tmp,mnt,etc/zfs,lib/modules}
cd $OUT/tree
python3 - <<'PY'
import os, json, hashlib, random
os.makedirs("dir/sub", exist_ok=True); os.makedirs("many", exist_ok=True); os.makedirs("empty_dir", exist_ok=True)
open("hello.txt", "w").write("hello zfs\n")
open("empty.bin", "w").close()
open("big.txt", "w").write("".join(f"line {i} of the big compressible file\n" for i in range(5000)))
r = random.Random(11)
open("rnd.bin", "wb").write(bytes(r.getrandbits(8) for _ in range(150000)))
open("rnd_small.bin", "wb").write(bytes(r.getrandbits(8) for _ in range(5000)))
open("dir/sub/deep.txt", "w").write("deep file\n")
for i in range(20):
    open(f"many/file_{i:03d}", "w").write(f"content {i}\n" * (i + 1))
os.symlink("hello.txt", "link")
os.link("hello.txt", "hl.txt")
want = {}
for root, dirs, files in os.walk("."):
    for d in dirs:
        p = os.path.join(root, d)[2:]
        want[p] = ["link", os.readlink(p)] if os.path.islink(p) else ["dir", "-"]
    for fn in files:
        p = os.path.join(root, fn)[2:]
        want[p] = ["link", os.readlink(p)] if os.path.islink(p) else ["file", hashlib.sha256(open(p, "rb").read()).hexdigest()]
json.dump(want, open("../tree.json", "w"), indent=0, sort_keys=True)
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
echo "N=$N TYPE=$TYPE GANG=$GANG" > $W/rd/vars.sh
cat > $W/rd/init <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
rm -f /bin/mount /bin/umount; cp /usr/bin/mount /bin/mount; cp /usr/bin/umount /bin/umount
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
export PATH=/usr/sbin:/sbin:/bin:/usr/bin
. /vars.sh
insmod /lib/modules/spl.ko || echo SPL-FAILED
insmod /lib/modules/zfs.ko || echo ZFS-FAILED
mount -t tmpfs -o size=500m tmp /tmp
DEVS=""; i=1
while [ $i -le $N ]; do truncate -s 64M /tmp/v$i; DEVS="$DEVS /tmp/v$i"; i=$((i+1)); done
case $TYPE in
  single) SPEC="$DEVS";;
  stripe) SPEC="$DEVS";;
  *) SPEC="$TYPE $DEVS";;
esac
zpool create -f -o ashift=12 -O compression=lz4 -m /mnt/tank tank $SPEC || echo CREATE-FAILED
if [ -n "$GANG" ]; then echo 8192 > /sys/module/zfs/parameters/metaslab_force_ganging || echo GANGPARAM-FAILED
  echo 100 > /sys/module/zfs/parameters/metaslab_force_ganging_pct || echo GANGPCT-FAILED; fi
tar -xf /tree.tar -C /mnt/tank || echo TAR-FAILED
zpool status | head -20
sync
zpool export tank || echo EXPORT-FAILED
i=1
for l in a b c d e f; do
  [ $i -le $N ] && dd if=/tmp/v$i of=/dev/vd$l bs=1M 2>/dev/null
  i=$((i+1))
done
echo POPULATED
poweroff -f
EOF
chmod +x $W/rd/init
(cd $W/rd && find . | cpio -o -H newc 2>/dev/null | gzip -1 > $W/initrd.gz)
DR=""; for i in $(seq 1 $N); do truncate -s 64M $OUT/dev$i.img; DR="$DR -drive file=$OUT/dev$i.img,format=raw,if=virtio"; done
timeout 520 qemu-system-x86_64 -accel tcg -m 1500 -nographic -no-reboot -kernel $K/boot/vmlinuz-$kver -initrd $W/initrd.gz $DR -append "console=ttyS0 quiet panic=-1 loglevel=4" 2>&1 | tr -d '\r' | tail -30
