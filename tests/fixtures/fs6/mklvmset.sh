#!/bin/bash
# Three PVs; linear LV spanning two PVs, a 2-stripe LV, an LV on the third PV. usage: mklvmset.sh OUTDIR
set -e
export DM_DISABLE_UDEV=1 LVM_SUPPRESS_FD_WARNINGS=1
OUT=$1
rm -rf "$OUT"; mkdir -p "$OUT/mnt"
for i in 1 2 3; do truncate -s 8M "$OUT/pv$i.img"; done
L1=$(losetup -f --show "$OUT/pv1.img"); L2=$(losetup -f --show "$OUT/pv2.img"); L3=$(losetup -f --show "$OUT/pv3.img")
cleanup() { umount "$OUT/mnt" 2>/dev/null || true; vgchange -an vgset >/dev/null 2>&1 || true; losetup -d "$L1" "$L2" "$L3" 2>/dev/null || true; }
trap cleanup EXIT
pvcreate -ff -y --metadatasize 64k --dataalignment 64k $L1 $L2 $L3 >/dev/null
vgcreate -s 64k vgset $L1 $L2 $L3 >/dev/null
lvcreate -y -Zn -Wn -n stripe12 -i 2 -I 64k -L 2M vgset $L1 $L2 >/dev/null
lvcreate -y -Zn -Wn -n span12 -L 12M vgset $L1 $L2 >/dev/null
lvcreate -y -Zn -Wn -n only3 -L 1M vgset $L3 >/dev/null
vgchange -ay vgset >/dev/null
sleep 1
for lv in span12 stripe12 only3; do
  mkfs.ext2 -q -F -b 1024 /dev/vgset/$lv
  mount /dev/vgset/$lv "$OUT/mnt"
  echo "volume $lv" > "$OUT/mnt/name.txt"
  if [ $lv = span12 ]; then
    # compressible but position-dependent data filling the volume past the end of the first physical volume
    yes 0123456789abcdefghijklmnopqrstuvwxyz | head -c 7400000 > "$OUT/mnt/fill.bin"
    yes "ACME tail line" | head -c 500000 > "$OUT/mnt/tail.bin"
  fi
  if [ $lv = stripe12 ]; then
    yes "stripe data 0123" | head -c 1200000 > "$OUT/mnt/rnd.bin"
  fi
  sync; umount "$OUT/mnt"
  dd if=/dev/vgset/$lv of="$OUT/lv_$lv.img" bs=64k status=none
done
vgcfgbackup -f "$OUT/vg.txt" vgset >/dev/null
sha256sum "$OUT"/lv_*.img > "$OUT/lv.sha256"
cat "$OUT/lv.sha256"; grep -E "stripe_size|stripe_count|extent_count|stripes =" -A1 "$OUT/vg.txt" | head -40