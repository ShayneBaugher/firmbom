#!/bin/bash
# Build reference LVM2 PVs with the real lvm2 tools. usage: mklvm.sh OUTDIR PVSIZE EXTENT
set -e
export DM_DISABLE_UDEV=1 LVM_SUPPRESS_FD_WARNINGS=1
OUT=$1; PVSIZE=$2; EXT=$3
rm -rf "$OUT"; mkdir -p "$OUT/src_root" "$OUT/src_data" "$OUT/mnt"
LV="--config devices{scan=[\"/dev\"]}"
truncate -s "$PVSIZE" "$OUT/pv1.img"
L=$(losetup -f --show "$OUT/pv1.img")
cleanup() { umount "$OUT/mnt" 2>/dev/null || true; vgchange -an vgacme >/dev/null 2>&1 || true; losetup -d "$L" 2>/dev/null || true; }
trap cleanup EXIT
pvcreate -ff -y --norestorefile $L >/dev/null
vgcreate -s "$EXT" vgacme $L >/dev/null
lvcreate -y -Zn -Wn -n root -L 2M vgacme >/dev/null
lvcreate -y -Zn -Wn -n data -L 1M vgacme >/dev/null
lvcreate -y -Zn -Wn -n tail -L 1M vgacme >/dev/null
lvextend -y -L +2M vgacme/data >/dev/null     # data now has two segments (tail sits between them)
vgchange -ay vgacme >/dev/null
sleep 1
ls -l /dev/vgacme/ /dev/mapper/ || true
for lv in root data; do
  mkfs.ext4 -q -F -b 1024 -O ^has_journal /dev/vgacme/$lv
done
mkfs.ext2 -q -F -b 1024 /dev/vgacme/tail
mount /dev/vgacme/root "$OUT/mnt"
mkdir -p "$OUT/mnt/etc"
echo "acme root fs" > "$OUT/mnt/etc/os-release"
seq 1 100000 | head -c 200000 > "$OUT/mnt/blob.bin"
sync; umount "$OUT/mnt"
mount /dev/vgacme/data "$OUT/mnt"
seq 1 400000 | head -c 1700000 > "$OUT/mnt/big.bin"   # larger than the first segment (1 MiB): crosses the segment boundary
echo "data lv" > "$OUT/mnt/readme.txt"
sync; umount "$OUT/mnt"
for lv in root data tail; do dd if=/dev/vgacme/$lv of="$OUT/lv_$lv.img" bs=1M status=none; done
vgcfgbackup -f "$OUT/vg.txt" vgacme >/dev/null
sha256sum "$OUT"/lv_*.img > "$OUT/lv.sha256"
echo built
