#!/bin/bash
# Two PVs, a spanning LV, a snapshot, a thin pool and a small metadata area that wraps. usage: mklvm2.sh OUTDIR
set -e
export DM_DISABLE_UDEV=1 LVM_SUPPRESS_FD_WARNINGS=1
OUT=$1
rm -rf "$OUT"; mkdir -p "$OUT/mnt"
truncate -s 8M "$OUT/pv1.img"; truncate -s 8M "$OUT/pv2.img"
L1=$(losetup -f --show "$OUT/pv1.img"); L2=$(losetup -f --show "$OUT/pv2.img")
cleanup() { umount "$OUT/mnt" 2>/dev/null || true; vgchange -an vgwide >/dev/null 2>&1 || true; losetup -d "$L1" "$L2" 2>/dev/null || true; }
trap cleanup EXIT
pvcreate -ff -y --metadatasize 8k --dataalignment 64k $L1 $L2 >/dev/null
vgcreate -s 64k vgwide $L1 $L2 >/dev/null
lvcreate -y -Zn -Wn -n solo -L 1M vgwide $L1 >/dev/null
lvcreate -y -Zn -Wn -n base -L 1M vgwide $L2 >/dev/null
lvcreate -y -s -n snap -L 512k vgwide/base >/dev/null
for i in $(seq 1 60); do lvrename vgwide solo solo$i >/dev/null; lvrename vgwide solo$i solo >/dev/null; done
lvcreate -y -Zn -Wn --type thin-pool -n pool -L 1M --poolmetadatasize 64k --config 'global{thin_check_executable=""}' vgwide $L2 >/dev/null || echo "no thin pool"
lvcreate -y -Zn -Wn -n span -L 9M vgwide >/dev/null    # larger than what is left on pv1: needs both
vgchange -ay vgwide >/dev/null || true
sleep 1
mkfs.ext2 -q -F -b 1024 /dev/vgwide/solo
mount /dev/vgwide/solo "$OUT/mnt"; echo "solo lv" > "$OUT/mnt/solo.txt"; sync; umount "$OUT/mnt"
dd if=/dev/vgwide/solo of="$OUT/lv_solo.img" bs=64k status=none
dd if=/dev/vgwide/span of="$OUT/lv_span.img" bs=64k status=none
vgcfgbackup -f "$OUT/vg.txt" vgwide >/dev/null
sha256sum "$OUT"/lv_*.img > "$OUT/lv.sha256"
grep -E "seqno|type =" "$OUT/vg.txt" | sort | uniq -c
echo built
