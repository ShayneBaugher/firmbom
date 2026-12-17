#!/bin/bash
# LVM2 reference volume group with a thin pool whose data crosses two physical-volume files (lvm2 2.03.16, kernel
# device-mapper in WSL, loop devices). usage: mklvmthinset.sh OUTDIR  (writes OUTDIR/pv1.img, pv2.img, expect.json)
set -e
OUT=$1; mkdir -p $OUT; cd $OUT
rm -f pv1.img pv2.img; truncate -s 8M pv1.img; truncate -s 8M pv2.img
L1=$(losetup -f --show pv1.img); L2=$(losetup -f --show pv2.img)
cleanup() { umount /mnt/lvt 2>/dev/null || true; vgchange -an vgs >/dev/null 2>&1 || true; losetup -d $L1 $L2 2>/dev/null || true; }
trap cleanup EXIT
export DM_DISABLE_UDEV=1 LVM_SUPPRESS_FD_WARNINGS=1
pvcreate -ff -y $L1 $L2 >/dev/null
vgcreate -s 256k vgs $L1 $L2 >/dev/null
# 10 MiB of pool data cannot fit on one 8 MiB physical volume
lvcreate -y -L 10M -T vgs/tpool >/dev/null
lvcreate -y -V 9M -T vgs/tpool -n thin1 >/dev/null
mkdir -p /mnt/lvt
python3 - <<'PY'
# blocks that differ from each other (a counter in each 4 KiB block) but compress well
blk = lambda i: i.to_bytes(8, "little") + (b"thin block %d " % (i % 97)) * 300
open("/tmp/seq.bin", "wb").write(b"".join(blk(i)[:4096] for i in range(1850)))
PY
mkfs.ext2 -q -m 0 /dev/vgs/thin1
mount /dev/vgs/thin1 /mnt/lvt
mkdir /mnt/lvt/d; cp /tmp/seq.bin /mnt/lvt/d/seq.bin; echo "thin across two files" > /mnt/lvt/note.txt
sync; umount /mnt/lvt
lvcreate -y -s vgs/thin1 -n thinsnap >/dev/null
lvchange -ay -K vgs/thinsnap >/dev/null
mount /dev/vgs/thin1 /mnt/lvt; echo changed > /mnt/lvt/note.txt; rm /mnt/lvt/d/seq.bin; sync; umount /mnt/lvt
python3 - <<'PY'
import hashlib, json, subprocess, os
exp = {}
for lv in ("thin1", "thinsnap"):
    subprocess.run(["mount", "-o", "ro", f"/dev/vgs/{lv}", "/mnt/lvt"], check=True)
    out = {}
    for root, dirs, files in os.walk("/mnt/lvt"):
        for fn in files:
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, "/mnt/lvt")
            if not rel.startswith("lost+found"):
                out[rel] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    subprocess.run(["umount", "/mnt/lvt"], check=True)
    exp[lv] = out
json.dump(exp, open("expect.json", "w"), indent=1, sort_keys=True)
PY
lvs -a -o lv_name,lv_attr,lv_size,segtype,devices vgs > lvs.txt
echo DONE
