#!/bin/bash
# LVM2 reference image with a thin pool, thin volumes, a thin snapshot and a classic COW snapshot (lvm2 2.03.16,
# kernel device-mapper in WSL, loop device). usage: mklvmthin.sh OUTDIR   (writes OUTDIR/pv.img, OUTDIR/expect.json)
set -e
OUT=$1; mkdir -p $OUT; cd $OUT
rm -f pv.img; truncate -s 96M pv.img
LOOP=$(losetup -f --show pv.img)
cleanup() { umount /mnt/lvt 2>/dev/null || true; vgchange -an vgt >/dev/null 2>&1 || true; losetup -d $LOOP 2>/dev/null || true; }
trap cleanup EXIT
export DM_DISABLE_UDEV=1 LVM_SUPPRESS_FD_WARNINGS=1
pvcreate -ff -y $LOOP >/dev/null
vgcreate vgt $LOOP >/dev/null
lvcreate -y -L 24M -T vgt/tpool >/dev/null
lvcreate -y -V 16M -T vgt/tpool -n thin1 >/dev/null
lvcreate -y -V 8M -T vgt/tpool -n thin2 >/dev/null
mkdir -p /mnt/lvt
python3 - <<'PY'
import random
r = random.Random(5)
open("/tmp/rnd.bin", "wb").write(bytes(r.getrandbits(8) for _ in range(40000)))
open("/tmp/text.txt", "w").write("".join(f"thin pool line {i}\n" for i in range(30000)))
PY
mkfs.ext4 -q /dev/vgt/thin1
mount /dev/vgt/thin1 /mnt/lvt
mkdir /mnt/lvt/d; cp /tmp/rnd.bin /mnt/lvt/rnd.bin; cp /tmp/text.txt /mnt/lvt/d/text.txt; echo "before snapshot" > /mnt/lvt/state.txt
sync; umount /mnt/lvt
lvcreate -y -s vgt/thin1 -n thinsnap >/dev/null
lvchange -ay -K vgt/thinsnap >/dev/null
mount /dev/vgt/thin1 /mnt/lvt
echo "after snapshot" > /mnt/lvt/state.txt; echo "new file" > /mnt/lvt/new.txt; rm /mnt/lvt/rnd.bin
sync; umount /mnt/lvt
mkfs.ext2 -q /dev/vgt/thin2
mount /dev/vgt/thin2 /mnt/lvt; echo "second thin volume" > /mnt/lvt/two.txt; sync; umount /mnt/lvt
# classic copy-on-write snapshot of an ordinary volume
lvcreate -y -L 8M -n plain vgt >/dev/null
mkfs.ext2 -q /dev/vgt/plain
mount /dev/vgt/plain /mnt/lvt; echo "plain before" > /mnt/lvt/p.txt; cp /tmp/text.txt /mnt/lvt/t.txt; sync; umount /mnt/lvt
lvcreate -y -s -L 4M -n plainsnap vgt/plain >/dev/null
mount /dev/vgt/plain /mnt/lvt; echo "plain after" > /mnt/lvt/p.txt; rm /mnt/lvt/t.txt; echo x > /mnt/lvt/q.txt; sync; umount /mnt/lvt
# what each volume holds, taken through the kernel
python3 - <<'PY'
import hashlib, json, subprocess, os
exp = {}
def tree(dev):
    subprocess.run(["mount", "-o", "ro", dev, "/mnt/lvt"], check=True)
    out = {}
    for root, dirs, files in os.walk("/mnt/lvt"):
        for fn in files:
            p = os.path.join(root, fn)
            if os.path.islink(p): continue
            out[os.path.relpath(p, "/mnt/lvt")] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    subprocess.run(["umount", "/mnt/lvt"], check=True)
    out.pop("lost+found", None)
    return {k: v for k, v in out.items() if not k.startswith("lost+found")}
for lv in ("thin1", "thinsnap", "thin2", "plain", "plainsnap"):
    exp[lv] = tree(f"/dev/vgt/{lv}")
json.dump(exp, open("expect.json", "w"), indent=1, sort_keys=True)
PY
lvs -a -o lv_name,lv_attr,lv_size,segtype,origin,pool_lv vgt > lvs.txt
vgcfgbackup -f meta.txt vgt >/dev/null 2>&1 || true
echo DONE
