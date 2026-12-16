# fs5 fixtures

Round 5 file system lane. Fixtures are small (each < 300 KB).

## lvm_linear.img.xz, lvm_multi_pv1.img.xz, lvm_multi_pv2.img.xz (LVM2 physical volumes)

Written by the real lvm2 2.03.16 tools (Debian, WSL2 kernel 6.18 with device-mapper and loop devices) with the scripts
`mklvm.sh` and `mklvm2.sh` in this directory (`mklvm.sh OUT 8M 64k`, `mklvm2.sh OUT`; needs root, `losetup`, lvm2,
e2fsprogs). `lvm_linear`: one 8 MiB PV, group `vgacme` (64 KiB extents), volumes `root`, `data` and `tail`; `data` was
extended after `tail` was created, so it has two segments with `tail` between them; each volume holds an ext4/ext2 file
system written through the kernel. Expected volume hashes are `sha256sum` of `dd if=/dev/vgacme/<lv>` taken through
device-mapper at build time; the file contents inside are `seq 1 100000 | head -c 200000` (root's `blob.bin`) and
`seq 1 400000 | head -c 1700000` (data's `big.bin`). `lvm_multi_pv1/2`: the two 8 MiB PVs of group `vgwide` (64 KiB
extents, 8 KiB metadata area rewritten 126 times so the text wraps the circular buffer): `solo` on PV 1, `base` (with a
snapshot) on PV 2, `span` (9 MiB) across both. The thin pool step of the script fails on this lvm2 version (a script
option clash), so thin pools are covered by a text-metadata test only.

## squashfs_v2_nonstandard.* / squashfs_v3_nonstandard.* (6 files)

Copied unchanged from the MIT-licensed onekey-sec/unblob repository, `tests/integration/filesystem/squashfs/
squashfs_v2_nonstandard/little_endian/__input__/` and `.../squashfs_v3_nonstandard/little_endian/__input__/` (file
name = directory + "." + original name). These are SquashFS 2.0, 2.1 and 3.0 images in the little-endian vendor
variant with the magic `zlqs`. Expected contents (SHA-256 of apple1-4.txt, or apple.txt and cherry.txt) are the files
unblob's own `__output__` directories hold for the same inputs; `tests/test_fs5_squashfs_zlqs.py` lists them.

## lvm_head.bin

The first 200 KiB of the second image's PV 1 (`lvm_multi_pv1`): label, metadata area and the first extents, uncompressed so the fuzz tool (`python -m bench fuzz`) finds it as a seed. Not used by the tests.
