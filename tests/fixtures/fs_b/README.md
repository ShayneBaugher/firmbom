# fs_b fixtures

Inputs for `tests/test_fs_b.py` (handlers in `src/firmbom/extract/handlers/fs_b.py`).

- `tree/` holds the regular files every image is built from: `etc/hostname`, `lib/blob.bin`
  (40000 deterministic bytes), and `A_very_long_filename_for_fat_test.txt` (a long name for LFN tests).
  The relative symlink `lib/link_to_hostname -> ../etc/hostname` is added at build time inside WSL,
  because Windows checkouts cannot hold symlinks reliably.
- `*.img` files are raw images. `*.img.gz` files are gzip-compressed (mostly zero FAT/ISO images) and
  are gunzipped by the tests into `tmp_path`.
- yaffs2 has no fixture: `tests/test_fs_b.py` writes a small yaffs2 image itself (see the test module).

## Rebuild

Run inside the WSL distro `binsbom` as root. Tools: `mkfs.jffs2`, `mkfs.ubifs`, `ubinize` (mtd-utils),
`mkfs.fat`, `mmd`, `mcopy` (dosfstools, mtools), `genisoimage`, `gzip`.

Commands used (the script runs from a scratch copy of `tree/`, paths below are as seen from WSL):

```sh
OUT=/mnt/d/firmbom/tests/fixtures/fs_b
WORK=/tmp/fsb-build
rm -rf "$WORK"; mkdir -p "$WORK"; cp -r "$OUT/tree" "$WORK/tree"
ln -sf ../etc/hostname "$WORK/tree/lib/link_to_hostname"
cd "$WORK"

# jffs2, zlib compression, little and big endian (erase block 64 KiB)
mkfs.jffs2 -r tree -e 0x10000 -l -o "$OUT/jffs2_le.img"
mkfs.jffs2 -r tree -e 0x10000 -b -o "$OUT/jffs2_be.img"

# raw UBIFS, then a UBI image (16 KiB PEB, 512 B min I/O, vid header at 512) holding it as volume "rootfs"
mkfs.ubifs -m 512 -e 15360 -c 40 -r tree -o ubifs.bin
cp ubifs.bin "$OUT/ubifs.img"
printf '[ubifs]\nmode=ubi\nimage=ubifs.bin\nvol_id=0\nvol_type=dynamic\nvol_name=rootfs\nvol_flags=autoresize\n' > ubinize.cfg
ubinize -o "$OUT/ubi.img" -p 16384 -m 512 -s 512 -O 512 ubinize.cfg

# FAT12 (360 KiB), FAT16 (8 MiB, 1 KiB clusters), FAT32 (34 MB); gzipped
mkfs.fat -C -n FATTEST -F 12 f12.img 360
mmd -i f12.img ::/etc ::/lib
mcopy -i f12.img tree/etc/hostname ::/etc/hostname
mcopy -i f12.img tree/lib/blob.bin ::/lib/blob.bin
mcopy -i f12.img "tree/A_very_long_filename_for_fat_test.txt" "::/A_very_long_filename_for_fat_test.txt"
gzip -9 -c f12.img > "$OUT/fat12.img.gz"

mkfs.fat -C -n FAT16TEST -F 16 -s 2 f16.img 8192
mmd -i f16.img ::/etc ::/lib
mcopy -i f16.img tree/etc/hostname ::/etc/hostname
mcopy -i f16.img tree/lib/blob.bin ::/lib/blob.bin
mcopy -i f16.img "tree/A_very_long_filename_for_fat_test.txt" "::/A_very_long_filename_for_fat_test.txt"
gzip -9 -c f16.img > "$OUT/fat16.img.gz"

mkfs.fat -C -n FAT32TEST -F 32 f32.img 34000
mmd -i f32.img ::/etc ::/lib
mcopy -i f32.img tree/etc/hostname ::/etc/hostname
mcopy -i f32.img tree/lib/blob.bin ::/lib/blob.bin
mcopy -i f32.img "tree/A_very_long_filename_for_fat_test.txt" "::/A_very_long_filename_for_fat_test.txt"
gzip -9 -c f32.img > "$OUT/fat32.img.gz"

# ISO9660 with Rock Ridge (symlink) and Joliet, gzipped
genisoimage -quiet -R -J -V FSBTEST -o /tmp/fsb-iso.img tree
gzip -9 -c /tmp/fsb-iso.img > "$OUT/iso9660.img.gz"
```

The build also produced a 5 KB `jffs2_*.img` pair, `ubi.img` (240 KB) and `ubifs.img` (195 KB).
mkfs.fat's default FAT16 geometry (`-F 16` alone with 4 MiB) is rejected by mkfs.fat 4.2, hence `-s 2`.
ubinize warns that the volume size is unspecified; the minimum fit is used, which is intended.
