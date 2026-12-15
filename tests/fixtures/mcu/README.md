# MCU fixtures

Everything was built in the WSL distro `binsbom` (Ubuntu 24.04) from tools fetched to `D:\firmbom-work\ux\dl\mcu\src`;
the generator scripts are in `D:\firmbom-work\ux\dl\mcu\scripts` (not in the repository). Invented file names (Acme).

The test tree used for the file systems below (the same bytes for every writer): `index.html`, `config.json`,
`big.dat` (4,992 bytes), `a-longer-file-name-ok.txt`, `sub/logo.bin` (1,492 bytes), `sub/one.txt` (1 byte).

## uf2/

Written by Microsoft's own converter `utils/uf2conv.py` (https://github.com/microsoft/uf2, master 2026-12):
`uf2conv.py -c -b 0x08000000 -f 0x57755a57 -o single.uf2 a.bin` (9,000 byte binary, padded by the tool to 9,216).
`two_families.uf2` is `cat` of that file and a 3,000 byte image at 0x1c000000 with family 0x1c5f21b0;
`gap_same_family.uf2` is two images of one family at 0x08000000 and 0x08100000. The tool's own UF2-to-bin conversion
of `single.uf2` gave the same 9,216 bytes whose SHA-256 the test holds.

## spiffs/

- `mkspiffs_p256_b4096.bin`, `mkspiffs_p256_b8192.bin`, `mkspiffs_p512_b8192.bin`: `mkspiffs -c tree -p <page> -b <block>
  -s <size>`, mkspiffs built from https://github.com/igrr/mkspiffs (it links pellepl/spiffs commit f5e26c4, the reference
  library). The `.sha256.txt` is the digest list of `mkspiffs -u` (the reference library's own unpack) of the first image.
- `spiffsgen_default.bin`, `spiffsgen_p256_b4096_nomagic.bin`: ESP-IDF `components/spiffs/spiffsgen.py` (a Python writer:
  independent of the C library), once with `--obj-name-len 32 --meta-len 4 --use-magic --use-magic-len`, once with name
  length 64, no metadata, no magic.

## wl/

`wl_fat.img` is `components/fatfs/wl_fatfsgen.py tree --partition_size 163840 --long_name_support` from ESP-IDF
(https://github.com/espressif/esp-idf, master 2026-12, sparse checkout `5b795ce6`); `tree.sha256.txt` the digests of
the input tree. The wear-levelling layout itself was read from `components/wear_levelling/WL_Flash.cpp`; rotated partitions
in the tests are produced by a model of `updateWL()` written from that source, not by Espressif's code.

## littlefs1/

`lfs1_bs512.img` (128 blocks) and `lfs1_bs1024.img` (64 blocks): written by the reference library, littlefs v1.7.2
(https://github.com/littlefs-project/littlefs, tag v1.7.2, `lfs.c`) through a 40-line driver (`lfs_format`, `lfs_mkdir`,
`lfs_file_write`; 16-byte read/prog size) over a file, from one manifest: `hello.txt` (14 bytes), `etc/config.cfg`,
`etc/long-file-name-in-v1.txt`, `data/blob.bin` (3,000), `data/deep/big.bin` (9,000, a multi-block CTZ list) and an
empty file. `files.sha256.txt` is `sha256sum` of the bytes the driver wrote, so it is independent of the reader.

## cbfs/

`cbfs_x86.rom` and `cbfs_arm.rom` (128 KiB each): written by coreboot's own `cbfstool` (built from
https://github.com/coreboot/coreboot at b141b70b with vboot from chromium googlesource): `cbfstool <img> create -m x86|arm
-s 0x20000`, then `add` of `config` (raw), `logo.bin` (LZMA), `logo-lz4.bin` (LZ4 frame), `pci8086,0102.rom` (option rom),
`fallback/notes` (raw, `-A sha256` hash attribute) and `add-stage` of a tiny static ELF as `fallback/ramstage` (LZMA; its
loaded image is 3,150,312 bytes with zero fill, taken from `cbfstool print`). `files.sha256.txt` is `cbfstool extract` output
for the five non-stage files; the `*.print.txt` files are `cbfstool print`.

## ifd/

`ifd_v1.rom`, `ifd_v2.rom`, `ifd_sig0.rom` (256 KiB): descriptors written by a short Python script (invented region contents
`region<n>-acme-`; there is no vendor image involved) laid out after ifdtool.c / ifdtool.h: signature at 0x10 (v1, v2) or 0
(sig0), 5 regions (v1) or 16 (v2, with PDR and EC). `*.regions.sha256.txt` is `sha256sum` of `ifdtool -x` of coreboot's
ifdtool (`-p ifd2` for v2), `*.dump.txt` is its `-d` output. Real vendor descriptors were not available.

## vxworks/

`vxdos_fat12.img` (256 KiB): `mkfs.fat -C -F 12` plus mtools `mcopy` of a small tree (`startup.cmd`, `acme.cfg`,
`image.bin`, `logs/boot.log`), with the OEM name bytes 3-10 set to `VXDOS3.0` by hand. It is a model of a dosFs volume, not a
dump of a real VxWorks device (none was available); `files.sha256.txt` is `sha256sum` of the input files.

## nand/

`base.jffs2` (64 KiB): `mkfs.jffs2 -r tree -e 0x10000 -s 2048 -n -p -l` (mtd-utils 2.2.0); `base.squashfs` (12 KiB):
`mksquashfs tree base.squashfs -noappend -b 4096 -comp gzip -all-root` (squashfs-tools 4.6); both of one invented tree
(`etc/passwd`, `etc/hostname`, `data/log.txt`, `data/blob.bin`) whose SHA-256 list is `files.sha256.txt`. The tests add
the OOB area (pseudo-random bytes after every page, for 512+16, 2048+64/128 and 4096+128) themselves, so only the plain
images are stored. The WSL kernel has no `nandsim` module, so no simulated-flash dump exists.
