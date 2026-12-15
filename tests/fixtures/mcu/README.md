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
