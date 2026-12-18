# tests/fixtures/hard

Fixtures of the harden lane.

- `ewf-set.E01.xz`, `ewf-set.E02.xz`, `ewf-set.E03.xz`: a three-segment EnCase 6 set (each file xz -9e compressed).
  Source: 2.5 MiB (80 chunks of 32 KiB, each a 256-byte pseudo-random block repeated; generated with Python
  `random.Random(7)`). Built in WSL with libewf `ewfacquire 20140814`:
  `ewfacquire -u -t t -c none -f encase6 -S 1048576 -C c -D d -E e -N n -m fixed -M logical -d sha1 -b 64 src.raw`.
- `ewf-set.raw.sha256`: sha256 of the source (`src.raw`).

- `gnu-sparse.tar`, `pax-sparse.tar`: GNU tar 1.35 (Ubuntu 24.04) `tar --sparse --format=gnu|pax -cf` of a 200 GiB sparse file (`truncate -s 200G`, 9 bytes written at offset 0 and 9 near the end). 10 and 20 KB; they read as 200 GiB of zeros, so the ratio budget must end them.
- `yaffs2-huge-size.bin`: 6 KB fuzz finding (bench.fuzzall, seed 1): a yaffs2 object header with a huge size. Kept as found.
- `minix-v1-be.img.xz`, `minix-v3-be.img.xz`: 32 KiB big-endian Minix volumes (v1 with 14-byte names, v3), taken unchanged from the onekey-sec/unblob test inputs (MIT licence, tests/integration/filesystem/minixfs/*/__input__/minix_v1_be_namelen14.img and minix_v3_be.img) and xz-compressed (`lzma.compress(data, preset=9|PRESET_EXTREME, check=CHECK_CRC32)`). Each holds apple.txt, fruit/banana.txt and fruit/cherry.txt.
- `ufs2-min.img.xz`, `solaris-ufs1-min.img.xz`: 2 MiB UFS2 and Solaris UFS1 images, unchanged from the onekey-sec/unblob test inputs (MIT licence, filesystem/ufs/{ufs2,solaris_ufs1}/__input__/*_min.img), xz-compressed as above.
- `yaffs2-2048.16.le.yaffs2.xz`, `yaffs2-16384.64.ecc.be.yaffs2.xz`, `yaffs2-8192.512.le.yaffs2.xz`: three of the 74 yaffs2 NAND dumps of the unblob test set (MIT licence, filesystem/yaffs/__input__/sample.*.yaffs2), unchanged, xz-compressed as above. All 74 now extract to the same file hashes as unblob.
- `find-burn-short-section.bin`, `find-izpack-zip-version.bin`, `find-qnx-ifs-wide-mode.bin`: inputs bench.fuzzall found (fuzz seed 1 and 2, 100 to 400 bytes), kept as found.
- `found/lzop-cut-block-header.bin`: 7.5 KB lzop stream cut inside a block header (bench.fuzzall round 4, seed 1); kept as found.
- `found/lzop-filter1-adler.lzo`: real `lzop 1.04 -f --filter=1` (default Adler-32 sums) of 1500 records of `struct.pack('<I', 0x08048000 + i*16) + b'acme'`; the sums are over the unfiltered data.
- `found/elfzip-cut-header.bin`, `found/elfzip-short-phentsize.bin`: ELF headers that crashed the elf-appended-zip probe (bench.fuzzall round 4, seed 1); kept as found.
- `found/wince-huge-image-claim.bin`: 16 KB B000FF file whose header claims a 1 GiB image (bench.fuzzall round 4, seed 1); kept as found.
- `zlqs_lzma_dict.bin`: 200-byte squashfs 2.0 `zlqs` image that made the legacy reader allocate over 1 GiB (bench.fuzzall round 6, seed 1): every block tried an LZMA decoder with a 64 MiB dictionary and the kept exception tracebacks held them all. Kept as found.

- `zpaq_bomb_400m.zpaq` (1,138 bytes): 400,000,000 zero bytes archived with `zpaq` 7.15 (Debian package, WSL): `head -c 400000000 /dev/zero > z.bin; zpaq a b.zpaq z.bin -m1` (round 7 harden lane). A decompression bomb for the ZPAQ reader.
- `seeds/zfs`, `seeds/lvm2-vg-set`, `seeds/zpaq`, `seeds/uefi-te` (round 7): copies of `fs6/zfs_label.bin`, `fs6/lvmset_head.bin` (both gzip -9, mtime 0), `cod6/zpaq/s_pcomp.zpaq` and `z_m1.zpaq`, `real4/pei-small.te`. `png-in-blob` and `jpeg-in-blob` have no seed: they never match at offset 0 and the fuzzer feeds the handler only offset 0 (they are covered by in-process mutation in `tests/test_hard_round7.py`).

- `seeds/bcachefs`, `seeds/lvm2-pv/thin`, `seeds/zfs-vdev-set`, `seeds/lzham-lzh0`, `seeds/cbfs-payload` (round 8): cut from the round 7 and 6 fixtures. `bcachefs/0` and `lvm2-pv/thin` are the first 1 MiB of `fs7/bcachefs_a.img.xz` and `fs7/lvmthin.img.xz` (xz-decoded, gzip -9, mtime 0; the superblock and the LVM metadata area lie in that head). `zfs-vdev-set/0` is an envelope as the engine writes it (`FBZFSSET`, version 1, 3 parts, three u64 lengths, the parts): the first 512 KiB (labels L0 and L1) of `fs7/zfs7_zr1_dev1..3.img.xz`. `lzham-lzh0/*.bin` are `cod7/lzham/gpl.m2d18h4.lzh`, `gpl.m4d15.lzh` and `one.m4d20.lzh` unchanged. `cbfs-payload/0,1` are 64 KiB cut at the two payload headers (offsets 44 and 13220) of `real6/cbfs-payloads.rom.gz`. Each is accepted by its handler's probe at offset 0 (`bench.fuzz._probes_at_zero`).
- `seeds/git-pack`, `seeds/git-pack-index`, `seeds/oci-image` (round 9): `real8/sample.pack` and `sample.idx` unchanged; `oci-image/0.bin` is `test_eng8_oci._docker_save(path, LAYERS)` (a docker-save archive with three layers, the middle one gzip).
- `seeds/swap`, `seeds/arm-zimage`, `seeds/iso9660-hybrid`, `seeds/cow-unpack`, `seeds/imgdiff-standalone` (round 10): captured with `python -m pytest tests/test_real9_swap.py tests/test_real9_zimage.py tests/test_real9_isohybrid.py tests/test_cod9_cow.py tests/test_cod9_imgdiff.py -p bench.fuzzall.capture --capture-dir DIR` and `python -m bench.fuzzall.mkseeds DIR --handlers ...` (the two smallest regions each handler's probe accepts at offset 0). Sources are the round 9 fixtures (real9/swap4k, swap64k, hybrid.iso; cod9/cow; cod9/imgdiff/r.patch) and the zImage builder of the test.
- `seeds/cow-unpack/0,1,2.bin` (round 10, replaces the captured ones, which were 2.2 MB and over the fuzzer's 2 MiB input cap): 16, 1 and 8 KB COW files written by the generator in `D:\firmbom-work\u10\dl\harden\mkcowseeds.py` (v3 stored, v3 with zlib data, v2 with two replace, a zero and a copy operation; layouts as in `codecs/cow.py`). Accepted by the probe; the fuzz reaches the extractor on 40% of mutants.
