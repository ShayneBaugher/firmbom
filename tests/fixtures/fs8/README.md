# Fixtures of lane fs8

* `zfs8_zr3_dev1..5.img.xz`: a RAID-Z3 pool of five 64 MiB file devices ("tank"), written by the Ubuntu 6.8 kernel's
  OpenZFS 2.2 module in QEMU/TCG with `tests/fixtures/fs7/mkzfs7.sh OUTDIR 5 raidz3` (the same source tree as the fs7
  pools; its expected hashes are `tests/fixtures/fs7/zfs7_tree.json`, taken from the source tree, not from firmbom).
  Each device image was compressed with `xz -9e` (Python `lzma`, preset 9|EXTREME).
  The RAID-Z2 pool (4 devices) used with it is `tests/fixtures/fs7/zfs7_zr2_dev*.img.xz`.
