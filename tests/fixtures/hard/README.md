# tests/fixtures/hard

Fixtures of the harden lane.

- `ewf-set.E01.xz`, `ewf-set.E02.xz`, `ewf-set.E03.xz`: a three-segment EnCase 6 set (each file xz -9e compressed).
  Source: 2.5 MiB (80 chunks of 32 KiB, each a 256-byte pseudo-random block repeated; generated with Python
  `random.Random(7)`). Built in WSL with libewf `ewfacquire 20140814`:
  `ewfacquire -u -t t -c none -f encase6 -S 1048576 -C c -D d -E e -N n -m fixed -M logical -d sha1 -b 64 src.raw`.
- `ewf-set.raw.sha256`: sha256 of the source (`src.raw`).

- `gnu-sparse.tar`, `pax-sparse.tar`: GNU tar 1.35 (Ubuntu 24.04) `tar --sparse --format=gnu|pax -cf` of a 200 GiB sparse file (`truncate -s 200G`, 9 bytes written at offset 0 and 9 near the end). 10 and 20 KB; they read as 200 GiB of zeros, so the ratio budget must end them.
- `yaffs2-huge-size.bin`: 6 KB fuzz finding (bench.fuzzall, seed 1): a yaffs2 object header with a huge size. Kept as found.
