# tests/fixtures/hard

Fixtures of the harden lane.

- `ewf-set.E01.xz`, `ewf-set.E02.xz`, `ewf-set.E03.xz`: a three-segment EnCase 6 set (each file xz -9e compressed).
  Source: 2.5 MiB (80 chunks of 32 KiB, each a 256-byte pseudo-random block repeated; generated with Python
  `random.Random(7)`). Built in WSL with libewf `ewfacquire 20140814`:
  `ewfacquire -u -t t -c none -f encase6 -S 1048576 -C c -D d -E e -N n -m fixed -M logical -d sha1 -b 64 src.raw`.
- `ewf-set.raw.sha256`: sha256 of the source (`src.raw`).
