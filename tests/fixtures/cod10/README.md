# cod10 fixtures

* `rpi_start_elf_mam_slice.bin`: 528 bytes cut from `boot/start.elf` of the public raspberrypi/firmware repository
  (https://github.com/raspberrypi/firmware, master as of 2026-12-17; offset 473035-16 .. 473035+512). It holds a stray
  `MAM\x04` and the bytes after it, whose "code-length table" is over-subscribed 38 times. The MAM probe must not claim it.

* `szdd/*_`: SZDD files written by Debian/Ubuntu `mscompress` 0.4 (`mscompress NAME`, run in WSL on 2026-12-17) from
  `TEXT.TXT` (3000 lines "line N of the acme sample text file"), `ZEROS.DAT` (100,000 zero bytes), `RAND.BIN` (5,000 random bytes),
  `MIX.DAT` (150,000 bytes of random lower-case words, Python `random.Random(7)`) and `LS.EXE` (Ubuntu 24.04 `/bin/ls`).
  The same package's `msexpand` rebuilt each original byte for byte (SHA-256 equal); the expected hashes are in
  `tests/test_cod10_szdd.py`. (`mscompress` mis-compresses a 1-byte input; that case is not used.)

* `bzip3/*.bz3`: written by the reference `bzip3` 1.4.0 (Ubuntu 24.04, WSL, 2026-12-18) with `bzip3 -e -b 1 -c FILE > FILE.bz3`; `bzip3 -d`
  read each back equal to the original (SHA-256 values in `tests/test_cod10_bzip3.py`). Inputs: `text.txt` (3000 lines "line N of the
  acme sample text file"), `tiny.txt` ("hello bzip3", stored block), `zeros.dat` (200,000 zero bytes), `repeat.dat` (a random 5,000-byte
  chunk x30, 100 random bytes, the chunk x10; Python `random.Random(9)`), `runs.dat` (400 runs of random bytes with noise; `Random(9)`),
  `rand.bin` (20,000 bytes of /dev/urandom), `ls.bin` (Ubuntu `/bin/ls`), `m0.dat` (100 random printable bytes, `Random(21)`), `m2.dat`
  (120 random printable bytes twice + 30), `multi.bz3` (1 MiB of 0x00, 1 MiB of 0xFF, 2,500 text lines: three blocks), `zeros6.bz3`
  (6 MiB of zeros, over the handler's 4 MiB limit).
