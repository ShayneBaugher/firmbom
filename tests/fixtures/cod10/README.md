# cod10 fixtures

* `rpi_start_elf_mam_slice.bin`: 528 bytes cut from `boot/start.elf` of the public raspberrypi/firmware repository
  (https://github.com/raspberrypi/firmware, master as of 2026-12-17; offset 473035-16 .. 473035+512). It holds a stray
  `MAM\x04` and the bytes after it, whose "code-length table" is over-subscribed 38 times. The MAM probe must not claim it.

* `szdd/*_`: SZDD files written by Debian/Ubuntu `mscompress` 0.4 (`mscompress NAME`, run in WSL on 2026-12-17) from
  `TEXT.TXT` (3000 lines "line N of the acme sample text file"), `ZEROS.DAT` (100,000 zero bytes), `RAND.BIN` (5,000 random bytes),
  `MIX.DAT` (150,000 bytes of random lower-case words, Python `random.Random(7)`) and `LS.EXE` (Ubuntu 24.04 `/bin/ls`).
  The same package's `msexpand` rebuilt each original byte for byte (SHA-256 equal); the expected hashes are in
  `tests/test_cod10_szdd.py`. (`mscompress` mis-compresses a 1-byte input; that case is not used.)
