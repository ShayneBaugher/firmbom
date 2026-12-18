# cod10 fixtures

* `rpi_start_elf_mam_slice.bin`: 528 bytes cut from `boot/start.elf` of the public raspberrypi/firmware repository
  (https://github.com/raspberrypi/firmware, master as of 2026-12-17; offset 473035-16 .. 473035+512). It holds a stray
  `MAM\x04` and the bytes after it, whose "code-length table" is over-subscribed 38 times. The MAM probe must not claim it.
