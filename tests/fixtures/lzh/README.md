# LHA/LZH fixtures

Samples from the libarchive test suite (https://github.com/libarchive/libarchive, `libarchive/test/test_read_format_lha_*.uu`),
BSD-2-Clause licence, uudecoded and unmodified. They cover header levels 0-3, -lh0-, -lh5-, -lh6-, -lh7- and
-lhd- (directories and symlinks), and a Shift-JIS file name. Expected content is checked through the CRC-16 each
header carries (the handler warns when it does not match).
