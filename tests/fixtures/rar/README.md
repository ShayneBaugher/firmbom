# RAR fixtures

RAR archives can only be produced by the proprietary `rar` tool, so these are samples from the libarchive test
suite (https://github.com/libarchive/libarchive, `libarchive/test/*.uu`), BSD-2-Clause licence. Each is the
uudecoded content of the `.uu` file of the same name. They were not modified.

`test_read_format_rar5_multiarchive_solid.part*` and `test_rar_multivolume_single_file.part*` are multi-volume sets.
Expected contents are taken from the CRC32/BLAKE2sp stored in the archives themselves (the handler warns when they
do not match, and the tests assert it does not).

## rarfile samples

`rar202-comment-nopsw.rar` (RAR 2.0), `rar15-comment.rar` (RAR 1.5), `unicode2.rar`, `rar5-hlink.rar`,
`rar3-symlink-unix.rar`, `rar5-evil-symlink-traversal.rar`, `rar5-crc.rar`, `rar5-blake.rar` and `rar3-solid.rar` come
from the `rarfile` project's test files (https://github.com/markokr/rarfile, `test/files`, ISC licence), unmodified.
