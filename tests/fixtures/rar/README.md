# RAR fixtures

RAR archives can only be produced by the proprietary `rar` tool, so these are samples from the libarchive test
suite (https://github.com/libarchive/libarchive, `libarchive/test/*.uu`), BSD-2-Clause licence. Each is the
uudecoded content of the `.uu` file of the same name. They were not modified.

`test_read_format_rar5_multiarchive_solid.part*` and `test_rar_multivolume_single_file.part*` are multi-volume sets.
Expected contents are taken from the CRC32/BLAKE2sp stored in the archives themselves (the handler warns when they
do not match, and the tests assert it does not).
