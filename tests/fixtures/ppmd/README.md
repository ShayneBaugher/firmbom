# PPMd / RAR 1.5 fixtures

Samples from the libarchive test suite (https://github.com/libarchive/libarchive, `libarchive/test/*.uu`),
BSD-2-Clause licence. Each file is the uudecoded content of the `.uu` file of the same name, unmodified.

- `test_read_format_7zip_ppmd.7z`, `..._ppmd_small_block.7z`, `..._ppmd_bcj.7z`: 7z with the PPMd coder (alone, with
  small blocks, with the x86 BCJ filter after it).
- `test_read_format_7zip_ppmd_oom.7z`: the same data with a 1 GiB model-memory property (must be reported, not
  allocated). `test_read_format_7zip_ppmd_arm64.7z`: PPMd then the ARM64 filter (decoded only where liblzma has it).
- `test_read_format_rar_compress_best.rar`: RAR 3.x, best compression, PPMd text-mode blocks (order 8, 25 MiB).
- `test_read_format_rar_ppmd_use_after_free*.rar`: truncated/hostile RAR 3.x PPMd archives.

The expected content is the CRC32 stored inside each archive (the handlers warn on a mismatch; the tests assert none).
The 176 KB `test_read_format_rar_ppmd_lzss_conversion.rar` (PPM <-> LZ block switches) is over the fixture size limit;
`test_rar3_ppmd_lz_conversion_big_sample` runs it when it is present under `D:\firmbom-work\fmt-samples\ppmd`.
The RAR 1.5 test uses `tests/fixtures/rar/rar15-comment.rar` (rarfile project, ISC).
