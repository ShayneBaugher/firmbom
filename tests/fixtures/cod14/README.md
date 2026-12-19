# Fixtures for tests/test_cod14_codec.py

All files are small (< 15 KB each, 351 KB in total) and were written by their own producer in WSL (Ubuntu 24.04) by
`mkfix.py` (kept with the lane's scratch data, `D:\firmbom-work\u14\dl\codec\s`). The source is 12,000 bytes of
generated lowercase words plus 3,000 pseudo-random bytes (`SRC`); `expect.json` holds the SHA-256 of every expected stream or
archive member (`stream`), the member list with hashes (`arch`, `symlink:target` for links), or `cut` for the truncated file.

| File | Producer and command |
|---|---|
| `lz4-legacy.lz4`, `lz4-legacy-concat.lz4` | lz4 1.9.4 `-l`; the second is two legacy streams back to back |
| `lz4-b4d-csize.lz4` | `lz4 -B4 -BD --content-size -BX` (64 KiB dependent blocks, block checksums) |
| `lz4-skip-concat.lz4` | two lz4 frames with a skippable frame (`0x184D2A50`) before each |
| `zstd-skip-concat.zst` | zstd 1.5.5: skippable frame (`0x184D2A5E`), frame, skippable frame, frame written with `--no-check` |
| `zstd-cut-first-block.zst` | `zstd -1 --no-check` of 150 KB of words, first 9,000 bytes (the first block is about 40 KB) |
| `lzip-multi.lz` | plzip 1.11 member + `lzip -0` member |
| `xz-arm64.xz`, `xz-sparc.xz` | xz 5.4.5 `--arm64` / `--sparc` of an ELF-like buffer |
| `xz-blocks-sha256.xz`, `xz-concat-pad.xz` | `--block-size=4096 --check=sha256`; two streams with 8 zero bytes between (second `--check=none`) |
| `bz2-multi.bz2` | two bzip2 streams (`-9` and `-1`) |
| `gzip-flags-multi.gz` | three gzip members written by hand: FHCRC+FEXTRA+FNAME+FCOMMENT, FEXTRA with an empty subfield, empty member (zlib.decompress agrees with `gzip -dc`) |
| `pigz-independent.gz` | pigz 2.8 `-i -b 32` |
| `compress-b12.Z`, `empty.Z` | ncompress 4.2 `compress -b 12`; `compress -f` of an empty file (3 bytes) |
| `lzop-crc32.lzo` | lzop 1.04 `--crc32 -9` |
| `pax-sparse10.tar`, `gnu-sparse.tar` | GNU tar 1.35 `--format=pax -S --sparse-version=1.0` / `--format=gnu -S` of a tree with a 3 MiB sparse file, a 100+ character path and a symlink |
| `crc.cpio`, `odc.cpio` | GNU cpio 2.15 `-H crc` / `-H odc` of the same tree without the sparse file |
| `long-names.a` | binutils `ar rcs` (GNU `//` long-name table) |
| `zip-datadesc.zip`, `zip64.zip` | Info-ZIP zip 3.0: written to a pipe (data descriptors); `-fz` (zip64) |
| `uniform-xz.deb`, `uniform-zstd.deb` | dpkg-deb 1.22 `-Zxz|-Zzstd --uniform-compression` (control.tar and data.tar both compressed the same way) |
| `payload-{zstd,xz,lzma,bzip2}.rpm` | rpmbuild 4.18.2 with `_binary_payload` `w19.zstdio`, `w6.xzdio`, `w9.lzdio`, `w9.bzdio` |
| `signed-zstd.rpm` | the zstd package after `rpmsign --addsign` with a throwaway key (RSA/SHA512 header signature) |
