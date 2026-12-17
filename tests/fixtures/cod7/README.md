# cod7 fixtures

## lzham/

Reference: LZHAM 1.1 (`lzham_codec_devel`, https://github.com/richgel999/lzham_codec_devel, cloned and built with
`cmake -DCMAKE_BUILD_TYPE=Release` in the WSL distro `binsbom`). Input `text.bin` is two copies of
`/usr/share/common-licenses/GPL-3` (70298 bytes, sha256 `9f87debd...`).

`*.lzh` are written by the reference `lzhamtest` (`LZH0` container):

| file | command |
|---|---|
| `gpl.m4d20.lzh` | `lzhamtest -m4 -d20 -t0 c text.bin` |
| `gpl.m4d15.lzh` | `lzhamtest -m4 -d15 -t0 -e c text.bin` |
| `gpl.m2d18h4.lzh` | `lzhamtest -m2 -d18 -h4 -t0 -e c text.bin` (table update rate 4) |
| `gpl.m2d22h20.lzh` | `lzhamtest -m2 -d22 -h20 -t0 -e c text.bin` (rate 20) |
| `gpl.m1d20h1.lzh` | `lzhamtest -m1 -d20 -h1 -t0 -e c text.bin` (rate 1) |
| `gpl.m4d22o.lzh` | `lzhamtest -m4 -d22 -o -t0 -e c text.bin` |
| `zero100k.m4d20.lzh`, `one.m4d20.lzh`, `rnd70k.m2d20.lzh` | `lzhamtest -m4/-m2 -d20 -t0 c` of 100000 zero bytes, `a`, 70000 bytes of `/dev/urandom` (raw block) |

`*.lzraw` are raw streams written through `lzham_compress2` by a 60-line driver (`flushtool.cpp`, kept in
`D:\firmbom-work\u7\dl\codec`) that feeds `text.bin` in 20000-byte chunks and issues a flush after each chunk:
`gpl.sync.lzraw` flushes cycle NO, SYNC, FULL (dict 20, rate 8), `gpl.full.lzraw` is FULL_FLUSH after every chunk,
`*.zlib.lzraw` carry the 2-byte header written by `LZHAM_COMP_FLAG_WRITE_ZLIB_STREAM` (`gpl.none.zlib.lzraw`: no flush).

The reference compressor's `LZHAM_TABLE_FLUSH` (sync block with flush code 1) writes streams that the reference
decompressor itself cannot decode (the compressor never resets its own update rates), so none is committed.

## mam/

Windows-written files from the MIT-licensed SysMainView sample set (https://github.com/MathildeVenault/SysMainView,
`Samples/`, license in `LICENSE.sysmainview`): `notepadpp.pf` is `NOTEPAD++.EXE-72A5A810.pf` (a Prefetch file,
`MAM\x04`, one block) and `superfetch.mam` is `AgCx_SC4.db` (`MAM\x84`, 592,924 bytes in ten blocks). Both decode
identically with dissect.util 3.x (`compression.lzxpress_huffman`, installed outside the repository; for the Prefetch
file its output is cut to the stated size).
