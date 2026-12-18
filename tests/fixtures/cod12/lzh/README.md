# cod12 lzh fixtures

Archives written by the original DOS/Amiga/Atari producers (LHarc 1.13 for `-lh1-`, LArc 3.33 for `-lzs-`/`-lz5-`/`-lz4-`,
UnLHA32 for `-lhx-`) and published as the test suite of the `lhasa` project, v0.4.0
(https://github.com/fragglet/lhasa, `test/archives/`, ISC licence). Copied unchanged:

| fixture | source in `test/archives` |
|---|---|
| lh1-1.lzh, lh1-64k.lzh, lh1-1m.lzh | lengths/lh1-1, lh1-64k, lh1-1m |
| lh1-text.lzh | lharc113/lh1.lzh |
| lz5-64k.lzs, lz5-1m.lzs, lz5-text.lzs | lengths/lz5-64k, lz5-1m; larc333/lz5.lzs |
| lz4-1.lzs (stored, `-lz4-`), lz4-subdir.lzs | lengths/lz5-1.lzs; larc333/subdir.lzs |
| lzs-text.lzs | generated/lzs/lzs.lzs |
| lhx-text.lzh | unlha32/h2_lhx.lzh |

Expected SHA-256 values in `tests/test_cod12_lzh.py` are those of the files `lha x` (lhasa 0.4.0, Ubuntu 24.04 package `lhasa`)
extracts from each archive.


Round-12 header-quirk fixtures (also copied from lhasa): osk-h2-lh1.lzh = lha_osk_201/h2_lh1.lzh, amiga-level2-dir.lzh = lha_amiga_122/level2.lzh, maclha-l1-subdir.lzh and maclha-l2-lh5.lzh = maclha_224/l1_subdir.lzh and l2_lh5.lzh.
