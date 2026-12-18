# Lane notes: harden, round 11 (fuzz, differential and bomb review over the round 10 additions)

Branch `u11/harden`. Scope: `bench/fuzzall/`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/`, handler fixes.
Run outputs: `D:\firmbom-work\u11\dl\harden` (`fuzz1..3`, `mut11`, `diff11`, `seedbuild`).

## 1. Fuzz (`python -m bench.fuzzall`, hang limit 10 s, machine loaded by other sessions)

Seeds added (`tests/fixtures/hard/seeds/<handler>/`, accepted at offset 0 by `test_hard_seeds.py`):
`ext/inline` and `ext/inline-bigalloc` (1.9 MiB ext4 volumes, 4 KiB blocks, `mke2fs -t ext4 -b 4096 -I 256 -N 32 -O inline_data,^has_journal
[-O bigalloc -C 16384] -d TREE IMG 480`, e2fsprogs 1.47; both read back with the 4 files, an inline directory and a symlink),
`gfs2-unread/a,b`, `ocfs2-unread/1024,4096` (the heads of `fixtures/fs10`), `vxfs-unread/le,be`, `hpfs-unread/0` and
`riscv-image/0` (the builders of `test_fs10_named.py` and `test_real10_named.py`). Without them these handlers ran 0 executions.
`szdd`, `bzip3-unpack`, `bfs`, `arm64-image`, `wireless-regdb`, `uimage-empty` took their seeds from the fixtures.

| handler | seconds, seed | execs | findings |
|---|---|---|---|
| szdd | 60 s/1, 120 s/2 | 2,005 / 2,178 | none |
| bzip3-unpack | 60 s/1 | 3,246 | 1 `untyped` (fixed, below) |
| bzip3-unpack | 120 s/2 | 3,302 | 1 `hang`: 62-byte input; replay alone 1.45 s on the loaded machine (a 2048:1 body ratio guard bounds the CM decoder; total output is capped at `MAX_TOTAL`, 4 MiB); not a bug |
| bfs | 60 s/1, 120 s/2 | 3,692 / 6,046 | none |
| arm64-image, wireless-regdb, uimage-empty | 60 s/1 | 6,046 / 6,855 / 2,642 | none |
| riscv-image, gfs2/ocfs2/vxfs/hpfs-unread | 120 s/2 | 6,678 / 11,812 / 13,725 / 11,804 / 5,902 | none |
| ext (inline, inline-bigalloc seeds) | 120 s/2 | 8,030 | none |
| f2fs | 120 s/2 | 5,908 | none (the seed is the 1 MiB `built` image, no compression; see 3) |

Round 3 (seed 3, 150 s each, after the fixes) is listed at the end.

## 2. Defects found and fixed

* **bzip3 probe: `IndexError` on a file cut inside a block's model byte.** `_block_ok` read `h[8]` after checking only
  `len(h) >= 8`. A stream whose first block header promises 45 bytes but whose file ends after 8 raised out of the probe (an untyped
  finding). Now a short header says "cannot tell", like the stage-size case below it. Found by the fuzzer (seed 1, 25 bytes,
  `tests/fixtures/hard/found/bzip3-cut-model.bin`); test `test_bzip3_file_cut_inside_the_model_byte_of_a_block_is_typed`.
* **SZDD: a 7 MiB file (the 9:1 ceiling) took 34 s and the decoder never called the budget.** The match copy was a Python byte loop
  and `decompress` had no progress hook, so a scan's time limit could not stop it. Matches whose source and destination ranges
  are disjoint and inside the window now copy as one slice (8 s for the same file under the same load), and `handlers/cod10_szdd.py`
  passes `ctx.check` as `progress`, called every 64 KiB of output. Output is identical to the byte loop (12 random streams x 5 sizes
  against a reference loop in the test).
* **ext, bigalloc with 1 KiB blocks: opened instead of named closed (found by the differential).** unblob read the volume (29 files);
  firmbom said "descriptors in block 2 are not read". The claim was wrong: the `ext4` library places the descriptor table at
  `(superblock offset // block size + 1)`, which is block 2 for 1 KiB blocks. With the refusal removed all 38 entries of the
  kernel's manifest (`fixtures/fs10/ext4_expect.json`, which already held `ext4_bigalloc_1k`) match. `fs_a.py` no longer closes it;
  `tests/test_fs10_ext.py` (fs lane's file, edited here because its closed-volume test would fail) now checks the volume against
  the kernel's view and the closed-volume test is gone. **Conflict note for the coordinator:** the fs lane may touch the same
  hunk of `fs_a.py` (casefold) and the same test file.

## 3. Bomb and mutation review of the round 10 readers (`tests/test_hard_round11.py`, 30 cases, about 25 s)

* bzip3: a block with a random body claiming 1 MiB, 4 MiB and 4 MiB + 1 ends in under 20 s (ratio guard, then the 4 MiB cap); 20,000
  stored blocks walk in time. `zeros6.bz3` (6 MiB of zeros) is named, not decoded.
* SZDD: sizes 0, 0xFFFFFFFF and past the 9:1 ceiling are refused; the ceiling file ends in time.
* ext inline data: every inline file claiming 16 MiB - 1, and every one claiming the 47-bit maximum, stay inside the container
  budget (`MAX_PAD` refuses the second); 24 in-process mutants of each seed's inode area never crash.
* BFS: 4,000 inodes that all claim the same 4 MiB extent of a 20 MB volume are legal under the engine's `max_ratio` (2000 x the
  source, 9 GB for this volume); the walk was stopped by hand after 6 minutes. That is the engine's general ratio policy, not a BFS
  defect (an ext, FAT or ISO volume can do the same); recorded, not changed.
* Named leaves (GFS2, OCFS2, VxFS, HPFS, arm64/riscv/regdb/empty uImage): probes read at most a few KiB at fixed offsets; fuzzed
  as above with no finding.
* lzo-rle: `fs10_lzorle.decompress` fuzzed in process with 60,000 structured random streams (token mixes, zero-run markers, caps of 16
  bytes to 1 MiB): every outcome is `LzoError` or at most `max_out` bytes, worst call 8 ms; a stream of 100,000 zero-run markers is
  refused at once. These streams are almost never valid, so this exercises the guards, not deep decoding.

## 4. Mutation of the larger images (`D:\firmbom-work\tmp\mut11.py`, one child process per mutant, 1 to 11 byte-level edits on non-zero
pages, 180 s timeout)

`ext4_inline` (seed 1, 40 mutants), `ext4_bigalloc_inline` (seed 2, 30), `unc3s` (ext3, block-mapped journal, seed 3, 40) and
`f2fs_lzorle` (64 MiB, seed 4, 10): 0 crashes, 0 hangs, none over 30 s.

## 5. Differential against 7-Zip 23.01 and unblob (WSL `binsbom`), 35 round 10 samples

Samples: the fs10 volumes (xz-decoded), the cod10 SZDD and bzip3 files, the real10 leaves (`bench/fuzzall/ref_run.py`, `diff fb`).
Content hashes of every non-empty reference file were looked up among firmbom's file nodes:

* SZDD (5), bzip3 (11): no gap (7-Zip opens SZDD too); neither tool reads bfs, gfs2, ocfs2, regdb, uImage, arm64 head.
* `f2fs_lzorle`, `erofs_chunk_plain`, `bfs_*`: neither reference extracts anything firmbom does not.
* 7-Zip `[SYS]/Journal` of the two ext3 images is the journal inode, not a file. 7-Zip also lists `d/f12.txt` (15 bytes) of
  `ext3_hugesize`, the file whose size field the fixture damaged to 118 TB; firmbom refuses that size by design.
* unblob misses on `ext4_inline*`/`bigalloc_inline` (23 files, 1,380 bytes): the small inline files, which unblob reads wrongly
  (firmbom's hashes equal the kernel's mount, see the fs10 notes). `ext4_bigalloc_1k`: the real gap, fixed above.

## 6. Not done

* No valid-stream fuzz of the lzo-rle decoder (needs an LZO1X-1 writer; `python-lzo` is not installed). The f2fs path was mutated
  at image level only (10 mutants of the 64 MiB image) and by `bench fuzz f2fs` on an uncompressed seed.
* `gfs2`, `ocfs2`, `vxfs`, `hpfs` heads were fuzzed from the small seeds only (the probes read nothing else).
* The 62-byte bzip3 "hang" depends on machine load; a quiet-machine timing was not measured.

## 7. Round 3 (seed 3, 150 s each, after the fixes)

bzip3-unpack 4,551 execs (1 `hang`, a 62-byte input again, replay alone 1.22 s: same class as above), szdd 3,667, bfs 6,046, arm64-image 6,046, wireless-regdb 6,855, uimage-empty 2,642, ext 10,193: no other finding.
