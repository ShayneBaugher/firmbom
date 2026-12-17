# Lane notes: harden, round 6 (fuzz and differential pass over the round 5 additions)

Branch `u6/harden`. Scope: `bench/fuzzall/`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/`, handler fixes.

## 1. bench.fuzzall over the round 5 handlers

Handlers: `fmp-auth-image`, `intel-fpt`, `intel-cpd`, `chromium-pak`, `rar-volume-set`, `lvm2-pv`, `wl-fat`,
`squashfs-zlqs`, `aplib-ap32`. 120 s each, `--seed 1`, hang limit 20 s (`D:\firmbom-work\u6\dl\harden\fuzz`).

None of the nine had a committed seed. Seeds were captured from the round 5 tests (`pytest -p bench.fuzzall.capture`
over `test_fs5_lvm`, `test_eng5_rarset`, `test_fs5_wlfat`, `test_fs5_squashfs_zlqs`, `test_cod5_aplib`,
`test_real5_tail`, `test_eng5_siblings`) and curated with `python -m bench.fuzzall.mkseeds` into
`tests/fixtures/hard/seeds/<handler>/` (one or two each, 33 B to 16 KB, wl-fat gzip); `test_hard_seeds.py` checks that each
is accepted at offset 0 (72 cases pass).

| handler | execs | finding |
|---|---|---|
| intel-cpd | 16,544 | none |
| aplib-ap32 | 11,735 | none |
| lvm2-pv | 10,374 | none |
| fmp-auth-image | 6,833 | one `partial` (below); no crash |
| intel-fpt | 7,057 | none |
| chromium-pak | 5,929 | none |
| rar-volume-set | 2,837 | none |
| squashfs-zlqs | 7,398 | one `memory`: **fixed** |
| wl-fat | 1,532 | none (slow per execution) |

(The first run of `fmp-auth-image` and `intel-fpt` collided with a second copy of the fuzzer writing the same output
directory and reported a crash and a setup error; both were rerun alone and are clean apart from the `partial` below.)

* **squashfs-zlqs / squashfs-legacy memory (fixed in `squashfs_legacy.py`).** A 200-byte image made the reader hold more
  than 1 GiB (kept as `tests/fixtures/hard/zlqs_lzma_dict.bin`). Each block was tried with the LZMA decoders in turn, each
  reserving its whole dictionary (8 to 64 MiB) up front, and the exception kept for the final message held the
  traceback and with it every failed decoder. Now the dictionary is `min(declared, one block of output, 64 MiB)`
  (`_dict`; output is identical because no match can reach further back than the output written) and the kept exception
  has no traceback. Peak on the finding: 281 MB to 1.3 MB. Test:
  `test_squashfs_lzma_block_headers_do_not_reserve_a_dictionary_each`.
* **fmp-auth-image truncation `partial`: opted out** (`PARTIAL_OPT_OUT`): the payload runs to the end of the file and
  nothing states its length, so a cut is undetectable.
* **fmp-auth-image now also checks the PKCS#7 signedData object identifier** at the start of the signature sequence
  (a GUID plus a DER-looking sequence was all the probe asked for). Real images and the seed still match.

## 2. Hostile-input limits (`tests/test_hard_round6.py`, 46 cases, about 6 minutes on the shared machine)

Same shape as round 4 and 5: header words replaced by absurd lengths, cuts at header boundaries, duplicated and 14-layer
nested copies, noise behind the first 48 bytes; for all nine handlers from their committed seeds. Two exemptions in
the noise test, both by design: `fmp-auth-image` is named from a header that fits in 48 bytes and its signature and
payload are opaque; `rar-volume-set`: the first volume's RAR signature lies inside the 48 bytes, the engine carves it
and reports it unextracted (nothing is read). No product defect was found by these cases. One scan took 51 s under load
(aplib, `osize = 0x7fffffff`); alone it takes 4 s.

## 3. Differential on the round 5 fixtures (7-Zip and unblob 26.11.26 in WSL, 53 files)

`eng5`, `fs5`, `real5`, `cod5`, `mcu/wl` (`D:\firmbom-work\u6\dl\harden\diff\fx6-*`). No firmbom error, no scan over 60 s.
All gaps read one by one:

| gap | verdict |
|---|---|
| 7z PE/TE sections (`.text`, `.data`, `.reloc`...) | by design (round 2) |
| unblob `.padding` / `.unknown` chunk files (rar volumes, rarset envelope, wl-fat, fat tail) | not content |
| 7z `solo.txt` from `fs5/lvm_head.bin` | the fixture is the first 200 KiB of a PV: 7z finds an ext4 in the raw bytes; firmbom names the logical volume and says its extents lie beyond the end of the image |
| unblob `span.img`, `snap.img` from `lvm_multi_pv1/2.img.xz` | one PV of a set alone: the volume is partial or a snapshot; firmbom names both reasons (the set is read when both PVs are given) |

## Not done / for the coordinator

* A fuzz run of `rar-volume-set` as a real set (siblings on disk) is not done; the handler reads the single-file
  envelope member, which is what was fuzzed.
* The G magic index rebuild at the first `bench.fuzzall` run of a new handler took over 20 minutes under load; do not start
  two campaigns on one output directory while it runs.
