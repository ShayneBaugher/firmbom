# Lane notes: harden, round 7 (fuzz and differential pass over the round 5 and 6 additions)

Branch `u7/harden`. Scope: `bench/fuzzall/`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/`, handler fixes.
Outputs of the runs are in `D:\firmbom-work\u7\dl\harden`.

## 1. bench.fuzzall over the round 6 handlers

None of the round 6 handlers had a committed seed. Added under `tests/fixtures/hard/seeds/<handler>/` (how: `tests/fixtures/hard/README.md`;
`test_hard_seeds.py` checks each is accepted at offset 0): `zfs` (the 256 KiB label of `fs6/zfs_label.bin`, gzip),
`lvm2-vg-set` (`fs6/lvmset_head.bin`, gzip), `zpaq` (`s_pcomp.zpaq`, `z_m1.zpaq`), `uefi-te` (`real4/pei-small.te`) and
`cab` (a three-folder MSZIP/LZX/Quantum cabinet and a Quantum cabinet, so the Quantum decoder is reached through the
handler). 120 s each, `--seed 1`, hang limit 20 s.

| handler | execs | finding |
|---|---|---|
| zfs | 5,906 | none |
| lvm2-vg-set | 2,986 | none |
| zpaq | 666 | two `hang` (below): not defects |
| uefi-te | 13,106 | none |
| cab | see section 5 | |

* **zpaq "hangs"** (170-byte inputs): replayed alone they take 3 to 4.5 s. The pure Python model decoder runs at 5 to
  8 KB/s, and a hostile header with a cheap model plus a long filler of `0xFF` keeps producing output: measured
  200,000 bytes of `0xFF` behind a valid header ran 20.6 s and stopped with the typed limit `container extraction timed out
  (container_timeout_s 20)`; the same with `0x00` stopped in 3.6 s. So the work is bounded by the container timeout
  (a typed limit hit, not silent) and nothing runs away. A tighter bound would be an output-per-instruction
  allowance on the modelled blocks; not done (it would reject valid slow archives).
* **png-in-blob / jpeg-in-blob** never match at offset 0 (a file that is an image is named by `leaf_format`) and the
  fuzzer only feeds offset 0, so they cannot be fuzzed by `bench.fuzzall`. They are covered in process (section 2).
* **The named leaf formats** (`android-axml`, `android-arsc`, `asn1-der`, `java-serialized`) are `leaf_format` header tests
  in `extract/identify.py`, not handlers: covered in process (section 2).
* **ZFS full pools**: `bench.fuzzall` can only seed the label (the pools are 64 MiB). A separate in-process campaign
  mutated the full pool images `zfs_pool_a` and `zfs_pool_b` (80 mutants: 1, 4 or 16 byte or 8-byte-word overwrites,
  `0xFF..`, `0x7F..`, zero, inside non-empty 4 KiB pages), each scanned through the engine with a 90 s limit and the
  usual checks (`test_hard_round4.check`): 0 findings; slowest scan 14.7 s on the loaded machine.

## 2. Hostile-input tests (`tests/test_hard_round7.py`, 25 cases)

* `zfs`, `lvm2-vg-set`, `zpaq`, `uefi-te`: the five standard checks of rounds 4 to 6 (unmodified seed; header words
  set to absurd values; cuts at header boundaries; duplicate and 14 nested gzip/zip layers; noise behind the first 48 bytes).
  No product defect. One exemption in the noise test: `uefi-te`, whose whole 40-byte header lies in the 48 bytes kept.
* `png_length` / `jpeg_length`: 600 and 300 seeded mutants (byte, word, cut, insertion) inside noise: never raise, never
  claim more than the blob.
* `leaf_format` on 1,600 mutated Android XML, resource table, DER and Java serialization headers with sizes `None`,
  exact, +7 and 2^40: never raises.
* ZPAQ bomb: `zpaq_bomb_400m.zpaq`, 1,138 bytes holding 400,000,000 zero bytes (`zpaq` 7.15, `-m1`): scanned in 1.5 s, stopped
  by the ratio guard (`limits_hit`: "exceeds the ratio guard of 8388608 bytes"), nothing near 400 MB written.
* Quantum codec: an absurd declared output (`2^40`) stops at `max_out` with `OutputLimit`; 200 random streams with random window
  sizes and lengths raise only `CodecError` or return at most `max_out`.

## 3. Differential on the round 6 fixtures (7-Zip and unblob 26.11.26 in WSL, 29 files)

`fs6`, `cod6`, `aaos6` (`fx7-*` in the download directory). No firmbom error, no scan over 3 s. All gaps read one by one:

| gap | verdict |
|---|---|
| unblob `.unknown` chunks of `geoid-tile.pb` (6 and 3 bytes) | the protobuf tag bytes around the carved JPEG and PNG: not content |
| 7z and unblob `notes.txt` (32,768 of 60,000 bytes) in `text18.cab`, `z.bin` (31,072 of 70,000) in `win21.cab` | both tools stop a Quantum folder after the first 32 KiB block; firmbom writes the full files and their SHA-256 equal `cabextract` 1.11's output (checked: `notes.txt` d3c942dd..., `z.bin` f51b2799...). A gap of the reference tools, not of firmbom |
| unblob `span12.img` from `lvmset_pv1/2.img.xz` | one PV of a set alone: the span is partial (firmbom names it; the set is read when the files are given together, as in round 6) |
| zfs pools, lvm2 envelope, zpaq archives | no reference tool opens these; nothing to compare (7z, unblob: no output) |

## 4. Sources

No new format work. Tools: `zpaq` 7.15 and `cabextract` 1.11 (Debian, WSL), 7-Zip and unblob 26.11.26 (WSL).

## 5. cab fuzz result

`cab` with the two Quantum-bearing seeds (8 seeds in all with the corpus ones): 7,197 executions, 5,572 matches, 0 findings.

## Not done / for the coordinator

* `rar-volume-set` and the other set handlers are still fuzzed as a single envelope member (as in round 6).
* ZPAQ modelled blocks are slow (5 to 8 KB/s); the bound on a hostile one is the container timeout (20 s), not a smaller
  per-input allowance.
* No change outside scope was needed.
