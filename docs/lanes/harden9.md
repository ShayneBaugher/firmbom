# Lane notes: harden, round 9 (fuzz and limits over the round 8 additions)

Branch `u9/harden`. Scope: `bench/fuzzall/`, `bench/fuzz.py`, `tests/test_hard_*`, `tests/fixtures/hard/`, handler fixes.
Run outputs: `D:\firmbom-work\u9\dl\harden` (`fuzz`, `fuzz-lzham`, logs).

## 1. Fuzz (`python -m bench fuzz <handler> --seed 1`, hang limit 10 s, machine loaded by other sessions)

Seeds added (`tests/fixtures/hard/seeds/`, accepted at offset 0 by `test_hard_seeds.py`): `git-pack/0.bin` and
`git-pack-index/0.bin` (the `real8/sample.pack` and `sample.idx`, unchanged), `oci-image/0.bin` (a 30 KB docker-save archive
of the three layers of `test_eng8_oci.py`, built by its `_docker_save`, layers 0 and 2 stored, layer 1 gzip).

| handler | seconds | execs | findings |
|---|---|---|---|
| git-pack | 120 | 12,889 | 2 `hang` (both harness stalls: one stuck in `Path.mkdir` of the scratch dir, one in `open`; replay alone 0.00 s and 0.01 s) |
| git-pack-index | 120 | 61,186 | 1 `hang` (stall; replay 0.00 s) |
| oci-image | 120 | 29,699 | 1 `hang` (stall in `mkdir`; replay 0.00 s) |
| lzham-lzh0 | 600 (seed 2) | 946 | 1 `hang` (stall; replay 0.04 s). 1.6 executions per second under load: pure Python decoder |

No crash, memory or untyped finding. The standalone fuzzer runs with default `Limits`, so the OCI merged view (off by
default) is not reached by it; `test_mutated_docker_image_with_merged_view_never_crashes` mutates an image in process with
the view on (40 mutants, checked as in `test_hard_round4.check`).
The known-stream reader (`salvage/known.py`) has no handler: it is fuzzed in process (1,500 mutants and cuts each of xz and
zstd streams, typed result or None, under 60 s in total).

## 2. Defects found and fixed

* **git-pack: delta resolution quadratic for ref-deltas stored base-last.** `_resolve` made repeated passes over all
  pending deltas, so a chain stored last link first (legal for REF deltas; thin-pack writers do not do it but nothing forbids
  it) cost one full pass per link: 4,000 links 2.4 s, 6,000 about 6 s, and a 1 MB pack of minimal links runs for minutes
  until the container timeout. Now each pending delta waits on its base key and is looked at when that base appears; the
  order in which objects are resolved is exactly that of the old passes (a base made earlier in a pass serves later records
  in the same pass; one made for an earlier record waits for the next pass), checked against a reference implementation of
  the passes on 40 random shuffled graphs. 4,000 links 0.08 s, 30,000 links 1.7 s.
  Tests: `test_resolve_keeps_the_order_of_repeated_passes`, `test_resolve_of_a_reverse_ref_delta_chain_is_not_quadratic`.
* **known-stream reader: zstd block walk did a seek and a read per block** (about 66 us each on Windows): a frame of one
  million 4-byte RLE blocks took 66 s (the 8,000,000-block cap would be 9 minutes) to decide a whole-file question. Block
  headers are now read from a 1 MiB window: 3 s for the million blocks (`test_known_stream_zstd_with_millions_of_blocks_is_fast_enough`).

## 3. Bomb and chain tests (`tests/test_hard_round9.py`, 16 cases, about 4 minutes under load)

Built in process, nothing large committed.
* git: a 300-link OFS delta chain resolves every link; a 250-link reverse REF chain; a 12-link chain where each delta copies
  its base 255 times (would reach terabytes) ends inside the budget; a delta declaring a 2^40-byte result is skipped.
* OCI/docker: 5,000 manifest layer references to one layer; a 300 MiB-zero layer (about 300 KB gzipped) stops at the budget;
  20 layers with whiteouts; an image nested 6 deep in layers; mutants with the merged view on.
* known streams: valid xz/zstd, mutants and cuts, a forged xz index claiming 2^62 records (rejected at once), a million-block
  zstd frame.
No defect in the OCI reader: all end typed and bounded.

## 4. Observation, not changed

The engine costs about 70 ms per extracted small file on this loaded machine (profile: `os.stat`, `bytes.find` in the
salvage/XOR steps run per file, file-close time under Defender). A pack with 700 tiny objects scans in 50 s. It is linear
and the limits (`max_entries_per_container`) bound it, but it makes any "thousands of tiny members" input slow; it is the
speed lane's domain (`salvage/steps.py::hits`, `unmask.xor_candidates` ran 13,500 and 700 times for 700 files).

## 5. Not done

* The fs8 RAID-Z solver and the bcachefs journal path were not fuzzed again: fs8 notes record 200 s in-process mutation of
  both journal images and encoder/decoder property tests for RAID-Z; their 128 MiB images exceed the `bench fuzz` seed limit.
* A constructed hostile volume for bcachefs/ZFS bombs is still absent (no reference tool writes one).
* Differentials on the round 8 fixtures against 7-Zip/unblob were not run in this pass.
