# firmbom benchmark harness

The scorecard in `thresholds.json` turns benchmark results into a 1–5 score per area. A score is only
claimed from **held-out** items, from a **clean commit**, and every gate run is appended to `ledger.jsonl`.

## Layout

- `common.py`: data root (`FIRMBOM_BENCH`, default `D:\firmbom-bench`), frozen splits, manifests, running firmbom.
- `corpora/<X>.py`: `build(limit=None)` downloads or builds corpus X into `<data root>/corpora/<X>/items/<id>/`,
  writes each item's `truth.json`, records file hashes in `manifests/<X>.json` and assigns the split.
  `items()` returns `[(item_id, image_path, truth_path)]`.
- `scorers/<X>.py`: `score(split, commit, tool="firmbom") -> metrics`; runs the tool on the split's items when
  no run exists yet, computes the metrics independently of firmbom's own code, and saves them with
  `scorecard.save_result`.
- `splits/<X>.json`: item → tuning or heldout. Assignments never change; new items are placed by a salted hash.
- `manifests/<X>.json`: item → files and SHA-256. `python -m bench verify X` checks them.
- `thresholds.json`: per area, metric thresholds for levels 3, 4 and 5.
- `capabilities.json`: per area, the capability tests whose pass share feeds the `cap.<area>` metric.

## Rules

1. Truth never comes from firmbom. It comes from package managers run inside the original image, build
   manifests, distribution security trackers, construction, or labellers who never see firmbom output.
2. Tune on `tuning` only. Held-out results are computed only by `python -m bench gate`, at most three times
   per phase; each run is in the ledger.
3. Scorers may not import `firmbom`.
4. Knowledge-base leakage. Packs are built from the same distribution archives corpus A is drawn from, so with
   packs a corpus A item can be named by lookup instead of detection. Every identification metric is therefore
   reported twice: without packs, and with them (`FIRMBOM_BENCH_KB=<pack> [<pack> ...]`; the run is labelled
   `<commit>+kb-<id>` and the ledger records the packs). With packs, an item package whose files the packs hold
   by exact hash or build ID (`bench/kb.py`, read by the scorer without firmbom) is scored in a separate
   exact-known column (`A.kb_exact_known_share`); the headline metrics (`A.name_version_recall_not_exact`,
   `A.wrong_rate_not_exact`) are computed over the rest. A gain that shows only in the exact-known column is a
   lookup gain, not a detection gain. Corpus A2 (the same packages rebuilt from source with another compiler and
   flags, so hashes and build IDs differ and strings stay) is where the fingerprint layer is measured.
   Tuning-only switches, refused by `gate`: `FIRMBOM_FP_THRESHOLDS` (fingerprint thresholds, JSON) and
   `FIRMBOM_BENCH_BASELINES=off` (corpus A without the Syft and Trivy runs, which need Docker; the margin metric
   is then not computed). A run with a fingerprint pack is labelled `+fp-<id>`, with threshold overrides `+th-<id>`.

## Corpora

| Id | Contents | Truth |
|---|---|---|
| A | Distribution container images (Debian, Ubuntu, Alpine, Fedora, openSUSE, Arch) across architectures, package database removed | Package manager queried inside the image before removal |
| B | OpenWrt release images and Buildroot builds | Build manifests |
| C | Static, stripped programs linking known library releases | Construction |
| D | RTOS sample builds (Zephyr, ESP-IDF, FreeRTOS, NuttX) | Build SBOMs |
| E | Public vendor firmware | Coverage statistics; a labelled subset |
| F | Vulnerability truth for corpus A; security-update binary pairs | Distribution security trackers |
| G | Filesystem and archive images built by the reference tools | The input trees |
| H | Hostile inputs per handler | Construction (must not crash, hang or exceed limits) |
| J | Juliet C/C++ binaries, deliberately vulnerable images | Juliet labels, documented flaws |
| K | Licence texts | SPDX licence list, DEP-5 copyright files |
| L | Planted secrets and look-alikes | Construction |
