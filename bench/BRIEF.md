# Brief for anyone building a corpus or scorer

Read `bench/README.md` and `bench/common.py` first. They define the contract; follow it exactly.

- Repository: `D:\firmbom-work\to5` (branch `plan/to5`). Python: `D:\firmbom-work\to5-venv\Scripts\python.exe`
  (firmbom is installed editable from this checkout; pip install extra packages into this venv if needed,
  with `$env:PIP_CACHE_DIR='D:\firmbom-work\pip-cache'`). Shell: Windows PowerShell 5.1.
- Docker Desktop is running with multi-architecture emulation (arm64, arm/v7, riscv64, ppc64le, s390x...).
  Its data disk is on D:. Use `--platform` for foreign architectures. Remove containers you create
  (`docker rm`), keep images (they are a cache).
- Benchmark data goes only under `D:\firmbom-bench` (`common.data_root()`). Never write to C: (about 1 GB free)
  and never into the repository except the files listed below. Temporary files: `D:\firmbom-bench\tmp\`.
- You may download anything public that the task needs. Record the source URL and its digest in the item's
  manifest entry. Do not put personal names, e-mail addresses or project names into requests.
- Files you may create or edit: `bench/corpora/<X>.py`, `bench/scorers/<X>.py`, helper modules
  `bench/corpora/_<x>_*.py` / `bench/scorers/_<x>_*.py`, Dockerfiles under `bench/docker/<X>/`,
  and tests `bench/tests/test_<x>.py`. Do not touch `src/`, `tests/`, other corpora's files, or
  `bench/common.py`, `bench/scorecard.py`, `bench/thresholds.json` (ask the coordinator in your report if
  they need a change).
- Scorers must not import `firmbom`. Compute truth and metrics with your own code (python-debian, packaging,
  your own parsing). firmbom is only run as a program through `common.run_firmbom`.
- firmbom's outputs per scan: `scan.json` (components with `files`/locations, `vulnerabilities.findings`,
  `credentials`, `hardening`, `license_compliance`, `coverage`, `errors`, `unextracted`, `limits_hit`),
  `sbom.cdx.json`, `sbom.spdx.json`, and `tree.jsonl` (one JSON object per extracted file: `path`, `sha256`,
  `size`, `component` owning it, and more). Inspect a real output before writing a scorer; run one scan on a
  small item first.
- The vulnerability database is `D:\firmbom-work\tmp\vulndb-all.sqlite` (pass `--vulndb` to the scan). Corpus F
  scores with `D:\firmbom-work\vulndb-20261210\vulndb.sqlite`, fetched the same day as F's tracker truth; refresh
  the two together.
- Do not commit, push, stash or switch branches. The coordinator reviews and commits.
- Never delete anything under `D:\firmbom-bench\results` or `D:\firmbom-bench\runs` (other corpora's scores and
  cached scans live there); clean only your own scratch under `D:\firmbom-bench\tmp\`.
- Never kill a process you did not start. Keep any single foreground command under 9 minutes; run longer
  builds in the background and wait for them.
- Write unit tests for your scorer's matching logic on hand-made cases (`bench/tests/test_<x>.py`, run with
  pytest from the repository root).
- Report back: what was built (item count per split, disk size), the scorer's metrics on the **tuning** split
  for current firmbom (never run the held-out split), any baseline tool numbers, problems, and exact commands
  to rebuild and rescore.
