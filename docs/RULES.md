# firmbom rules

Every rule names the check that fails when it is broken. A rule with no check is marked *review*: reviewers
hold the line until a check exists.

## Safety

| # | Rule | Enforced by |
|---|---|---|
| S1 | **Never crash on input.** Hostile, truncated or odd data gives a recorded warning or an empty result, never an uncaught exception. | handler and detector tests with hostile inputs; `bench/fuzz.py`; corpus H |
| S2 | **Bounds before reads.** Every length or offset from a header is a lie until checked; cap loops and allocations; never `bytes(n)` or `f.read(n)` with an unchecked `n`. | hostile-input tests per handler; *review* |
| S3 | **No writes outside the work directory.** Handlers write only through `ExtractContext`; names from the image are never host paths; `ctx.tempdir()` for libraries that need a real file. | extraction tests; *review* |
| S4 | **Pure Python first.** External tools (`unsquashfs`, `7z`, unblob ...) are optional fallbacks found with `shutil.which`, never required. | CI runs on machines without them |
| S5 | **Nothing from the image is executed.** | *review* |
| S6 | **Third-party parsers are isolated.** A handler that uses one sets `isolate=True` and runs in a child process with a timeout. | *review* |

## Truth

| # | Rule | Enforced by |
|---|---|---|
| T1 | **Evidence for every claim.** A `Candidate` carries `Evidence` with the method, the virtual path and, where there is one, the exact text seen. | detector tests |
| T2 | **Abstain before guessing.** A version with no direct evidence is a range or a lead with `possible_versions`, not an answer. | wrong-rate thresholds in `bench/thresholds.json` |
| T3 | **Deterministic.** The same input gives the same documents, byte for byte: no wall-clock times (unless `--timings`), no dependence on dict or thread order, no network during a scan unless an option asks for it. | `tools/refactor_check.py`; `O.shuffle_invariant` |
| T4 | **Truth never comes from firmbom.** Bench truth comes from package managers, build manifests, construction or trackers; changes go through `adjudicate.py` with image evidence. Scorers do not import firmbom. | `bench/README.md` rules |
| T5 | **Generic, not bespoke.** No per-image or per-CVE code. Format semantics (how an ecosystem orders versions, how a framework lays out its files) is code; product mappings (names, aliases, patterns, thresholds for a particular project) belong in reviewed, versioned data. | *review* |

## Structure

| # | Rule | Enforced by |
|---|---|---|
| A1 | **Imports follow the layers** of [ARCHITECTURE.md](ARCHITECTURE.md). | `tests/test_architecture.py` |
| A2 | **No import of another group's private (`_name`) members.** Make the name public in the owning module, or move it to `firmbom.core`. | `tests/test_architecture.py` |
| A3 | **No late import to dodge a cycle.** A function-level import is for an optional dependency or start-up time only. | `tests/test_architecture.py` (upward imports fail wherever they are) |
| A4 | **Shared property keys are declared.** A `firmbom:*` key used by more than one group is declared, with what it means, in `firmbom.core.properties.SHARED` (listed in [PROPERTIES.md](PROPERTIES.md)). | `tests/test_properties.py` |
| A5 | **One loader per data file.** Other code asks that loader. | data-loader test (from Phase 5) |
| A6 | **Product knowledge lives in data**, not in code: names, aliases, CPE mappings, release keys. Code is per format or per kind of metadata. | *review* |
| A7 | **Stage artifacts are versioned.** A change to a document's or pack's shape raises its format number and updates its schema in the same commit. | schema tests |
| A8 | **Size limits.** No file over 1,500 lines, no function over 150. Today's offenders are listed and the list only shrinks. | `tests/test_size_ratchet.py` |
| A9 | **Configuration through options.** New settings are command-line options or `ScanConfig` fields; environment variables are read at the command line only. | *review* (check from Phase 2) |
| A10 | **A broad `except` records what it caught** (`errors.append({...})`, `ctx.warn`, `log.exception`) or re-raises; it never passes silently. | *review* |
| A11 | **Lint for real errors is clean**: syntax errors, undefined names, invalid comparisons. | `ruff check` in CI |

## Change

| # | Rule | Enforced by |
|---|---|---|
| C1 | **A move and a behaviour change never share a commit.** A commit whose message starts with `refactor:` changes no output. | `python tools/refactor_check.py --base HEAD~1` |
| C2 | **A behaviour change comes with a test that failed before it.** | *review* |
| C3 | **Rescore before merging** a detection, knowledge or labeling change: the tuning split of the corpus it affects, and the closed-source bench. No target metric worse by more than 0.005 without a written reason in `bench/ledger.jsonl`. | `tools/gate.py` |
| C4 | **A change that raises recall and raises the wrong rate is not merged.** | `tools/gate.py` |
| C5 | **Short branches.** Work happens on a branch from `main` in its own worktree under `D:\firmbom-work\`, merged within a day; `main` moves by fast-forward of a commit that passed the gate; never force-push. | `BRANCHES.md` |
| C6 | **Stay in scope.** A lane changes only the paths its row in `BRANCHES.md` declares. | `tools/gate.py --scope` |
| C7 | **Held-out data is touched only by gate runs**, at most three per phase, each in the ledger. | `bench/README.md` |
| C8 | **No private names** (customers, private images, private vendors) in the repository. | the private-name grep before every push |

## Lane scopes

| Lane kind | May change | Leaves alone |
|---|---|---|
| Rules | rule files under `src/firmbom/data/rules/`, `src/firmbom/data/signatures*`, `tests/` for rules, `docs/YARA_RULES.md` | any `.py` under `src/` |
| Format | one new handler file under `src/firmbom/extract/handlers/`, its tests and fixtures | `extract/engine.py`, `extract/base.py` |
| Detector | one new file under `src/firmbom/analyze/detectors/`, its tests, a data table it alone reads | `compose/`, `core/` |
| Knowledge | `tools/`, `bench/` measurements, pack outputs outside the repository | `analyze/`, `compose/` |
| Core, labeler, pipeline | anything | — one writer at a time, announced in `BRANCHES.md` |
