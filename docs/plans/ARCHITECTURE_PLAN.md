# firmbom: plan to rework the architecture, the rules and the README

Date: 2026-12-13. Measured on `origin/main` at `d05f4df5` (worktree `D:\firmbom-work\waves-wt12`, read-only).
Nothing in the repository was changed to write this plan. Effort figures are estimates.

**Goal.** Five modules that can each be maintained, tested, released and updated on their own:
an **extractor**, a **detection engine**, a **labeler**, a **vulnerability engine**, and the **knowledge
data** (rules and packs) they consume, joined by a thin pipeline and versioned hand-offs.

**How "the rules" is read here.** Two things, both covered:

- the **engineering rules** (the ground rules in `docs/DESIGN.md`, plus rules for the agent lanes) — Part C;
- the **detection rules** (`data/signatures.json`, `data/rules/*.yar`, the other rule tables) — Part D.

**Contents**

- Part A: where the code stands (measurements)
- Part B: target architecture (modules, layers, hand-offs)
- Part C: the engineering rulebook and how each rule is enforced
- Part D: the detection-rule data
- Part E: the README and the docs tree
- Part F: migration, phase by phase, step by step
- Part G: reliability gates
- Part H: risks, decisions for you, what this plan does not do

---

## Part A. Where the code stands

### A.1 Size

| Unit | Files | Lines | Note |
|---|---|---|---|
| `analyze/` | 104 | ~21k | 72 detector modules, flat |
| `extract/` | 75 | ~13k | 60 handler modules |
| root modules | 33 | ~10.5k | `cli.py` 1,444; `scan.py` 1,114; `known_files.py` 1,058; `distro_pool.py` 868 |
| `compose/` | 2 | 6,355 | one file; class `Composer` is 4,117 lines |
| `vulns/` | 10 | ~3.5k | `match.py` 1,664; `db.py` 783 |
| `output/`, `weakness/`, `applic/`, `regulatory/` | 30 | ~4.7k | |
| Total | | 77,510 | 319 test files, flat in `tests/` |

Seventeen functions are longer than 150 lines. The largest:

| Lines | Function |
|---|---|
| 469 | `compose.py: Composer._proprietary` |
| 320 | `cli.py: main` |
| 270 | `compose.py: Composer._release_by_own_format` |
| 267 | `scan.py: _scan` (17 keyword arguments) |
| 206 | `compose.py: Composer._join_project_member` |
| 194 | `compose.py: Composer.run` |
| 189 | `compose.py: Composer._place` |
| 185 | `known_files.py: candidates` |

### A.2 Dependencies between units

The static import graph has **ten two-way dependencies**:

| Pair | Imports each way | Hidden inside functions |
|---|---|---|
| `analyze` ↔ `compose` | 12 / 44 | 12 / 41 |
| `scan` ↔ `output` | 7 / 2 | 6 / 2 |
| `vex_io` ↔ `output` | 5 / 3 | 4 / 1 |
| `vulns` ↔ `applic` | 2 / 4 | 2 / 3 |
| `analyze` ↔ `extract` | 3 / 2 | 1 / 0 |
| `analyze` ↔ `output` | 2 / 1 | 2 / 0 |
| `vulns` ↔ `analyze` | 1 / 2 | 1 / 2 |
| `distro_alpm` ↔ `known_files` | 1 / 1 | 1 / 1 |
| `distro_rpm` ↔ `known_files` | 1 / 1 | 1 / 1 |
| `distro_history` ↔ `distro_pool` | 1 / 1 | 0 / 1 |

Most of these imports sit inside functions so the cycle does not fail at import time. That keeps the code
running and hides the coupling.

The exact sites that cross a boundary the wrong way:

| From | Line | Imports | From where |
|---|---|---|---|
| `analyze/alpine_index.py` | 94 | `versions_agree` | `compose.compose` |
| `analyze/distro_versions.py` | 192, 415 | `ALIASES`, `_base`, `versions_agree` | `compose.compose` |
| `analyze/openwrt_index.py` | 313 | `versions_agree` | `compose.compose` |
| `analyze/signatures.py` | 624, 632 | `hint_in_name` | `compose.compose` |
| `analyze/detectors/build_paths.py` | 268 | `hint_in_name` | `compose.compose` |
| `analyze/detectors/signature_scan.py` | 109, 362, 397, 429, 457 | `_norm`, `_oss_signature_names`, `_SO_RELEASE`, `_major_in_name_release`, `_release_named`, `_soname_is_release`, `hint_in_name` | `compose.compose` |
| `analyze/signatures.py` | 34 | `SPDX_IDS` | `output.licenses` |
| `analyze/detectors/_util.py` | 40 | `EXCEPTIONS`, `SPDX_IDS`, `normalize` | `output.licenses` |
| `analyze/detectors/binary_meta.py` | 60, 76 | `INTREE_FLAG_SINCE`, `_release_key`, `in_kernel_tree` | `vulns.kbuild` |
| `extract/handlers/odx.py` | 18 | `blocks` | `analyze.textscan` |
| `extract/handlers/vbf.py` | 17 | `strip_c_comments` | `analyze.textscan` |
| `vulns/kbuild.py` | 332 | `parse_config` | `analyze.detectors.kernel_config` |
| `known_files.py` | 278 | `cmp_apk`, `cmp_dpkg` | `vulns.versions` |
| `known_files.py` | 469, 770 | `parse_paragraphs` | `analyze.detectors._util` |

What `compose` takes from `analyze` (44 imports) falls into two kinds:

- **Pure helpers and constants**: `vkey`, `TOOLCHAIN_RUNTIME`, `module_kind`, `realname_encodes`,
  `RELEASE_FORMAT`, `_TIMESTAMP`, `lone_release_bytes`, `EXECUTABLE_FORMATS` (from `extract`), `product_map` (from `vulns`).
- **Services that read the image again**: `FactCache`, `ScanView`, `signatures.get_database`, `fingerprints`,
  `licenses.detect_licenses` and the copyright readers, `raw_arch.identify_code`, `distro_versions.apply`,
  `changelog.fixed_cves`.

The second kind is the real problem. The labeler is not "candidates in, components out": it reads files.

### A.3 The hand-off between stages is not declared

- `model.py` is clean: it imports nothing from firmbom, and eight units import it.
- `Candidate.properties` and `Component.properties` are free-form dicts. The code names **407 distinct
  `firmbom:*` keys**. **53 of them are named in more than one unit**; 28 of those are shared by exactly
  `analyze` and `compose`. Those 53 keys are the working contract between detection and labeling. No file lists them.
- `FactCache` is also a side channel out of detection: `kernel_configs`, `applicability`, `packed`, `errors`,
  `optional_capabilities` and `timing` are written onto it by detectors and read by `scan.py`.
- `scan.py` runs the lookups by hand, in a fixed order, each in its own `try` block (`scan.py:710-839`):
  packs and known files, debuginfod, OpenWrt index, Alpine index, SDK map, ESP8266 bundled libraries, analyst
  identities. It also calls a private labeler method, `Composer._drop_other_projects_literals`, before the lookups.

### A.4 The data

| File | State |
|---|---|
| `data/signatures.json` | one flat list, 1.1 MB, **2,021 rules**, 45 distinct fields, no duplicate ids. 661 rules have `samples`. 20 of the 45 fields are used by 16 rules or fewer. |
| `data/rules/kb-generated.yar` | 2.7 MB, 1,252 generated rules, in git |
| `data/rules/waves-02.yar` | 9 hand-reviewed rules |
| 25 other data files | each loaded by its own code; four are loaded from more than one unit (below) |

Data files read from more than one unit:

| File | Read by |
|---|---|
| `aliases.json` | `compose`, `supplier_check`, `vulns/match` |
| `fingerprints.json.xz` | `analyze/detectors/fingerprints`, `compose` |
| `so_release.json` | `analyze/detectors/signature_scan`, `compose` |
| `cpe_map_rewrites.json` | `compose`, `cpe_rewrites` |

`compose.py` also holds 193 module-level constants. Some are product knowledge that ground rule 5 says belongs in data.

### A.5 Reliability

What works:

- The never-crash rule, with detector and handler failures recorded and the scan continuing.
- Third-party parsers in a child process with a timeout.
- Hostile-input tests, an accuracy gate test in CI, a Linux and Windows matrix.
- A benchmark harness with frozen splits, a ledger and thresholds; scorers may not import firmbom.
- Packs and pack sets carry format strings; the scan output records the packs used by hash.

What does not:

- CI runs pytest only. There is no lint, type or import-boundary check. Two workflows (`ci.yml`, `tests.yml`) overlap.
- The closed-source bench is not a merge gate. Main regressed on it after the YARA merge (7 version errors, 12 false identities).
- 160 `except Exception` sites, each written by hand with its own message format.
- 38 cached functions, 6 `global` statements and 25 `os.environ` reads spread over the code. One known defect of this kind is deferred: compose caches go stale after folds.
- A few timing tests fail under load. A missing `yara-python` fails two tests instead of skipping them.
- 35 test files import from `compose.compose` and 149 import private names, so tests pin today's file layout.
- `extract/pe_util.py` and `extract/handlers/inno.py` start with a byte-order mark.

### A.6 What already failed, and why

`architecture/firmbom-refactor` (2026-12-06) touched 252 files (+18,012 / −7,456): typed models, a `core/`
package, a `write/` package, ruff and mypy, and both import cycles of that day removed. It was archived on
2026-12-11, 314 commits behind main with 98 uncommitted files.

It failed on process, not on design:

- it moved and reformatted hundreds of files while other sessions edited the same files;
- it lived for days on a side branch;
- nothing on main stopped the cycles from growing back.

This plan keeps its good ideas (`core/`, the audit numbers, `ADDING_FORMATS.md`, `ADDING_RULES.md`) and
changes the method: small steps on main, old import paths kept working, and a gate on main from the first day.

### A.7 Constraints this plan accepts

- Many agent lanes push to main every day. Most write **data** (`signatures.json`, `.yar`, new detector or handler files).
- `firmbom-ui` calls firmbom only through the CLI (`python -m firmbom.cli`). The CLI and the output documents are the public contract; Python import paths are not.
- `bench/` and `tools/` import firmbom internals in 51 places, so they are part of every move.
- The plan of 2026-12-11 freezes new work in composition and unpacking until identification and vulnerability matching reach level 4. This plan changes no behaviour, but it does edit those areas. See decision D1.

---

## Part B. Target architecture

### B.1 Modules

Directory names stay as they are (decision D2). The names you used map onto them:

| Your name | Package | One-line job |
|---|---|---|
| Extractor | `extract/` | image bytes → virtual file tree and blob store |
| Detection engine | `analyze/` | tree → sightings (`Candidate`) with evidence |
| Knowledge lookups | `knowledge/` (new) | tree and prior sightings → sightings, from packs and indexes |
| Labeler | `compose/` | sightings → components: merged, named, versioned, files attributed, origin, PURL, CPE |
| Vulnerability engine | `vulns/` + `applic/` | SBOM + vulnerability database → findings and VEX |
| Audit | `audit/` (new) | tree and components → hardening, credentials, secrets, configuration, weaknesses |
| Writers | `output/` | result → CycloneDX, SPDX, JSON, HTML, VEX documents |
| SBOM tools | `sbomtools/` (new) | work on finished SBOMs: compare, diff, merge, quality, compliance, bundle |
| Pipeline | `pipeline/` (new) | runs the stages in order; no domain logic |
| CLI | `cli/` (package) | arguments in, pipeline or tool call, exit code out |
| Core | `core/` (new) | the model, the property registry, shared pure helpers |
| Knowledge data | `data/` + pack store | rules, tables, indexes; versioned on their own |

### B.2 Layers

A package may import only from layers below it. Packages in one layer do not import each other, with one
stated exception.

```
L7  cli/
L6  pipeline/
L5  output/      sbomtools/
L4  vulns/  applic/      audit/
L3  compose/
L2  analyze/     knowledge/
L1  extract/
L0  core/
```

- Exception: `applic` may import `vulns` (it is the vulnerability engine's plug-in). `vulns` never imports `applic`; it receives a checker object from the pipeline.
- `knowledge/` may import `analyze` only for the read-only view types, which move to `core` in Phase 2. After that, L2 packages are independent.
- `vulns/` imports only `core`. It must work on an SBOM that another tool wrote.
- `bench/scorers` import nothing from firmbom (already a rule). `tools/` and the rest of `bench/` may import any public name.

### B.3 What goes into `core/`

Only code with no knowledge of files on disk, stages or formats of one stage:

| Module | Contents | Comes from |
|---|---|---|
| `core/model.py` | `Node`, `Evidence`, `Candidate`, `Component`, `ScanStats`, origin constants | `model.py` |
| `core/result.py` | `ScanResult`, `ScanConfig` | `scan.py` |
| `core/props.py` | the registry of `firmbom:*` property keys | new |
| `core/names.py` | `_norm`, `ALIASES`, `_base`, `names_match`, `meaningful_name`, `hint_in_name` | `compose.py` |
| `core/versions.py` | `versions_agree`, `upstream_version`, `filename_version`, soname and release-in-name helpers, `vkey` | `compose.py`, `analyze/detectors/symbol_versions.py` |
| `core/vercmp.py` | `cmp_dpkg`, `cmp_apk` and the other ecosystem comparators | `vulns/versions.py` |
| `core/licenses.py` | `SPDX_IDS`, `EXCEPTIONS`, `normalize` | `output/licenses.py` |
| `core/textscan.py` | `blocks`, `strip_c_comments`, `parse_paragraphs` | `analyze/textscan.py`, `analyze/detectors/_util.py` |
| `core/kernel.py` | `parse_config`, `in_kernel_tree`, `INTREE_FLAG_SINCE`, `_release_key` | `analyze/detectors/kernel_config.py`, `vulns/kbuild.py` |
| `core/formats/esp_image.py` | ESP image header reader | `esp_image.py` |
| `core/identity.py` | `tiers`, `package_identity`, `cpe_rewrites` | three root modules |
| `core/data.py` | the one way to open a packaged data file: name, expected format, cache | new |
| `core/diag.py` | `record(errors, where, exc)`: one format for a recorded failure | new |
| `core/view.py` | the read-only protocols `TreeView`, `FileFacts` (Phase 2) | new |

`core/` is the only package under strict type checking from the start.

### B.4 Hand-offs

Each stage boundary is a named, versioned artifact with a schema file in `data/schemas/` and a round-trip test.

| # | From → to | Artifact | Format id | Exists today |
|---|---|---|---|---|
| 1 | Extractor → detection | virtual tree + blob store | `firmbom-tree/1` (`tree.jsonl`) | written; confirm whether it carries a format id |
| 2 | Detection + lookups → labeler | list of `Candidate` | `firmbom-candidates/1` (`candidates.jsonl`) | **new** |
| 3 | Labeler → everything after | components, file owners, dependencies | `firmbom-scan/N` (`scan.json`) | written; confirm format id |
| 4 | Vulnerability engine → writers | findings | `firmbom-findings/1` | written by `firmbom vulns -o` |
| 5 | Knowledge → engines | packs, pack sets, rule packs | existing pack format strings + `rules_format` (Part D) | partly |

Why artifact 2 matters most:

- A labeler change can be tested by replaying saved candidates, in seconds, with no extraction.
- A detection change can be reviewed as a candidate diff, before the labeler blurs it.
- It forces the 53 shared property keys to be written down.

The labeler still needs to read files. That access goes through a protocol defined in `core/view.py`:

```python
class FileFacts(Protocol):          # implemented by analyze.facts.FactCache
    def elf(self, node) -> dict | None: ...
    def strings(self, node, offset=0, length=None) -> Iterable[bytes]: ...
    # ... only the calls compose makes today

class ComposeInputs(Protocol):      # built by the pipeline, passed to build_components
    view: TreeView
    facts: FileFacts
    signatures: SignatureIndex       # name/alias/member lookups compose needs
    fingerprints: FingerprintIndex
    licenses: LicenseReader
    distro_versions: Callable
```

`compose` then imports `core` only. The pipeline, which may import everything, wires the real objects in.

### B.5 Extension points (one per module)

| Module | To add something | Registration | Contract test |
|---|---|---|---|
| Extractor | a format | a `Handler` subclass in `extract/handlers/<name>.py`, listed in `HANDLERS` | `tests/extract/contract_test.py` runs every handler against truncated, corrupt and oversized input |
| Detection | a detector | `DETECTORS = [fn]` in `analyze/detectors/<name>.py`; `fn(view, facts) -> list[Candidate]` | every detector returns only valid candidates with evidence, and never raises, on the fixture trees |
| Knowledge | a lookup | `LOOKUPS = [Lookup(name, order, fn)]`; `fn(view, facts, candidates, config) -> list[Candidate]` | same as detectors, plus "does not modify prior candidates except through the returned list" |
| Labeler | a pass | an entry in `compose/pipeline.py: PASSES`, a function `(state) -> None` | invariants after every pass (B.6) |
| Vulnerability engine | a feed or an ecosystem | `vulns/feeds/<name>.py`, `core/vercmp.py` comparator | comparator agreement against the reference implementation (metric V) |
| Vulnerability engine | an applicability check | `applic/checks/<name>.py` | each check returns a verdict with a basis, or "unknown" |
| Writers | a document format | `output/<name>.py: write(result, path)` | schema validation, byte-stable output |
| Rules | a signature or YARA rule | a shard file (Part D) | rule lint gate |

### B.6 Labeler internals

`compose/compose.py` becomes a package. `Composer.run` already has a clear order; it becomes a list.

```
compose/
  __init__.py        build_components (the only public entry), re-exports during migration
  pipeline.py        PASSES = [...], run(state)
  state.py           ComposeState (comps, file_owner, file_compilers), _Comp, _key, _new, _fold, _redirect, _recount
  inputs.py          ComposeInputs
  passes/
    ownership.py     owners, _inherit_ownership, _derived_ownership, _regroup_member_libraries
    group_versions.py  step 2 of run(): versions within a group
    place.py         _place and its helpers (today lines 2357-3326)
    merge.py         the nine _merge_* passes, _fork_over_parent
    yielding.py      _yield_to_exact, _yield_fingerprints, _yield_instantiations, _yield_code_matches, _fold_fingerprint_members
    releases.py      _guess_version and the *_release readers (today 4235-5486)
    unowned.py       _proprietary and the grouping helpers (today 3327-4234)
    notices.py       licence files, changelogs, copyright, _knowledge_declared
    declared.py      _reconcile_declared
    checks.py        _check_version_floors, _file_name_releases, _nest_framework_parts
  identity/
    purl.py          make_purl
    cpe.py           make_cpe, _cpe_index, _cpe_by_name, cpe_unmapped, split_contact
  graph.py           _dependencies, _declared_dependencies
```

Invariants checked after every pass when `FIRMBOM_DEBUG_COMPOSE=1` (and always in tests):

- every key in `file_owner` names a live component;
- no file is listed by two owning components;
- no component is empty of both files and evidence;
- component keys are unique.

This check is what turns the deferred "caches stale after folds" defect into a failing test.

### B.7 What the pipeline looks like

```python
STAGES = [extract, detect, lookup, compose, audit, summarize]

def scan(input_path, workdir, config: ScanConfig) -> ScanResult:
    ctx = Context(config)
    for stage in STAGES:
        with ctx.stage(stage.name):          # timing, error recording, partial-scan marking
            stage.run(ctx)
    return ctx.result
```

`scan.py` keeps `scan()` and `write_outputs()` as thin public wrappers so existing callers work.

---

## Part C. The engineering rulebook

### C.1 Where rules live

| File | Contents | Replaces |
|---|---|---|
| `docs/ARCHITECTURE.md` | Part B of this plan: modules, layers, hand-offs, extension points | most of `docs/DESIGN.md` |
| `docs/RULES.md` | the numbered rules below, each with its enforcement | "Ground rules" in `DESIGN.md`, "Design rules" in `README.md` |
| `docs/CONTRIBUTING.md` | how to add a format, detector, lookup, pass, rule; which tests and bench to run | new; uses the archived `ADDING_FORMATS.md` |
| `docs/RULE_AUTHORING.md` | signatures and YARA in one place | `docs/YARA_RULES.md` + the archived `ADDING_RULES.md` |
| `CLAUDE.md` (repo root) | the short form for agent lanes: scope, gates, what never to touch | new |
| `BRANCHES.md` | branches, owners, and each lane's declared write scope | extended |
| `src/firmbom/<module>/README.md` | that module's contract, extension point, tests, bench | new |

`docs/DESIGN.md` stays as a three-line pointer so old links work. `.claude/COVERAGE.md` moves to `docs/COVERAGE.md`.

### C.2 The rules

A rule without an enforcement is a wish. Each rule names the check that fails when it is broken.

**Safety (kept from DESIGN.md)**

| # | Rule | Enforced by |
|---|---|---|
| S1 | Never crash on input. Bad data gives a recorded warning or an empty result. | handler and detector contract tests; `bench/fuzz.py`; corpus H |
| S2 | Bounds before reads. No allocation or read sized by an unchecked field from the file. | hostile-input tests per handler; review |
| S3 | No writes outside the work directory. Names from the image are never host paths. | contract test that runs every handler under a watched temp root |
| S4 | Pure Python first. An external tool is an optional fallback found on PATH. | CI job on a machine with none of the tools |
| S5 | Nothing from the image is executed. | review; installers test |

**Truth**

| # | Rule | Enforced by |
|---|---|---|
| T1 | Evidence for every claim: method, location, and the quoted text where there is one. | candidate schema (artifact 2): a candidate with no evidence fails validation |
| T2 | Abstain before guessing. A version with no direct evidence is a range or a lead. | wrong-rate thresholds in the bench |
| T3 | Same input, same output, byte for byte. No wall-clock time, no dict-order dependence, no network during a scan unless asked. | determinism test (scan twice, compare); `O.shuffle_invariant` |
| T4 | Truth files never come from firmbom output. | bench rule 1; `adjudicate.py` requires image evidence |

**Structure (new)**

| # | Rule | Enforced by |
|---|---|---|
| A1 | Imports follow the layers of B.2. | `tests/test_architecture.py` |
| A2 | No import of another package's private (`_name`) members. | same test |
| A3 | No import inside a function to dodge a cycle. A late import is allowed only for an optional dependency, and says so in a comment. | same test (function-level firmbom imports are counted) |
| A4 | A property key read outside the package that writes it is declared in `core/props.py`. | `tests/test_props_registry.py` |
| A5 | A data file has one loader. Other code asks that loader. | `tests/test_data_loaders.py` (each file name appears in one module) |
| A6 | Product knowledge lives in data, not code. | review; a count of name-literal tables in `compose/` that may only fall |
| A7 | Stage artifacts are versioned. A change to their shape raises the format number and updates the schema in the same commit. | schema tests |
| A8 | No new file over 1,500 lines, no new function over 150. Listed exceptions may only shrink. | `tests/test_size_ratchet.py` |
| A9 | Configuration enters through `ScanConfig`. Environment variables are read in `cli/` only. | grep test on `os.environ` |
| A10 | A broad `except` records through `core.diag.record` and never swallows silently. | AST test: an `except Exception` body must call `record`, `warn` or re-raise |

**Change**

| # | Rule | Enforced by |
|---|---|---|
| C1 | A move and a behaviour change never share a commit. | golden-output check on every commit marked `refactor:` |
| C2 | A behaviour change comes with a test that failed before it. | review |
| C3 | A detection or labeling change is rescored on the tuning split it affects before merge; no target metric worse by more than 0.005 without a written reason. | pre-push gate (Part G) |
| C4 | A change that raises recall and raises the wrong rate is not merged. | pre-push gate |
| C5 | Branches live one day. Main moves only by fast-forward of a gated commit. | `BRANCHES.md`; existing rule |
| C6 | A lane changes only the paths in its declared scope. | `tools/lane_scope_check.py` in the pre-push gate |

### C.3 Lane scopes

Each lane's row in `BRANCHES.md` gains a `Scope` column. The pre-push check compares the diff's paths with it.

| Lane kind | May change | May not change |
|---|---|---|
| Rules lane | its own shard under `data/signatures/` or `data/rules/curated/`, `tests/rules/` | any `.py` under `src/` |
| Format lane | one new file under `extract/handlers/`, its tests and fixtures, the handler list | `extract/engine.py`, `extract/base.py` |
| Detector lane | one new file under `analyze/detectors/`, its tests, a data table | `compose/`, `core/` |
| Knowledge lane | `tools/`, pack outputs outside the repo, `knowledge/` | `analyze/`, `compose/` |
| Core or labeler change | anything, by the coordinating session only, one at a time | — |

This is the rule that makes thirty parallel lanes safe: lanes add files in their own corner, and the shared
files have one writer at a time.

---

## Part D. The detection rules

### D.1 Problems

1. `signatures.json` is one 1.1 MB list. Every rules lane edits the same file, so merges need a union-by-id script (rule M5.3 of the 2026-12-11 plan).
2. The rule format has 45 fields and no schema. Twenty fields serve 16 rules or fewer; several look like one-product special cases (`real_name_releases`, `instantiation_patterns`, `shaped_formats`, `copy_patterns`, `scripts`: one rule each).
3. Only 661 of 2,021 rules carry `samples`.
4. The generated YARA file (2.7 MB, 1,252 rules) is in git beside hand-written rules, and nothing in the file says which generator run made it.
5. The rule engine is spread over `analyze/signatures.py` (1,169 lines), `detectors/signature_scan.py` (717) and `analyze/yara_rules.py`, and reaches into the labeler for name helpers.
6. Rules can reach a scan three ways (bundled, pack store, `--yara-rules`), but only YARA rules can be updated without a firmbom release.

### D.2 Target layout

```
src/firmbom/data/
  signatures/
    _format.json            {"rules_format": 2, "fields": "../schemas/signature.schema.json"}
    crypto.json             one list per shard, sorted by id
    network.json
    system.json
    rtos.json
    automotive.json
    vendor-sdk.json
    ...                     about twelve shards, from today's `category` values
  rules/
    generated/kb.yar        machine-written; header names the generator commit and input hashes
    generated/kb.report.json
    curated/<domain>.yar    hand-reviewed rules, one file per domain or wave
  schemas/
    signature.schema.json
    yara-meta.schema.json   the meta fields a naming rule must or may carry
```

- The loader reads the directory, checks `rules_format`, validates ids, and still accepts a legacy flat list (packs in the field use it).
- Shards are sorted by id and written one rule per block, so two lanes adding rules to one shard merge without conflict in most cases.
- A rule's `id` is permanent. A rename uses `superseded_by`.

### D.3 The rule schema

- Write `signature.schema.json` from the 45 fields in use. Fields are grouped: identity (`id`, `name`, `supplier`, `cpe`, `purl_type`, `license`, `origin`, `type`, `category`), matching (`patterns`, `near_patterns`, `near_window`, `anchors`, `markers`, `markers_min`, `exports`, `exports_min`, `export_pattern`, `version_keys`, `version_formats`), context (`file_hints`, `hint_files`, `hint_patterns`, `members`, `variant_of`), tests (`samples`).
- Review the 20 rare fields one by one. Each is either documented as a general mechanism or marked `deprecated` with the rules that still use it. No field is removed in this plan.
- Generate `docs/RULE_FIELDS.md` from the schema.

### D.4 The rule gate

`tools/rules_check.py`, run by the test suite and by the pre-push gate:

1. Every shard validates against the schema; ids are unique across all shards and all YARA files.
2. Every regex compiles; every YARA file compiles; every naming YARA rule has the required meta fields.
3. A rule that is new or changed in the diff must carry at least one positive sample and one lookalike that must not match.
4. The collision test: no sample of one rule matches another rule's identity, apart from declared `variant_of` pairs.
5. The precision gate that `docs/YARA_RULES.md` already states: no new false component on the closed-source bench and corpus C.
6. A report of sample coverage by shard. The number of rules without samples may only fall.

### D.5 The rule engine

```
analyze/rules/
  schema.py       load and validate shards, legacy flat list, packs
  index.py        the compiled database (today get_database, _build)
  match.py        the string and symbol matchers (today signature_scan._hits_for and helpers)
  yara.py         today analyze/yara_rules.py
  detector.py     the DETECTORS entry: runs index + yara over the view
```

The name helpers it needs come from `core/names.py` and `core/versions.py`. After this the rule engine can be
tested with nothing but a rule set and a byte string.

### D.6 Updating rules without a release

- Add pack kind `signatures` to the pack store, beside `yara`. `firmbom kb add rules.json --kind signatures`.
- The engine declares the `rules_format` range it accepts. A pack outside the range is skipped with a recorded reason, never half-read.
- The scan output already lists packs by hash in `info.packs.used`. Add one line for the bundled data: a hash over `data/signatures/` and `data/rules/`, as `info.knowledge_version`. Two scans can then be compared knowing whether the rules differed.
- Decision D4: whether `generated/kb.yar` stays bundled or ships only as a pack.

### D.7 Other tables

Each table gets one loader (rule A5) and a header saying what it is, who generates it and how to rebuild it.

| Table | Owner after the rework |
|---|---|
| `aliases.json`, `cpe_map*.json`, `cpe_products.json`, `cpe_also.json`, `cpe_vendor_aliases.json`, `product_map.json`, `cve5_product_map.json` | `core/identity.py` (names and product identity are shared by labeler and vulnerability engine) |
| `so_release.json` | `core/versions.py` |
| `fingerprints.json.xz`, `code_pack.json.xz`, `sdk_map.json.xz`, `openwrt_index.json.xz`, `alpine_index.json.xz`, `esp8266_sdk_libs.json` | `knowledge/` |
| `license_index.json.xz` | `analyze/license_match.py` |
| `kernel_*.json.xz`, `eol_products.json` | `vulns/` |
| `feature_rules.json`, `config_rules.json` | `applic/` |
| `js_libs.json`, `java_packages.json`, `py_imports.json`, `usb_vendors.json`, `symbol_floors.json` | the one detector that reads each (`py_imports.json` moves from `compose` to a detector or to `core/identity`) |

---

## Part E. The README and the docs tree

### E.1 Problems with the README today

- 471 lines. "What it does" alone is 125 lines of dense lists, so the first screen does not say how the tool is built or how good it is.
- It does not name the modules or say how to work on one of them.
- Format and detector lists are written by hand and drift from the code.
- Accuracy is described near the end, with no dated numbers.

### E.2 New README (target: 150 lines or fewer)

```
# firmbom
  One paragraph: what goes in, what comes out, that open-source and proprietary are both listed.

## Quick start
  install; scan; outputs written; match vulnerabilities; compare against a reference SBOM.

## What you get
  A table of the five output files and what each is for.

## How it works
  A five-box diagram: extract -> detect (+ knowledge lookups) -> label -> vulnerabilities -> write.
  One sentence per box. A link to docs/ARCHITECTURE.md.

## Modules
  | Module | Path | Contract | Add something | Its README |
  One row each for extractor, detection engine, knowledge, labeler, vulnerability engine, audit, writers.

## Knowledge: rules and packs
  Three sentences and the three commands (kb list, kb pull, scan --yara-rules). Link to docs.

## How accurate is it
  A small table of headline metrics, each with corpus, split, commit and date. Generated from bench/ledger.jsonl.
  One sentence on how truth is built. Link to bench/README.md.

## Rules of the project
  Six lines: never crash, evidence for every claim, abstain before guessing, deterministic,
  knowledge in data, layers enforced. Link to docs/RULES.md.

## Limits
  What it does not do (kept from today's "Limits").

## Documentation
  The index of docs/.
```

### E.3 Where the rest of today's README goes

| Today's section | New home |
|---|---|
| What it does, step 1 (formats) | `docs/FORMATS.md`, **generated** from the handler registry by `firmbom formats --markdown` |
| What it does, step 2 (sightings) | `docs/DETECTION.md`, with a generated table of detectors (name, evidence method, data file) |
| What it does, step 3 (compose) | `src/firmbom/compose/README.md` and `docs/ARCHITECTURE.md` |
| Known-file database, Packs, Build IDs | `docs/KNOWLEDGE_PACKS.md` (exists; merge) |
| Vulnerabilities | `docs/VULNERABILITIES.md` |
| Licence compliance, SBOM quality, Release diff | `docs/SBOM_TOOLS.md` |
| Binary hardening, Accounts and credentials | `docs/AUDIT.md` |
| Deep extraction | `docs/FORMATS.md` |
| Measuring accuracy | `bench/README.md` (exists) |

### E.4 Docs tree after the rework

```
README.md
CLAUDE.md
BRANCHES.md
docs/
  ARCHITECTURE.md        modules, layers, hand-offs
  RULES.md               the rulebook
  CONTRIBUTING.md        how to add a format, detector, lookup, pass, feed, writer
  RULE_AUTHORING.md      signatures and YARA
  RULE_FIELDS.md         generated from the schema
  PROPERTIES.md          generated from core/props.py
  FORMATS.md             generated
  DETECTION.md           partly generated
  KNOWLEDGE_PACKS.md
  VULNERABILITIES.md
  AUDIT.md
  SBOM_TOOLS.md
  COVERAGE.md            moved from .claude/
  plans/                 ACCURACY_PLAN, APPLICABILITY_PLAN, KNOWLEDGE_BASE_PLAN, this plan
  results/               APPLICABILITY_RESULTS, VENDOR_CLUSTER_NAMES
src/firmbom/<module>/README.md   one per module, same six headings
```

Every module README has the same headings: Purpose; Input and output; May import; How to extend; Tests to run; Bench that gates it.

A test (`tests/test_docs.py`) checks that the generated files are current and that every relative link in the docs resolves.

---

## Part F. Migration

### F.0 Method

- **Small steps on main.** Every step below is one branch, one day or less, merged by fast-forward.
- **Old paths keep working.** A moved module leaves a stub at the old path that re-exports the same names. Stubs are removed only in Phase 8.
- **Moves are byte-neutral.** Every `refactor:` commit passes the golden-output check (G.2): outputs identical to the parent commit.
- **One writer on hot files.** Two steps need a short lane pause (decision D3): sharding `signatures.json` (5.2) and the first cut of `compose.py` (3.2).
- **The ratchet only tightens.** Each phase ends by deleting entries from the allowlist of rule A1.

Phase order and what each buys:

| Phase | Name | Buys | Size (estimate) |
|---|---|---|---|
| 0 | Guardrails and documents | drift stops; refactors become checkable | 2 days |
| 1 | `core/` and the easy cycles | 7 of 10 two-way dependencies gone | 2 days |
| 2 | Declared hand-offs | property registry, `ScanResult`/`ScanConfig`, candidate artifact, stage replay | 3 days |
| 3 | Labeler split | `compose.py` becomes a package with a pass list and no import of `analyze` | 5 days |
| 4 | Detection engine and knowledge | lookups registered, `knowledge/` package, rule engine isolated | 4 days |
| 5 | Rule data | shards, schema, rule gate, signature packs | 3 days |
| 6 | Vulnerability engine | one-way `applic`, `match.py` and `db.py` split, runs on foreign SBOMs under test | 3 days |
| 7 | Pipeline, audit, SBOM tools, CLI | `scan.py` is a stage runner; `cli/` per command group | 3 days |
| 8 | Cleanup | stubs removed, allowlists empty, tests regrouped | 2 days |

Phases 5 and 6 do not depend on 3 or 4 and can run beside them. Phase 0 comes first; nothing else starts before its gates are on main.

---

### Phase 0. Guardrails and documents (no source moves)

**0.1 Boundary test.**
- Add `tests/test_architecture.py`. It parses every file under `src/firmbom` with `ast` (no new dependency) and checks rules A1, A2 and A3 against a layer table in the test.
- Add `tests/architecture_allowlist.json`: every violation that exists today, as `"<file>:<imported module>"`. The test fails on a violation that is not listed **and** on a listed one that no longer exists (so the list shrinks as work lands).
- Seed: the script used for this plan is at `C:\Users\sshuser\AppData\Local\Temp\claude\s\880665237230\scratchpad\impgraph.py`.
- Check: the test passes on main; adding `from ..compose.compose import x` to any detector makes it fail.

**0.2 Golden-output check.**
- Add `tools/refactor_check.py BASE HEAD`: scans a fixed set at both commits (each in a fresh process, timings off) and compares `sbom.cdx.json`, `sbom.spdx.json`, `scan.json` and `tree.jsonl` byte for byte.
- The set: every image fixture under `tests/fixtures/` that yields at least one component, the public IoTGoat image, the OpenWrt Archer C7 v5 image used by the archived refactor, and the 13 closed-source bench images (scored equal, since they live outside the repo).
- Check: `refactor_check.py main main` reports identical; a one-character change to a signature reports a difference.

**0.3 Size ratchet.** `tests/test_size_ratchet.py` with today's offenders listed (files over 1,500 lines: `compose.py`, `vulns/match.py`; functions over 150 lines: the 17 found in A.1).

**0.4 CI.**
- Merge `ci.yml` and `tests.yml` into one workflow: Linux 3.10, Linux 3.12 with `brotli`, Windows 3.12 with `brotli`; steps `firmbom formats`, the smoke scan, `pytest`.
- Add `ruff check` with a narrow rule set: `F` (pyflakes), `E9`, `BLE` report-only. **No formatter run** (decision D5): reformatting 300 files would conflict with every open lane, which is how the last refactor died.
- Add `mypy --strict` scoped to `src/firmbom/core` only (empty today, so it passes).
- Tests that need `yara` use `pytest.importorskip`. Timing-sensitive tests get a `timing` marker and run in a separate serial step.
- Strip the byte-order mark from `extract/pe_util.py` and `extract/handlers/inno.py`.

**0.5 Documents.**
- Write `docs/ARCHITECTURE.md` (Part B) with a clearly marked "today's exceptions" section that points at the allowlist.
- Write `docs/RULES.md` (Part C). Write `CLAUDE.md`. Add the `Scope` column to `BRANCHES.md`.
- Rewrite `README.md` to the outline in E.2; move the long sections to the files in E.3 unchanged (rewording them is later work).
- Add `tests/test_docs.py` (link check only at this stage).

**0.6 Pre-push gate script.** `tools/gate.ps1` and `tools/gate.py` (same steps): suite, architecture test, rules check when rule files changed, `refactor_check` when the head commit message starts with `refactor:`, lane scope check, closed-source bench score when `analyze/`, `compose/`, `knowledge/` or rule data changed.

**Exit for Phase 0.** All of the above on main. Every later step is gated by it. No source file has moved.

---

### Phase 1. `core/` and the easy cycles

Each step: create the `core` module, move the code with `git mv` or cut-and-paste **without edits**, leave a re-export stub, update the wrong-way import sites listed in A.2, delete their allowlist entries, run the gate.

| Step | Move | Wrong-way imports it removes |
|---|---|---|
| 1.1 | `model.py`, `tiers.py`, `package_identity.py`, `cpe_rewrites.py` → `core/model.py`, `core/identity.py` | none; sets up the package |
| 1.2 | `_norm`, `ALIASES`, `_base`, `names_match`, `meaningful_name`, `hint_in_name` from `compose.py` → `core/names.py` | `distro_versions.py:192`, `signatures.py:624,632`, `build_paths.py:268`, `signature_scan.py:109,397,429,457` |
| 1.3 | `versions_agree`, `upstream_version`, `filename_version`, `_SO_RELEASE`, `_major_in_name_release`, `_release_named`, `_soname_is_release` from `compose.py`; `vkey` from `symbol_versions.py` → `core/versions.py` | `alpine_index.py:94`, `distro_versions.py:415`, `openwrt_index.py:313`, `signature_scan.py:362` |
| 1.4 | `vulns/versions.py` comparators → `core/vercmp.py` | `known_files.py:278` |
| 1.5 | `SPDX_IDS`, `EXCEPTIONS`, `normalize` from `output/licenses.py` → `core/licenses.py` | `signatures.py:34`, `detectors/_util.py:40` |
| 1.6 | `analyze/textscan.py`, `parse_paragraphs` → `core/textscan.py` | `odx.py:18`, `vbf.py:17`, `known_files.py:469,770` |
| 1.7 | `parse_config`, `in_kernel_tree`, `INTREE_FLAG_SINCE`, `_release_key` → `core/kernel.py` | `binary_meta.py:60,76`, `vulns/kbuild.py:332` |
| 1.8 | `esp_image.py` → `core/formats/esp_image.py` | the `analyze` and `extract` imports of a root module |
| 1.9 | `_oss_signature_names` (`signature_scan.py:109`): read it first. If it only reads the signature database it moves to `analyze/signatures.py`; if it is name logic it moves to `core/names.py`. | the last `analyze → compose` import |

Notes:

- Names that lose their leading underscore when they become shared (`_norm` → `norm`) keep the old name as an alias in the stub.
- Helpers in `compose.py` that the moved functions call come along; nothing is rewritten.
- `core/` modules get type annotations completed as they arrive, because `core` is under strict type checking.

**Exit for Phase 1.**
- `analyze → compose`: 0 imports. `extract → analyze`: 0. `analyze → output`: 0. `analyze ↔ vulns`: 0 both ways. `known_files → analyze`, `known_files → vulns`: 0.
- Two-way dependencies left: `compose → analyze` (one-way now, 44 imports, still a layer violation to fix in Phase 3 only where it is a service), `scan ↔ output`, `vex_io ↔ output`, `vulns ↔ applic`, and the three `distro_*` pairs.
- Golden outputs identical at every commit.

---

### Phase 2. Declared hand-offs

**2.1 Property registry.**
- `core/props.py`: one `Prop` entry per key: constant name, key string, value type, writer stage, reader stages, whether it is written to output documents, one line of meaning.
- First pass: the 53 keys named in more than one unit. Replace their string literals with the constants (mechanical).
- `tests/test_props_registry.py`: any `"firmbom:..."` literal that appears in two or more packages must be in the registry.
- Second pass, later and optional: the remaining ~350 single-unit keys, registered by their owning module.
- Generate `docs/PROPERTIES.md`.

**2.2 Result and configuration types.**
- Move `ScanResult` to `core/result.py`.
- Add `ScanConfig` (frozen dataclass) holding the 17 keyword arguments of `_scan`, the limits, and the values now read from environment variables. `scan(input, workdir, **kw)` builds one and stays source-compatible.
- Move `_comp_dict`, `_scan_signature` and `write_outputs` from `scan.py` to `output/json.py` and `output/__init__.py`. `scan.write_outputs` stays as a wrapper. This removes `output → scan`.
- Split `vex_io.py`: reading earlier VEX documents → `output/vex_read.py` or `sbomtools`; the part `output` needs stays below it. This removes `vex_io ↔ output`.

**2.3 View protocols.**
- `core/view.py`: `TreeView` and `FileFacts` protocols with exactly the methods that `compose`, `knowledge` and `audit` call today. `ScanView` and `FactCache` satisfy them unchanged.
- Split `FactCache`'s outputs from its cache: `facts.findings` (kernel configs, applicability facts, packed executables, optional capabilities) is a declared dataclass in `core/result.py`. Detectors write to it through one method. `scan.py` reads the dataclass instead of loose attributes.

**2.4 Artifact formats.**
- Check whether `tree.jsonl` and `scan.json` carry a format id. Add one where missing, as an additive field.
- Add `firmbom-candidates/1`: `Candidate` to and from JSON lines, with evidence and properties. Schema in `data/schemas/`. Round-trip test over every fixture scan.
- `firmbom scan --dump-candidates FILE` writes it (off by default; outputs unchanged without the flag).

**2.5 Stage replay (developer commands).**
- `firmbom dev detect WORKDIR -o candidates.jsonl`: run detection and lookups over a kept work directory.
- `firmbom dev compose WORKDIR --candidates candidates.jsonl -o scan.json`: run only the labeler.
- `firmbom dev diff-candidates A B`: added, removed and changed sightings, by method.
- Store candidate dumps for the golden set under `D:\firmbom-bench\golden\<commit>\` so Phase 3 can test each move without rescanning.

**Exit for Phase 2.** `scan ↔ output` and `vex_io ↔ output` gone. The 53 shared keys are constants. A labeler-only replay reproduces `scan.json` byte for byte on the golden set.

---

### Phase 3. Labeler split

**3.1 Make `Composer` splittable (no file moves yet).**
- Introduce `ComposeState` holding what `Composer.__init__` sets (`comps`, `file_owner`, `file_compilers`, the view and facts handles, caches).
- `Composer` keeps its methods; `self` state moves behind `self.state` with properties so method bodies do not change.
- `Composer._drop_other_projects_literals` becomes a public function `compose.prepass.drop_other_projects_literals`, because `scan.py:805` calls it.

**3.2 Turn the file into a package** (needs the lane pause of decision D3 for the first commit only).
- `git mv compose/compose.py compose/_legacy.py`; add `compose/compose.py` that re-exports everything `_legacy` defines, so all 35 test files and every lane keep working.
- From here each step moves one group of functions out of `_legacy.py` into its target file (B.6). In `Composer`, the method becomes a one-line delegate: `def _place(self, c): return place.place(self.state, c)`.

Order, least entangled first:

| Step | Group | Today's lines | Target |
|---|---|---|---|
| 3.2a | PURL and CPE | 5848-6355 | `identity/purl.py`, `identity/cpe.py` |
| 3.2b | dependency graph | 5739-5847 | `graph.py` |
| 3.2c | release readers | 4235-5486 | `passes/releases.py` |
| 3.2d | unowned code and grouping | 3327-4234 | `passes/unowned.py` |
| 3.2e | placement | 2357-3326 | `passes/place.py` |
| 3.2f | notices and declared SBOMs | 2014-2294 | `passes/notices.py`, `passes/declared.py` |
| 3.2g | merges and yielding | 1055-2014 | `passes/merge.py`, `passes/yielding.py` |
| 3.2h | ownership and group versions | 860-1000 (inside `run`) | `passes/ownership.py`, `passes/group_versions.py` |
| 3.2i | `_Comp`, `_key`, `_new`, `_fold`, `_redirect`, `_recount` | 288-375, 1312-1826 | `state.py` |

Each step: move, delegate, run the labeler replay on the golden candidates (seconds), then the full gate.

**3.3 The pass list.**
- `compose/pipeline.py`: `PASSES` is the ordered list that `run()` executes today, including the repeated passes (`_merge_archive_members`, `_derived_ownership`, `_merge_split_projects` each run twice; the list says so and why, from the existing comments).
- `run()` becomes a loop over `PASSES` with per-pass timing.
- Add the invariant check of B.6 after every pass in tests and under `FIRMBOM_DEBUG_COMPOSE=1`.
- If an invariant fails on main as it stands, that is a real defect (the deferred stale-cache item). Record it, list the pass in a known-failures table, and fix it in a separate behaviour commit with its own test. Do not fix it inside a move.

**3.4 Invert the service dependencies.**
- `compose/inputs.py: ComposeInputs` (B.4). `build_components` takes it; a wrapper with today's signature builds it, so callers do not change.
- Replace each of the service imports from `analyze` with a call on the inputs object. One service per commit: signatures index, fingerprints, licence reader, `identify_code`, `distro_versions.apply`, `changelog.fixed_cves`.
- The pure helpers (`module_kind`, `TOOLCHAIN_RUNTIME`, `realname_encodes`, `RELEASE_FORMAT`, `_TIMESTAMP`, `lone_release_bytes`) move to `core/` as in Phase 1.
- `EXECUTABLE_FORMATS` moves to `core/model.py`. `vulns.product_map` is read through `core/identity.py`.

**3.5 Break up the four largest functions** (`_proprietary` 469, `_release_by_own_format` 270, `_join_project_member` 206, `_place` 189).
- Extract-method only, along the existing comment blocks; no logic change; golden replay after each.
- This is the one step where a mechanical edit can still alter behaviour (variable scoping). Keep each commit to one function.

**3.6 Knowledge out of code.** List the 193 module constants. Sort into: regexes and format constants (stay), product-name tables (move to `data/`, one table per commit, loader in `core/identity.py` or `core/versions.py`).

**Exit for Phase 3.**
- `compose/` imports `core` only. The 44-import edge is gone from the allowlist.
- No file in `compose/` over 1,500 lines; no function over 150.
- `compose/_legacy.py` is empty and deleted; `compose/compose.py` is a re-export stub.
- Golden outputs identical throughout. `O.shuffle_invariant` and `O.mutation_kill` not worse.

---

### Phase 4. Detection engine and knowledge

**4.1 Lookup registry.**
- Define `Lookup(name, order, fn, needs)` in `core/`. `fn(view, facts, candidates, config) -> list[Candidate]`.
- Wrap the seven hand-ordered blocks of `scan.py:710-839` as lookups, in today's order: known-file packs, debuginfod, OpenWrt index, Alpine index, SDK map, ESP8266 bundled libraries, analyst identities.
- The pre-pass that drops other projects' literals becomes an explicit step between "detectors" and "lookups", by name.
- `scan.py` loses about 130 lines and seven `try` blocks; the runner records failures through `core.diag.record`.

**4.2 The `knowledge/` package.**
- Move `known_files.py`, `kbpack.py`, `kbdist.py`, `packs.py`, `distro_pool.py`, `distro_history.py`, `distro_alpm.py`, `distro_apk.py`, `distro_rpm.py`, `debuginfod.py`, and from `analyze/`: `openwrt_index.py`, `alpine_index.py`, `sdk_map.py`, `distro_versions.py`. Stubs at the old paths.
- Split `known_files.py` (1,058 lines) into `knowledge/store.py` (load, merge, empty, shipped index), `knowledge/learn.py` (the package-format learners) and `knowledge/lookup.py` (`candidates`, 185 lines).
- Remove the three `distro_*` two-way pairs by putting the shared archive-format table in one module both sides import.
- `packs.py → analyze` (4 lazy imports) and `known_files → analyze`: route through `core/view.py`.

**4.3 Rule engine isolation.** Build `analyze/rules/` as in D.5 from `signatures.py`, `signature_scan.py`, `yara_rules.py`. Split `_hits_for` (166 lines) and `_build` (155) along their comment blocks.

**4.4 Detector contract.**
- `tests/analyze/contract_test.py`: every registered detector, on every fixture tree, returns candidates that validate against the candidate schema and never raises.
- A detector declares what it reads with an optional `reads = ("elf", "strings", "fs")` attribute. Used first for documentation (`docs/DETECTION.md`), later for running only the detectors a tree can feed.
- No regrouping of the 72 detector files into subfolders. It would move every file a lane touches and buys little (see "not doing").

**4.5 `analyze/elf.py` (1,324 lines).** Not reviewed in the 15-agent review either. Split reading (headers, sections, notes, symbols, dynamic) from interpretation (hardening, module info) into `analyze/elf/` with a facade. Low priority; do it when the file next needs a change.

**Exit for Phase 4.** `scan.py` no longer names any lookup or index module. `knowledge/` exists with stubs behind it. The rule engine has unit tests that need no image.

---

### Phase 5. Rule data (independent of Phases 3 and 4)

| Step | Work | Check |
|---|---|---|
| 5.1 | Write `signature.schema.json` and `yara-meta.schema.json`; validate today's flat file against it; fix schema, not rules, until it passes | all 2,021 rules validate |
| 5.2 | Loader reads `data/signatures/` and the legacy flat file. `tools/shard_signatures.py` splits by category into about twelve shards, sorted by id. **Lane pause (D3).** The same tool has `--rebase` mode for a lane that still edited the flat file. | compiled database identical before and after (compare a canonical dump); golden outputs identical |
| 5.3 | `tools/rules_check.py` (D.4), wired into the suite and the gate | a rule with a bad regex, a duplicate id, or no sample when new, fails |
| 5.4 | YARA layout: `generated/` and `curated/`; generator writes a header with its commit and input hashes; a test refuses hand edits to generated files (hash in the report file) | `kb_yara_rules.py` reproduces the committed file |
| 5.5 | Pack kind `signatures`; `rules_format` range check; `info.knowledge_version` | a pack with a newer format is skipped with a recorded reason |
| 5.6 | Review the 20 rare fields; document or mark deprecated; generate `docs/RULE_FIELDS.md` | every field in use is in the schema with a description |
| 5.7 | One loader per data file (rule A5); headers on every table | `tests/test_data_loaders.py` |
| 5.8 | Merge `docs/YARA_RULES.md` and the archived `ADDING_RULES.md` into `docs/RULE_AUTHORING.md` | link check |

**Exit for Phase 5.** Two rules lanes can add rules to different shards and both fast-forward. A rule set can ship as a pack without a firmbom release.

---

### Phase 6. Vulnerability engine (independent of Phases 3 and 4)

**6.1 One-way `applic`.**
- `vulns/match.py` imports `applic` in two places today. Replace with a parameter: `match(..., applicability: Checker | None)`, where `Checker` is a protocol in `vulns/`.
- The pipeline (and `cli vulns --applicability`) builds the checker from `applic` and passes it in.
- `applic/checks/kernel_config.py` and `kernel_exports.py` keep importing `vulns` (allowed direction).

**6.2 Split `vulns/match.py` (1,664 lines).**

| New module | Contents |
|---|---|
| `vulns/select.py` | which database records can concern a component (CPE, PURL, product map, aliases) |
| `vulns/ranges.py` | version-range evaluation per ecosystem, using `core/vercmp.py` |
| `vulns/status.py` | affected / not affected / unknown, with the basis; patch presence, changelog fixes, backports |
| `vulns/inherit.py` | decisions carried over from earlier VEX documents |
| `vulns/match.py` | the entry point that calls the four |

**6.3 Split `vulns/db.py` (783 lines)** into `vulns/dbbuild.py` (feeds, `_populate`, 164 lines) and `vulns/db.py` (open, schema check, query). The database already stores a `schema` value in its meta table: refuse a database whose schema the engine does not know, with a clear message.

**6.4 Kernel code together.** `kbuild.py`, `kexports.py`, `patches.py`, `since.py` → `vulns/kernel/`, with stubs.

**6.5 Foreign-SBOM contract test.** Fixtures: one CycloneDX and one SPDX document written by Syft and one by Trivy for a public image. `firmbom vulns` must run on each and give findings. This is the proof that the engine does not depend on firmbom's own scan.

**6.6 Remove the remaining upward imports.** `vulns → tiers`, `vulns → vex_io` become `core` imports after Phases 1 and 2. `compose → vulns.product_map` went in 3.4. Result: `vulns/` imports `core` only.

**Exit for Phase 6.** `vulns ↔ applic` is one-way. Corpus F metrics and `V.comparator_agreement` unchanged. Findings for the golden set identical.

---

### Phase 7. Pipeline, audit, SBOM tools, CLI

**7.1 `audit/`.** Move `credentials.py`, `secrets.py`, `config_audit.py`, `weakness/`, and from `scan.py`: `hardening_overview`, `mitigation_status`, `hardening_violations`, `license_compliance`. From `compose.py`: `_hardening_summary`. One `audit.run(ctx)` that runs the six overviews the loop at `scan.py:933` runs today.

**7.2 `pipeline/`.** `runner.py` (B.7), `stages.py` (one small class per stage), `coverage.py` (`coverage`, `_opaque_bytes`, `_unexplained_entropy`, `completeness*`), `platform.py` (`platform_summary`, `raw_images`, `_root_component`). `scan.py` becomes under 100 lines: `scan()`, `write_outputs()`, re-exports.

**7.3 `sbomtools/`.** Move `sbom_ops.py`, `sbom_profiles.py`, `quality.py`, `compare.py`, `diff.py`, `supplier_check.py`, `compliance.py`, `bundle.py`, `sbomio.py`, `schemas.py`, `regulatory/`, `identification.py`, `analyst.py`. Stubs at the old paths.

**7.4 `cli/`.** `cli.py` → `cli/__init__.py` (`main`), `cli/scan.py`, `cli/vulns.py`, `cli/kb.py`, `cli/sbom.py`, `cli/report.py`, `cli/dev.py`. Each file has `register(subparsers)` and its handlers. `main` (320 lines) becomes a loop over the registrations. `firmbom.cli:main` and `python -m firmbom.cli` keep working; add `__main__.py` so `python -m firmbom` works too.

A CLI snapshot test (`--help` of every subcommand, and exit codes for the documented error cases) guards this step, since the UI depends on the CLI.

**Exit for Phase 7.** `scan.py` fan-out drops from 20 units to the pipeline. No root module other than `scan.py`, `__init__.py`, `__main__.py` and the stubs.

---

### Phase 8. Cleanup

| Step | Work |
|---|---|
| 8.1 | Move tests into `tests/<module>/` (`core`, `extract`, `analyze`, `knowledge`, `compose`, `vulns`, `audit`, `output`, `sbomtools`, `pipeline`, `cli`, `rules`). Add markers `contract`, `slow`, `timing`. CI gains a per-module job that runs only that folder, to prove each module's tests stand alone. |
| 8.2 | Replace imports of stubs in `tests/`, `bench/` and `tools/` with the new paths (scripted). Replace private-name imports in tests with public names where one exists; list the rest. |
| 8.3 | Announce the stub removal date in `BRANCHES.md` one week ahead. Then delete the stubs. |
| 8.4 | Allowlists for A1, A8 and A10 are empty, or each remaining entry has a written reason (for example the RAR decoder loops in `extract/rarlz.py`). |
| 8.5 | Widen `mypy` from `core/` to `compose/`, `vulns/` and the pipeline. Widen `ruff` to `I` and `UP`. Still no formatter run unless D5 changes. |
| 8.6 | Regenerate `FORMATS.md`, `PROPERTIES.md`, `RULE_FIELDS.md`, `DETECTION.md`; refresh the README accuracy table from the ledger. |
| 8.7 | Optional (decision D2): rename directories to your module names in one scripted commit, during a lane pause. |

### End-state measures

| Measure | Today | Target |
|---|---|---|
| Two-way dependencies between units | 10 | 0 |
| Layer violations (allowlist length) | to be counted in 0.1 | 0 |
| Imports inside functions that dodge a cycle | ~150 | 0 (optional-dependency imports excepted) |
| `compose → analyze` imports | 44 | 0 |
| Largest source file | 6,355 lines | ≤ 1,500 |
| Functions over 150 lines | 17 | ≤ 4, each with a reason |
| Property keys shared across units and undeclared | 53 | 0 |
| Units `scan.py` imports | 20 | 3 |
| Data files with more than one loader | 4 | 0 |
| Rules without samples | 1,360 | falling; 0 for rules added after Phase 5 |
| CI checks besides pytest | 0 | boundary, size, props, rules, docs, lint, types (core) |

---

## Part G. Reliability gates

### G.1 What runs when

| Gate | On every push (CI) | Pre-push (local, needs corpora) | Triggered by |
|---|---|---|---|
| Unit and contract tests | yes | yes | always |
| Architecture, size, props, data-loader tests | yes | yes | always |
| Rule gate (schema, ids, samples, collisions) | yes | yes | rule files changed |
| Docs test (links, generated files current) | yes | yes | always |
| Determinism (scan twice, compare) | yes, on one fixture | yes, on IoTGoat | always |
| Golden-output identity | no (needs private images) | yes | commit message starts `refactor:` |
| Closed-source bench: no new version error, no new false identity, no lost component | no | yes | `analyze/`, `knowledge/`, `compose/`, rule data |
| Tuning rescore of the affected corpus | no | yes | table below |
| Lane scope check | no | yes | always |

### G.2 Which bench guards which module

| Module changed | Corpus (tuning split) | Metrics that may not get worse by more than 0.005 |
|---|---|---|
| `extract/` | G, H, E | `G.file_completeness`, `G.content_identical`, `H.failures`, `E.silent_incomplete` |
| `analyze/`, rule data | C, D, closed-source | `C.*`, `D.*`, closed-source found / version errors / false identities |
| `knowledge/` | A (with and without packs), B | `A.name_version_recall`, `A.wrong_rate`, `B.*` |
| `compose/` | A, B, closed-source, O | wrong rates, `O.shuffle_invariant`, `O.schema_errors` |
| `vulns/`, `applic/` | F, V | `F.recall`, `F.precision`, `V.comparator_agreement` |
| `output/` | O | `O.schema_errors`, `O.sbom_roundtrip_loss` |

Held-out data is never used by a gate here. The three-runs-per-phase rule of `bench/README.md` stands.

### G.3 Fix the known reliability gaps

| Gap | Fix | Phase |
|---|---|---|
| Closed-source regression on main (7 version errors, 12 false identities) | bisect with the perf worktrees already under `D:\firmbom-work\tmp\perf\`; fix as a behaviour change **before** Phase 3 starts, so the golden baseline is a good one | before 3 |
| Bench not a merge gate | G.1 | 0 |
| Timing tests fail under load | `timing` marker, serial step, CPU-time budgets where possible | 0 |
| Missing optional dependency fails tests | `importorskip`; CI installs every extra on one job and none on another | 0 |
| 160 hand-written broad excepts | `core.diag.record`; rule A10 with an allowlist that shrinks | 2, then ongoing |
| Scattered caches and globals | caches hang off the scan context, not the module, so two scans in one process cannot share state; a test scans two different images in one process and compares with separate-process results | 2 (context), 3-4 (migration) |
| Environment variables read anywhere | `ScanConfig`; rule A9 | 2 |
| Stale compose caches after folds | pass invariants | 3.3 |
| Tests pin private names | stubs now; public names in 8.2 | 8 |

---

## Part H. Risks, decisions, and what this plan does not do

### H.1 Risks

| Risk | Effect | Response |
|---|---|---|
| A "mechanical" move changes behaviour | wrong SBOMs, found late | golden-output identity on every `refactor:` commit; labeler replay makes it cheap to run after every step |
| Lanes conflict with a move | lost lane work, or the refactor stalls again | stubs keep old paths alive; lanes add files in their own scope; two short pauses for the two hot files; `shard_signatures.py --rebase` |
| The golden baseline is itself wrong | the refactor preserves a regression | fix the closed-source regression first (G.3) |
| Protocols in `core/view.py` grow into a second copy of `FactCache` | indirection without isolation | the protocol lists only methods `compose` calls today; a test fails if `compose` calls anything else |
| The refactor crowds out accuracy work | scores stall | Phases 5 and 6 can be handed to lanes; Phase 3 is the only long single-writer stretch (about five days) |
| Stub removal breaks an unknown caller | a tool or the UI fails | the UI uses only the CLI (checked); `bench/` and `tools/` are migrated by script in 8.2; one week's notice |
| Generated docs drift | README claims what the code no longer does | `tests/test_docs.py` |

### H.2 Decisions for you

| # | Decision | Recommendation |
|---|---|---|
| D1 | The plan of 2026-12-11 freezes work in composition and unpacking until two areas reach level 4. May behaviour-preserving restructuring proceed under that freeze? | Yes for Phases 0, 1, 2, 5 and 6 now. Start Phase 3 only after the closed-source regression is fixed. |
| D2 | Keep the directory names (`extract`, `analyze`, `compose`, `vulns`) or rename to your terms (`extractor`, `detect`, `label`, `vuln`)? | Keep them until Phase 8. A rename touches every file every lane edits; do it once at the end, or not at all. |
| D3 | Two lane pauses of about half a day each: sharding `signatures.json` (5.2) and the first cut of `compose.py` (3.2). | Yes. They are the only two steps that cannot be made conflict-free. |
| D4 | `kb-generated.yar` (2.7 MB, 1,252 rules): keep bundled in git, or ship only as a pack? | Ship as a pack and keep a small curated set bundled. It keeps the repository and the wheel small and makes the generated rules updatable on their own. It changes default scan results for anyone without the pack, so it needs your yes. |
| D5 | Lint without a formatter run. | Yes. Format only files as they are split, never in bulk. |
| D6 | Where this plan lives. | Copy to `docs/plans/ARCHITECTURE_PLAN.md` in the Phase 0 documents commit. |
| D7 | Who executes. | The coordinating session does Phases 0-4 and 7-8 itself (single writer). Phases 5 and 6 and the mechanical parts of 8 can go to lanes with a written scope. |

### H.3 Not doing

- No rewrite of any algorithm. Every phase is a move, a split, an interface, or a gate.
- No new language, framework, plug-in system or entry-point mechanism. The existing `HANDLERS` and `DETECTORS` lists stay.
- No split into several installable packages. One wheel; the module boundaries are enforced by tests. Separate wheels can come later if a module needs its own release cycle, and the layer rules make that a packaging change only.
- No regrouping of the 72 detector files or 60 handler files into subfolders.
- No bulk reformat.
- No change to output document shapes, CLI options or exit codes, apart from additive fields (`format` ids, `info.knowledge_version`) and additive commands (`dev ...`, `--dump-candidates`).
