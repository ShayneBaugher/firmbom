# firmbom architecture

firmbom is a pipeline of independent modules joined by declared hand-offs. Each module can be changed, tested
and measured on its own; the layering below is enforced by `tests/test_architecture.py`.

The rework that brings the code to this shape is in [plans/ARCHITECTURE_PLAN.md](plans/ARCHITECTURE_PLAN.md).
The code matches this page: `tests/architecture_allowlist.json` is empty and may only shrink, and the few
deliberate exceptions are in [Today's exceptions](#todays-exceptions).

## Pipeline

```
image ─► Extractor ─► Detection engine ─► Labeler ─► Vulnerability engine ─► Writers
           (tree)      + Knowledge          (components)   (findings)          (documents)
                       (sightings)
                                  Audit (hardening, credentials, secrets, configuration) beside them
```

| Stage | Package | Input | Output |
|---|---|---|---|
| Extract | `extract/` | an image, an archive or a directory | the virtual file tree (`Node`s) and the blob store |
| Detect | `analyze/` (the rule engine in `analyze/rules/`: `index.py` the signature database, `yara.py` its YARA rules; run by `detectors/signature_scan.py`) | the tree, through `ScanView` and `FactCache` | sightings (`Candidate`), each with `Evidence` |
| Look up | `knowledge/` (`known_files`, `packs`, `kbpack`, `kbdist`, `distro_*`, `debuginfod`; still in `analyze/`: `*_index.py`, `sdk_map.py`) | the tree and the sightings so far | more sightings, from packs, file lists and indexes |
| Label | `compose/` | sightings, and the tree through `core/view.py`'s `TreeView` and `FileFacts` | components (`Component`), file owners, dependencies |
| Audit | `audit/` (`credentials`, `secrets`, `config_audit`, `compliance`, `hardening`; still apart: `weakness/`) | tree and components | overviews in `scan.json` |
| Match vulnerabilities | `vulns/`, `applic/` | an SBOM (firmbom's or any CycloneDX/SPDX) and a vulnerability database | findings, VEX |
| Write | `output/` | the scan result | CycloneDX, SPDX, JSON, HTML, OpenVEX, CSAF |
| Run | `scan.py` (the stage runner) and `pipeline/` (`coverage.py`: bytes explained; `platform.py`: root component, platform, raw images; `config.py`: `ScanConfig`, every scan option in one value; `lookups.py`: `LOOKUPS`, the release lookups in order) | a `ScanConfig` | a `ScanResult` |
| Command line | `cli/` (`__init__.py`: the parser and `main`; `scan.py`, `vulns.py`, `kb.py`, `sbom.py`: the handlers) | arguments | a pipeline or tool call, an exit status |

`sbomtools/` (`compare`, `diff`, `quality`, `sbom_ops`, `sbom_profiles`, `supplier_check`, `bundle`, `sbomio`,
`schemas`, `identification`, `analyst`; still apart: `regulatory/`) works on finished SBOMs and needs no image.

The labeler, `knowledge/` and `audit/` see the image only through the protocols in `core/view.py` (`TreeView`:
the tree, reads and file lists; `FileFacts`: `elf`, `pe`, `strings`). `ScanView` and `FactCache` satisfy them;
tests/test_view_protocols.py fails when one of those packages names the classes or uses a member the protocols
do not list. Widen a protocol first, then use the member.
What the labeler takes from the detection engine (the signature database, the licence and changelog readers, a
few build-path and module constants) it imports from `compose/inputs.py` only; tests/test_compose_inputs.py fails
on any other compose import of `analyze/`. A new need goes there first.
The old module paths (`firmbom.diff`, `firmbom.known_files` ...) are gone: import the package paths.

## Layers

A package imports only from its own group or from a lower layer. Two groups in one layer do not import each
other, with the exceptions listed.

| Layer | Groups |
|---|---|
| 8 | `cli` |
| 7 | `pipeline` (`scan.py`) |
| 6 | `sbomtools` |
| 5 | `output` (with `vex_io.py`) |
| 4 | `vulns`, `applic`, `audit` |
| 3 | `compose` |
| 2 | `analyze`, `knowledge` |
| 1 | `extract` |
| 0 | `core` (with `model.py`, `tiers.py`, `package_identity.py`, `cpe_rewrites.py`, `esp_image.py`) |

Exception: `applic` may import `vulns` (applicability checks are the vulnerability engine's plug-in). `vulns`
receives them as an object and never imports `applic`.

No package imports another group's private (`_name`) members. An import placed inside a function to get
around a cycle is still an upward import and still fails the test.

The group of every module is in `GROUPS` in `tests/test_architecture.py`; a new top-level module must be added
there.

## Core

`firmbom.core` holds what every layer shares and nothing that reads an image or runs a stage:

- the model: `Node`, `Evidence`, `Candidate`, `Component`, `ScanStats`, origin constants;
- name and version helpers shared by detection, labeling and vulnerability matching (normalised names, aliases,
  version agreement, release-in-name rules, version comparators);
- licence identifiers, small text scanners, kernel-configuration parsing;
- the registry of `firmbom:*` property keys that cross a module boundary;
- one way to open a packaged data file, one way to record a failure.

Modules today:

| Module | What |
|---|---|
| `core.data` | `DATA`, the packaged data directory |
| `core.names` | `norm`, `base_name`, `ALIASES` (data/aliases.json), `meaningful_name`, `hint_in_name` |
| `core.versions` | `upstream_version`, `versions_agree`, `filename_version`, releases encoded in library names (data/so_release.json) |
| `core.vercmp` | version ordering per ecosystem (dpkg, rpm, apk, semver, generic) |
| `core.licenses` | SPDX ids, licence normalisation and combination |
| `core.textscan` | small text scanners; `parse_kv`, `parse_paragraphs` |
| `core.kernel` | which module names the kernel tree builds (data/kernel_modules.json.xz) |
| `core.elf` | a minimal ELF section reader |
| `core.identifiers` | package URLs without versions, component hashes |
| `core.signing` | loading an Ed25519 signing key (packs, bundles) |
| `core.yara_files` | which YARA rule files a list of files and directories names |
| `core.product_map` | the reviewed map from a component name to its NVD CPE, OSV package and distribution source (data/product_map.json) |
| `core.properties` | `SHARED`: the `firmbom:*` property keys more than one group uses, with what each means |

The model (`firmbom.model`, `firmbom.tiers`) and identity helpers (`package_identity`, `cpe_rewrites`) belong
to the core group (the `GROUPS` table in `tests/test_architecture.py`) and stay at their paths.

`core` is type-checked strictly (`mypy`, configured in `pyproject.toml`).

## Hand-offs

| From → to | Artifact | Format id |
|---|---|---|
| Extractor → detection | virtual tree and blobs; `tree.jsonl` | |
| Detection + knowledge → labeler | list of `Candidate` | `firmbom-candidates/1` |
| Labeler → everything after | `scan.json` | |
| Vulnerability engine → writers | findings (`firmbom vulns -o`) | |
| Knowledge → engines | packs and pack sets | `firmbom-kb/2`, `firmbom-fp/2`, `firmbom-packset/1`, `firmbom-known-files/1` |

A `Candidate`'s `properties` carry facts from detection to labeling. A key read outside the package that writes
it is part of the contract and is declared in `firmbom.core.properties` (rule A4).

## Extension points

### Extractor

A format is a `Handler` subclass in `extract/handlers/<name>.py`, listed in that module's `HANDLERS`.

- `name`, `magics` (offset within the format, magic bytes), `is_filesystem`, `isolate`, `carvable`.
- `probe(f, offset, size) -> Match | None` validates strongly: carving calls it at every magic hit.
- `extract(src, offset, length, ctx, match)` emits entries only through `ctx.add_file/add_dir/add_symlink/add_other`;
  `ctx.warn()` for recoverable problems; raise `NotThisFormat` if it is not the format.
- `ctx.meta[...]` records format facts; they reach detectors as `node.meta["format_info"]`.

### Detection engine

A detector is a function in `analyze/detectors/<name>.py`, listed in that module's `DETECTORS`:
`fn(view, facts) -> list[Candidate]`. `view` is a `ScanView` (files, filesystem roots with path lookup, glob,
read); `facts` a `FactCache` (cached ELF, PE, Mach-O and string facts per blob). A detector that raises is
recorded and the scan goes on, but a detector must not rely on that: tests/test_detector_contract.py runs every
detector over the filesystem fixtures and a written root filesystem and fails on one that raises or hands over
a malformed sighting. The rule engine runs on a rule set and strings alone (tests/test_rule_engine.py).

### Knowledge

Rules: signature entries (`data/signatures/`, one file per first letter of the id) and YARA rules (`data/rules/`), see
[RULE_AUTHORING.md](RULE_AUTHORING.md). Tables: one loader per data file. Packs: see
[KNOWLEDGE_PACKS.md](KNOWLEDGE_PACKS.md).

### Labeler

`compose.build_components` turns sightings into components through an ordered list of passes (`PASSES` in
`compose/compose.py`, after the placement loop): owners take
their files; sightings within a group agree on a release; the remaining sightings are placed into owners or
become embedded components; merges and yields; unattributed executables are grouped and classified; notices,
changelogs and shipped SBOMs corroborate; consistency checks. Product knowledge it uses comes from data tables.

What the labeler receives can be saved: `firmbom scan --dump-candidates FILE` writes the candidates in order
(`firmbom-candidates/1`, `output/candidates.py`, which also reads them back). Two dumps that agree while the SBOMs
differ put a change in labeling, not detection. `firmbom dev diff-candidates OLD NEW` lists what two dumps found
differently, and `firmbom dev compose IMAGE FILE` scans the image but hands the labeler the saved candidates (the
knowledge packs and lookups do not run): a labeler change can be tried on a dump, edited by hand if need be.

| Module | Holds |
|---|---|
| `compose/compose.py` | `Composer` (its state, `run` and the ownership passes) and `build_components` |
| `compose/passes/placement.py` | `PlacementPasses`: which component each file and sighting belongs to |
| `compose/passes/merges.py` | `MergePasses`: twin, renamed and split components folded together; weaker sightings yielding; fingerprint releases |
| `compose/passes/releases.py` | `ReleaseReaders`: a component's release read from its own files |
| `compose/passes/unowned.py` | `UnownedCode`: code no sighting claimed, grouped into components |
| `compose/passes/groups.py` | `GroupProposals`: one such group becomes a component (its files' releases, supplier, licences) |
| `compose/passes/notices.py` | `NoticePasses`: licences, notices, changelogs, declared SBOMs |
| `compose/comp.py` | `_Comp`, the component being assembled, and how its evidence pools into a release |
| `compose/purl_cpe.py` | package URLs, CPE names and the product maps they are read from |
| `compose/inputs.py` | what the labeler takes from the detection engine; the one compose module that imports `analyze/` |

### Vulnerability engine

Feeds build one SQLite database (`firmbom-vulndb/1`). Matching works per ecosystem: distribution trackers by
source package and distribution version ordering, OSV for language ecosystems, NVD CPE criteria for the rest.
Applicability checks (`applic/checks/`) return a verdict with its basis, or unknown. `vulns.match.match_all`
takes the applicability step as its `assess` parameter; `applic.match_all` passes `applic.assess`, and that is
what scans and `firmbom vulns` call.

| Module | Holds |
|---|---|
| `vulns/subject.py` | `Subject` (one component's identities), `Finding`, and how SBOM components become subjects |
| `vulns/ranges.py` | whether a version is inside an OSV range, a CVE List V5 block or an NVD CPE criterion |
| `vulns/match.py` | the `Matcher` (feed lookups per ecosystem), `match_all`, remediation and distribution inference |
| `vulns/not_assessed.py` | the components not assessed, and why |
| `vulns/dbbuild.py` | downloading the feeds and building the database |
| `vulns/db.py` | opening a database (one with another `schema` is refused) and reading its metadata |
| `vulns/kernel/` | Kbuild graph, exported symbols, patch presence, and the release a fix arrived in |

### Writers

A writer is `output/<format>.py` with a function from the scan result to a document. Output is byte-stable
and validates against its schema.

## Today's exceptions

`tests/architecture_allowlist.json` lists each import that breaks the layering. It is empty: no module imports
upward, sideways or another group's private names. It may only shrink, so it stays empty.

The labeler still reads files (through `TreeView`/`FileFacts`) and consults the signature database while
labeling, so it is "sightings and the tree in, components out", not sightings alone. Its detection services
come through `compose/inputs.py`, the one place to change if they are ever handed in by the pipeline.

Functions over 150 lines and files over 1,500 lines fail `tests/test_size_ratchet.py`. Two stay longer on
purpose, the RAR decoder loops in `extract/rarlz.py` (`_kept_on_purpose` in `tests/size_allowlist.json`).
