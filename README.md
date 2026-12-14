# firmbom

Software composition analysis for **embedded firmware images**. Give it a flash dump, an update package, a
vendor release archive or an extracted root filesystem (Linux, Android, QNX, RTOS, AUTOSAR ECU flash, bare
metal). It writes an SBOM that lists both the **open-source** and the **proprietary** software inside, with
evidence for every entry, and can match that SBOM against vulnerability databases offline.

## Quick start

Python 3.10 or newer, on Windows, Linux and macOS. firmbom itself is Python; a few dependencies are native
extensions (Capstone, yara-python, pyahocorasick) that install from prebuilt wheels on the common platforms and
need a C toolchain where no wheel exists:

```
pip install -e .                 # pip install -e .[dev] for the tests
firmbom scan firmware.bin -o out/
firmbom vulndb update vdb/       # download the public feeds and build vdb/vulndb.sqlite (about ten minutes)
firmbom vulns out/scan.json --vulndb vdb/vulndb.sqlite --cyclonedx out/vex.cdx.json
firmbom compare reference.cdx.json out/sbom.cdx.json   # recall and version accuracy against a known SBOM
firmbom formats                  # the container and filesystem formats it unpacks
```

## What you get

| File | Contents |
|---|---|
| `sbom.cdx.json` | CycloneDX 1.6: components with evidence and occurrences, dependencies, vulnerabilities when matched |
| `sbom.spdx.json` | SPDX 2.3 |
| `scan.json` | everything firmbom knows: components, file owners, images, coverage, hardening, credentials, findings |
| `report.html` | a self-contained report for people |
| `tree.jsonl` | every extracted file with its hash and the component that owns it |

A scan also says what it could not look at (containers not extracted, limits hit, unexplained bytes), and prints
an `incomplete:` line when it is partial.

## How it works

```
 image ──► extract ──► detect ──► label ──► vulnerabilities ──► write
              │           ▲   ▲                    ▲
              │           │   └── knowledge: rules, packs, indexes
              └── tree ───┘
```

1. **Extract** (`src/firmbom/extract`) unpacks every container recursively into a virtual file tree. One handler
   per format; third-party parsers run in a separate process with a timeout; bytes nothing explains are kept as
   gaps and scanned too. See [docs/FORMATS.md](docs/FORMATS.md).
2. **Detect** (`src/firmbom/analyze`, `knowledge`) reads facts (package databases, ELF/PE/Mach-O metadata,
   build paths, version strings, symbols, certificates) and turns each into a *sighting* with evidence. Rules and
   knowledge packs add sightings by signature, fingerprint or exact content. See [docs/DETECTION.md](docs/DETECTION.md).
3. **Label** (`src/firmbom/compose`) merges sightings into components: one name, one version, the files each
   owns, open-source or proprietary, PURL and CPE. Code nothing identifies is still listed, grouped, so
   proprietary software is never dropped silently.
4. **Vulnerabilities** (`src/firmbom/vulns`, `applic`) match components against distribution trackers, OSV and the
   NVD, and decide applicability from the image (kernel configuration, patches, build features). This works on
   any CycloneDX or SPDX SBOM, not only firmbom's. See [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md).
5. **Write** (`src/firmbom/output`) the documents above, plus OpenVEX and CSAF.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the modules, their layers and the hand-off between them.

## Modules

| Module | Path | Input → output | To add something | Contract |
|---|---|---|---|---|
| Extractor | `extract/` | image → file tree | a `Handler` in `extract/handlers/` | [FORMATS](docs/FORMATS.md), [CONTRIBUTING](docs/CONTRIBUTING.md#a-format) |
| Detection engine | `analyze/` | tree → sightings | a detector in `analyze/detectors/` | [DETECTION](docs/DETECTION.md), [CONTRIBUTING](docs/CONTRIBUTING.md#a-detector) |
| Knowledge | `knowledge/`, `data/`, packs | tree → sightings by lookup | a rule, a table or a pack | [RULE_AUTHORING](docs/RULE_AUTHORING.md), [KNOWLEDGE_PACKS](docs/KNOWLEDGE_PACKS.md) |
| Labeler | `compose/` | sightings → components | a pass (an entry in `PASSES`) | [ARCHITECTURE](docs/ARCHITECTURE.md#labeler) |
| Vulnerability engine | `vulns/`, `applic/` | SBOM + database → findings | a feed, a comparator, a check | [VULNERABILITIES](docs/VULNERABILITIES.md) |
| Audit | `audit/` | tree → hardening, credentials, secrets | an overview | [AUDIT](docs/AUDIT.md) |
| Writers | `output/` | result → documents | a format | [ARCHITECTURE](docs/ARCHITECTURE.md#writers) |
| SBOM tools | `sbomtools/` | finished SBOMs → reports | a command | [SBOM_TOOLS](docs/SBOM_TOOLS.md) |

Each module is held to its layer by `tests/test_architecture.py` and to its hand-offs by contract tests (view
protocols, `compose/inputs.py`, the detector contract, the rule engine on strings alone). `firmbom dev compose`
and `firmbom dev diff-candidates` test a labeler or detection change on a saved candidates dump. The rework is
recorded in [docs/plans/ARCHITECTURE_PLAN.md](docs/plans/ARCHITECTURE_PLAN.md).

## Knowledge: rules and packs

Product knowledge lives in data, not code: signature rules (`src/firmbom/data/signatures/`), YARA rules
(`src/firmbom/data/rules/`), name and CPE tables, and knowledge packs (known-file databases, fingerprints) that a
scan picks by the image's distribution and architecture.

```
firmbom kb pull https://example.org/firmbom-kb/packset.json --pubkey kb-signing.pub   # install packs
firmbom kb list                                                                       # what is installed
firmbom scan firmware.bin -o out/ --yara-rules my-rules/                              # extra rules, one scan
```

The scan output lists every pack and rule file it used, by hash. See [docs/KNOWN_FILES.md](docs/KNOWN_FILES.md),
[docs/KNOWLEDGE_PACKS.md](docs/KNOWLEDGE_PACKS.md) and [docs/RULE_AUTHORING.md](docs/RULE_AUTHORING.md).

## How accurate is it

Latest scores from [bench/ledger.jsonl](bench/ledger.jsonl), generated by `python tools/accuracy_table.py --write`.
Truth never comes from firmbom: it comes from package managers run inside the original image, build manifests,
construction, or distribution security trackers ([bench/README.md](bench/README.md)). Tuning scores are what the
work was tuned on; held-out scores, when present, are not.

<!-- accuracy:start -->
| Measure | Value | Split | Commit | Date |
|---|---|---|---|---|
| Linux distribution images, package database removed: packages named with the right version (`A.name_version_recall`) | 79.2% | tuning | `dc9f244d` | 2026-12-11 |
| ... of those, reported with a wrong version (`A.wrong_rate`) | 8.8% | tuning | `dc9f244d` | 2026-12-11 |
| OpenWrt and Buildroot images: packages with the right version (`B.name_version_recall`) | 96.7% | tuning | `38700069` | 2026-12-11 |
| ... reported with a wrong version (`B.wrong_rate`) | 1.6% | tuning | `38700069` | 2026-12-11 |
| Static stripped programs: linked libraries found (`C.component_recall`) | 94.0% | tuning | `6ef21483` | 2026-12-11 |
| ... with the exact release (`C.exact_version`) | 88.6% | tuning | `6ef21483` | 2026-12-11 |
| RTOS builds (Zephyr, ESP-IDF): modules found (`D.module_recall`) | 77.5% | tuning | `191059b4` | 2026-12-13 |
| ... with a wrong version (`D.wrong_rate`) | 0.0% | tuning | `191059b4` | 2026-12-13 |
| Vulnerabilities on distribution images: tracker CVEs found (`F.recall`) | 98.9% | tuning | `de0458f1` | 2026-12-10 |
| ... findings that are right (`F.precision`) | 99.1% | tuning | `de0458f1` | 2026-12-10 |
| Linux distribution images, package database removed: packages named with the right version, with knowledge packs installed (`A.name_version_recall+packs`) | 95.2% | tuning | `605e23f4` | 2026-12-11 |
| ... of those, reported with a wrong version, with knowledge packs installed (`A.wrong_rate+packs`) | 2.1% | tuning | `605e23f4` | 2026-12-11 |
<!-- accuracy:end -->

## Rules of the project

- **Never crash on input.** Hostile or truncated data gives a recorded warning, never an exception.
- **Evidence for every claim**, with the method, the location and the text seen.
- **Abstain before guessing.** A version without direct evidence is a range or a lead, not an answer.
- **Deterministic.** The same input gives the same documents, byte for byte.
- **Knowledge in data, not code.** Detection code is per format or metadata kind.
- **Layers are enforced.** A module imports only from the layers below it; tests fail otherwise.

The full list, and the check that enforces each rule: [docs/RULES.md](docs/RULES.md). How to contribute:
[docs/CONTRIBUTING.md](docs/CONTRIBUTING.md).

## Limits

- Some proprietary container formats (encrypted or vendor-signed update packages), RAR PPMd and RAR 1.x data
  (decoded only through an `unrar`/`7z` on PATH), UPX unpacking, 7z BCJ2, Inno Setup's x86 call filter, and
  compact DEX are not decoded; they are listed as unextracted with the reason.
- Bare-metal and RTOS images without symbols are identified by strings and markers only; a component whose code
  carries no identifying text is reported as an unidentified group, not guessed.
- Without a package database or a known-file database, a binary that states no release (most X11, PAM and
  Kerberos libraries, for example) is reported by name with its ABI version and version floor, not with a
  release: on a Debian-family image stripped of its package database, about a third of the packages that ship
  binaries are in this position.
- Versions come from what the binary says; a distribution's package revision is kept as the component version
  and the upstream version is used for the CPE.

## Documentation

| Page | Contents |
|---|---|
| [ARCHITECTURE](docs/ARCHITECTURE.md) | modules, layers, hand-offs, extension points |
| [RULES](docs/RULES.md) | the engineering rules and how each is enforced |
| [CONTRIBUTING](docs/CONTRIBUTING.md) | adding a format, detector, lookup, rule, feed or writer; the gates |
| [FORMATS](docs/FORMATS.md) | what the extractor opens; deep extraction with unblob and Binwalk |
| [DETECTION](docs/DETECTION.md) | what the detection engine reads; composition |
| [KNOWN_FILES](docs/KNOWN_FILES.md), [KNOWLEDGE_PACKS](docs/KNOWLEDGE_PACKS.md) | identities by exact content; packs |
| [RULE_AUTHORING](docs/RULE_AUTHORING.md), [YARA_RULES](docs/YARA_RULES.md) | writing signature and YARA rules |
| [VULNERABILITIES](docs/VULNERABILITIES.md) | matching, VEX, applicability, monitoring |
| [SBOM_TOOLS](docs/SBOM_TOOLS.md) | licences, quality, diff, compare |
| [AUDIT](docs/AUDIT.md) | hardening, accounts and credentials |
| [bench/README](bench/README.md) | how accuracy is measured |
| Plans | [architecture](docs/plans/ARCHITECTURE_PLAN.md), [accuracy](docs/ACCURACY_PLAN.md), [applicability](docs/APPLICABILITY_PLAN.md) ([results](docs/APPLICABILITY_RESULTS.md)), [knowledge base](docs/KNOWLEDGE_BASE_PLAN.md), [vendor clusters](docs/VENDOR_CLUSTER_NAMES.md), [coverage vs. commercial tools](docs/COVERAGE.md) |
