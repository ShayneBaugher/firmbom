# Working with SBOMs

Commands that read finished SBOMs: licences, quality, diff, compare.

*Moved from the README on 2026-12-13; the README links here.*

## Licence compliance

```
firmbom licenses out/scan.json --json licenses.json --notices THIRD-PARTY-NOTICES.md
```

Each component's declared licences become one SPDX expression and a category: permissive, weak copyleft (LGPL,
MPL, EPL; GPL with a linking exception), strong copyleft (GPL), network copyleft (AGPL), proprietary or unknown.
`OR` lets the distributor choose the least demanding licence, `AND` adds them up. The analysis lists the
obligations per category, flags GPL-3.0-family code (installation information for user products), Apache-2.0
NOTICE files and advertising clauses, and reports potential conflicts along the dependency graph: proprietary code
depending on a GPL library, GPL-2.0-only code depending on an Apache-2.0, (L)GPL-3.0 or OpenSSL-licensed library.
The scan writes the same analysis to `scan.json` (`license_compliance`) and the HTML report; `--notices` writes
an attribution file of the open-source components.

A licence policy for CI: `--fail-on-category network-copyleft unknown` and `--deny "GPL-3.0*" "AGPL-*"` exit with
status 3 and list the components that break it. A denied licence counts only when the expression cannot avoid it
(`MIT OR GPL-3.0-only` passes), and a licence with a runtime or linking exception (libgcc's
`GPL-3.0-or-later WITH GCC-exception-3.1`) matches only a pattern that names an exception (`"GPL-3.0* WITH *"`).

## SBOM quality

```
firmbom quality out/sbom.cdx.json --json quality.json --min-score 90
```

Scores a CycloneDX or SPDX JSON document, firmbom's or one a supplier delivered, against the NTIA minimum
elements: supplier, name, version, a unique identifier (purl, CPE or SWID) and dependency relationships per
component, author and timestamp per document. It prints the coverage of each element (plus licence and hash,
beyond the minimum), the components missing them, and whether the document meets the minimum; `--min-score`
exits with status 3 below the given score (the mean coverage of the five component elements).

## Release diff

```
firmbom diff out-1.0/scan.json out-1.1/scan.json --markdown changes.md --json changes.json
```

Lists the components a release added, removed, upgraded and downgraded (a component is its package type and
name across releases), and compares vulnerability results when both inputs include assessments. Distribution
versions use their package manager's ordering. A version change across different schemes is listed as `changed`.
Findings that disappear
without evidence of removal or an applicable fixed version are listed as no longer reported.
A finding counts as fixed only between two complete scans assessed with the same vulnerability database
(`summary.comparable`); a partial scan's missing findings may be lost visibility, not fixes. A finding whose
component left the image is listed apart (`vulnerabilities_removed_with_component`): removal, not remediation.
CycloneDX documents with a `vulnerabilities` list work as inputs too.

## Measuring accuracy

```
firmbom compare reference.cdx.json out/sbom.cdx.json --min-recall 0.9 --min-precision 0.8 --min-version-exact 0.9
```

`compare` reports two views. The lenient one (`recall`, `version_accuracy_of_found`) lets one of our components
answer several reference rows and counts a version prefix as agreement. The strict one is a one-to-one assignment,
best pairs first: `recall_strict`, `precision` (every component of ours that no reference row claims counts against
it), `f1`, the exact and the prefix share of versions, and whether CPE vendor:product and purl names agree with the
reference. The `--min-*` options exit with status 3 below a floor, for CI. A package database's own SBOM measures
parsing, not detection: use a reference whose truth is independent of what the scan reads (a package list for an
image whose database was removed, a build manifest, a hand-assessed set).

`--partition tune|heldout` scores a stable hash split of the component names: tune signatures and rules against the
four fifths, and check the held-out fifth to see whether a gain carries over to names nobody looked at.

A scan states what it could not look at: `scan.json` has `completeness` (containers not extracted, carved containers
that failed to unpack, limits hit, UPX-packed executables, unexplained bytes and how many of them look encrypted or
compressed) and `carve_failures`, and the command prints an `incomplete:` line. Components inside those containers are not in the SBOM.
