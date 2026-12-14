# Vulnerability matching

The vulnerability engine (`src/firmbom/vulns`, `src/firmbom/applic`).

*Moved from the README on 2026-12-13; the README links here.*

## Vulnerabilities

`firmbom` matches the SBOM against a local vulnerability database, offline:

```
firmbom vulndb update vdb/                      # download NVD, OSV, CISA KEV, EPSS (public feeds only)
                                                # into vdb/feeds and build vdb/vulndb.sqlite (or: fetch, build)
firmbom scan firmware.bin -o out/ --vulndb vdb/vulndb.sqlite
firmbom vulns out/scan.json --vulndb vdb/vulndb.sqlite --cyclonedx vex.cdx.json   # an existing SBOM (or CycloneDX)
firmbom vulns out/scan.json --vulndb vdb/new.sqlite --since prev/findings.json --changes-out changes.json
```

`firmbom vulns`, `licenses` and `diff` also take CycloneDX and SPDX 2 JSON documents other tools wrote (a
supplier's SBOM, a container scanner's).

- Distribution packages use the release's security tracker and its version ordering. Debian and Ubuntu use
  the source package and source version. Alpine uses the origin package and full revision. RPM trackers can
  list either the installed binary package or its source package. Firmbom checks the coordinates present in
  the feed. The component version and purl version describe the installed package. A finding's `version`
  is the version looked up in the advisory. `affected_versions` maps component references to installed
  versions where they differ, and supplies the corresponding CycloneDX `affects` versions.
- `firmbom:source_package` contains the source name. `firmbom:source_version` contains an independently recorded
  source version, including the release for RPM. The RPM source filename is preserved in `firmbom:rpm_sourcerpm`.
  A supplier purl can provide `upstream=name@version`. When the SBOM has no operating-system entry, it can
  identify the distribution release with a purl qualifier such as `distro=debian-12` or with `--distro`.
  The summary's `matched_osv` counts selected lookups. `osv_package_covered` and `osv_no_package_entry` show
  whether the exact package coordinate had a row in the selected ecosystem. A missing row leaves coverage unknown.
- An image without a package database still keeps Debian's `/usr/share/doc/<pkg>/changelog.Debian.gz`: its first
  entry gives the source package and exact package version of the binaries it belongs to, which makes them
  distribution packages for this lookup.
- Language packages are looked up in their ecosystem's OSV advisories. Explicit affected versions are combined
  with ranges. SemVer ranges use SemVer precedence, and PyPI ecosystem ranges use PEP 440. Unsupported range
  comparisons appear in `indeterminate_ranges` with the advisory ID and component references. Rebuild older
  vulnerability databases to recover explicit versions previously omitted from mixed OSV records.
- Everything else with a CPE and a version (binaries identified by their own strings, OpenWrt/Yocto/Buildroot
  packages, kernels, RTOSes, boot firmware) is matched against the NVD's CPE criteria and version ranges with the
  upstream version. An unspecified CPE version can use a validated component release for an upstream identity.
  Conflicting version evidence appears in `version_issues`. NVD precedence applies to comparable criteria for
  the same product, including reviewed aliases, and an established platform scope. A positive CVE List V5
  claim outside that coverage is reported with its CNA or CISA ADP source. When scoped NVD criteria disagree
  with a positive CVE List V5 claim, the `cve5_disagreements_unreported` array records the unknown assessment
  with the advisory ID, component references and claims behind the summary count of the same name.
- One vulnerable code base is one finding: a kernel's CVEs are reported on the kernel, with its module packages
  listed under `affects`, not repeated per module.
- A component without a version is not matched: its exposure is unknown, not none. The summary counts them.
- Kernel configuration VEX: when the image carries its kernel configuration (`CONFIG_IKCONFIG` inside the
  kernel or `configs.ko`, `/boot/config-*`, a `.config`), kernel CVEs whose code that configuration does not build
  are marked `not_affected` (justification `code_not_present`) with the reason, for example
  `net/bluetooth/hci_core.c: built only with CONFIG_BT, which the kernel configuration leaves off`. The Linux
  kernel CNA names the source files each fix touches; which options build each file comes from the kernel's
  Kbuild Makefiles (a map of twelve kernel series, 3.10 to 6.12, shipped with firmbom; `firmbom vulndb
  kernel-gates linux-*.tar.xz` regenerates it). A CVE is marked only when every compiled file it names is left
  out; conditionals in the Makefiles are ignored, which can only keep a finding, never drop one. Code for another
  architecture (`arch/x86/...` on an ARM kernel) is not present either. `firmbom vulns --kernel-config FILE`
  applies a configuration to an SBOM from elsewhere.

Triage carries over and gates builds:

```
firmbom scan fw-1.1.bin -o out/ --vulndb vulndb.sqlite --vex reviewed-1.0.cdx.json --fail-on high --fail-on-kev
```

`--vex` applies decisions from CycloneDX to explicit affected component references and supplied
versions. Each decision applies to the matching reference, including when an advisory affects
several packages. A statement that would suppress a finding (`not_affected`, `false_positive`, `resolved`) must
name the build it was made for: what each format must match is

| Format | Must match | Hashes |
|---|---|---|
| CycloneDX VEX | the vulnerability, the `affects` reference, and a version (`affects[].versions`, else the reference's purl version) | compared when the statement's component names them |
| OpenVEX | the vulnerability, the product's package URL and its version | compared when the product names them |
| CSAF | the vulnerability, the product's purl and version | compared when the product names them |
| Yocto `cve-summary.json` | the recipe name and version (a `-rN` revision is accepted) | — |

A bare reference with neither a version nor a package URL is not tied to a build and does not suppress; it is
listed as not carried over with the reason, like any mismatch. `--fail-on` and `--fail-on-kev` exit with status 3
when an affected finding meets the policy. A scan using these options or `--vex` requires `--vulndb`. The `vulns` and `licenses`
commands accept firmbom scan JSON, CycloneDX JSON and SPDX 2 JSON.

A CVE the NVD has not analysed yet is matched through the CNA's own CPEs and version ranges (`affected` data in the
feed); NVD criteria for another runtime (`target_sw` node.js, windows, ...) are not matched against native code. A
Yocto build's `cve-summary.json` (cve-check) is accepted by `--vex`: CVEs its recipes patch (backports) are resolved;
an `Ignored` CVE takes the justification its reason states (`not-applicable-config`: requires configuration,
`not-applicable-platform`: requires environment, `cpe-incorrect`: not affected, `fixed-version`,
`backported-patch`, `cpe-stable-backport`: resolved), and an ignore reason firmbom does not know stays in triage. On Alpine, CVEs the secdb never mentions are looked up in the NVD at the upstream
version and the ones it states stay with the tracker. `--fail-on-unrated` also fails the gate on findings with no
severity (advisories the NVD has not scored).

Continuous monitoring: `firmbom vulns SBOM --vulndb NEW --since FILE` re-matches a stored SBOM against a newer
database and reports only what changed since an earlier run. `FILE` is a `firmbom vulns -o` findings file or a
scan.json. Findings are keyed by vulnerability id, component name and version; the report lists `new` findings,
`resolved` ones, and `changed` ones with the old and new value of each field that moved (severity, CVSS score,
KEV, EPSS, VEX status, fixed release, and for a finding on several installed copies `copies` and `active_copies`:
a new unsuppressed copy of a known finding is a change to act on). Unchanged findings are counted only. `--changes-out FILE` writes the report
as sorted JSON that is byte-identical for identical inputs, and records the database identity of both runs. One
SBOM per call. `--since` exits with status 5 when a new or changed finding is not marked not affected (a failed
`--fail-on` policy still exits 3).

VEX documents are also written as OpenVEX 0.2.0 and CSAF 2.0 (`scan -f openvex csaf`, or `vulns -f openvex|csaf
--vex-out FILE`). `--vex` and `--previous` accept any of the three formats (CycloneDX VEX, OpenVEX, CSAF). A
decision applies only when the vulnerability, the product's package URL and its version match, and when the
statement names hashes, the component's hashes agree; otherwise it is listed as not carried over with the reason.
`--previous` continues an earlier document's revision: the version rises only when a statement changed.

Status of a finding without a triage decision, the same in all three formats:

- a version is established and inside the advisory's range: `affected`, with `Update to <fixed>` or
  `No fixed version is known; assess exposure`;
- no version is established (candidate releases from fingerprints, or none): `under_investigation` (CycloneDX
  `in_triage`), with the reason, for example `matched on candidate versions 1.2, 1.3; release not determined`.
  Its range says nothing about exposure, so no status is claimed.

Findings carry the CVSS rating, CWEs, advisory identifiers, CISA KEV status and EPSS score when available.
In JSON, `fixed` and `fixed_in` give the fix version. `fix_basis` is `published` for a release stated by a
source, such as an OSV `fixed` event or a distro tracker's fixed version. `fix_basis` is `range_end` when the
version comes from an exclusive affected-range boundary, such as NVD's `versionEndExcluding`. Findings also
carry this inferred boundary in `range_end`. NVD and CVE List V5 findings with published fixes retain
`fixed_evidence: "published"` for compatibility. CycloneDX recommendations, OpenVEX actions, and CSAF
vendor fixes describe the basis of an inferred version. CycloneDX also writes `firmbom:vuln:range_end`,
and CSV includes the version in its existing `fixed` and `fixed_in` columns.
Remediation prefers upgrade targets on the current branch. The `clears` count reflects a fresh evaluation of
the package or product's relevant claims at that target. An affected or indeterminate claim prevents clearance.
`without_fix` counts open advisories with neither a fix version nor an upper bound on the affected range.
A finding can have an upper bound (`has_upper_bound: true`) without identifying a usable upgrade version.
NVD files many projects under several vendor names
(`json-c` and `json-c_project`, `kernel:util-linux`, `samba:ppp`); a reviewed list of those
(`data/cpe_vendor_aliases.json`) is matched as one project.
The database is a single SQLite file (`firmbom-vulndb/1`); building it from all feeds takes about ten minutes.
