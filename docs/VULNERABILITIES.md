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

- Packages a distribution installed (`pkg:deb`, `pkg:apk`) are looked up in that release's security tracker
  (OSV `Debian:12`, `Ubuntu:24.04:LTS`, `Alpine:v3.20`) by source package and full version, with dpkg/apk version
  ordering. The tracker knows the distribution's backported fixes, so the NVD's upstream ranges are not applied
  to them. In another tool's SBOM the source package is the purl's `upstream` qualifier, and when the document
  lists no operating system the release is the purls' `distro` qualifier (`distro=debian-12`), or `--distro`.
- An image without a package database still keeps Debian's `/usr/share/doc/<pkg>/changelog.Debian.gz`: its first
  entry gives the source package and exact package version of the binaries it belongs to, which makes them
  distribution packages for this lookup.
- Language packages (`pypi`, `npm`, `golang`, `cargo`, `maven`, `gem`, `composer`, `nuget`, `hex`, `pub`) are
  looked up in their ecosystem's OSV advisories.
- Everything else with a CPE and a version (binaries identified by their own strings, OpenWrt/Yocto/Buildroot
  packages, kernels, RTOSes, boot firmware) is matched against the NVD's CPE criteria and version ranges with the
  upstream version. Criteria that name every version of a product are not reported (the NVD's way of saying it
  does not know), and a snapshot version with no number cannot fall into a range.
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
several packages. `--fail-on` and `--fail-on-kev` exit with status 3 when an affected finding meets
the policy. A scan using these options or `--vex` requires `--vulndb`. The `vulns` and `licenses`
commands accept firmbom scan JSON, CycloneDX JSON and SPDX 2 JSON.

A CVE the NVD has not analysed yet is matched through the CNA's own CPEs and version ranges (`affected` data in the
feed); NVD criteria for another runtime (`target_sw` node.js, windows, ...) are not matched against native code. A
Yocto build's `cve-summary.json` (cve-check) is accepted by `--vex`: CVEs its recipes patch (backports) are resolved,
those it ignores are not affected. On Alpine, CVEs the secdb never mentions are looked up in the NVD at the upstream
version and the ones it states stay with the tracker. `--fail-on-unrated` also fails the gate on findings with no
severity (advisories the NVD has not scored).

Continuous monitoring: `firmbom vulns SBOM --vulndb NEW --since FILE` re-matches a stored SBOM against a newer
database and reports only what changed since an earlier run. `FILE` is a `firmbom vulns -o` findings file or a
scan.json. Findings are keyed by vulnerability id, component name and version; the report lists `new` findings,
`resolved` ones, and `changed` ones with the old and new value of each field that moved (severity, CVSS score,
KEV, EPSS, VEX status, fixed release). Unchanged findings are counted only. `--changes-out FILE` writes the report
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

Each finding carries the CVSS rating, CWEs, the advisories that state it, the release that fixes it, CISA KEV
status and the EPSS score. They are written to CycloneDX 1.6 `vulnerabilities` (with `affects` and
`recommendation`), `scan.json`, `vulnerabilities.csv` (`firmbom vulns --csv FILE`) and the HTML report
(sortable, filterable by severity and known exploitation). A remediation list per component gives its open
vulnerabilities, the newest fix on its release branch (a 5.10 kernel's 5.10.x fix, with the CVEs fixed only on a
newer branch counted apart) and the CVEs that have no fix yet. NVD files many projects under several vendor names
(`json-c` and `json-c_project`, `kernel:util-linux`, `samba:ppp`); a reviewed list of those
(`data/cpe_vendor_aliases.json`) is matched as one project.
The database is a single SQLite file (`firmbom-vulndb/1`); building it from all feeds takes about ten minutes.
