"""Command line interface."""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Any

from .. import __version__

# the subcommands' handlers, one module per command family; bound here under their old names
from .scan import (EXIT_INCOMPLETE, FORMATS, _cmd_scan, _expand_formats, _hardening_policy, _identification_line,
                   _incomplete)  # noqa: F401
from .vulns import (EXIT_CHANGED, _SEV_ORDER, _cmd_vex_patches, _cmd_vulndb, _cmd_vulns, _load_vex, _policy,
                    _policy_args, _previous_state, _sbom_components, _sbom_reference_time, _vuln_line, _vulndb_problem)  # noqa: F401
from .kb import (_cmd_kb, _cmd_kb_add, _cmd_kb_convert, _cmd_kb_fetch, _cmd_kb_fp_convert, _cmd_kb_info, _cmd_kb_list,
                 _cmd_kb_manifest, _cmd_kb_pull, _cmd_kb_update, _cmd_kb_verify, _cmd_kb_verify_manifest,
                 _cmd_yara_check, _cmd_yara_export, _deprecated, _pack_dir)  # noqa: F401
from .dev import _cmd_dev_compose, _cmd_dev_diff_candidates
from .sbom import (_cmd_bundle, _cmd_bundle_verify, _cmd_compare, _cmd_compliance_report, _cmd_diff, _cmd_formats,
                   _cmd_licenses, _cmd_quality, _cmd_sbom)  # noqa: F401


def _add_scan(sub: Any) -> None:
    s = sub.add_parser("scan", help="scan a firmware image (file) or an extracted root filesystem (directory)")
    s.add_argument("image")
    s.add_argument("-o", "--output", default="firmbom-out", help="output directory")
    # spdx3, openvex and csaf are written only when asked for (openvex and csaf need --vulndb)
    s.add_argument("-f", "--format", nargs="+", default=FORMATS, choices=FORMATS + ["spdx3", "openvex", "csaf", "all"],
                   help="outputs to write; spdx3 (SPDX 3.0.1 JSON-LD, sbom.spdx3.json), openvex and csaf (VEX "
                        "documents) are written only when asked for")
    s.add_argument("--cdx-version", default="1.6", choices=["1.6", "1.7"],
                   help="CycloneDX specification version of sbom.cdx.json (default 1.6)")
    s.add_argument("-w", "--workdir", help="extraction work directory (default: temporary, deleted afterwards)")
    s.add_argument("--keep-work", action="store_true", help="keep the extraction work directory")
    s.add_argument("--timeout", type=float, help="per-container extraction timeout in seconds (default 1800)")
    s.add_argument("--max-depth", type=int, help="maximum nesting depth (default 16)")
    s.add_argument("--deep-extract", action="store_true", help="try optional unblob and Binwalk v3 on unresolved firmware")
    s.add_argument("--max-bytes", type=float, help="maximum total extracted size in GiB (default 64)")
    s.add_argument("--no-isolate", action="store_true", help="run all parsers in-process (faster, less robust)")
    s.add_argument("--base", action="append", metavar="PATH", default=[],
                   help="a file, or a directory of files, that may hold the base image of an incremental Android "
                        "payload.bin (found by its hash, as for a file beside the input); repeatable")
    s.add_argument("--oci-merged-view", action="store_true",
                   help="docker/OCI image archives: also list the merged root file system under merged/<n>/ (layers stay)")
    s.add_argument("--timings", action="store_true",
                   help="include wall-clock durations in scan.json (outputs are otherwise byte-reproducible; "
                        "the document timestamp is SOURCE_DATE_EPOCH or the input's modification time)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=_cmd_scan)
    s.add_argument("--known-files", nargs="+", metavar="DB",
                   help="known-file databases (firmbom kb build): identify files by content hash")
    s.add_argument("--fingerprint-pack", metavar="FILE",
                   help="feature fingerprint pack used instead of the bundled one: a firmbom-fp/2 database "
                        "(firmbom kb fp-convert) or a JSON pack (tools/build_fingerprints.py); also FIRMBOM_FP_PACK")
    s.add_argument("--pack-dir", metavar="DIR",
                   help="pack store (firmbom kb pull/add): its known-file packs that match the image are used "
                        "(default: FIRMBOM_PACK_DIR, else %%LOCALAPPDATA%%\\firmbom\\packs)")
    s.add_argument("--no-packs", action="store_true",
                   help="do not load the pack store (--known-files databases still load)")
    s.add_argument("--yara-rules", nargs="+", metavar="PATH",
                   help="YARA rule files or directories (.yar) whose rules name components: meta name, version "
                        "regex, cpe, license, origin; or extends=<signature id> (see docs/YARA_RULES.md)")
    s.add_argument("--dump-candidates", metavar="FILE",
                   help="also write the sightings the labeler received (firmbom-candidates/1), to tell a detection "
                        "change from a labeling change")
    s.add_argument("--replay-candidates", metavar="FILE",
                   help="(developer) label these saved sightings (a --dump-candidates file) instead of the "
                        "knowledge packs' and lookups'; see firmbom dev compose")
    s.add_argument("--analyst-identities", metavar="FILE",
                   help="analyst-confirmed identities (firmbom-analyst-identities/1): a file whose SHA-256 has an entry "
                        "is reported under that identity, basis analyst-confirmed; the scan records the entries' digest")
    s.add_argument("--openwrt-index", nargs="+", metavar="FILE",
                   help="extra OpenWrt file-list packs (tools/build_openwrt_index.py --scope tree), loaded after the "
                        "bundled pack and FIRMBOM_OPENWRT_INDEX; the scan records the pack hash it used")
    s.add_argument("--sdk-map", nargs="+", metavar="FILE",
                   help="extra SDK component map packs (tools/build_sdk_maps.py), loaded after the bundled pack and "
                        "FIRMBOM_SDK_MAP; the scan records the pack hash it used")
    s.add_argument("--code-pack", nargs="+", metavar="FILE",
                   help="extra code-level reference packs (tools/build_code_pack.py), loaded after the bundled pack "
                        "and FIRMBOM_CODE_PACK")
    s.add_argument("--no-code-pack", action="store_true",
                   help="do not load the bundled code-level reference pack (FIRMBOM_CODE_PACK packs still load)")
    s.add_argument("--debuginfod", nargs="+", metavar="URL",
                   help="identify ELF files by build ID through these debuginfod servers (e.g. "
                        "https://debuginfod.ubuntu.com). Sends the build IDs to the servers: public builds only")
    s.add_argument("--debuginfod-cache", metavar="FILE", help="JSON cache of debuginfod answers (reused by later scans)")
    s.add_argument("--vulndb", metavar="FILE",
                   help="match the components against this vulnerability database (firmbom vulndb build); offline")
    s.add_argument("--unidentified", metavar="FILE",
                   help="write every executable that no confirmed or likely component explains, ranked by exposure "
                        "then size (JSON; CSV when FILE ends in .csv). scan.json keeps only the first 200")
    _policy_args(s)
    from ..scan import HARDENING_REQUIREMENTS
    s.add_argument("--require-hardening", nargs="+", metavar="MITIGATION", choices=sorted(HARDENING_REQUIREMENTS),
                   help="exit with status 3 when an ELF program or library lacks one of these mitigations ("
                        + ", ".join(sorted(HARDENING_REQUIREMENTS)) + "; pie applies to programs only). A binary "
                        "that cannot show a mitigation (a stripped static program) is reported as unknown, not failed")


def _add_vulndb(sub: Any) -> None:
    vd = sub.add_parser("vulndb", help="local vulnerability database: NVD, OSV (distribution trackers, language "
                                       "ecosystems), CISA KEV, EPSS")
    vsub = vd.add_subparsers(dest="vulndb_cmd", required=True)
    vf = vsub.add_parser("fetch", help="download the public feeds into a directory (nothing about any image is sent)")
    vf.add_argument("dir")
    vf.add_argument("--ecosystems", nargs="+", metavar="ECO", help="OSV ecosystems (default: distributions and "
                                                                    "language package managers)")
    vf.add_argument("--no-nvd", action="store_true")
    vf.add_argument("--no-kev", action="store_true")
    vf.add_argument("--no-epss", action="store_true")
    vf.add_argument("--no-exploitdb", action="store_true", help="skip ExploitDB's files_exploits.csv")
    vf.add_argument("--no-msf", action="store_true", help="skip Metasploit's module metadata")
    vf.add_argument("--no-eol", action="store_true", help="skip endoflife.date release cycles")
    vf.add_argument("--cve5", action="store_true", help="also download the CVE List V5 bundle of the latest release "
                                                        "(about 0.7 GB)")
    vb = vsub.add_parser("build", help="build the database file from downloaded feeds")
    vb.add_argument("-o", "--output", default="vulndb.sqlite")
    vb.add_argument("--feeds", metavar="DIR", help="a directory filled by `firmbom vulndb fetch`")
    vb.add_argument("--nvd", nargs="+", metavar="FILE", help="NVD CVE JSON 2.0 dumps (.json, .json.xz, .json.gz)")
    vb.add_argument("--osv", nargs="+", metavar="ZIP", help="OSV ecosystem dumps (<ecosystem>/all.zip)")
    vb.add_argument("--kev", metavar="FILE", help="CISA known_exploited_vulnerabilities.json")
    vb.add_argument("--epss", metavar="FILE", help="FIRST EPSS scores CSV (.csv or .csv.gz)")
    vb.add_argument("--exploitdb", metavar="FILE", help="ExploitDB files_exploits.csv")
    vb.add_argument("--msf", metavar="FILE", help="Metasploit modules_metadata_base.json")
    vb.add_argument("--eol", metavar="FILE", help="endoflife.date release cycles (eol.json written by fetch)")
    vb.add_argument("--cve5", metavar="FILE", help="CVE List V5 release bundle (all CVEs zip, as published)")
    vb.add_argument("-v", "--verbose", action="store_true")
    vu = vsub.add_parser("update", help="download the feeds into DIR/feeds and build DIR/vulndb.sqlite")
    vu.add_argument("dir")
    vu.add_argument("-v", "--verbose", action="store_true")
    vi = vsub.add_parser("info", help="what a database holds")
    vi.add_argument("db")
    vk = vsub.add_parser("kernel-gates", help="regenerate the kernel Makefile option map (kernel configuration VEX) "
                                              "from kernel source tarballs (linux-6.1.tar.xz ...)")
    vk.add_argument("tarballs", nargs="+")
    vk.add_argument("-o", "--output", help="output file (default: the packaged data file)")
    vd.set_defaults(fn=_cmd_vulndb)


def _add_vulns(sub: Any) -> None:
    vm = sub.add_parser("vulns", help="match an existing SBOM (firmbom scan.json, CycloneDX or SPDX JSON) against the "
                                      "vulnerability database")
    vm.add_argument("sbom")
    vm.add_argument("--vulndb", required=True, metavar="FILE")
    vm.add_argument("-o", "--output", metavar="FILE", help="write the findings as JSON")
    vm.add_argument("--cyclonedx", metavar="FILE", help="write the findings as a CycloneDX vulnerability document (VEX)")
    vm.add_argument("--csv", metavar="FILE", help="write the findings as CSV (one row per vulnerability and component)")
    vm.add_argument("-f", "--format", choices=["openvex", "csaf"], help="write the findings as a VEX document in this "
                                                                       "format (with --vex-out)")
    vm.add_argument("--vex-out", metavar="FILE", help="the VEX document written by -f/--format")
    vm.add_argument("--previous", nargs="+", metavar="FILE", help="earlier VEX documents (OpenVEX, CSAF or CycloneDX) "
                                                                   "for this product set: their decisions are "
                                                                   "inherited where version and hashes match, and the "
                                                                   "document's version and revision history continue "
                                                                   "from them")
    vm.add_argument("--distro", metavar="ID:VERSION", help="the image's distribution when the SBOM does not say "
                                                           "(debian:12, ubuntu:24.04, alpine:3.20)")
    vm.add_argument("--since", metavar="FILE", help="an earlier findings file (firmbom vulns -o, or a scan.json) for "
                                                    "this SBOM: report only what is new, resolved or changed since it. "
                                                    "Exit status 5 when there are new or changed findings not marked "
                                                    "not affected (3 for a failed policy still takes precedence)")
    vm.add_argument("--changes-out", metavar="FILE", help="write the change report of --since as JSON (sorted, "
                                                         "byte-identical for identical inputs)")
    vm.add_argument("--limit", type=int, default=25, help="findings to print")
    _policy_args(vm)
    vm.add_argument("--kernel-config", nargs="+", metavar="FILE", help="the image's kernel .config (when the SBOM is "
                                                                     "not a firmbom scan.json that recorded it)")
    vm.set_defaults(fn=_cmd_vulns)


def _add_kb(sub: Any) -> None:
    k = sub.add_parser("kb", help="known-file database: learn file hash -> package from images with a package database")
    ksub = k.add_subparsers(dest="kb_cmd", required=True)
    kb = ksub.add_parser("build", help="scan images and record the code files their package databases own")
    kb.add_argument("images", nargs="+")
    kb.add_argument("-o", "--output", default="known-files.json")
    kb.add_argument("--append", action="store_true", help="add to an existing database")
    kb.add_argument("--namespace", help="distribution of the packages (purl namespace), e.g. ubuntu or debian")
    kb.add_argument("--no-isolate", action="store_true")
    kb.set_defaults(fn=_cmd_kb)
    kc = ksub.add_parser("convert", help="write an indexed pack (.kb) from known-file JSON databases")
    kc.add_argument("databases", nargs="+")
    kc.add_argument("-o", "--output", required=True, help="the pack to write (.kb; must not exist)")
    kc.set_defaults(fn=_cmd_kb_convert)
    kfp = ksub.add_parser("fp-convert", help="write a fingerprint database pack (firmbom-fp/2) from a JSON "
                                             "fingerprint pack (default: the bundled one)")
    kfp.add_argument("pack", nargs="?", help="JSON fingerprint pack (.json.xz)")
    kfp.add_argument("-o", "--output", required=True, help="the database to write (.fp)")
    kfp.set_defaults(fn=_cmd_kb_fp_convert)
    ki = ksub.add_parser("info", help="describe known-file packs (.kb)")
    ki.add_argument("packs", nargs="+")
    ki.set_defaults(fn=_cmd_kb_info)
    km = ksub.add_parser("manifest", help="write manifest.json for the packs in a directory")
    km.add_argument("directory")
    km.add_argument("--base-url", default="", help="URL the packs will be served from (default: relative)")
    km.add_argument("--sign-key", metavar="PEM", help="Ed25519 private key (PEM) to sign the manifest with")
    km.set_defaults(fn=_cmd_kb_manifest)
    kf_ = ksub.add_parser("fetch", help="download the packs a manifest lists (checked by size and SHA-256)")
    kf_.add_argument("manifest", help="manifest.json URL or path")
    kf_.add_argument("-d", "--directory", required=True)
    kf_.add_argument("--pubkey", metavar="PEM", help="Ed25519 public key the manifest signature must verify with")
    kf_.add_argument("--only", nargs="+", metavar="NAME", help="fetch only these packs")
    kf_.set_defaults(fn=_cmd_kb_fetch)
    ku = ksub.add_parser("update", help="fetch new and changed packs from the manifest a directory was filled from")
    ku.add_argument("directory")
    ku.add_argument("--pubkey", metavar="PEM", help="Ed25519 public key the manifest signature must verify with")
    ku.set_defaults(fn=_cmd_kb_update)
    kv = ksub.add_parser("verify-manifest", help="check a pack directory (kb fetch) against its manifest")
    kv.add_argument("directory")
    kv.add_argument("--pubkey", metavar="PEM")
    kv.set_defaults(fn=_cmd_kb_verify_manifest)
    from ..knowledge.packs import KIND_FORMATS

    store_help = "pack store directory (default: FIRMBOM_PACK_DIR, else %%LOCALAPPDATA%%\\firmbom\\packs)"
    kp = ksub.add_parser("pull", help="fetch a pack set (firmbom-packset/1, an https URL or a local manifest) into the "
                                      "pack store; every pack is checked against its size and sha256 first")
    kp.add_argument("source", nargs="?", help="the pack set (firmbom-packset/1 or firmbom-kb-manifest/1)")
    kp.add_argument("--pack-dir", metavar="DIR", help=store_help)
    kp.add_argument("--pubkey", metavar="PEM", help="Ed25519 public key the manifest's signature (SOURCE.sig) must "
                                                    "verify with")
    kp.add_argument("--only", nargs="+", metavar="PREFIX", help="pull only the packs whose names start with these")
    kp.add_argument("--update", action="store_true", help="read again the pack set the store was last pulled from; "
                                                          "packs already current are not fetched")
    kp.set_defaults(fn=_cmd_kb_pull)
    kl = ksub.add_parser("list", help="the packs in the pack store")
    kl.add_argument("--pack-dir", metavar="DIR", help=store_help)
    kl.set_defaults(fn=_cmd_kb_list)
    kvf = ksub.add_parser("verify", help="rehash every pack in the store and find pack files its index does not list "
                                         "(exit 1 on any problem)")
    kvf.add_argument("--pack-dir", metavar="DIR", help=store_help)
    kvf.set_defaults(fn=_cmd_kb_verify)
    ka = ksub.add_parser("add", help="install a local pack file into the pack store")
    ka.add_argument("file")
    ka.add_argument("--kind", required=True, choices=sorted(KIND_FORMATS))
    ka.add_argument("--version", help="the pack's version string (default: the first 12 digits of its sha256)")
    ka.add_argument("--pack-dir", metavar="DIR", help=store_help)
    ka.set_defaults(fn=_cmd_kb_add)


def _add_yara(sub: Any) -> None:
    y = sub.add_parser("yara", help="YARA rules: export firmbom's signatures, check rule files")
    ysub = y.add_subparsers(dest="yara_cmd", required=True)
    ye = ysub.add_parser("export", help="write the signatures whose version patterns translate as YARA rules")
    ye.add_argument("-o", "--output", required=True)
    ye.set_defaults(fn=_cmd_yara_export)
    yc = ysub.add_parser("check", help="compile rule files and list the components they name (exit 1 on a problem)")
    yc.add_argument("paths", nargs="+")
    yc.set_defaults(fn=_cmd_yara_check)


def _add_compare(sub: Any) -> None:
    c = sub.add_parser("compare", help="compare an SBOM with a reference SBOM (CycloneDX or SPDX JSON)")
    c.add_argument("reference")
    c.add_argument("sbom")
    c.add_argument("--json", action="store_true")
    c.add_argument("--limit", type=int, default=60)
    c.add_argument("--partition", choices=("all", "tune", "heldout"), default="all",
                   help="score only the names tuned against (tune, four fifths) or the held-out fifth, split by a "
                        "stable hash of the component name")
    for flag, what in (("min-recall", "strict recall"), ("min-precision", "precision"), ("min-f1", "F1"),
                       ("min-version-exact", "exact-version share of matched components")):
        c.add_argument(f"--{flag}", type=float, metavar="X", help=f"exit with status 3 when the {what} is below X")
    c.set_defaults(fn=_cmd_compare)


def _add_sbom(sub: Any) -> None:
    sb = sub.add_parser("sbom", help="supplier SBOM operations: import, compare, merge, validate (CycloneDX 1.4-1.7, "
                                     "SPDX 2.3 JSON or tag-value)")
    sbs = sb.add_subparsers(dest="sbom_cmd", required=True)
    si = sbs.add_parser("import", help="read an SBOM into firmbom's neutral component records (JSON)")
    si.add_argument("sbom")
    si.add_argument("-o", "--output", help="write the JSON here instead of stdout")
    sc_ = sbs.add_parser("compare", help="added, removed, version-changed components, licence and supplier changes "
                                         "between two SBOMs (any supported format)")
    sc_.add_argument("a", metavar="A", help="the base SBOM")
    sc_.add_argument("b", metavar="B", help="the SBOM compared against A")
    sc_.add_argument("-o", "--output")
    sm = sbs.add_parser("merge", help="combine a supplier SBOM with a firmbom scan (its sbom.cdx.json); each field "
                                      "names its source, and unsupported claims and omitted components carry evidence")
    sm.add_argument("supplier")
    sm.add_argument("scan", help="firmbom's CycloneDX output (sbom.cdx.json)")
    sm.add_argument("-o", "--output")
    sv = sbs.add_parser("validate", help="bundled published schema (exit 1 on violations), plus firmbom's quality "
                                         "profiles")
    sv.add_argument("sbom")
    sv.add_argument("-o", "--output")
    sk = sbs.add_parser("check", help="what a supplier SBOM claims that the binary does not support (confirmed, "
                                      "version_differs, hash_matches, not_found / not_found_undetectable, "
                                      "lead_only), and the scan components the supplier SBOM lacks")
    sk.add_argument("supplier", help="the supplier's SBOM (CycloneDX 1.4 to 1.7, SPDX 2.3 JSON or tag-value)")
    sk.add_argument("scan", help="a firmbom scan directory (scan.json, tree.jsonl) or its scan.json")
    sk.add_argument("--format", choices=("json", "md"), default="json", help="output format (default json)")
    sk.add_argument("--out", dest="output", metavar="FILE", help="write the report here instead of stdout")
    sk.add_argument("--include-crypto", action="store_true",
                    help="also list cryptographic assets (certificates, keys) the SBOM does not list (they are "
                         "counted either way)")
    sk.add_argument("--annotate", metavar="OUT.cdx.json",
                    help="also write the supplier's CycloneDX 1.6 SBOM with one firmbom annotation per claim "
                         "(needs a CycloneDX 1.6 supplier SBOM)")
    sb.set_defaults(fn=_cmd_sbom)


def _add_vex_patches(sub: Any) -> None:
    vp = sub.add_parser("vex-patches", help="CVE fixes a build tree carries as patches (OpenWrt, Buildroot, Yocto "
                                            "layers) as a document --vex accepts")
    vp.add_argument("tree", help="the source or build tree to search for patches that name a CVE")
    vp.add_argument("-o", "--output", required=True, metavar="FILE")
    vp.set_defaults(fn=_cmd_vex_patches)


def _add_licenses(sub: Any) -> None:
    lc = sub.add_parser("licenses", help="licence compliance of an SBOM (scan.json, CycloneDX or SPDX): categories, "
                                         "obligations, potential conflicts, third-party notices")
    lc.add_argument("sbom")
    lc.add_argument("--json", metavar="FILE", help="write the analysis as JSON")
    lc.add_argument("--notices", metavar="FILE", help="write a third-party notices file (Markdown)")
    lc.add_argument("--limit", type=int, default=25, help="conflicts and review items to print")
    lc.add_argument("--fail-on-category", nargs="+", metavar="CAT",
                    choices=["weak-copyleft", "strong-copyleft", "network-copyleft", "proprietary", "unknown"],
                    help="exit with status 3 when a component's licence falls in one of these categories")
    lc.add_argument("--deny", nargs="+", metavar="LICENSE",
                    help="exit with status 3 when a component's licence expression cannot avoid one of these SPDX "
                         "ids (\"*\" wildcard, e.g. GPL-3.0* AGPL-*); an OR with a permitted choice passes")
    lc.set_defaults(fn=_cmd_licenses)


def _add_quality(sub: Any) -> None:
    qa = sub.add_parser("quality", help="how completely an SBOM (CycloneDX or SPDX JSON, firmbom's or a vendor's) "
                                        "states the NTIA minimum elements")
    qa.add_argument("sbom")
    qa.add_argument("--json", metavar="FILE", help="write the assessment as JSON")
    qa.add_argument("--limit", type=int, default=50, help="components listed per missing element in the JSON")
    qa.add_argument("--min-score", type=float, metavar="N", help="exit with status 3 when the score is below N")
    qa.add_argument("--profile", action="append", choices=["ntia", "bsi-tr-03183-2", "cisa-framing", "all"],
                    help="run a conformance profile and list every failing check with its field path (repeatable)")
    qa.add_argument("--supplier", action="store_true",
                    help="check an imported supplier SBOM: runs every profile; exit status 4 when any profile fails")
    qa.set_defaults(fn=_cmd_quality)


def _add_compliance_report(sub: Any) -> None:
    cr = sub.add_parser("compliance-report", help="regulatory evidence: each framework's controls mapped to the scan, "
                                                  "as JSON, HTML and Word (.docx)")
    cr.add_argument("scan", help="scan.json, or the scan's output directory")
    cr.add_argument("--sbom", metavar="FILE", help="CycloneDX or SPDX JSON to check the NTIA elements against "
                                                   "(default: sbom.cdx.json beside scan.json)")
    cr.add_argument("--vex", nargs="+", metavar="FILE", help="CycloneDX VEX documents with triage statements")
    cr.add_argument("--framework", nargs="+", metavar="ID", help="frameworks to report (default: all)")
    cr.add_argument("-o", "--output", metavar="DIR", help="output directory (default: compliance beside scan.json)")
    cr.add_argument("-f", "--format", nargs="+", default=["json", "html", "docx"], choices=["json", "html", "docx"])
    cr.set_defaults(fn=_cmd_compliance_report)


def _add_bundle(sub: Any) -> None:
    bd = sub.add_parser("bundle", help="release evidence bundle: SBOMs, VEX, compliance reports and a SHA-256 "
                                       "manifest in one reproducible zip (optionally signed with Ed25519)")
    bd.add_argument("scan_dir", help="the scan's output directory (holds scan.json)")
    bd.add_argument("-o", "--output", required=True, metavar="FILE.zip", help="archive to write")
    bd.add_argument("--vex", nargs="+", metavar="FILE", help="VEX documents to include (default: derived from the SBOM)")
    bd.add_argument("--sign-key", metavar="PEM", help="Ed25519 private key (PEM) to sign the manifest with")
    bd.set_defaults(fn=_cmd_bundle)


def _add_bundle_verify(sub: Any) -> None:
    bv = sub.add_parser("bundle-verify", help="check a bundle's files against its manifest, and its signature")
    bv.add_argument("archive")
    bv.add_argument("--pubkey", metavar="PEM", help="Ed25519 public key (PEM) to check the signature with")
    bv.set_defaults(fn=_cmd_bundle_verify)


def _add_diff(sub: Any) -> None:
    df = sub.add_parser("diff", help="what changed between two releases: components added, removed, upgraded or "
                                     "downgraded, and vulnerabilities introduced or fixed (scan.json, CycloneDX or SPDX)")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--json", metavar="FILE", help="write the differences as JSON")
    df.add_argument("--markdown", metavar="FILE", help="write the differences as Markdown")
    df.set_defaults(fn=_cmd_diff)


def _add_formats(sub: Any) -> None:
    f = sub.add_parser("formats", help="list supported container formats")
    f.set_defaults(fn=_cmd_formats)


def _add_dev(sub: Any) -> None:
    dv = sub.add_parser("dev", help="developer commands: replay the labeler, compare detection outputs")
    dsub = dv.add_subparsers(dest="dev_cmd", required=True)
    dc = dsub.add_parser("compose", help="scan an image, labeling a saved candidates dump instead of fresh sightings "
                                         "(a labeler change, tested without the knowledge packs and lookups)")
    dc.add_argument("image")
    dc.add_argument("candidates", help="a firmbom-candidates/1 file (scan --dump-candidates)")
    dc.add_argument("-o", "--output", default="firmbom-out", help="output directory")
    dc.set_defaults(fn=_cmd_dev_compose)
    dd = dsub.add_parser("diff-candidates", help="compare two candidates dumps: what detection found differently")
    dd.add_argument("old")
    dd.add_argument("new")
    dd.add_argument("--json", action="store_true", help="print the differences as JSON")
    dd.set_defaults(fn=_cmd_dev_diff_candidates)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="firmbom", description="Firmware binary composition analysis: SBOM of open-source and proprietary components.")
    p.add_argument("--version", action="version", version=f"firmbom {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    _add_scan(sub)
    _add_vulndb(sub)
    _add_vulns(sub)
    _add_kb(sub)
    _add_yara(sub)
    _add_compare(sub)
    _add_sbom(sub)
    _add_vex_patches(sub)
    _add_licenses(sub)
    _add_quality(sub)
    _add_compliance_report(sub)
    _add_bundle(sub)
    _add_bundle_verify(sub)
    _add_diff(sub)
    _add_formats(sub)
    _add_dev(sub)
    a = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # a name from an image that the console cannot spell ends no run
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    logging.basicConfig(level=logging.INFO if getattr(a, "verbose", False) else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
