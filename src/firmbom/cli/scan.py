"""``firmbom scan``: run a scan and write its documents; exit status for hardening and completeness."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from typing import Any

from ..pipeline.config import ScanConfig
from pathlib import Path

from .vulns import _load_vex, _policy, _vuln_line, _vulndb_problem


FORMATS = ["cyclonedx", "spdx", "json", "html", "tree"]


def _expand_formats(requested: list[str]) -> list[str]:
    """The formats to write, once each, in order: "all" stands for the default set wherever it appears."""
    out: list[str] = []
    for f in requested:
        for g in (FORMATS if f == "all" else [f]):
            if g not in out:
                out.append(g)
    return out


def _print_summary(a: argparse.Namespace, src: Path, res: Any, written: dict[str, Path]) -> None:
    """The scan's summary on stdout, and the files written."""
    from ..tiers import is_lead

    # the default count leaves out the leads (tiers.py): listed separately, never silently dropped
    counted = [c for c in res.components if not is_lead(c)]
    leads = len(res.components) - len(counted)
    oss = sum(1 for c in counted if c.origin == "open-source")
    prop = sum(1 for c in counted if c.origin == "proprietary")
    unk = len(counted) - oss - prop
    cov = res.coverage
    print(f"{src.name}: {len(counted)} components ({oss} open source, {prop} proprietary, {unk} unknown origin, "
          f"{leads} leads listed separately); "
          f"platform {res.info['platforms']}; executables identified {cov['executables_identified']}/{cov['executables']}; "
          f"{cov['unextracted_containers']} containers not extracted; {res.timings.get('seconds_total')} s")
    if a.deep_extract:
        deep = res.info["deep_extraction"]
        print(f"  Deep extraction: {deep['payloads_recovered']} payloads recovered, "
              f"{deep['filesystems_recovered']} system filesystems recovered, "
              f"{deep['package_versions_recovered']} package versions recovered, "
              f"{deep['unverified_signatures']} unverified signatures")
        if deep["unavailable"]:
            print("  Unavailable: " + ", ".join(f"{n} ({why})" for n, why in deep["unavailable"].items()))
    if res.coverage_identification:
        print(_identification_line(res.coverage_identification))
    from ..scan import completeness_detail
    comp = completeness_detail(res)
    if comp["probably_encrypted_or_compressed_bytes"] >= 65536:
        print(f"  {comp['probably_encrypted_or_compressed_bytes']} bytes of the image look encrypted or compressed "
              f"with an unknown scheme and were not analysed")
    if not comp["complete"]:
        print(f"  incomplete: {comp['containers_not_extracted']} containers not extracted, "
              f"{comp['carved_containers_failed']} carved containers failed to unpack, "
              f"{comp['limits_hit']} limits hit, {comp['packed_executables']} packed executables; components "
              f"inside them are not in the SBOM (see scan.json)")
    if res.vulnerabilities:
        print("  " + _vuln_line(res.vulnerabilities["summary"]))
    for k, p in written.items():
        print(f"  {k}: {p}")


def _set_bases(given: list[str] | None) -> bool:
    """``--base``: the files that may hold the base image of a delta payload. The extractor reads them from the
    environment (``extract/salvage/siblings.py``), which isolated workers inherit. False (and a message) when one is
    missing."""
    bases = [Path(p) for p in (given or [])]
    for p in bases:
        if not p.exists():
            print(f"firmbom: {p}: no such base image file or directory", file=sys.stderr)
            return False
    if bases:
        os.environ["FIRMBOM_BASE"] = os.pathsep.join(str(p.resolve()) for p in bases)
    return True


def _cmd_scan(a: argparse.Namespace) -> int:
    from ..extract.base import Limits
    from ..scan import scan, write_outputs

    src = Path(a.image)
    if not src.exists():
        print(f"firmbom: {src}: no such file or directory", file=sys.stderr)
        return 2
    if (a.fail_on or a.fail_on_kev or getattr(a, "fail_on_unrated", False) or a.vex) and not a.vulndb:
        print("firmbom: vulnerability policy and VEX require --vulndb", file=sys.stderr)
        return 2
    if a.vulndb:
        problem = _vulndb_problem(Path(a.vulndb))
        if problem:
            print(f"firmbom: {a.vulndb}: {problem}", file=sys.stderr)
            return 2
    out = Path(a.output).resolve()
    src = src.resolve()
    if out == src or (a.workdir and Path(a.workdir).resolve() == src):
        print("firmbom: input, output and work directories must be distinct", file=sys.stderr)
        return 2
    formats = _expand_formats(a.format)
    if {"openvex", "csaf"} & set(formats) and not a.vulndb:
        print("firmbom: the openvex and csaf formats need --vulndb (they are written from the findings)",
              file=sys.stderr)
        return 2
    if not _set_bases(getattr(a, "base", None)):
        return 2
    limits = Limits()
    if a.timeout:
        limits.container_timeout_s = a.timeout
    if a.max_depth:
        limits.max_depth = a.max_depth
    if getattr(a, "oci_merged_view", False):  # the flag is declared in cli/__init__.py (_add_scan)
        limits.oci_merged_view = True
    if a.max_bytes:
        limits.max_total_bytes = int(a.max_bytes * (1 << 30))
    openwrt_packs = [Path(p) for p in (getattr(a, "openwrt_index", None) or [])]
    for p in openwrt_packs:
        if not p.is_file():
            print(f"firmbom: {p}: no such OpenWrt index pack", file=sys.stderr)
            return 2
    sdk_packs = [Path(p) for p in (getattr(a, "sdk_map", None) or [])]
    for p in sdk_packs:
        if not p.is_file():
            print(f"firmbom: {p}: no such SDK map pack", file=sys.stderr)
            return 2
    fp_pack = getattr(a, "fingerprint_pack", None)
    if fp_pack:
        from ..analyze.detectors import fingerprints as _fp
        import lzma
        try:
            _fp.open_pack(Path(fp_pack))
        except (OSError, ValueError, KeyError, lzma.LZMAError) as exc:
            print(f"firmbom: {fp_pack}: not a fingerprint pack ({exc})", file=sys.stderr)
            return 2
        _fp.use_pack(Path(fp_pack))
        # isolated workers are separate processes: they find the pack through the environment
        os.environ["FIRMBOM_FP_PACK"] = str(Path(fp_pack).resolve())
    code_packs = [Path(p) for p in (getattr(a, "code_pack", None) or [])]
    for p in code_packs:
        if not p.is_file():
            print(f"firmbom: {p}: no such code-level reference pack", file=sys.stderr)
            return 2
    if getattr(a, "pack_dir", None) and not Path(a.pack_dir).is_dir():
        print(f"firmbom: {a.pack_dir}: no such pack store directory", file=sys.stderr)
        return 2
    known = None
    packs: list = []
    if getattr(a, "known_files", None):
        from ..knowledge import kbpack
        from ..knowledge.known_files import load as kb_load, merge as kb_merge
        known = None
        for kp in a.known_files:
            try:
                if kbpack.is_pack(Path(kp)):
                    # an indexed pack: asked only for the image's own keys during the scan
                    packs.append(kbpack.Pack(Path(kp)))
                    continue
                doc = kb_load(Path(kp))
            except (OSError, ValueError) as exc:
                print(f"firmbom: {exc}", file=sys.stderr)
                return 2
            # later databases add to earlier ones; a hash they give to different packages becomes ambiguous
            known = doc if known is None else kb_merge(known, doc)
    analyst_doc = None
    if getattr(a, "analyst_identities", None):
        from ..sbomtools import analyst
        try:
            analyst_doc = analyst.load(Path(a.analyst_identities))
        except (OSError, ValueError) as exc:
            print(f"firmbom: {exc}", file=sys.stderr)
            return 2
    tmp = None
    if a.workdir:
        work = Path(a.workdir)
    else:
        scratch = out.parent if out.parent.exists() else Path.cwd()
        if src.is_dir() and scratch.is_relative_to(src):
            scratch = src.parent
        tmp = tempfile.mkdtemp(prefix="firmbom-", dir=scratch)
        work = Path(tmp)
    try:
        config = ScanConfig(
            limits=limits, isolate=not a.no_isolate, known_files=known,
            debuginfod=a.debuginfod, debuginfod_cache=Path(a.debuginfod_cache) if a.debuginfod_cache else None,
            exclude=(out,), deep_extract=a.deep_extract, openwrt_packs=openwrt_packs,
            sdk_packs=sdk_packs, analyst_identities=analyst_doc, known_packs=packs or None,
            code_packs=code_packs, no_code_pack=bool(getattr(a, "no_code_pack", False)),
            pack_dir=Path(a.pack_dir) if getattr(a, "pack_dir", None) else None,
            no_packs=bool(getattr(a, "no_packs", False)),
            known_paths=[Path(p) for p in (getattr(a, "known_files", None) or [])],
            dump_candidates=Path(a.dump_candidates) if getattr(a, "dump_candidates", None) else None,
            replay_candidates=Path(a.replay_candidates) if getattr(a, "replay_candidates", None) else None,
            yara_rules=[Path(p) for p in (getattr(a, "yara_rules", None) or [])])
        # as keywords: wrappers of scan (tests, tools) see each option by name
        res = scan(src, work, **config.options())
        if a.vulndb:
            from ..scan import match_vulnerabilities
            try:
                match_vulnerabilities(res, Path(a.vulndb), vex=_load_vex(a.vex), applicability=a.applicability,
                                      trust_configured=a.trust_configured)
            except (OSError, ValueError) as exc:
                print(f"firmbom: {exc}", file=sys.stderr)
                return 2
        written = write_outputs(res, out, formats, timings=a.timings, cdx_version=a.cdx_version)
        if a.unidentified:
            from ..sbomtools.identification import write_unidentified
            write_unidentified(Path(a.unidentified), res.unidentified)
            written["unidentified"] = Path(a.unidentified)
    finally:
        if tmp and not a.keep_work:
            shutil.rmtree(tmp, ignore_errors=True)
    _print_summary(a, src, res, written)
    incomplete = _incomplete(res)
    if incomplete:
        print(f"  incomplete: {'; '.join(incomplete)}", file=sys.stderr)
    if res.errors and a.verbose:
        for e in res.errors[:50]:
            print(f"  error: {e}", file=sys.stderr)
    rc = _policy(a, res.vulnerabilities["findings"]) if res.vulnerabilities else 0
    if a.require_hardening:
        rc = _hardening_policy(a.require_hardening, res.hardening) or rc
    if rc:
        return rc
    return EXIT_INCOMPLETE if incomplete else 0


def _hardening_policy(required: list[str], hardening: dict) -> int:
    from ..scan import hardening_violation_count, hardening_violations
    n = hardening_violation_count(hardening or {}, required)  # over every binary, not the listed ones
    if not n:
        return 0
    bad = hardening_violations(hardening or {}, required)
    print(f"firmbom: policy failed: {n} binaries lack a required mitigation ("
          + ", ".join(f"{b['path']}: {'/'.join(b['missing'])}" for b in bad[:5]) + (" ..." if n > 5 else "")
          + ")", file=sys.stderr)
    return 3


# Exit status of a scan that finished and wrote its outputs, but whose result is not complete: a detector or
# parser failed, or a limit stopped extraction. A failed policy (3) takes precedence; 2 is a usage error.
EXIT_INCOMPLETE = 4
# `vulns --since`: the findings are new or changed since the earlier run (a failed --fail-on policy, 3, takes precedence)


def _incomplete(res) -> list[str]:
    from ..scan import completeness
    return completeness(res)


def _identification_line(c: dict) -> str:
    """The default summary's identification line: the share of executable bytes a named component explains. It
    mentions the boot count only when the scan recorded services and some unidentified binary starts at boot."""
    if not c.get("executables"):
        return "  no executables to identify"
    share = "n/a" if c.get("explained_share") is None else f"{c['explained_share'] * 100:.1f}%"
    line = (f"  identified {share} of executable bytes ({c['explained_files']} of "
            f"{c['executables']} binaries); {c['unidentified']} not identified")
    if c.get("unidentified_starting_at_boot"):
        line += f", {c['unidentified_starting_at_boot']} of them start at boot"
    return line
