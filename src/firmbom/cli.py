"""Command line interface."""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

from . import __version__

FORMATS = ["cyclonedx", "spdx", "json", "html", "tree"]


def _expand_formats(requested: list[str]) -> list[str]:
    """The formats to write, once each, in order: "all" stands for the default set wherever it appears."""
    out: list[str] = []
    for f in requested:
        for g in (FORMATS if f == "all" else [f]):
            if g not in out:
                out.append(g)
    return out


def _cmd_scan(a: argparse.Namespace) -> int:
    from .extract.base import Limits
    from .scan import scan, write_outputs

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
    limits = Limits()
    if a.timeout:
        limits.container_timeout_s = a.timeout
    if a.max_depth:
        limits.max_depth = a.max_depth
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
        from .analyze.detectors import fingerprints as _fp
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
        from . import kbpack
        from .known_files import load as kb_load, merge as kb_merge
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
        from . import analyst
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
        res = scan(src, work, limits=limits, isolate=not a.no_isolate, known_files=known,
                   debuginfod=a.debuginfod, debuginfod_cache=Path(a.debuginfod_cache) if a.debuginfod_cache else None,
                   exclude=(out,), deep_extract=a.deep_extract, openwrt_packs=openwrt_packs,
                   sdk_packs=sdk_packs, analyst_identities=analyst_doc, known_packs=packs or None,
                   code_packs=code_packs, no_code_pack=bool(getattr(a, "no_code_pack", False)),
                   pack_dir=Path(a.pack_dir) if getattr(a, "pack_dir", None) else None,
                   no_packs=bool(getattr(a, "no_packs", False)),
                   known_paths=[Path(p) for p in (getattr(a, "known_files", None) or [])],
                   dump_candidates=Path(a.dump_candidates) if getattr(a, "dump_candidates", None) else None,
                   yara_rules=[Path(p) for p in (getattr(a, "yara_rules", None) or [])])
        if a.vulndb:
            from .scan import match_vulnerabilities
            try:
                match_vulnerabilities(res, Path(a.vulndb), vex=_load_vex(a.vex), applicability=a.applicability,
                                      trust_configured=a.trust_configured)
            except (OSError, ValueError) as exc:
                print(f"firmbom: {exc}", file=sys.stderr)
                return 2
        written = write_outputs(res, out, formats, timings=a.timings, cdx_version=a.cdx_version)
        if a.unidentified:
            from .identification import write_unidentified
            write_unidentified(Path(a.unidentified), res.unidentified)
            written["unidentified"] = Path(a.unidentified)
    finally:
        if tmp and not a.keep_work:
            shutil.rmtree(tmp, ignore_errors=True)
    from .tiers import is_lead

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
    from .scan import completeness_detail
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
    from .scan import hardening_violation_count, hardening_violations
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
EXIT_CHANGED = 5


def _incomplete(res) -> list[str]:
    from .scan import completeness
    return completeness(res)


def _vulndb_problem(path: Path) -> str | None:
    """Why ``path`` is not a usable vulnerability database, checked before a long scan starts."""
    import sqlite3
    if not path.is_file():
        return "no such vulnerability database"
    try:
        from .vulns.db import meta, open_db
        con = open_db(path)
        try:
            meta(con)
            con.execute("SELECT 1 FROM cve LIMIT 1").fetchall()
        finally:
            con.close()
    except (sqlite3.Error, OSError, ValueError, KeyError) as exc:
        return f"not a firmbom vulnerability database ({type(exc).__name__}: {exc})"
    return None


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


def _vuln_line(s: dict) -> str:
    sev = s.get("by_severity") or {}
    parts = [f"{sev[k]} {k}" for k in ("critical", "high", "medium", "low", "unknown") if sev.get(k)]
    return (f"vulnerabilities: {s['vulnerabilities']} ({', '.join(parts) or 'none'}); {s['known_exploited']} known "
            f"exploited; {s['matched_osv'] + s['matched_nvd']} components assessed, {s['unversioned']} without a "
            f"version not assessed"
            + (f", {s['not_covered']} versioned but with no CPE or ecosystem to look up (not assessed)"
               if s.get("not_covered") else "")
            + (f"; {s['not_affected']} not affected (VEX)" if s.get("not_affected") else "")
            + (f"; not assessed: {', '.join(f'{n} {k}' for k, n in s['not_assessed'].items())}"
               if s.get("not_assessed") else ""))


_SEV_ORDER = ["low", "medium", "high", "critical"]


def _load_vex(paths) -> list[dict] | None:
    """Triage rules from VEX documents: CycloneDX VEX, OpenVEX or CSAF 2.0 (detected from the content)."""
    if not paths:
        return None
    import json

    from .vex_io import detect, rules_from_entries, read_document
    from .vulns.vex import load_vex
    rules = []
    for p in paths:
        path = Path(p)
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("package"), list) and "bomFormat" not in doc:
            rules.extend(load_vex(path))  # a Yocto cve-check summary (cve-summary.json)
            continue
        fmt = detect(doc)
        if fmt is None:
            raise ValueError(f"{path}: not an OpenVEX, CSAF 2.0 or CycloneDX VEX document")
        if fmt == "cdx":
            rules.extend(load_vex(path))
        else:
            entries, _meta = read_document(doc)
            rules.extend(rules_from_entries(entries, f"vex:{path.name}"))
    return rules


def _sbom_reference_time(path: Path) -> str:
    """The document time of the SBOM: SOURCE_DATE_EPOCH, else the input's recorded time, else the SBOM's own time.
    Never the clock."""
    import json

    from .vex_io import iso_time
    sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if sde.isdigit():
        return iso_time(int(sde))
    doc = json.loads(path.read_text(encoding="utf-8"))
    mtime = str(((doc.get("root") or {}).get("properties") or {}).get("firmbom:input_mtime", ""))
    if mtime.isdigit():
        return iso_time(int(mtime))
    stamp = str(((doc.get("metadata") or {}).get("timestamp")) or "")
    if stamp:
        return stamp if stamp.endswith("Z") else stamp + "Z"
    return iso_time(0)


def _previous_state(paths):
    """Entries and document metadata of the earlier VEX documents: the newest version's metadata, and the union of
    their statements (the first one read wins where two name the same product)."""
    import json

    from .vex_io import detect, read_document
    entries: dict[tuple, dict] = {}
    meta = None
    for p in paths or []:
        path = Path(p)
        doc = json.loads(path.read_text(encoding="utf-8"))
        if detect(doc) is None:
            raise ValueError(f"{path}: not an OpenVEX, CSAF 2.0 or CycloneDX VEX document")
        ents, m = read_document(doc)
        for e in ents:
            entries.setdefault((e["vulnerability"], e["product"]["id"]), e)
        if meta is None or (m.get("version") or 0) > (meta.get("version") or 0):
            meta = m
    return [entries[k] for k in sorted(entries)], meta


def _policy(a: argparse.Namespace, findings: list[dict]) -> int:
    """Exit code 3 when an affected finding breaks the --fail-on / --fail-on-kev policy, else 0."""
    from .vulns.vex import suppressed
    live = [f for f in findings if not suppressed(f)]
    bad = []
    if getattr(a, "fail_on", None):
        floor = _SEV_ORDER.index(a.fail_on)
        bad += [f for f in live if f.get("severity") in _SEV_ORDER and _SEV_ORDER.index(f["severity"]) >= floor]
    if getattr(a, "fail_on_kev", False):
        bad += [f for f in live if f.get("kev")]
    if getattr(a, "fail_on_unrated", False):
        # advisories the NVD has not scored (or that only a distribution or GHSA states) never reach a severity
        # threshold; this makes them fail the gate instead of passing it silently
        bad += [f for f in live if f.get("severity") not in _SEV_ORDER]
    if not bad:
        return 0
    ids = sorted({f["id"] for f in bad})
    print(f"firmbom: policy failed: {len(ids)} vulnerabilities at or above the threshold ("
          + ", ".join(ids[:10]) + (" ..." if len(ids) > 10 else "") + ")", file=sys.stderr)
    return 3


def _cmd_vulndb(a: argparse.Namespace) -> int:
    from .vulns import db as vdb
    from .vulns import dbbuild

    if a.vulndb_cmd == "update":  # fetch, then build DIR/vulndb.sqlite from DIR/feeds
        d = Path(a.dir)
        try:
            dbbuild.fetch(d / "feeds")
        except OSError as exc:
            print(f"firmbom: download failed: {exc}", file=sys.stderr)
            return 2
        a.vulndb_cmd, a.feeds, a.output = "build", str(d / "feeds"), str(d / "vulndb.sqlite")
        a.nvd = a.osv = a.kev = a.epss = a.exploitdb = a.msf = a.eol = a.cve5 = None
    if a.vulndb_cmd == "fetch":
        eco = a.ecosystems or list(dbbuild.DEFAULT_ECOSYSTEMS)
        try:
            got = dbbuild.fetch(Path(a.dir), ecosystems=eco, nvd=not a.no_nvd, kev=not a.no_kev, epss=not a.no_epss,
                            exploitdb=not a.no_exploitdb, msf=not a.no_msf, eol=not a.no_eol, cve5=a.cve5)
        except OSError as exc:
            print(f"firmbom: download failed: {exc}", file=sys.stderr)
            return 2
        for p in got:
            print(f"  {p} ({p.stat().st_size // (1 << 20)} MiB)")
        return 0
    if a.vulndb_cmd == "build":
        nvd = [Path(p) for p in a.nvd or []]
        osv = [Path(p) for p in a.osv or []]
        kev = Path(a.kev) if a.kev else None
        epss = Path(a.epss) if a.epss else None
        exploitdb = Path(a.exploitdb) if a.exploitdb else None
        msf = Path(a.msf) if a.msf else None
        eol = Path(a.eol) if a.eol else None
        cve5 = Path(a.cve5) if a.cve5 else None
        if a.feeds:  # the files `vulndb fetch` wrote
            d = Path(a.feeds)
            nvd += sorted(d.glob("nvd-*.json.xz"))
            osv += sorted(d.glob("osv-*-all.zip"))
            bundles = sorted(d.glob("cve5-*.zip"))
            cve5 = cve5 or (bundles[-1] if bundles else None)
            kev = kev or (d / "kev.json" if (d / "kev.json").exists() else None)
            epss = epss or (d / "epss.csv.gz" if (d / "epss.csv.gz").exists() else None)
            exploitdb = exploitdb or (d / "files_exploits.csv" if (d / "files_exploits.csv").exists() else None)
            msf = msf or (d / "modules_metadata_base.json" if (d / "modules_metadata_base.json").exists() else None)
            eol = eol or (d / "eol.json" if (d / "eol.json").exists() else None)
        missing = [p for p in [*nvd, *osv, kev, epss, exploitdb, msf, eol, cve5] if p is not None and not p.exists()]
        if missing or not (nvd or osv):
            print(f"firmbom: {'missing feed files: ' + ', '.join(map(str, missing)) if missing else 'no feeds given'}",
                  file=sys.stderr)
            return 2
        try:
            counts = dbbuild.build(Path(a.output), nvd=nvd, osv=osv, kev=kev, epss=epss, exploitdb=exploitdb, msf=msf,
                               eol=eol, cve5=cve5,
                               progress=(lambda m: print("  " + m, file=sys.stderr)) if a.verbose else None)
        except (OSError, ValueError) as exc:
            print(f"firmbom: {exc}", file=sys.stderr)
            return 2
        print(f"{a.output}: {counts['cve']} CVEs, {counts['cpe']} CPE criteria, {counts['kfile']} kernel source "
              f"files, {counts['osv']} OSV entries, "
              f"{counts['kev']} known exploited, {counts['epss']} EPSS scores, {counts['exploit']} exploit records, "
              f"{counts['eol']} release cycles"
              + (f", {counts['cve5']} CVE List V5 records" if "cve5" in counts else ""))
        return 0
    if a.vulndb_cmd == "kernel-gates":
        from .vulns.kernel import kbuild
        out = Path(a.output) if a.output else kbuild._DATA
        for series, n in kbuild.write_data([Path(p) for p in a.tarballs], out).items():
            print(f"  {series}: {n} gated objects and directories")
        print(out)
        # the same tarballs give the export and build-structure data of the kernel export check
        from .vulns.kernel import kexports
        xout = out.with_name("kernel_exports.json.xz")
        for series, n in kexports.write_data([Path(p) for p in a.tarballs], xout).items():
            print(f"  {series}: {n} source files with exports")
        print(xout)
        return 0
    try:
        con = vdb.open_db(Path(a.db))
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    for k, v in vdb.meta(con).items():
        print(f"{k}: {v}")
    for (eco, n) in con.execute("SELECT substr(ecosystem, 1, instr(ecosystem || ':', ':') - 1) e, count(*) "
                                "FROM osv GROUP BY e ORDER BY e"):
        print(f"  osv {eco}: {n}")
    return 0


def _sbom_components(path: Path) -> tuple[list[dict], list[dict], dict]:
    """Components of a firmbom scan.json or a CycloneDX JSON document, in scan.json's shape, the kernel
    configurations a scan.json recorded, and the scan.json itself (for the applicability facts)."""
    import json

    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON SBOM object")
    if str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        from .sbomio import read
        return read(path)["components"], [], {}
    if doc.get("bomFormat") != "CycloneDX":
        if doc.get("bomFormat") or doc.get("spdxVersion") or not isinstance(doc.get("components"), list):
            raise ValueError("expected firmbom scan.json or CycloneDX JSON")
        return doc["components"], doc.get("kernel_configs") or [], doc
    out = []

    def walk(cs):
        for c in cs or []:
            props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
            out.append({"bom_ref": c.get("bom-ref") or c.get("name"), "name": c.get("name"), "version": c.get("version"),
                        "purl": c.get("purl"), "cpe": c.get("cpe"), "type": c.get("type"), "properties": props,
                        "hashes": {h.get("alg"): h.get("content") for h in c.get("hashes") or []
                                   if isinstance(h, dict)}})
            walk(c.get("components"))
    walk(doc.get("components"))
    return out, [], {}


def _cmd_vulns(a: argparse.Namespace) -> int:
    import json
    import sqlite3

    from .vulns.db import meta, open_db
    from .applic import match_all
    from .vulns.match import subjects_from_components
    from .vulns.kernel.since import load_previous

    try:
        comps, kconfigs, doc = _sbom_components(Path(a.sbom))
        if a.kernel_config:
            from .analyze.detectors.kernel_config import config_record
            kconfigs = [r for p in a.kernel_config
                        for r in [config_record(Path(p).read_bytes(), Path(p).name)] if r is not None]
        if not Path(a.vulndb).is_file():
            raise OSError(f"no vulnerability database at {a.vulndb}")
        problem = _vulndb_problem(Path(a.vulndb))  # the same preflight as scan --vulndb
        if problem:
            raise ValueError(f"{a.vulndb}: {problem}")
        con = open_db(Path(a.vulndb))
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    from .tiers import is_lead
    subs, osinfo = subjects_from_components([c for c in comps if not is_lead(c)])
    if a.distro:
        osinfo = {"os_id": a.distro.split(":")[0], "os_version": a.distro.split(":", 1)[1] if ":" in a.distro else None}
    if a.format and not a.vex_out:
        print("firmbom: -f/--format needs --vex-out FILE", file=sys.stderr)
        return 2
    if a.changes_out and not a.since:
        print("firmbom: --changes-out needs --since FILE", file=sys.stderr)
        return 2
    try:
        vex = _load_vex(list(a.vex or []) + list(a.previous or []))
        prev_entries, prev_meta = _previous_state(a.previous) if a.previous else (None, None)
        since = load_previous(Path(a.since)) if a.since else None
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    from .applic.facts import from_doc
    from .scan import distro_shipped
    facts = from_doc({**doc, "components": comps})
    facts.kernel_configs = kconfigs
    # the same inputs as the live scan's assessment (scan.match_vulnerabilities): leads get no findings, and the
    # pack's shipped-version index applies when the scan.json recorded it for this release
    r = match_all(con, subs, kernel_configs=kconfigs, vex=vex, applicability=a.applicability, facts=facts,
                  trust_configured=a.trust_configured,
                  distro_shipped=distro_shipped(doc.get("distro_pack") if isinstance(doc, dict) else None, osinfo),
                  **osinfo)
    r["database"] = {k: v for k, v in meta(con).items() if k != "schema"}
    changes = None
    if since is not None:
        from .vulns.kernel.since import diff_findings, write_changes
        purl_of = {c["bom_ref"]: c["purl"] for c in comps if c.get("bom_ref") and c.get("purl")}
        changes = diff_findings(since[0], r["findings"], purl_of, since[1], r["database"])
        if a.changes_out:
            write_changes(Path(a.changes_out), changes)
    if a.output:
        Path(a.output).write_text(json.dumps(r, indent=1), encoding="utf-8", newline="\n")
    if a.format or a.previous or a.cyclonedx:
        # the document's version and revision history; identical input gives identical documents
        import hashlib

        from .vex_io import entries_from_findings, revise, write_document
        sbom = Path(a.sbom)
        comp_map = {c["bom_ref"]: c for c in comps if c.get("bom_ref")}
        seed = hashlib.sha256(sbom.read_bytes()).hexdigest()
        entries, vmeta = revise(entries_from_findings(r["findings"], comp_map), prev_entries, prev_meta,
                                _sbom_reference_time(sbom), seed)
        if a.format:
            Path(a.vex_out).write_text(write_document(a.format, entries, vmeta), encoding="utf-8", newline="\n")
    if a.cyclonedx:
        from .output.vulns import cdx_vulnerabilities
        Path(a.cyclonedx).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                                  "version": vmeta["version"],
                                                  "vulnerabilities": cdx_vulnerabilities(r["findings"])}, indent=1),
                                     encoding="utf-8", newline="\n")
    if a.csv:
        from .output.vulns import findings_csv
        Path(a.csv).write_text(findings_csv(r["findings"]), encoding="utf-8", newline="")
    print(_vuln_line(r["summary"]))
    if r.get("vex_not_carried_over"):
        print(f"{len(r['vex_not_carried_over'])} inherited statement(s) not carried over (see vex_not_carried_over in -o)")
    from .vulns.vex import suppressed
    for f in [f for f in r["findings"] if not suppressed(f)][: a.limit]:
        release = (f" -> range ends before {f['range_end']}" if f.get("range_end") else
                   f" -> fixed {f['fixed']}" if f.get("fixed") else "")
        print(f"  {f['id']:18} {str(f.get('severity') or '?'):8} {str(f.get('score') or ''):4} {f['name']} {f['version']}"
              + release + ("  [KEV]" if f.get("kev") else ""))
    rem = r.get("remediation") or []
    if rem:
        print("remediation (worst first):")
    for x in rem[: a.limit]:
        print(f"  {x.get('label') or x['name']} {x['version']}: {x['vulnerabilities']} open"
              + (f", {x['known_exploited']} KEV" if x["known_exploited"] else "")
              + (f"; upgrade to {x['upgrade_to']} clears {x.get('clears', 0)}" if x["upgrade_to"] else "")
              + (f" ({x['newer_branch_only']} fixed only on a newer branch)" if x.get("newer_branch_only") else "")
              + (f"; {x['without_fix']} without a known fix or range end" if x["without_fix"] else ""))
    if changes is not None:
        from .vulns.kernel.since import change_lines
        print(f"since {Path(a.since).name}:")
        for line in change_lines(changes, a.limit):
            print("  " + line)
    rc = _policy(a, r["findings"])
    if not rc and changes is not None and changes["summary"]["actionable"]:
        return EXIT_CHANGED
    return rc


def _cmd_kb_convert(a: argparse.Namespace) -> int:
    from . import kbpack
    out = Path(a.output)
    if out.exists():
        print(f"firmbom: {out} exists (a pack is written once; remove it first)", file=sys.stderr)
        return 2
    try:
        info = kbpack.convert([Path(p) for p in a.databases], out)
    except (OSError, ValueError) as exc:
        out.unlink(missing_ok=True)
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    r = info["rows"]
    print(f"{out}: {r['files']} files, {r['build_ids']} build IDs, {r['links']} links, {info['packages']} packages")
    return 0


def _cmd_kb_fp_convert(a: argparse.Namespace) -> int:
    import json
    import lzma
    from .analyze.detectors import fingerprints as fp
    src = Path(a.pack) if a.pack else fp.PACK_FILE
    out = Path(a.output)
    if out.exists():
        print(f"firmbom: {out} exists (a pack is written once; remove it first)", file=sys.stderr)
        return 2
    try:
        doc = json.loads(lzma.decompress(src.read_bytes()).decode("utf-8"))
        r = fp.write_db_pack(doc, out, {"source": src.name})
    except (OSError, ValueError, KeyError, lzma.LZMAError) as exc:
        out.unlink(missing_ok=True)
        print(f"firmbom: {src}: {exc}", file=sys.stderr)
        return 2
    print(f"{out}: {r['projects']} projects, {r['features']} features")
    return 0


def _cmd_kb_info(a: argparse.Namespace) -> int:
    import json
    from . import kbpack
    status = 0
    for p in a.packs:
        try:
            pk = kbpack.Pack(Path(p))
        except (OSError, ValueError) as exc:
            print(f"firmbom: {exc}", file=sys.stderr)
            status = 2
            continue
        try:
            print(json.dumps(pk.info(), indent=1, sort_keys=True))
        finally:
            pk.close()
    return status


def _cmd_kb_manifest(a: argparse.Namespace) -> int:
    from . import kbdist
    try:
        r = kbdist.build_manifest(Path(a.directory), a.base_url, Path(a.sign_key) if a.sign_key else None)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"{r['path']}: {r['packs']} packs" + (", signed" if r["signed"] else ", unsigned"))
    return 0


def _cmd_kb_fetch(a: argparse.Namespace) -> int:
    from . import kbdist
    _deprecated("fetch", "firmbom kb pull MANIFEST --pack-dir DIR")
    try:
        r = kbdist.fetch(a.manifest, Path(a.directory), Path(a.pubkey) if a.pubkey else None, a.only)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"manifest: {r['trust']}")
    for p in r["packs"]:
        print(f"  {p['name']}: {p['status']}" + (f" ({p['error']})" if p.get("error") else ""))
    return 1 if any(p["status"] == "failed" for p in r["packs"]) else 0


def _cmd_kb_update(a: argparse.Namespace) -> int:
    from . import kbdist
    _deprecated("update", "firmbom kb pull --update --pack-dir DIR")
    try:
        r = kbdist.update(Path(a.directory), Path(a.pubkey) if a.pubkey else None)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"manifest: {r['trust']}")
    for p in r["packs"]:
        print(f"  {p['name']}: {p['status']}" + (f" ({p['error']})" if p.get("error") else ""))
    for name in r["stale"]:
        print(f"  {name}: no longer in the manifest (kept)")
    return 1 if any(p["status"] == "failed" for p in r["packs"]) else 0


def _cmd_kb_verify_manifest(a: argparse.Namespace) -> int:
    from . import kbdist
    _deprecated("verify-manifest", "firmbom kb verify --pack-dir DIR")
    try:
        r = kbdist.verify(Path(a.directory), Path(a.pubkey) if a.pubkey else None)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"{a.directory}: {r['packs']} packs, manifest {r['trust']}" + ("" if r["ok"] else ": PROBLEMS"))
    for p in r["problems"]:
        print(f"  {p}")
    return 0 if r["ok"] else 1


def _pack_dir(a: argparse.Namespace) -> Path:
    from .packs import default_dir

    return Path(a.pack_dir) if getattr(a, "pack_dir", None) else default_dir()


def _cmd_kb_pull(a: argparse.Namespace) -> int:
    from .packs import PackError, pull_report

    if (a.source is None) != bool(a.update):
        print("firmbom: give a pack set to pull, or --update to read again the one the store came from",
              file=sys.stderr)
        return 2
    store = _pack_dir(a)
    try:
        from .analyze.yara_rules import check_pack_file
        r = pull_report(a.source, store, Path(a.pubkey) if a.pubkey else None, a.only, yara_check=check_pack_file)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    got = r["packs"]
    print(f"manifest: {r['trust']}")
    print(f"pulled {len(got)} pack(s) into {store} ({sum(e['size'] for e in got)} bytes); "
          f"{len(r['current'])} already up to date")
    return 0


def _cmd_yara_export(a: argparse.Namespace) -> int:
    from .analyze import yara_rules as yr
    from .analyze.signatures import load_database
    if not yr.available():
        print("firmbom: yara-python is not installed", file=sys.stderr)
        return 2
    text, counts = yr.export_signatures(load_database(None, ""))
    Path(a.output).write_text(text, encoding="utf-8", newline="\n")
    print(f"{a.output}: {counts['exported']} of {counts['signatures']} signatures as YARA rules "
          f"({counts['untranslatable']} use regex features YARA lacks, {counts['no_patterns']} have no version "
          f"pattern: markers, exports or file names only)")
    return 0


def _cmd_yara_check(a: argparse.Namespace) -> int:
    from .analyze import yara_rules as yr
    from .analyze.signatures import load_database
    if not yr.available():
        print("firmbom: yara-python is not installed", file=sys.stderr)
        return 2
    files = yr.rule_files(a.paths)
    if not files:
        print("firmbom: no .yar files found", file=sys.stderr)
        return 1
    try:
        rs = yr.compile_files(files, yr.base_ids(load_database(None, "")))
    except yr.RuleError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 1
    for key, ri in sorted(rs.info.items(), key=lambda kv: (kv[1].source, kv[1].identifier)):
        what = f"extends {ri.sig}" if ri.entry is None else f"names {ri.entry['name']} ({ri.sig})"
        print(f"{ri.source}: {ri.identifier}: {what}" + ("" if ri.version else ", no version pattern"))
    print(f"{len(files)} file(s), {len(rs.info)} rule(s) naming components")
    return 0


def _deprecated(old: str, new: str) -> None:
    print(f"firmbom: `kb {old}` is deprecated and will be removed in the next release; use `{new}`", file=sys.stderr)


def _cmd_kb_list(a: argparse.Namespace) -> int:
    from .packs import PackError, read_index

    store = _pack_dir(a)
    try:
        rows = read_index(store)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    if not rows:
        print(f"no packs in {store}")
        return 0
    for e in sorted(rows, key=lambda e: e["name"]):
        d = e.get("distribution") or {}
        dist = " ".join(str(d[k]) for k in ("namespace", "version", "arch") if d.get(k)) or "-"
        print(f"{e['name']}\t{e['kind']}\t{e['version']}\t{dist}\t{e['size']}\t{e['sha256'][:16]}")
    return 0


def _cmd_kb_verify(a: argparse.Namespace) -> int:
    from .packs import PackError, verify

    store = _pack_dir(a)
    try:
        res = verify(store)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    for r in res["packs"]:
        print(f"{'ok  ' if r['ok'] else 'FAIL'} {r['name']}" + (f": {r['problem']}" if r["problem"] else ""))
    for name in res["untracked"]:
        print(f"FAIL {name}: not listed in {store / 'store.json'}")
    print("verified" if res["ok"] else "verification failed")
    return 0 if res["ok"] else 1


def _cmd_kb_add(a: argparse.Namespace) -> int:
    from .packs import PackError, add

    try:
        from .analyze.yara_rules import check_pack_file
        e = add(Path(a.file), a.kind, _pack_dir(a), a.version, yara_check=check_pack_file)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"added {e['name']} ({e['kind']}, sha256 {e['sha256']})")
    return 0


def _cmd_kb(a: argparse.Namespace) -> int:
    """Learn file content -> package from images that have a package database."""
    from .known_files import build, empty, is_package_index, learn_index, learn_package, load, package_files, save
    from .scan import scan

    out = Path(a.output)
    db = empty()
    if a.append and out.exists():
        try:
            db = load(out)
        except (OSError, ValueError) as exc:
            print(f"firmbom: {exc}", file=sys.stderr)
            return 2
    for image in a.images:  # before any work: a missing later input must not discard the earlier ones
        if not Path(image).exists():
            print(f"firmbom: {image}: no such file or directory", file=sys.stderr)
            return 2
    for image in a.images:
        src = Path(image)
        before = len(db["files"])
        if src.is_file() and is_package_index(src):  # a Packages index of debug packages: their build IDs
            try:
                n = learn_index(src, db)
            except (OSError, ValueError, EOFError) as exc:
                print(f"firmbom: {src}: not read: {exc}", file=sys.stderr)
                return 2
            print(f"{src.name}: {n} build IDs learned")
            continue
        pkgs = package_files(src)
        if pkgs:  # package files are read directly
            failed = 0
            for pkg in pkgs:
                try:
                    learn_package(pkg, db)
                except (Exception, MemoryError) as exc:  # noqa: BLE001 - one bad package must not lose the rest
                    failed += 1
                    print(f"firmbom: {pkg.name}: not read: {type(exc).__name__}: {exc}", file=sys.stderr)
            print(f"{src.name}: {len(db['files']) - before} files learned from {len(pkgs) - failed} package files"
                  + (f" ({failed} could not be read)" if failed else ""))
            continue
        tmp = tempfile.mkdtemp(prefix="firmbom-kb-", dir=str(out.parent if out.parent.exists() else Path.cwd()))
        try:
            res = scan(src, Path(tmp), isolate=not a.no_isolate)
            build(res, db)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        print(f"{src.name}: {len(db['files']) - before} files learned")
    if a.namespace:  # the distribution the packages come from (a package file does not say)
        for part in ("files", "links", "build_ids"):
            for rec in (db.get(part) or {}).values():
                if isinstance(rec, dict):
                    for e in rec["alternatives"] if "alternatives" in rec else [rec]:
                        e.setdefault("namespace", a.namespace)
    save(out, db)
    usable = sum(1 for v in db["files"].values() if isinstance(v, dict))
    print(f"{out}: {usable} known files ({len(db['files']) - usable} ambiguous), "
          f"{len(db.get('build_ids') or {})} build IDs")
    return 0


def _cmd_formats(a: argparse.Namespace) -> int:
    from .extract.registry import IMPORT_ERRORS, handlers

    for h in handlers():
        flags = ",".join(f for f, on in (("fs", h.is_filesystem), ("isolated", h.isolate), ("carvable", h.carvable)) if on)
        print(f"{h.name:22} {flags}")
    for k, v in IMPORT_ERRORS.items():
        print(f"! {k}: {v}")
    return 0


def _cmd_vex_patches(a: argparse.Namespace) -> int:
    from .vulns.kernel.patches import write

    tree = Path(a.tree)
    if not tree.is_dir():
        print(f"firmbom: {tree} is not a directory", file=sys.stderr)
        return 2
    n = write(tree, Path(a.output))
    print(f"{n} patched CVEs written to {a.output}")
    return 0


def _cmd_licenses(a: argparse.Namespace) -> int:
    import json

    from .compliance import analyze, notices
    from .sbomio import load_for_compliance as load

    try:
        comps, deps, title = load(Path(a.sbom))
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    r = analyze(comps, deps)
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1), encoding="utf-8", newline="\n")
    if a.notices:
        Path(a.notices).write_text(notices(comps, title), encoding="utf-8", newline="\n")
    s = r["summary"]
    print(f"{s['components']} components: {s['permissive']} permissive, {s['weak-copyleft']} weak copyleft, "
          f"{s['strong-copyleft']} strong copyleft, {s['network-copyleft']} network copyleft, {s['proprietary']} "
          f"proprietary, {s['unknown']} unknown; {s['potential_conflicts']} potential conflicts, {s['flagged']} flagged")
    for c in r["conflicts"][: a.limit]:
        print(f"  conflict: {c['component']} ({c['license']}) -> {c['library']} ({c['library_license']}): {c['reason']}")
    for c in [c for c in r["components"] if c["category"] in ("unknown", "network-copyleft")][: a.limit]:
        print(f"  review: {c['name']} {c['version'] or ''}: {c['license'] or 'not stated'} ({c['category']})")
    if a.fail_on_category or a.deny:
        from .compliance import policy

        bad = policy(r["components"], a.fail_on_category or (), a.deny or ())
        if bad:
            for b in bad[: a.limit]:
                print(f"  policy: {b['name']} {b['version'] or ''}: {b['license'] or 'not stated'}: "
                      + "; ".join(b["reasons"]))
            print(f"firmbom: licence policy failed: {len(bad)} components", file=sys.stderr)
            return 3
    return 0


def _cmd_quality(a: argparse.Namespace) -> int:
    import json

    from .quality import assess

    try:
        r = assess(Path(a.sbom), list_limit=a.limit)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    prof = None
    if a.profile or a.supplier:
        from .sbom_profiles import PROFILES, check

        ids = list(PROFILES) if (a.supplier or "all" in (a.profile or [])) else list(dict.fromkeys(a.profile))
        prof = check(json.loads(Path(a.sbom).read_text(encoding="utf-8")), ids)
        r["profiles"] = prof["profiles"]
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1), encoding="utf-8", newline="\n")
    d = r["document"]
    print(f"{r['format']}: {r['components']} components; score {r['score']} / 100; NTIA minimum elements "
          f"{'met' if r['meets_ntia_minimum'] else 'not met'} ({r['components_meeting_minimum']} components complete; "
          f"author {'yes' if d['author'] else 'no'}, timestamp {'yes' if d['timestamp'] else 'no'})")
    for k, e in r["elements"].items():
        print(f"  {k:13} {e['percent']:5}%  {e['present']}/{r['components']}{'' if e['minimum'] else '  (beyond the minimum)'}")
    for k, names in r["missing"].items():
        if r["elements"][k]["minimum"]:
            print(f"  missing {k}: " + ", ".join(names[:8]) + (" ..." if len(names) > 8 else ""))
    if prof is not None:
        print(f"conformance ({prof['format']}, {prof['components']} components)"
              + (": supplier SBOM check" if a.supplier else ""))
        for p in prof["profiles"].values():
            print(f"  {p['title']}: {p['status'].upper()}")
            for c in p["checks"]:
                if c["status"] != "fail":
                    continue
                count = f" ({c['failing_total']} of {c['total']} components)" if "total" in c else ""
                print(f"    FAIL {c['check']}{count}: {c['path']}")
                for f in c["failing"][:5]:
                    print(f"        {f['path']}" + (f"  ({f['component']})" if f["component"] else ""))
        if a.supplier and any(p["status"] == "fail" for p in prof["profiles"].values()):
            print("firmbom: the supplier SBOM fails at least one conformance profile", file=sys.stderr)
            return 4
    if a.min_score is not None and r["score"] < a.min_score:
        print(f"firmbom: SBOM quality {r['score']} is below {a.min_score}", file=sys.stderr)
        return 3
    return 0


def _cmd_compliance_report(a: argparse.Namespace) -> int:
    from .regulatory import build_report, frameworks, load_context, write_reports

    scan = Path(a.scan)
    if scan.is_dir():
        scan = scan / "scan.json"
    try:
        ctx = load_context(scan, Path(a.sbom) if a.sbom else None, [Path(p) for p in a.vex or []])
        fws = frameworks(a.framework)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    outdir = Path(a.output) if a.output else scan.parent / "compliance"
    for fw in fws:
        rep = build_report(fw, ctx)
        write_reports(rep, outdir, tuple(a.format))
        s = rep["summary"]["counts"]
        print(f"{fw['framework']}: {rep['summary']['controls']} controls; met {s['met']}, not met {s['not_met']}, "
              f"needs manual evidence {s['manual']}, not applicable {s['not_applicable']}; "
              f"{rep['summary']['automated']} judged from the scan")
    print(f"written to {outdir}")
    return 0


def _cmd_bundle(a: argparse.Namespace) -> int:
    from .bundle import collect, write_bundle

    try:
        files = collect(Path(a.scan_dir), [Path(p) for p in a.vex] if a.vex else None)
        r = write_bundle(files, Path(a.output), Path(a.sign_key) if a.sign_key else None)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"{r['path']}: {r['files']} files, sha256 {r['sha256']}"
          + ("; signed (Ed25519)" if r["signed"] else "; manifest only (no signing key given)"))
    return 0


def _cmd_bundle_verify(a: argparse.Namespace) -> int:
    from .bundle import verify

    try:
        r = verify(Path(a.archive), Path(a.pubkey) if a.pubkey else None)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    for p in r["problems"]:
        print(f"  {p}")
    print(f"{'OK' if r['ok'] else 'FAILED'}: {r['files']} files listed in the manifest; signature {r['signature']}")
    return 0 if r["ok"] else 5


def _cmd_diff(a: argparse.Namespace) -> int:
    import json

    from .diff import diff, to_markdown

    try:
        r = diff(Path(a.old), Path(a.new))
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    def label(p: Path) -> str:  # a scan's output directory names it better than its fixed file name
        return p.parent.name if p.name in ("scan.json", "sbom.cdx.json") and p.parent.name else p.name

    md = to_markdown(r, label(Path(a.old)), label(Path(a.new)))
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1), encoding="utf-8", newline="\n")
    if a.markdown:
        Path(a.markdown).write_text(md, encoding="utf-8", newline="\n")
    print(md if not (a.json or a.markdown) else md.split("\n\n## ", 1)[0])
    return 0


def _cmd_compare(a: argparse.Namespace) -> int:
    import json

    from .compare import compare

    try:
        r = compare(Path(a.reference), Path(a.sbom), partition=a.partition)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    # accuracy gates for CI: each names a metric of the strict view that must not fall below the given floor
    floors = {"recall_strict": a.min_recall, "precision": a.min_precision, "f1": a.min_f1,
              "version_exact_of_matched": a.min_version_exact}
    failed = {k: (r.get(k), v) for k, v in floors.items() if v is not None and (r.get(k) is None or r[k] < v)}
    if a.json:
        print(json.dumps({**r, "gate_failed": {k: {"value": x, "floor": y} for k, (x, y) in failed.items()}}, indent=1))
        return 3 if failed else 0
    print(f"reference {r['truth_components']} components, ours {r['our_components']}")
    print(f"recall {r['recall']}, version accuracy (of found, versioned) {r['version_accuracy_of_found']}")
    print(f"strict (one-to-one): precision {r['precision']}, recall {r['recall_strict']}, F1 {r['f1']}; "
          f"version exact {r['version_exact_of_matched']}, prefix {r['version_prefix_of_matched']}; "
          f"CPE correct {r['cpe_correct_of_comparable']} of {r['cpe_comparable']}, "
          f"purl correct {r['purl_correct_of_comparable']} of {r['purl_comparable']}")
    for k in ("missed", "version_mismatch", "wrong_version_pairs"):
        print(f"{k} ({len(r[k])}):")
        for x in r[k][: a.limit]:
            print(f"  {x}")
    print(f"extras: {len(r['extras'])}")
    for k, (x, y) in failed.items():
        print(f"firmbom: accuracy gate failed: {k} {x} is below {y}", file=sys.stderr)
    return 3 if failed else 0


def _policy_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--applicability", choices=("off", "config", "standard", "all"), default="standard",
                   help="which checks may show a vulnerability does not apply to this image: standard = those "
                        "resting on direct evidence in the image (kernel configuration, kernel export tables, "
                        "kernel architecture, compiled-in features; the default), config = the kernel "
                        "configuration only, all = also the NVD's platform conditions, the shipped configuration "
                        "and the reachability signals, off = a raw assessment: no automatic not-affected or "
                        "resolved verdict at all (platform, changelog or check); supplied --vex statements "
                        "still apply")
    p.add_argument("--trust-configured", action="store_true",
                   help="count a vulnerability the shipped configuration switches off as not affected (a device "
                        "owner can change configuration, so by default it is only noted on the finding)")
    p.add_argument("--vex", nargs="+", metavar="FILE", help="CycloneDX VEX documents whose triage decisions (analysis "
                                                           "state) apply to the matching findings")
    p.add_argument("--fail-on", choices=_SEV_ORDER, metavar="SEVERITY",
                   help="exit with status 3 when an affected vulnerability has this severity or higher "
                        "(low, medium, high, critical)")
    p.add_argument("--fail-on-unrated", action="store_true",
                   help="exit with status 3 when an affected vulnerability has no severity (not scored by the NVD)")
    p.add_argument("--fail-on-kev", action="store_true",
                   help="exit with status 3 when an affected vulnerability is known to be exploited (CISA KEV)")


def _cmd_sbom(a: argparse.Namespace) -> int:
    import dataclasses
    import json

    from . import sbom_ops as so

    try:
        rc = 0
        if a.sbom_cmd == "import":
            doc = so.read_sbom(Path(a.sbom))
            text = so.dump({"format": doc.format, "name": doc.name, "spec_version": doc.spec_version,
                            "root": doc.root_key, "components": [dataclasses.asdict(c) for c in doc.components],
                            "relationships": [list(r) for r in doc.relationships]})
        elif a.sbom_cmd == "compare":
            text = so.dump(so.compare(so.read_sbom(Path(a.a)), so.read_sbom(Path(a.b))))
        elif a.sbom_cmd == "merge":
            text = so.dump(so.merge(so.read_sbom(Path(a.supplier)), so.read_sbom(Path(a.scan))))
        elif a.sbom_cmd == "check":
            from . import supplier_check as sc

            result, annotated = sc.run(Path(a.supplier), Path(a.scan),
                                       annotate_to=Path(a.annotate) if a.annotate else None,
                                       include_crypto=a.include_crypto)
            text = sc.to_markdown(result) + "\n" if a.format == "md" else sc.dump(result)
            if annotated is not None:
                Path(a.annotate).write_text(annotated, encoding="utf-8", newline="\n")
        else:
            r = so.validate(Path(a.sbom))
            text = so.dump(r)
            rc = 0 if r["valid"] else 1
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return rc


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="firmbom", description="Firmware binary composition analysis: SBOM of open-source and proprietary components.")
    p.add_argument("--version", action="version", version=f"firmbom {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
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
    from .scan import HARDENING_REQUIREMENTS
    s.add_argument("--require-hardening", nargs="+", metavar="MITIGATION", choices=sorted(HARDENING_REQUIREMENTS),
                   help="exit with status 3 when an ELF program or library lacks one of these mitigations ("
                        + ", ".join(sorted(HARDENING_REQUIREMENTS)) + "; pie applies to programs only). A binary "
                        "that cannot show a mitigation (a stripped static program) is reported as unknown, not failed")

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
    from .packs import KIND_FORMATS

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

    y = sub.add_parser("yara", help="YARA rules: export firmbom's signatures, check rule files")
    ysub = y.add_subparsers(dest="yara_cmd", required=True)
    ye = ysub.add_parser("export", help="write the signatures whose version patterns translate as YARA rules")
    ye.add_argument("-o", "--output", required=True)
    ye.set_defaults(fn=_cmd_yara_export)
    yc = ysub.add_parser("check", help="compile rule files and list the components they name (exit 1 on a problem)")
    yc.add_argument("paths", nargs="+")
    yc.set_defaults(fn=_cmd_yara_check)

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
    vp = sub.add_parser("vex-patches", help="CVE fixes a build tree carries as patches (OpenWrt, Buildroot, Yocto "
                                            "layers) as a document --vex accepts")
    vp.add_argument("tree", help="the source or build tree to search for patches that name a CVE")
    vp.add_argument("-o", "--output", required=True, metavar="FILE")
    vp.set_defaults(fn=_cmd_vex_patches)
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
    bd = sub.add_parser("bundle", help="release evidence bundle: SBOMs, VEX, compliance reports and a SHA-256 "
                                       "manifest in one reproducible zip (optionally signed with Ed25519)")
    bd.add_argument("scan_dir", help="the scan's output directory (holds scan.json)")
    bd.add_argument("-o", "--output", required=True, metavar="FILE.zip", help="archive to write")
    bd.add_argument("--vex", nargs="+", metavar="FILE", help="VEX documents to include (default: derived from the SBOM)")
    bd.add_argument("--sign-key", metavar="PEM", help="Ed25519 private key (PEM) to sign the manifest with")
    bd.set_defaults(fn=_cmd_bundle)
    bv = sub.add_parser("bundle-verify", help="check a bundle's files against its manifest, and its signature")
    bv.add_argument("archive")
    bv.add_argument("--pubkey", metavar="PEM", help="Ed25519 public key (PEM) to check the signature with")
    bv.set_defaults(fn=_cmd_bundle_verify)
    df = sub.add_parser("diff", help="what changed between two releases: components added, removed, upgraded or "
                                     "downgraded, and vulnerabilities introduced or fixed (scan.json, CycloneDX or SPDX)")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--json", metavar="FILE", help="write the differences as JSON")
    df.add_argument("--markdown", metavar="FILE", help="write the differences as Markdown")
    df.set_defaults(fn=_cmd_diff)
    f = sub.add_parser("formats", help="list supported container formats")
    f.set_defaults(fn=_cmd_formats)
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if getattr(a, "verbose", False) else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
