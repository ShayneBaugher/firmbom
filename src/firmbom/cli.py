"""Command line interface."""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
import tempfile
from pathlib import Path

from . import __version__

FORMATS = ["cyclonedx", "spdx", "json", "html", "tree"]


def _cmd_scan(a: argparse.Namespace) -> int:
    from .extract.base import Limits
    from .scan import scan, write_outputs

    src = Path(a.image)
    if not src.exists():
        print(f"firmbom: {src}: no such file or directory", file=sys.stderr)
        return 2
    out = Path(a.output)
    formats = FORMATS if a.format == ["all"] else a.format
    limits = Limits()
    if a.timeout:
        limits.container_timeout_s = a.timeout
    if a.max_depth:
        limits.max_depth = a.max_depth
    if a.max_bytes:
        limits.max_total_bytes = int(a.max_bytes * (1 << 30))
    known = None
    if getattr(a, "known_files", None):
        from .known_files import load as kb_load, merge as kb_merge
        known = None
        for kp in a.known_files:
            try:
                doc = kb_load(Path(kp))
            except (OSError, ValueError) as exc:
                print(f"firmbom: {exc}", file=sys.stderr)
                return 2
            # later databases add to earlier ones; a hash they give to different packages becomes ambiguous
            known = doc if known is None else kb_merge(known, doc)
    tmp = None
    if a.workdir:
        work = Path(a.workdir)
    else:
        tmp = tempfile.mkdtemp(prefix="firmbom-", dir=str(out.parent if out.parent.exists() else Path.cwd()))
        work = Path(tmp)
    if a.vulndb and not Path(a.vulndb).is_file():
        print(f"firmbom: {a.vulndb}: no such vulnerability database (firmbom vulndb build)", file=sys.stderr)
        return 2
    try:
        res = scan(src, work, limits=limits, isolate=not a.no_isolate, known_files=known,
                   debuginfod=a.debuginfod, debuginfod_cache=Path(a.debuginfod_cache) if a.debuginfod_cache else None)
        if a.vulndb:
            from .scan import match_vulnerabilities
            try:
                match_vulnerabilities(res, Path(a.vulndb), vex=_load_vex(a.vex), applicability=a.applicability,
                                      trust_configured=a.trust_configured)
            except (OSError, ValueError) as exc:
                print(f"firmbom: {exc}", file=sys.stderr)
                return 2
        written = write_outputs(res, out, formats, timings=a.timings)
    finally:
        if tmp and not a.keep_work:
            shutil.rmtree(tmp, ignore_errors=True)
    oss = sum(1 for c in res.components if c.origin == "open-source")
    prop = sum(1 for c in res.components if c.origin == "proprietary")
    unk = len(res.components) - oss - prop
    cov = res.coverage
    print(f"{src.name}: {len(res.components)} components ({oss} open source, {prop} proprietary, {unk} unknown origin); "
          f"platform {res.info['platforms']}; executables identified {cov['executables_identified']}/{cov['executables']}; "
          f"{cov['unextracted_containers']} containers not extracted; {res.timings.get('seconds_total')} s")
    from .scan import completeness
    comp = completeness(res)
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
    if res.errors and a.verbose:
        for e in res.errors[:50]:
            print(f"  error: {e}", file=sys.stderr)
    if res.vulnerabilities:
        return _policy(a, res.vulnerabilities["findings"])
    return 0


def _vuln_line(s: dict) -> str:
    sev = s.get("by_severity") or {}
    parts = [f"{sev[k]} {k}" for k in ("critical", "high", "medium", "low", "unknown") if sev.get(k)]
    return (f"vulnerabilities: {s['vulnerabilities']} ({', '.join(parts) or 'none'}); {s['known_exploited']} known "
            f"exploited; {s['matched_osv'] + s['matched_nvd']} components assessed, {s['unversioned']} without a "
            f"version not assessed"
            + (f", {s['not_covered']} versioned but with no CPE or ecosystem to look up (not assessed)"
               if s.get("not_covered") else "")
            + (f"; {s['not_affected']} not affected (VEX)" if s.get("not_affected") else ""))


_SEV_ORDER = ["low", "medium", "high", "critical"]


def _load_vex(paths) -> list[dict] | None:
    if not paths:
        return None
    from .vulns.vex import load_vex
    rules = []
    for p in paths:
        rules.extend(load_vex(Path(p)))
    return rules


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

    if a.vulndb_cmd == "update":  # fetch, then build DIR/vulndb.sqlite from DIR/feeds
        d = Path(a.dir)
        try:
            vdb.fetch(d / "feeds")
        except OSError as exc:
            print(f"firmbom: download failed: {exc}", file=sys.stderr)
            return 2
        a.vulndb_cmd, a.feeds, a.output = "build", str(d / "feeds"), str(d / "vulndb.sqlite")
        a.nvd = a.osv = a.kev = a.epss = None
    if a.vulndb_cmd == "fetch":
        eco = a.ecosystems or list(vdb.DEFAULT_ECOSYSTEMS)
        try:
            got = vdb.fetch(Path(a.dir), ecosystems=eco, nvd=not a.no_nvd, kev=not a.no_kev, epss=not a.no_epss)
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
        if a.feeds:  # the files `vulndb fetch` wrote
            d = Path(a.feeds)
            nvd += sorted(d.glob("nvd-*.json.xz"))
            osv += sorted(d.glob("osv-*-all.zip"))
            kev = kev or (d / "kev.json" if (d / "kev.json").exists() else None)
            epss = epss or (d / "epss.csv.gz" if (d / "epss.csv.gz").exists() else None)
        missing = [p for p in [*nvd, *osv, kev, epss] if p is not None and not p.exists()]
        if missing or not (nvd or osv):
            print(f"firmbom: {'missing feed files: ' + ', '.join(map(str, missing)) if missing else 'no feeds given'}",
                  file=sys.stderr)
            return 2
        counts = vdb.build(Path(a.output), nvd=nvd, osv=osv, kev=kev, epss=epss,
                           progress=(lambda m: print("  " + m, file=sys.stderr)) if a.verbose else None)
        print(f"{a.output}: {counts['cve']} CVEs, {counts['cpe']} CPE criteria, {counts['kfile']} kernel source "
              f"files, {counts['osv']} OSV entries, "
              f"{counts['kev']} known exploited, {counts['epss']} EPSS scores")
        return 0
    if a.vulndb_cmd == "kernel-gates":
        from .vulns import kbuild
        out = Path(a.output) if a.output else kbuild._DATA
        for series, n in kbuild.write_data([Path(p) for p in a.tarballs], out).items():
            print(f"  {series}: {n} gated objects and directories")
        print(out)
        # the same tarballs give the export and build-structure data of the kernel export check
        from .vulns import kexports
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
    """Components of a firmbom scan.json, CycloneDX JSON or SPDX 2 JSON document, in scan.json's shape, the
    kernel configurations a scan.json recorded, and the scan.json itself (for the applicability facts)."""
    from .sbomio import read

    r = read(path)
    if r["format"] == "firmbom":
        return r["components"], r["doc"].get("kernel_configs") or [], r["doc"]
    return r["components"], [], {}


def _cmd_vulns(a: argparse.Namespace) -> int:
    import json

    from .vulns.db import meta, open_db
    from .vulns.match import match_all, subjects_from_components

    try:
        comps, kconfigs, doc = _sbom_components(Path(a.sbom))
        if a.kernel_config:
            from .analyze.detectors.kernel_config import config_record
            kconfigs = [r for p in a.kernel_config
                        for r in [config_record(Path(p).read_bytes(), Path(p).name)] if r is not None]
        con = open_db(Path(a.vulndb))
    except (OSError, ValueError, KeyError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    subs, osinfo = subjects_from_components(comps)
    if a.distro:
        osinfo = {"os_id": a.distro.split(":")[0], "os_version": a.distro.split(":", 1)[1] if ":" in a.distro else None}
    try:
        vex = _load_vex(a.vex)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    from .applic.facts import from_doc
    facts = from_doc({**doc, "components": comps})
    facts.kernel_configs = kconfigs
    r = match_all(con, subs, kernel_configs=kconfigs, vex=vex, applicability=a.applicability, facts=facts,
                  trust_configured=a.trust_configured, **osinfo)
    r["database"] = {k: v for k, v in meta(con).items() if k != "schema"}
    if a.output:
        Path(a.output).write_text(json.dumps(r, indent=1), encoding="utf-8")
    if a.cyclonedx:
        from .output.vulns import cdx_vulnerabilities
        Path(a.cyclonedx).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                                  "vulnerabilities": cdx_vulnerabilities(r["findings"])}, indent=1),
                                     encoding="utf-8")
    if a.csv:
        from .output.vulns import findings_csv
        Path(a.csv).write_text(findings_csv(r["findings"]), encoding="utf-8", newline="")
    print(_vuln_line(r["summary"]))
    from .vulns.vex import suppressed
    for f in [f for f in r["findings"] if not suppressed(f)][: a.limit]:
        print(f"  {f['id']:18} {str(f.get('severity') or '?'):8} {str(f.get('score') or ''):4} {f['name']} {f['version']}"
              + (f" -> fixed {f['fixed']}" if f.get("fixed") else "") + ("  [KEV]" if f.get("kev") else ""))
    rem = r.get("remediation") or []
    if rem:
        print("remediation (worst first):")
    for x in rem[: a.limit]:
        print(f"  {x.get('label') or x['name']} {x['version']}: {x['vulnerabilities']} open"
              + (f", {x['known_exploited']} KEV" if x["known_exploited"] else "")
              + (f"; upgrade to {x['upgrade_to']}" if x["upgrade_to"] else "")
              + (f" ({x['newer_branch_only']} fixed only on a newer branch)" if x.get("newer_branch_only") else "")
              + (f"; {x['without_fix']} without a fix" if x["without_fix"] else ""))
    return _policy(a, r["findings"])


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
    from .vulns.patches import write

    tree = Path(a.tree)
    if not tree.is_dir():
        print(f"firmbom: {tree} is not a directory", file=sys.stderr)
        return 2
    n = write(tree, Path(a.output))
    print(f"{n} patched CVEs written to {a.output}")
    return 0


def _cmd_licenses(a: argparse.Namespace) -> int:
    import json

    from .compliance import analyze, load, notices

    try:
        comps, deps, title = load(Path(a.sbom))
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    r = analyze(comps, deps)
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1), encoding="utf-8")
    if a.notices:
        Path(a.notices).write_text(notices(comps, title), encoding="utf-8")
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
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1), encoding="utf-8")
    d = r["document"]
    print(f"{r['format']}: {r['components']} components; score {r['score']} / 100; NTIA minimum elements "
          f"{'met' if r['meets_ntia_minimum'] else 'not met'} ({r['components_meeting_minimum']} components complete; "
          f"author {'yes' if d['author'] else 'no'}, timestamp {'yes' if d['timestamp'] else 'no'})")
    for k, e in r["elements"].items():
        print(f"  {k:13} {e['percent']:5}%  {e['present']}/{r['components']}{'' if e['minimum'] else '  (beyond the minimum)'}")
    for k, names in r["missing"].items():
        if r["elements"][k]["minimum"]:
            print(f"  missing {k}: " + ", ".join(names[:8]) + (" ..." if len(names) > 8 else ""))
    if a.min_score is not None and r["score"] < a.min_score:
        print(f"firmbom: SBOM quality {r['score']} is below {a.min_score}", file=sys.stderr)
        return 3
    return 0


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
        Path(a.json).write_text(json.dumps(r, indent=1), encoding="utf-8")
    if a.markdown:
        Path(a.markdown).write_text(md, encoding="utf-8")
    print(md if not (a.json or a.markdown) else md.split("\n\n## ", 1)[0])
    return 0


def _cmd_compare(a: argparse.Namespace) -> int:
    import json

    from .compare import compare

    r = compare(Path(a.reference), Path(a.sbom), partition=a.partition)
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
                        "and the reachability signals, off = none")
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="firmbom", description="Firmware binary composition analysis: SBOM of open-source and proprietary components.")
    p.add_argument("--version", action="version", version=f"firmbom {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a firmware image (file) or an extracted root filesystem (directory)")
    s.add_argument("image")
    s.add_argument("-o", "--output", default="firmbom-out", help="output directory")
    s.add_argument("-f", "--format", nargs="+", default=["cyclonedx", "spdx", "json", "html"], choices=FORMATS + ["all"])
    s.add_argument("-w", "--workdir", help="extraction work directory (default: temporary, deleted afterwards)")
    s.add_argument("--keep-work", action="store_true", help="keep the extraction work directory")
    s.add_argument("--timeout", type=float, help="per-container extraction timeout in seconds (default 1800)")
    s.add_argument("--max-depth", type=int, help="maximum nesting depth (default 16)")
    s.add_argument("--max-bytes", type=float, help="maximum total extracted size in GiB (default 64)")
    s.add_argument("--no-isolate", action="store_true", help="run all parsers in-process (faster, less robust)")
    s.add_argument("--timings", action="store_true",
                   help="include wall-clock durations in scan.json (outputs are otherwise byte-reproducible; "
                        "the document timestamp is SOURCE_DATE_EPOCH or the input's modification time)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=_cmd_scan)
    s.add_argument("--known-files", nargs="+", metavar="DB",
                   help="known-file databases (firmbom kb build): identify files by content hash")
    s.add_argument("--debuginfod", nargs="+", metavar="URL",
                   help="identify ELF files by build ID through these debuginfod servers (e.g. "
                        "https://debuginfod.ubuntu.com). Sends the build IDs to the servers: public builds only")
    s.add_argument("--debuginfod-cache", metavar="FILE", help="JSON cache of debuginfod answers (reused by later scans)")
    s.add_argument("--vulndb", metavar="FILE",
                   help="match the components against this vulnerability database (firmbom vulndb build); offline")
    _policy_args(s)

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
    vb = vsub.add_parser("build", help="build the database file from downloaded feeds")
    vb.add_argument("-o", "--output", default="vulndb.sqlite")
    vb.add_argument("--feeds", metavar="DIR", help="a directory filled by `firmbom vulndb fetch`")
    vb.add_argument("--nvd", nargs="+", metavar="FILE", help="NVD CVE JSON 2.0 dumps (.json, .json.xz, .json.gz)")
    vb.add_argument("--osv", nargs="+", metavar="ZIP", help="OSV ecosystem dumps (<ecosystem>/all.zip)")
    vb.add_argument("--kev", metavar="FILE", help="CISA known_exploited_vulnerabilities.json")
    vb.add_argument("--epss", metavar="FILE", help="FIRST EPSS scores CSV (.csv or .csv.gz)")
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
    vm.add_argument("--distro", metavar="ID:VERSION", help="the image's distribution when the SBOM does not say "
                                                           "(debian:12, ubuntu:24.04, alpine:3.20)")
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
    qa.set_defaults(fn=_cmd_quality)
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
