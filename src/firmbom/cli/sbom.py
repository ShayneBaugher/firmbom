"""Commands on finished SBOMs: ``sbom``, ``compare``, ``diff``, ``quality``, ``licenses``, ``compliance-report``, ``bundle``, ``bundle-verify``, ``formats``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _cmd_formats(a: argparse.Namespace) -> int:
    from ..extract.registry import IMPORT_ERRORS, handlers

    for h in handlers():
        flags = ",".join(f for f, on in (("fs", h.is_filesystem), ("isolated", h.isolate), ("carvable", h.carvable)) if on)
        print(f"{h.name:22} {flags}")
    for k, v in IMPORT_ERRORS.items():
        print(f"! {k}: {v}")
    return 0


def _cmd_licenses(a: argparse.Namespace) -> int:
    import json

    from ..audit.compliance import analyze, notices
    from ..sbomtools.sbomio import load_for_compliance as load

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
        from ..audit.compliance import policy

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

    from ..sbomtools.quality import assess

    try:
        r = assess(Path(a.sbom), list_limit=a.limit)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    prof = None
    if a.profile or a.supplier:
        from ..sbomtools.sbom_profiles import PROFILES, check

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
    from ..regulatory import build_report, frameworks, load_context, write_reports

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
    from ..sbomtools.bundle import collect, write_bundle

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
    from ..sbomtools.bundle import verify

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

    from ..sbomtools.diff import diff, to_markdown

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

    from ..sbomtools.compare import compare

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


def _cmd_sbom(a: argparse.Namespace) -> int:
    import dataclasses
    import json

    from ..sbomtools import sbom_ops as so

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
            from ..sbomtools import supplier_check as sc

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
