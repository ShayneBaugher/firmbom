"""``firmbom vulndb``, ``firmbom vulns`` and ``firmbom vex-patches``: the vulnerability database and matching."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


# `vulns --since`: the findings are new or changed since the earlier run (a failed --fail-on policy, 3, takes precedence)
EXIT_CHANGED = 5


def _vulndb_problem(path: Path) -> str | None:
    """Why ``path`` is not a usable vulnerability database, checked before a long scan starts."""
    import sqlite3
    if not path.is_file():
        return "no such vulnerability database"
    try:
        from ..vulns.db import meta, open_db
        con = open_db(path)
        try:
            meta(con)
            con.execute("SELECT 1 FROM cve LIMIT 1").fetchall()
        finally:
            con.close()
    except (sqlite3.Error, OSError, ValueError, KeyError) as exc:
        return f"not a firmbom vulnerability database ({type(exc).__name__}: {exc})"
    return None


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

    from ..vex_io import detect, rules_from_entries, read_document
    from ..vulns.vex import load_vex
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

    from ..vex_io import iso_time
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

    from ..vex_io import detect, read_document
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
    from ..vulns.vex import suppressed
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
    from ..vulns import db as vdb
    from ..vulns import dbbuild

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
        from ..vulns.kernel import kbuild
        out = Path(a.output) if a.output else kbuild._DATA
        for series, n in kbuild.write_data([Path(p) for p in a.tarballs], out).items():
            print(f"  {series}: {n} gated objects and directories")
        print(out)
        # the same tarballs give the export and build-structure data of the kernel export check
        from ..vulns.kernel import kexports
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
        from ..sbomtools.sbomio import read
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

    from ..vulns.db import meta, open_db
    from ..applic import match_all
    from ..vulns.match import subjects_from_components
    from ..vulns.kernel.since import load_previous

    try:
        comps, kconfigs, doc = _sbom_components(Path(a.sbom))
        if a.kernel_config:
            from ..analyze.detectors.kernel_config import config_record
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
    from ..tiers import is_lead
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
    from ..applic.facts import from_doc
    from ..scan import distro_shipped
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
        from ..vulns.kernel.since import diff_findings, write_changes
        purl_of = {c["bom_ref"]: c["purl"] for c in comps if c.get("bom_ref") and c.get("purl")}
        changes = diff_findings(since[0], r["findings"], purl_of, since[1], r["database"])
        if a.changes_out:
            write_changes(Path(a.changes_out), changes)
    if a.output:
        Path(a.output).write_text(json.dumps(r, indent=1), encoding="utf-8", newline="\n")
    if a.format or a.previous or a.cyclonedx:
        # the document's version and revision history; identical input gives identical documents
        import hashlib

        from ..vex_io import entries_from_findings, revise, write_document
        sbom = Path(a.sbom)
        comp_map = {c["bom_ref"]: c for c in comps if c.get("bom_ref")}
        seed = hashlib.sha256(sbom.read_bytes()).hexdigest()
        entries, vmeta = revise(entries_from_findings(r["findings"], comp_map), prev_entries, prev_meta,
                                _sbom_reference_time(sbom), seed)
        if a.format:
            Path(a.vex_out).write_text(write_document(a.format, entries, vmeta), encoding="utf-8", newline="\n")
    if a.cyclonedx:
        from ..output.vulns import cdx_vulnerabilities
        Path(a.cyclonedx).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                                  "version": vmeta["version"],
                                                  "vulnerabilities": cdx_vulnerabilities(r["findings"])}, indent=1),
                                     encoding="utf-8", newline="\n")
    if a.csv:
        from ..output.vulns import findings_csv
        Path(a.csv).write_text(findings_csv(r["findings"]), encoding="utf-8", newline="")
    print(_vuln_line(r["summary"]))
    if r.get("vex_not_carried_over"):
        print(f"{len(r['vex_not_carried_over'])} inherited statement(s) not carried over (see vex_not_carried_over in -o)")
    from ..vulns.vex import suppressed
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
        from ..vulns.kernel.since import change_lines
        print(f"since {Path(a.since).name}:")
        for line in change_lines(changes, a.limit):
            print("  " + line)
    rc = _policy(a, r["findings"])
    if not rc and changes is not None and changes["summary"]["actionable"]:
        return EXIT_CHANGED
    return rc


def _cmd_vex_patches(a: argparse.Namespace) -> int:
    from ..vulns.kernel.patches import write

    tree = Path(a.tree)
    if not tree.is_dir():
        print(f"firmbom: {tree} is not a directory", file=sys.stderr)
        return 2
    n = write(tree, Path(a.output))
    print(f"{n} patched CVEs written to {a.output}")
    return 0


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
