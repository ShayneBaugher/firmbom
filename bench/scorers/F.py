"""Scorer for corpus F (first part): CVE recall and precision of firmbom on the Debian and Ubuntu items of corpus A.

Truth: ``corpora/F/items/<id>/vulns-truth.json`` (distribution trackers, see corpora/F.py). Per counted truth
package (a binary package with at least one ELF file, from A's truth.json) the true CVE set is the tracker set
for its source package at the installed source version.

Attribution of reports to truth packages:
- firmbom: a finding (CVE id, owning component) is attributed to every counted truth package that owns an ELF
  file of that component (tree.jsonl ``component`` -> ELF files of the package). Findings on components that own
  no counted package are "unmapped" and are not counted as false positives.
- baselines (grype, trivy): a report on a binary found by file content (grype's binary cataloger) is attributed,
  like firmbom's, to the counted packages that own the file it names; a report on a package-database entry is
  attributed to counted packages whose name (or source name) matches and whose version equals the installed binary
  version or source version.

Primary metrics exclude the tracker's ``unimportant`` set from both truth and reports (they are a separate set);
the variant with them included in the truth is reported too.

Primary metrics count firmbom's "affected" tier. A "possibly_affected" finding (the matcher could not tell the
package's update level, so the release is only one of the candidates) is reported apart, like a lead in A:
F.with_possible.* and the per-distribution "both" tier count it.

Metrics (firmbom): F.recall, F.precision, F.unanalysed_cve_coverage (recall restricted to truth CVEs whose
publication date is within the last 365 days, from the Ubuntu OSV published field; CVEs without a known date are
excluded from this metric and counted in the detail), F.margin_vs_best_open (firmbom F1 minus the best baseline F1).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from bench import common, scorecard
from bench.corpora import F as corpus_f
from bench.scorers.A import BASELINES_NOT_RUN, extract_volume, load_firmbom, name_matches, no_baselines, _trivy_cache
from bench.scorers.A import _owners as a_owners, _phantoms as a_phantoms, _phantoms_scanfiles as a_phantoms_sf
from bench.scorers import _measure as ms
from . import _tiers

CORPUS = "F"
A_CORPUS = "A"
BASELINES = ("grype", "trivy")
# the vulnerability database firmbom scores with; FIRMBOM_F_VULNDB overrides it (for an extended copy). It is built
# from feeds fetched on the day the tracker truth was downloaded (2026-12-10): a database older than the truth calls
# CVEs affected that the tracker already lists as fixed, and the reverse; refresh both together (see the ledger)
VULNDB = os.environ.get("FIRMBOM_F_VULNDB") or r"D:\firmbom-work\vulndb-20261210\vulndb.sqlite"


# image architecture names (Docker platform style) -> the distribution's own architecture names
_DEB_ARCH = {"386": "i386", "armv7": "armhf", "ppc64le": "ppc64el"}


def _known_files_args(item: str) -> list[str]:
    """``--known-files`` for an item when FIRMBOM_F_KNOWN_FILES_DIR names one or more directories (separated by
    the platform's path separator) of known-file databases. Each directory gives ``<release>.json`` (every
    architecture, e.g. debian12.json) and/or ``<release>-<arch>.json`` (e.g. debian12-i386.json for
    debian12-386). A directory with neither is an error: no silent run without its database. Unset: no argument."""
    dirs = [d for d in (os.environ.get("FIRMBOM_F_KNOWN_FILES_DIR") or "").split(os.pathsep) if d]
    if not dirs:
        return []
    release, _, arch = item.partition("-")  # debian12-amd64 -> debian12, amd64; ubuntu2204-armv7 -> ubuntu2204
    names = [f"{release}.json", f"{release}-{_DEB_ARCH.get(arch, arch)}.json"]
    found: list[str] = []
    for d in dirs:
        here = [str(Path(d) / n) for n in names if (Path(d) / n).exists()]
        if not here:
            raise FileNotFoundError(f"no known-file database for {item} in {d} (looked for {', '.join(names)})")
        found += here
    return ["--known-files", *found]


def _items(split: str) -> list[tuple[str, Path, Path]]:
    """Items of ``split``. An image is scored only when corpus A also assigns it to ``split``: the same image must
    not be tuned on in one corpus and held out in the other."""
    return [(i, img, tr) for i, img, tr in corpus_f.items()
            if common.split_of(CORPUS, i) == split and common.split_of(A_CORPUS, i) == split]


def _a_truth(item: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """A's truth for the item, with the usr-merge ELF repair of ``measure.repair_truth`` (M5), and the packages the
    repair changed."""
    item_dir = common.corpus_dir(A_CORPUS) / "items" / item
    truth = json.loads((item_dir / "truth.json").read_text(encoding="utf-8"))
    return ms.repair_truth(truth, item_dir / "rootfs-nodb.tar")


def _counted(truth: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in truth["packages"] if p.get("elf_files")]


def _truth_sets(vt: dict[str, Any], pkg: dict[str, Any], include_unimportant: bool) -> tuple[set[str], set[str]]:
    """(truth CVEs, excluded CVEs) for one counted package."""
    sp = vt["source_packages"].get(pkg["source"]) or {}
    # only CVE ids are scored: a tracker's temporary ids (TEMP-...) name no CVE, and tool reports are read by CVE id
    affected = {c for c in sp.get("affected", []) if c.startswith("CVE-")}
    unimportant = {c for c in sp.get("unimportant", []) if c.startswith("CVE-")}
    # the tracker has not decided these: a report of one is neither right nor wrong
    undetermined = {c for c in sp.get("undetermined", []) if c.startswith("CVE-")} - affected - unimportant
    if include_unimportant:
        return affected | unimportant, undetermined
    return affected, unimportant | undetermined


def _metrics(reports: dict[str, set[str]], counted: list[dict[str, Any]], vt: dict[str, Any],
             include_unimportant: bool, recent: set[str]) -> dict[str, float]:
    tp = fp = fn = rtp = rfn = 0
    for p in counted:
        truth, excluded = _truth_sets(vt, p, include_unimportant)
        rep = reports.get(p["name"], set()) - excluded
        tp += len(rep & truth)
        fp += len(rep - truth)
        fn += len(truth - rep)
        rec_truth = {c for c in truth if c in recent}
        rtp += len(rep & rec_truth)
        rfn += len(rec_truth - rep)
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    coverage = rtp / (rtp + rfn) if rtp + rfn else None
    return {"recall": recall, "precision": precision, "f1": f1, "tp": tp, "fp": fp, "fn": fn,
            "recent_coverage": coverage, "recent_tp": rtp, "recent_fn": rfn}


def _firmbom_reports(run: Path, counted: list[dict[str, Any]]) -> tuple[dict[str, set[str]], int]:
    """Attributed reports per truth package, and the number of unmapped findings."""
    reports, unmapped_rows = _attributed(run, counted)
    return reports, len(unmapped_rows)


def _distro_of(item: str) -> str:
    """The distribution an item belongs to (debian12-amd64 -> debian, ubuntu2204-armv7 -> ubuntu)."""
    return next((d for d in ("debian", "ubuntu") if item.startswith(d)), "other")


def _attributed(run: Path, counted: list[dict[str, Any]], exclude_possible: bool = False
                ) -> tuple[dict[str, set[str]], list[tuple[str, str, str]]]:
    """Attributed reports per truth package, and the unmapped findings as (CVE, component name, component ref).
    ``exclude_possible``: the "affected" tier only (V2/K5: a finding "possibly_affected" is left out)."""
    scan = _tiers.load_scan(run / "scan.json")
    findings = (scan.get("vulnerabilities") or {}).get("findings") or []
    if exclude_possible:
        findings = [fd for fd in findings if fd.get("tier") != "possibly_affected"]
    _, owner = load_firmbom(run)
    comp_to_pkgs: dict[str, set[str]] = {}
    for p in counted:
        for f in p.get("elf_files", []):
            ref = owner.get(f)
            if ref is not None:
                comp_to_pkgs.setdefault(ref, set()).add(p["name"])
    reports: dict[str, set[str]] = {}
    unmapped: list[tuple[str, str, str]] = []
    for fd in findings:
        cve = fd.get("id", "")
        if not cve.startswith("CVE-"):
            continue
        # one finding names every component it applies to in ``affects`` (the binary packages of one source share a
        # finding); ``component`` is only the first of them
        refs = {fd.get("component"), *(fd.get("affects") or [])}
        pkgs = set().union(*(comp_to_pkgs.get(r, set()) for r in refs))
        if not pkgs:
            unmapped.append((cve, fd.get("name") or "", fd.get("component") or ""))
        for name in pkgs:
            reports.setdefault(name, set()).add(cve)
    return reports, unmapped


def _f_analysis(truth: dict[str, Any], counted: list[dict[str, Any]], vt: dict[str, Any],
                reports: dict[str, set[str]], unmapped: list[tuple[str, str, str]], idx: dict[str, Any],
                owner: dict[str, str]) -> list[str]:
    """M2: one cause per missed truth CVE (strict variant). A CVE is ``not_mapped_to_vuln_source`` when firmbom
    names it on a component of the package's own name that maps to no counted package; otherwise the package-level
    cause decides (see ``measure.package_cause``)."""
    causes: list[str] = []
    for p in counted:
        truth_set, _ = _truth_sets(vt, p, False)
        missing = truth_set - reports.get(p["name"], set())
        if not missing:
            continue
        unmapped_cves: set[str] = set()
        for cve, name, _ref in unmapped:
            if name_matches(p, name):
                unmapped_cves.add(cve)
        owners = a_owners(p, p.get("elf_files") or [], owner, idx, idx)
        named_exist = any(name_matches(p, c.get("name")) for c in idx.values())
        pkg_cause = ms.package_cause(True, owners, named_exist)
        causes += ["not_mapped_to_vuln_source" if cve in unmapped_cves else pkg_cause for cve in sorted(missing)]
    return causes


def _baseline_reports(tool: str, raw: Path, counted: list[dict[str, Any]]) -> dict[str, set[str]]:
    doc = json.loads(raw.read_text(encoding="utf-8"))
    # cve, artifact name, artifact version, source version, file paths the tool located the artifact at
    rows: list[tuple[str, str | None, str | None, str, list[str]]] = []
    if tool == "grype":
        for m in doc.get("matches", []):
            vid = (m.get("vulnerability") or {}).get("id", "")
            art = m.get("artifact") or {}
            paths = [loc.get("path") for loc in art.get("locations") or [] if loc.get("path")]
            # a binary-cataloger artifact is attributed the way firmbom's findings are: to the packages that own the
            # file it was found in (its version is the upstream one, never the packaged version)
            rows.append((vid, art.get("name"), art.get("version"), "", paths if art.get("type") == "binary" else []))
    elif tool == "trivy":
        for r in doc.get("Results", []) or []:
            for v in r.get("Vulnerabilities", []) or []:
                rows.append((v.get("VulnerabilityID", ""), v.get("PkgName"), v.get("InstalledVersion"),
                             v.get("SrcVersion") or "", []))
    owner: dict[str, set[str]] = {}
    for p in counted:
        for f in p.get("elf_files", []):
            owner.setdefault(f, set()).add(p["name"])
    reports: dict[str, set[str]] = {}
    for cve, name, ver, src_ver, paths in rows:
        if not cve.startswith("CVE-"):
            continue
        if paths:
            for path in paths:
                for pkg in owner.get(path, ()):
                    reports.setdefault(pkg, set()).add(cve)
            continue
        for p in counted:
            if not name_matches(p, name):
                continue
            if ver == p["version"] or (src_ver and src_ver == p.get("source_version")):
                reports.setdefault(p["name"], set()).add(cve)
    return reports


BASELINE_IMAGES = {"grype": "anchore/grype:latest", "trivy": "aquasec/trivy:latest"}
# a docker volume holding grype's database (6/vulnerability.db, 6/import.json), filled inside Docker (a copy through
# the Windows bind mount ran at ~1 MB/s):
#   docker volume create fbx-grype-db
#   docker run --rm -v fbx-grype-db:/cache -e GRYPE_DB_CACHE_DIR=/cache anchore/grype:latest db update
# The key reads the database digest from the volume's import.json.
GRYPE_DB_VOLUME = "fbx-grype-db"


def _baseline_key() -> str:
    """The baselines' runs depend on their container images (and the databases cached beside them), not on the
    firmbom commit: key them by the image ids so every scorecard reuses them until an image changes."""
    parts = []
    for tool, image in BASELINE_IMAGES.items():
        p = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                           capture_output=True, text=True, timeout=120)
        iid = p.stdout.strip().split(":")[-1][:12] if p.returncode == 0 and p.stdout.strip() else "unknown"
        parts.append(f"{tool}-{iid}")
    # the databases are pinned (no update inside a run): their identities are part of the key
    tdb = Path(_trivy_cache()) / "trivy" / "db" / "metadata.json"
    p = subprocess.run(["docker", "run", "--rm", "-v", f"{GRYPE_DB_VOLUME}:/c:ro", "alpine:3.20",
                        "cat", "/c/6/import.json"], capture_output=True, text=True, timeout=300)
    try:
        parts.append("gdb-" + json.loads(p.stdout)["digest"].split(":")[-1][:8])
    except (ValueError, KeyError):
        parts.append("gdb-none")
    try:
        parts.append("tdb-" + "".join(ch for ch in json.loads(tdb.read_text(encoding="utf-8"))["UpdatedAt"][:16]
                                      if ch.isdigit()))
    except (OSError, ValueError, KeyError):
        parts.append("tdb-none")
    return "-".join(parts)


def _run_grype_trivy(item: str, image_dir: Path, key: str) -> dict[str, Path]:
    out_dir = common.runs_dir(CORPUS, "baseline", key) / item
    out_dir.mkdir(parents=True, exist_ok=True)
    vol = extract_volume(item, image_dir)
    paths: dict[str, Path] = {}
    # vulnerability databases are kept in persistent volumes, so each item does not download them again
    cmds = {
        # the cached database is used as it is: an update inside a run (a 3.7 GB download into the shared cache on
        # a Windows bind mount) stalled every grype run that shared the cache, and a database that changes between
        # items would make the baseline differ across items of one score
        # (read from a named volume holding a copy of the cached database: through the Windows bind mount, loading
        # the 3.7 GB database ran at under 1% CPU for hours)
        "grype": ["docker", "run", "--rm", "-v", f"{vol}:/w:ro", "-v", f"{GRYPE_DB_VOLUME}:/cache:ro",
                  "-e", "GRYPE_DB_CACHE_DIR=/cache", "-e", "GRYPE_DB_AUTO_UPDATE=false",
                  "-e", "GRYPE_DB_VALIDATE_AGE=false", "anchore/grype:latest", "dir:/w/root", "-o", "json"],
        "trivy": ["docker", "run", "--rm", "-v", f"{vol}:/w:ro", "-v", f"{_trivy_cache()}:/root/.cache/",
                  "aquasec/trivy:latest", "rootfs", "--scanners", "vuln", "--skip-db-update", "--timeout", "120m",
                  "--format", "json", "/w/root"],
    }
    for tool, cmd in cmds.items():
        raw = out_dir / f"{tool}.json"
        if not raw.exists():
            p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=7200)
            if p.returncode != 0 or not p.stdout.strip():
                raise RuntimeError(f"{tool} failed on {item}: {p.stderr[-800:]}")
            raw.write_text(p.stdout, encoding="utf-8")
        paths[tool] = raw
    return paths


def _f1(m: dict[str, float]) -> float:
    return m["f1"]


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    """F metrics for the items of ``split`` (firmbom is run with --vulndb when no run exists; the baselines
    grype and trivy are run here and reported inside the detail)."""
    if tool != "firmbom":
        raise ValueError("the F scorer computes firmbom metrics; baselines run inside it")
    cutoff = dt.date.today() - dt.timedelta(days=365)
    # FIRMBOM_BENCH_NO_BASELINES=1: no docker call at all (no image inspect, no grype/trivy run); baselines are null
    off = no_baselines()
    base_key = "not-run" if off else _baseline_key()
    per_item: dict[str, Any] = {}
    agg: dict[str, dict[str, Any]] = {}
    by_distro: dict[str, dict[str, dict[str, int]]] = {}
    all_causes: list[str] = []
    cve_findings_total = unscored_total = 0
    unscored_by_name: dict[str, dict[str, Any]] = {}
    binaries_total = phantom_total = phantom_majority_total = phantom_sf_total = 0
    phantom_examples: list[dict[str, Any]] = []
    repairs: dict[str, list[dict[str, Any]]] = {}
    for item, img, vt_path in _items(split):
        truth, repaired = _a_truth(item)
        repairs[item] = repaired
        counted = _counted(truth)
        vt = json.loads(vt_path.read_text(encoding="utf-8"))
        recent = {c for c, d in vt.get("published", {}).items() if d and dt.date.fromisoformat(d[:10]) >= cutoff}
        run = common.runs_dir(CORPUS, "firmbom", commit) / item
        if not (run / "scan.json").exists():
            common.run_firmbom(img, run, args=["--vulndb", VULNDB] + _known_files_args(item))
        # V2/K5: the headline is the affected tier; a "possibly_affected" finding (the update level of the package is
        # unknown, so the release is only a candidate) is reported apart, like a lead in A, in the "with_possible"
        # variant and in the per-distribution "both" tier
        reports_all, _unused = _attributed(run, counted)
        reports, unmapped_rows = _attributed(run, counted, exclude_possible=True)
        unmapped = len(unmapped_rows)
        for tier_name, rep in (("affected", reports), ("both", reports_all)):
            m = _metrics(rep, counted, vt, False, set())
            slot = by_distro.setdefault(_distro_of(item), {}).setdefault(tier_name, {"tp": 0, "fp": 0, "fn": 0})
            for k in ("tp", "fp", "fn"):
                slot[k] += m[k]
        scan_doc = ms.load_scan(run)
        idx = ms.component_index(scan_doc)
        _, owner = load_firmbom(run)
        all_causes += _f_analysis(truth, counted, vt, reports, unmapped_rows, idx, owner)
        phantoms, phantom_majority = a_phantoms(truth, idx, owner)
        phantoms_sf = a_phantoms_sf(truth, idx)
        phantom_sf_total += len(phantoms_sf)
        n_cve = sum(1 for fd in (scan_doc.get("vulnerabilities") or {}).get("findings") or []
                    if str(fd.get("id", "")).startswith("CVE-"))
        cve_findings_total += n_cve
        unscored_total += unmapped
        for cve, name, _ref in unmapped_rows:
            slot = unscored_by_name.setdefault(name or "?", {"findings": 0, "cves": set()})
            slot["findings"] += 1
            slot["cves"].add(cve)
        binaries = int(truth.get("elf_file_count", 0))
        binaries_total += binaries
        phantom_total += len(phantoms)
        phantom_majority_total += phantom_majority
        phantom_examples.extend(dict(ph, item=item) for ph in phantoms)
        base: dict[str, Any] = {}
        if not off:
            raws = _run_grype_trivy(item, img.parent, base_key)
            base = {t: _baseline_reports(t, raws[t], counted) for t in BASELINES}
        det: dict[str, Any] = {"counted": len(counted), "unmapped_findings": unmapped, "cve_findings": n_cve,
                               "binaries": binaries, "phantoms": phantoms,
                               "phantom_majority_variant": phantom_majority}
        poss = _metrics(reports_all, counted, vt, False, recent)
        det["firmbom_with_possible"] = poss
        slot = agg.setdefault("with_possible", {"firmbom": {"tp": 0, "fp": 0, "fn": 0, "recent_tp": 0, "recent_fn": 0}})
        for k in ("tp", "fp", "fn", "recent_tp", "recent_fn"):
            slot["firmbom"][k] += poss[k]
        for variant, inc in (("strict", False), ("with_unimportant", True)):
            fb = _metrics(reports, counted, vt, inc, recent)
            det[f"firmbom_{variant}"] = fb
            if off:
                for t in BASELINES:
                    det[f"{t}_{variant}"] = {"detail": BASELINES_NOT_RUN}
            else:
                for t in BASELINES:
                    det[f"{t}_{variant}"] = _metrics(base[t], counted, vt, inc, recent)
            a = agg.setdefault(variant, {"firmbom": {"tp": 0, "fp": 0, "fn": 0, "recent_tp": 0, "recent_fn": 0}})
            scored = [("firmbom", fb)] if off else [("firmbom", fb)] + [(t, det[f"{t}_{variant}"]) for t in BASELINES]
            for name, mset in scored:
                slot = a.setdefault(name, {"tp": 0, "fp": 0, "fn": 0, "recent_tp": 0, "recent_fn": 0})
                for k in ("tp", "fp", "fn", "recent_tp", "recent_fn"):
                    slot[k] += mset[k]
        per_item[item] = det

    def summarise(slot: dict[str, int]) -> dict[str, float | None]:
        tp, fp, fn = slot["tp"], slot["fp"], slot["fn"]
        r = tp / (tp + fn) if tp + fn else 0.0
        p = tp / (tp + fp) if tp + fp else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        cov = slot["recent_tp"] / (slot["recent_tp"] + slot["recent_fn"]) if slot["recent_tp"] + slot["recent_fn"] else None
        return {"recall": r, "precision": p, "f1": f1, "recent_coverage": cov}

    strict = {k: summarise(v) for k, v in agg.get("strict", {}).items()}
    variant_all = {k: summarise(v) for k, v in agg.get("with_unimportant", {}).items()}
    with_possible = {k: summarise(v) for k, v in agg.get("with_possible", {}).items()}
    if not strict:
        strict = {"firmbom": {"recall": 0.0, "precision": 0.0, "f1": 0.0, "recent_coverage": None}}
    best_base_f1 = None if off else max(strict[t]["f1"] for t in BASELINES if t in strict)
    fb = strict["firmbom"]
    metrics = {
        "F.recall": fb["recall"],
        "F.precision": fb["precision"],
        # the affected tier and the possibly_affected tier together (V2/K5; not the headline)
        "F.with_possible.recall": (with_possible.get("firmbom") or {}).get("recall"),
        "F.with_possible.precision": (with_possible.get("firmbom") or {}).get("precision"),
        # None (not measured) when no truth CVE has a known publication date in the tuning split
        "F.unanalysed_cve_coverage": fb["recent_coverage"],
        "F.margin_vs_best_open": None if best_base_f1 is None else fb["f1"] - best_base_f1,
        # M3: phantom components per 100 binaries (A's rule, on F's images and runs)
        "F.phantom_per_100_binaries": ms.phantom_metric(phantom_total, binaries_total),
        # variant: the file list each component reports in scan.json (see A._phantoms_scanfiles)
        "F.phantom_scanfiles_per_100_binaries": ms.phantom_metric(phantom_sf_total, binaries_total),
        # M5: firmbom CVE findings whose component maps to no counted package (not scored either way)
        "F.unscored_findings_share": (round(unscored_total / cve_findings_total, 4) if cve_findings_total else None),
    }
    for distro, tiers_ in by_distro.items():
        for tier_name, c in tiers_.items():
            p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
            r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
            tiers_[tier_name] = {**c, "precision": p, "recall": r}
            metrics[f"F.{distro}.{tier_name}.precision"] = p
            metrics[f"F.{distro}.{tier_name}.recall"] = r
    top_unscored = sorted(({"component": k, "findings": v["findings"], "cves": len(v["cves"])}
                           for k, v in unscored_by_name.items()), key=lambda r: (-r["findings"], r["component"]))
    scorecard.save_result(split, commit, "F", metrics, {
        "items": sorted(per_item), "strict": strict, "with_unimportant": variant_all, "with_possible": with_possible,
        "headline": "the affected tier; possibly_affected findings are in with_possible and by_distro.both",
        "baseline_runs": base_key,
        "by_distro": by_distro,  # "affected" tier alone, and "both" tiers, per distribution (V2/K5)
        "per_item": per_item, "cutoff": cutoff.isoformat(),
        "miss_causes": ms.cause_table(all_causes),
        "miss_definition": "one per truth CVE missed by firmbom in the strict variant (package-attributed)",
        "truth_repairs": {k: v for k, v in repairs.items() if v},
        "binaries": binaries_total, "phantoms": phantom_total,
        "phantom_majority_variant_per_100": ms.phantom_metric(phantom_majority_total, binaries_total),
        "phantom_examples": phantom_examples,
        "unscored": {"cve_findings": cve_findings_total, "unmapped": unscored_total,
                     "share": metrics["F.unscored_findings_share"], "top_components": top_unscored[:15],
                     "rule": "a finding is unscored when its component owns no ELF file of a counted package "
                             "(tree.jsonl owner); a component whose scan.json file list differs from the tree owner "
                             "is therefore unscored"},
        "note": "unanalysed coverage uses the Ubuntu OSV published date; CVEs without a date are excluded"})
    return metrics
