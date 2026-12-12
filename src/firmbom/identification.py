"""Identification coverage (U2) and component exposure (U4, the component half).

Coverage: of the executable bytes of the image, how much a named component explains.

- Executable: the scan's own notion (scan.coverage): a leaf file of an executable format (EXECUTABLE_FORMATS:
  ELF, PE, Mach-O and the other program and library formats the extractor recognises). Shared libraries and kernel
  modules are ELF files, so they are included.
- Explained: the file's owner component (the file_owner the composer keeps) has the tier confirmed or likely
  (tiers.py). A file claimed only by a lead (a grouping of unattributed files, a file-name identity) is not
  explained, and neither is a file no component owns (``unclaimed``).

Unidentified executables are listed ranked: exposure first (listens on the network, starts at boot, setuid or
setgid), then size descending, then path. The exposure facts are the ones the scan recorded (services from the
init detectors, file modes from the archive and filesystem readers); a fact the scan did not record is not given.

Component exposure gives each component the same facts, and the executables that load it (the executables of the
components that depend on it, from the dependency facts). These are for ordering only: they never change a tier,
a count or a finding.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from .applic.signals import boot_reached, component_services, dependency_users, service_facts
from .extract.identify import EXECUTABLE_FORMATS
from .tiers import CONFIRMED, LIKELY

EXPLAINED_TIERS = (CONFIRMED, LIKELY)
# the tiers of an executable file, in report order: confirmed and likely explain it, lead and unclaimed do not
TIER_KEYS = ("confirmed", "likely", "lead", "unclaimed")
SUMMARY_LIST = 200  # unidentified entries kept in scan.json; the full list is --unidentified
REPORT_TOP = 25  # unidentified entries in the HTML report
LOADERS_NAMED = 5  # executables named in a component's firmbom:exposure:loaded_by
SETUID, SETGID = 0o4000, 0o2000
CSV_FIELDS = ("path", "size", "tier", "lead", "service", "starts_at_boot", "listens", "setuid", "setgid", "sha256")


def executables(tree) -> list:
    """The executable leaf files of the image (the same set scan.coverage counts)."""
    return [n for n in tree.nodes if n.kind == "file" and not n.extracted and not n.meta.get("false_carve")
            and n.fmt in EXECUTABLE_FORMATS]


def mode_index(tree) -> dict[str, int]:
    """File modes the extractor recorded, by path. A file without one is absent: no mode fact is given for it."""
    return {n.path: n.mode for n in tree.nodes if n.kind == "file" and n.mode is not None}


def mode_facts(paths, modes: dict[str, int]) -> dict[str, bool]:
    """setuid and setgid over the files whose mode is recorded; empty when none of them has a recorded mode."""
    ms = [modes[p] for p in paths if p in modes]
    if not ms:
        return {}
    return {"setuid": any(m & SETUID for m in ms), "setgid": any(m & SETGID for m in ms)}


def service_index(services: list[dict]) -> dict[str, list[dict]]:
    """The services that run each program path."""
    out: dict[str, list[dict]] = {}
    for s in services:
        for p in s.get("files") or []:
            if s not in out.setdefault(p, []):
                out[p].append(s)
    return out


def claim(path: str, file_owner: dict[str, str], by_ref: dict[str, Any]) -> tuple[str, Any]:
    """(tier key, owner component or None) of one file. A component whose tier is missing is a lead here."""
    ref = file_owner.get(path)
    comp = by_ref.get(ref) if ref else None
    if comp is None:
        return "unclaimed", None
    tier = comp.properties.get("firmbom:tier")
    if tier in EXPLAINED_TIERS:
        return tier, comp
    return "lead", comp


def _rank(r: dict[str, Any]) -> tuple:
    """Exposure first (listens, starts at boot, setuid or setgid), then size descending, then path."""
    return (not r.get("listens"), r.get("starts_at_boot") is not True,
            not (r.get("setuid") or r.get("setgid")), -r["size"], r["path"])


def identification(tree, components, file_owner: dict[str, str], services: list[dict],
                   dependencies: dict | None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """(the coverage summary, every unidentified executable ranked). Deterministic: the sort keys are total."""
    by_ref = {c.bom_ref: c for c in components}
    execs = executables(tree)
    modes = mode_index(tree)
    svc = service_index(services)
    buckets = {k: {"files": 0, "bytes": 0} for k in TIER_KEYS}
    unidentified: list[dict[str, Any]] = []
    for n in execs:
        tier, comp = claim(n.path, file_owner, by_ref)
        size = n.size or 0
        buckets[tier]["files"] += 1
        buckets[tier]["bytes"] += size
        if tier in EXPLAINED_TIERS:
            continue
        rec: dict[str, Any] = {"path": n.path, "size": size, "tier": tier}
        if n.sha256:  # the same file across images is one cluster (tools/kb_vendor_clusters.py)
            rec["sha256"] = n.sha256
        if comp is not None:
            rec["lead"] = comp.name
        if svc.get(n.path):
            rec.update(service_facts(svc[n.path]))
        rec.update(mode_facts([n.path], modes))
        unidentified.append(rec)
    unidentified.sort(key=_rank)
    total = sum(n.size or 0 for n in execs)
    expl_files = sum(buckets[k]["files"] for k in EXPLAINED_TIERS)
    expl_bytes = sum(buckets[k]["bytes"] for k in EXPLAINED_TIERS)
    summary: dict[str, Any] = {
        "executables": len(execs),
        "executable_bytes": total,
        "explained_files": expl_files,
        "explained_bytes": expl_bytes,
        "explained_share": round(expl_bytes / total, 4) if total else None,
        "unidentified": len(unidentified),
        "unidentified_bytes": total - expl_bytes,
        # a count is given only when the scan recorded its basis (services for the boot and listen counts, file
        # modes for setuid): None says "not known", never "none"
        "unidentified_starting_at_boot": (sum(1 for r in unidentified if r.get("starts_at_boot") is True)
                                          if services else None),
        "unidentified_listening": sum(1 for r in unidentified if r.get("listens")) if services else None,
        "unidentified_setuid": (sum(1 for r in unidentified if r.get("setuid") or r.get("setgid"))
                                if any(n.path in modes for n in execs) else None),
        "services_recorded": bool(services),
        "modes_recorded": any(n.path in modes for n in execs),
        "by_tier": {k: {**v, "share": round(v["bytes"] / total, 4) if total else None} for k, v in buckets.items()},
    }
    return summary, unidentified


def component_exposure(components, dependencies: dict | None, services: list[dict], tree) -> dict[str, dict[str, str]]:
    """firmbom:exposure:* properties by bom-ref. A property is given only when the scan recorded its basis: service
    facts need services, the loaded-by facts need the dependency facts, setuid and setgid need the file modes."""
    comp_files = {c.bom_ref: list(c.files) for c in components}
    by_comp = component_services(services, comp_files)
    deps, users = dependency_users(dependencies)
    reached = boot_reached(by_comp, deps)
    exec_paths = {n.path for n in executables(tree)}
    modes = mode_index(tree)
    out: dict[str, dict[str, str]] = {}
    for c in components:
        ref = c.bom_ref
        facts: dict[str, str] = {}
        ss = by_comp.get(ref)
        if ss:
            f = service_facts(ss)
            facts["service"] = f["service"]
            if "starts_at_boot" in f:
                facts["starts_at_boot"] = "true" if f["starts_at_boot"] else "false"
            if "listens" in f:
                facts["listens"] = ", ".join(f["listens"])
        if services and ref in reached:
            facts["used_by_boot_service"] = "true"
        if deps and (ref in deps or ref in users):
            loaders = sorted({p for u in users.get(ref, ()) for p in comp_files.get(u, ()) if p in exec_paths})
            facts["loaded_by_count"] = str(len(loaders))
            if loaders:
                facts["loaded_by"] = ", ".join(loaders[:LOADERS_NAMED])
        for k, v in mode_facts(c.files, modes).items():
            facts[k] = "true" if v else "false"
        if facts:
            out[ref] = {f"firmbom:exposure:{k}": v for k, v in sorted(facts.items())}
    return out


def _csv_value(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return ";".join(str(x) for x in v)
    return str(v)


def write_unidentified(path: Path, records: list[dict[str, Any]]) -> None:
    """Every unidentified executable, ranked: a JSON document ({"total", "unidentified"}), or CSV for a .csv name."""
    if path.suffix.lower() == ".csv":
        with open(path, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(CSV_FIELDS)
            for r in records:
                w.writerow([_csv_value(r.get(k)) for k in CSV_FIELDS])
        return
    doc = {"total": len(records), "unidentified": records}
    path.write_text(json.dumps(doc, indent=1, sort_keys=True, default=str) + "\n", encoding="utf-8", newline="\n")
