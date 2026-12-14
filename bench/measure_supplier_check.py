"""Tuning measurement for ``firmbom sbom check`` (plan item U6).

Each tuning item of corpus A gives a "supplier SBOM" built from its truth (the package manager's own list). Known
perturbations are injected, then the check is run against the item's existing scan (no rescan, no Docker):

- drop: 5% of the packages are removed from the supplier SBOM. Caught when the scan's component for the package
  appears in ``missing_from_sbom``. Catchable when the scorer finds that component in the scan (corpus A's own
  classification: ok, unversioned or wrong_version) and the package owns an ELF file (the scorer's counted set).
- version_change: 5% of the packages (disjoint from the drops) get a new version (major number + 100). Caught when
  the verdict is ``version_differs``. Catchable when the scorer classes the package ok.
- invented: 5 hashed library components named "Acme Widget Lib N" are added. Caught when the verdict is ``not_found``
  with ``kind_known_detectable``.

Unperturbed claims are the others. A flagged unperturbed claim (version_differs or not_found) is a
check false flag when the scorer finds the package with its name and version (ok or unversioned); when the scorer
finds it wrong or not at all, the flag is propagated from the scan and counted apart.

Reads the tuning split only (``bench.scorers.A._items('tuning')``). Writes nothing but the report named by --out.
Usage (from the repository root, with FIRMBOM_BENCH set):
    python -m bench.measure_supplier_check --out <report.json>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

from bench import common
from bench.corpora import A as corpus_a
from bench.scorers import A as scorer
from firmbom.sbomtools import sbom_ops
from firmbom.sbomtools import supplier_check as sc

COMMIT = "dc9f244-tip"
INVENTED = 5
RATE = 0.05
PRESENT = ("ok", "unversioned", "wrong_version")
# verdicts that flag a claim: a version the binary shows otherwise, or an absence (not_found is flagged here whatever
# its kind; the summary's "contradicted" is the narrower kind-known count)
FLAGGED = (sc.VERSION_DIFFERS, sc.NOT_FOUND)


def _purl(kind: str, ns: str, name: str, version: str) -> str:
    base = f"pkg:{kind}/{ns}/{name}" if ns else f"pkg:{kind}/{name}"
    return f"{base}@{quote(version, safe='')}"


def _bump(version: str) -> str:
    """A new upstream version: the leading number plus 100, after any epoch (an epoch is packaging, not version)."""
    epoch, sep, rest = version.rpartition(":")
    prefix = f"{epoch}:" if sep else ""
    m = re.match(r"(\d+)(.*)$", rest)
    if m:
        return f"{prefix}{int(m.group(1)) + 100}{m.group(2)}"
    return f"{prefix}99.{rest}"


def _scan_dir(item: str) -> Path:
    p = common.data_root() / "runs" / "A" / "firmbom" / COMMIT / item
    if not (p / "scan.json").is_file():
        raise SystemExit(f"no scan for tuning item {item}: {p}")
    return p


def measure_item(item: str, truth_path: Path, with_source: bool) -> dict[str, Any]:
    """``with_source``: the supplier states each package's source package (the truth's ``source``); otherwise the
    supplier gives names, versions and purls only."""
    truth = json.loads(Path(truth_path).read_text(encoding="utf-8"))
    pkgs = sorted(truth["packages"], key=lambda p: (p["name"], p["version"]))
    n = len(pkgs)
    k = max(1, round(RATE * n))
    rng = random.Random(f"supplier-check:{item}")
    picked = rng.sample(range(n), 2 * k)
    drop_idx, change_idx = set(picked[:k]), set(picked[k:])
    kind = corpus_a.TRUTH_KIND.get(truth.get("install"), "generic")
    fam = re.match(r"[a-z]+", truth.get("family") or "")
    ns = fam.group(0) if fam else ""

    run = _scan_dir(item)
    scan = sc.load_scan(run)
    comps, owner = scorer.load_firmbom(run)

    claims: list[sbom_ops.SbomComponent] = []
    info: dict[str, dict[str, str]] = {}
    role: dict[str, tuple[str, int]] = {}  # key -> (role, package index)
    for i, p in enumerate(pkgs):
        if i in drop_idx:
            continue
        version = p["version"]
        r = "unperturbed"
        if i in change_idx:
            version = _bump(version)
            r = "version_change"
        key = f"truth-{i}"
        role[key] = (r, i)
        claims.append(sbom_ops.SbomComponent(key=key, name=p["name"], version=version, type="library",
                                             purl=_purl(kind, ns, p["name"], version)))
        if with_source and p.get("source"):
            info[key] = {"source_package": p["source"]}
    for j in range(1, INVENTED + 1):
        key = f"invented-{j}"
        role[key] = ("invented", -1)
        # a library with a file hash: its kind is shown by the claim, so an absence of it is a contradiction
        claims.append(sbom_ops.SbomComponent(key=key, name=f"Acme Widget Lib {j}", version="1.0.0", type="library",
                                             purl=f"pkg:generic/acme-widget-lib-{j}@1.0.0",
                                             sha256=hashlib.sha256(f"acme-{j}".encode()).hexdigest()))
    doc = sbom_ops.SbomDoc(format="truth-package-list", name=item, components=claims)
    result = sc.check(doc, scan, info)
    rows = {r["key"]: r for r in result["claims"]}
    missing = result["missing_from_sbom"]

    # the scorer's classification of every truth package (its own rule, not the check's)
    cls_of: dict[int, tuple[str, dict | None]] = {}
    for i, p in enumerate(pkgs):
        cls_of[i] = scorer.classify_firmbom(p, p.get("elf_files") or [], comps, owner)
    # scan components the check treats as default (not leads): a package owned only by a lead is not a finding
    default_refs = {s.ref for s in scan.components if not s.lead}
    missing_refs = {m_["bom_ref"] for m_ in missing}

    def owners(i: int) -> set[str]:
        return {owner[pth] for pth in pkgs[i].get("elf_files") or [] if owner.get(pth) in default_refs}

    def present(i: int) -> bool:
        return bool(owners(i)) and cls_of[i][0] in PRESENT

    out: dict[str, Any] = {"item": item, "packages": n, "drops": k, "changes": k, "invented": INVENTED,
                           "claims": len(claims), "missing_from_sbom": len(missing),
                           "verdicts": result["summary"]["verdicts"]}
    counted = lambda i: bool(pkgs[i].get("elf_files"))  # noqa: E731

    # drop: the reverse should list the dropped package's scan component. A component that another supplier claim
    # still accounts for (a sibling binary package of the same source product, which the supplier does list) is
    # not missing at the product level: counted apart as shadowed, not as a miss.
    drop = Counter()
    for i in sorted(drop_idx):
        drop["total"] += 1
        if not present(i):
            drop["not_present_in_scan"] += 1
            continue
        drop["present"] += 1
        refs = owners(i)
        if refs & missing_refs:
            drop["caught"] += 1
        else:
            drop["shadowed"] += 1
    out["drop"] = dict(drop)

    # version change: catchable when the scan has the package with its upstream version
    change = Counter()
    for i in sorted(change_idx):
        cls, comp = cls_of[i]
        key = f"truth-{i}"
        verdict = rows[key]["verdict"]
        change["total"] += 1
        change[f"verdict:{verdict}"] += 1
        if present(i) and cls == "ok":
            change["catchable"] += 1
            if verdict == sc.VERSION_DIFFERS:
                change["caught"] += 1
    out["version_change"] = dict(change)

    # invented
    inv = Counter()
    for j in range(1, INVENTED + 1):
        verdict = rows[f"invented-{j}"]["verdict"]
        inv["total"] += 1
        inv[f"verdict:{verdict}"] += 1
        if verdict == sc.NOT_FOUND and rows[f"invented-{j}"].get("kind_known_detectable"):
            inv["caught"] += 1
    out["invented"] = dict(inv)

    # unperturbed claims
    flags = Counter()
    for i, p in enumerate(pkgs):
        key = f"truth-{i}"
        if key not in role or role[key][0] != "unperturbed":
            continue
        verdict = rows[key]["verdict"]
        cls, comp = cls_of[i]
        flags["claims"] += 1
        flags[f"verdict:{verdict}"] += 1
        if counted(i):
            flags["claims_counted"] += 1
            flags[f"counted:verdict:{verdict}"] += 1
        if verdict in FLAGGED:
            # a false flag: the scorer finds the package with its version (a version_differs needs that version
            # ok) or at least by name (a not_found against an ok or unversioned owner). Otherwise the
            # scan's own identity or version is what the check reports, and the flag is counted apart.
            if verdict == sc.VERSION_DIFFERS:
                own = present(i) and cls == "ok"
            else:
                own = present(i) and cls in ("ok", "unversioned")
            key_name = "check_false_flag" if own else "scan_propagated"
            flags[key_name] += 1
            flags[f"{key_name}:{verdict}"] += 1
            if counted(i):
                flags[f"counted:{key_name}"] += 1
    out["unperturbed"] = dict(flags)

    # reverse: scan components the supplier SBOM does not list, apart from the dropped packages' components
    dropped_missing = sum(1 for i in drop_idx if present(i) and owners(i) & missing_refs)
    types = Counter(m["type"] for m in missing)
    out["reverse"] = {"missing_total": len(missing), "from_drops": dropped_missing,
                      "other": len(missing) - dropped_missing, "other_by_type": dict(sorted(types.items())),
                      "binary_package_rows": sum(1 for m in missing if m["verdict"] == sc.MISSING_BINARY_PACKAGE),
                      "crypto_not_in_sbom": result["summary"]["crypto_assets_not_in_sbom"]}
    out["confirmed_share"] = result["summary"]["confirmed_share"]
    return out


def _total(items: list[dict[str, Any]]) -> dict[str, Any]:
    tot: dict[str, Any] = {}
    for section in ("drop", "version_change", "invented", "unperturbed"):
        c: Counter = Counter()
        for it in items:
            c.update(it.get(section, {}))
        tot[section] = dict(sorted(c.items()))
    rev: Counter = Counter()
    types: Counter = Counter()
    for it in items:
        rev.update({k: v for k, v in it["reverse"].items() if isinstance(v, int)})
        types.update(it["reverse"]["other_by_type"])
    tot["reverse"] = dict(sorted(rev.items())) | {"other_by_type": dict(sorted(types.items()))}
    return tot


def rates(tot: dict[str, Any]) -> dict[str, Any]:
    d, v, i, u = tot["drop"], tot["version_change"], tot["invented"], tot["unperturbed"]
    def ratio(a, b):
        return round(a / b, 3) if b else None
    return {
        "drop_caught_of_present": ratio(d.get("caught", 0), d.get("present", 0)),
        "drop_shadowed_of_present": ratio(d.get("shadowed", 0), d.get("present", 0)),
        "drop_caught_of_all": ratio(d.get("caught", 0), d.get("total", 0)),
        "version_change_caught_of_catchable": ratio(v.get("caught", 0), v.get("catchable", 0)),
        "version_change_caught_of_all": ratio(v.get("caught", 0), v.get("total", 0)),
        "invented_caught_of_all": ratio(i.get("caught", 0), i.get("total", 0)),
        "unperturbed_check_false_flag_rate": ratio(u.get("check_false_flag", 0), u.get("claims", 0)),
        "unperturbed_scan_propagated_rate": ratio(u.get("scan_propagated", 0), u.get("claims", 0)),
        "unperturbed_confirmed_share": ratio(u.get("verdict:confirmed", 0), u.get("claims", 0)),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True, help="report JSON to write (outside the bench ledger)")
    a = ap.parse_args(argv)
    items = scorer._items("tuning")
    report: dict[str, Any] = {"split": "tuning", "items": len(items), "variants": {}}
    for label, with_source in (("names_only", False), ("with_source_package", True)):
        per = []
        for item, _img, truth in items:
            r = measure_item(item, truth, with_source)
            per.append(r)
            print(f"[{label}] {item}: packages {r['packages']}, drop caught {r['drop'].get('caught', 0)} of "
                  f"{r['drop'].get('present', 0)} present, change {r['version_change'].get('caught', 0)}/"
                  f"{r['version_change'].get('catchable', 0)}, invented {r['invented'].get('caught', 0)}/"
                  f"{r['invented'].get('total', 0)}, unperturbed false flags "
                  f"{r['unperturbed'].get('check_false_flag', 0)}", file=sys.stderr)
        tot = _total(per)
        report["variants"][label] = {"per_item": per, "total": tot, "rates": rates(tot)}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: v["rates"] for k, v in report["variants"].items()}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
