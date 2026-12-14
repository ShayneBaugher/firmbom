"""Compare an SBOM against a reference SBOM (CycloneDX or SPDX JSON).

Two views of the same comparison:

* the lenient one (``recall``, ``version_accuracy_of_found``): a reference component is found when any of our
  components shares a name key with it; one of ours may answer several reference rows. It is the historical
  measure and stays comparable with earlier runs.
* the strict one (``*_strict``, ``precision``, ``f1``): a one-to-one assignment, best pairs first (exact version
  before a version prefix before a name only), so a duplicate or wrong component earns nothing and every
  component of ours that no reference row claims counts against precision.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from ..core.names import ALIASES, base_name as _base
from ..core.versions import upstream_version, versions_agree
from ..package_identity import package_identity


def _walk_cdx(cs: Iterable[dict]) -> Iterable[dict]:
    for c in cs or []:
        yield c
        yield from _walk_cdx(c.get("components", []))


def load_components(path: Path) -> list[dict[str, Any]]:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(d, dict):
        raise ValueError(f"{path}: expected an SBOM object")
    out = []
    if d.get("bomFormat") == "CycloneDX":
        for c in _walk_cdx(d.get("components", [])):
            props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
            out.append({"name": c.get("name") or "", "version": c.get("version"), "purl": c.get("purl"),
                        "cpe": c.get("cpe"), "type": c.get("type"), "image": props.get("firmbom:image"),
                        "alt": [v for k, v in props.items() if k in ("firmbom:source_package",) and v]
                        + [v for v in (props.get("firmbom:also_seen_as") or "").split(", ") if v],
                        "files": [o.get("location") for o in (c.get("evidence") or {}).get("occurrences", [])]})
    elif d.get("spdxVersion"):
        for p in d.get("packages", []):
            purl = cpe = None
            for r in p.get("externalRefs", []):
                if r.get("referenceType") == "purl":
                    purl = r.get("referenceLocator")
                elif r.get("referenceType", "").startswith("cpe"):
                    cpe = r.get("referenceLocator")
            out.append({"name": p.get("name") or "", "version": p.get("versionInfo"), "purl": purl, "cpe": cpe,
                        "type": p.get("primaryPackagePurpose"), "files": []})
    else:
        raise ValueError(f"{path}: expected CycloneDX or SPDX JSON")
    return out


def keys(c: dict[str, Any]) -> set[str]:
    ks = set()
    n = c["name"]
    ks.add(_base(n))
    first = re.split(r"[\s(/]", n.strip(), maxsplit=1)[0]
    if first:
        ks.add(_base(first))
    if n.startswith("kmod-"):  # a packaged out-of-tree module (kmod-ipt_NETFLOW) is its project (ipt-netflow)
        ks.add(_base(n[5:]))
    if c.get("purl"):
        m = re.match(r"pkg:[^/]+/(?:.*/)?([^@?#]+)", c["purl"])
        if m:
            ks.add(_base(m.group(1)))
    if c.get("cpe"):
        parts = c["cpe"].split(":")
        if len(parts) > 4:
            ks.add(_base(parts[4]))
    for a in c.get("alt") or []:
        ks.add(_base(a))
    for canon, al in ALIASES.items():
        if ks & (al | {_base(canon)}):
            ks.add(_base(canon))
    ks.discard("")
    return ks


def _cpe_version(c: dict[str, Any]) -> str | None:
    if c.get("cpe"):
        parts = c["cpe"].split(":")
        if len(parts) > 5 and parts[5] not in ("*", "-", ""):
            return parts[5]
    return None


def _cpe_vp(c: dict[str, Any]) -> tuple[str, str] | None:
    """(vendor, product) of a CPE 2.3 string or of the "vendor:product" hint, lower-cased."""
    cpe = c.get("cpe")
    if not cpe:
        return None
    parts = cpe.split(":")
    vp = None
    if cpe.startswith("cpe:2.3:") and len(parts) > 4:
        vp = parts[3].lower(), parts[4].lower()
    elif cpe.startswith("cpe:/") and len(parts) > 3:
        vp = parts[2].lower(), parts[3].lower()
    # a reference CPE with a wildcard vendor ("cpe:2.3:a:*:kmod-foo:...", scanners that cannot name one) states
    # no vendor to compare against
    return vp if vp and vp[0] not in ("*", "-", "") else None


def _purl_np(c: dict[str, Any]) -> tuple[str, str] | None:
    """('', name) of a purl. The type is left out: generic, opkg or deb for the same package is a choice of
    style, the name is what must agree."""
    m = re.match(r"pkg:([^/]+)/(?:[^@?#]*/)?([^@?#/]+)", c.get("purl") or "")
    return ("", m.group(2).lower()) if m else None


def _norm(v: str | None) -> str:
    return upstream_version(v).lower().lstrip("v") if v else ""


def _version_tier(tv: str | None, o: dict[str, Any]) -> int:
    """2 = same upstream version, 1 = one is a prefix of the other (2.4 against 2.4.58), 0 = differ or unknown."""
    if not tv:
        return 0
    best = 0
    for v in (o.get("version"), _cpe_version(o)):
        if not v:
            continue
        a, b = _norm(tv), _norm(v)
        if a == b:
            return 2
        if versions_agree(a, b):
            best = 1
    return best


def _label(c: dict[str, Any]) -> str:
    return f"{c['name']} {c.get('version') or ''}".strip()


HELDOUT_PERCENT = 20


def in_heldout(name: str) -> bool:
    """Whether a component name belongs to the held-out fifth. Stable (a hash of the base name), so the split
    never moves between runs: signatures and rules are tuned against the other four fifths (--partition tune)
    and the held-out part (--partition heldout) shows whether the gains carry over to names nobody looked at."""
    import hashlib
    return int(hashlib.sha1(_base(name).encode()).hexdigest(), 16) % 100 < HELDOUT_PERCENT


def _strict(truth: list[dict], ours: list[dict], matches: dict[int, int]) -> dict[str, Any]:
    """The strict, one-to-one view over the assignment ``matches`` (reference index -> ours index)."""
    tiers = {j: _version_tier(truth[j].get("version"), ours[i]) for j, i in matches.items()}
    matched = len(matches)
    with_version = [j for j in matches if truth[j].get("version")]
    exact = sum(1 for j in with_version if tiers[j] == 2)
    prefix = sum(1 for j in with_version if tiers[j] >= 1)
    pairs = [(truth[j], ours[i]) for j, i in matches.items()]
    cpe_rows = [(t, o) for t, o in pairs if _cpe_vp(t) and _cpe_vp(o)]
    purl_rows = [(t, o) for t, o in pairs if _purl_np(t) and _purl_np(o)]
    cpe_ok = sum(1 for t, o in cpe_rows if _cpe_vp(t) == _cpe_vp(o))
    purl_ok = sum(1 for t, o in purl_rows if _purl_np(t) == _purl_np(o))
    precision = matched / len(ours) if ours else None
    recall = matched / len(truth) if truth else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else (0.0 if truth and ours else None))
    claimed = set(matches.values())
    wrong = [j for j in with_version if not tiers[j]]

    def r3(x):
        return None if x is None else round(x, 3)

    return {
        "matched_strict": matched,
        "recall_strict": r3(recall),
        "precision": r3(precision),
        "f1": r3(f1),
        "version_exact_of_matched": r3(exact / len(with_version)) if with_version else None,
        "version_prefix_of_matched": r3(prefix / len(with_version)) if with_version else None,
        "cpe_correct_of_comparable": r3(cpe_ok / len(cpe_rows)) if cpe_rows else None,
        "cpe_comparable": len(cpe_rows),
        "purl_correct_of_comparable": r3(purl_ok / len(purl_rows)) if purl_rows else None,
        "purl_comparable": len(purl_rows),
        "unclaimed_with_version": sum(1 for i, o in enumerate(ours) if o.get("version") and i not in claimed),
        "wrong_version_pairs": [f"{_label(truth[j])} -> {_label(ours[matches[j]])}" for j in wrong],
        "wrong_version_count": len(wrong),
    }


def compare(truth_path: Path, ours_path: Path, partition: str = "all") -> dict[str, Any]:
    truth = [c for c in load_components(truth_path) if (c.get("type") or "").lower() not in ("file", "data")]
    # certificates, keys and algorithm inventories are findings about the image, not software a reference lists
    ours = [c for c in load_components(ours_path) if (c.get("type") or "").lower() != "cryptographic-asset"]
    if partition in ("tune", "heldout"):
        want = partition == "heldout"
        truth = [c for c in truth if in_heldout(c["name"]) == want]
        ours = [c for c in ours if in_heldout(c["name"]) == want]
    by_image = any(c.get("image") for c in truth) and any(c.get("image") for c in ours)

    def identity(c: dict):
        package = package_identity(c.get("purl"))
        return (c.get("image") if by_image else None, package) if package else None

    identities: dict[tuple, list[int]] = {}
    names: dict[str, list[int]] = {}
    for i, component in enumerate(ours):
        package = identity(component)
        if package:
            identities.setdefault(package, []).append(i)
        for key in keys(component):
            names.setdefault(key, []).append(i)

    matches: dict[int, int] = {}
    used: set[int] = set()
    for exact_version in (True, False):
        for j, component in enumerate(truth):
            if j in matches:
                continue
            candidates = identities.get(identity(component), ())
            for i in candidates:
                if i not in used and (not exact_version or component.get("version") == ours[i].get("version")):
                    matches[j] = i
                    used.add(i)
                    break

    # by name: one of ours answers one reference row. Several components may share a row's name keys (OpenWrt's
    # dropbear and dropbearconvert share the dropbear CPE, openssh-client and openssh-server the openssh one), so
    # every candidate pair is ranked (the same name first, then the same release, upstream form, then the same
    # version string) and taken best first; reference order and our order break what still ties
    ranked = []
    for j, component in enumerate(truth):
        if j in matches:
            continue
        package = identity(component)
        name = _base(component["name"])
        for i in {i for key in keys(component) for i in names.get(key, ()) if i not in used
                  and (not package or not identity(ours[i]))
                  and (not by_image or component.get("image") == ours[i].get("image"))}:
            ranked.append((_base(ours[i]["name"]) != name, -_version_tier(component.get("version"), ours[i]),
                           component.get("version") != ours[i].get("version"), j, i))
    for *_, j, i in sorted(ranked):
        if j not in matches and i not in used:
            matches[j] = i
            used.add(i)

    rows = []
    for j, t in enumerate(truth):
        tv = t.get("version")
        i = matches.get(j)
        o = ours[i] if i is not None else None
        rows.append({"image": t.get("image"), "truth": f"{t['name']} {tv or ''}".strip(), "found": o is not None,
                     "version_match": bool(o and tv and tv == o.get("version")), "version_known": bool(tv),
                     "ours": (f"{o['name']} {o.get('version') or ''}".strip() if o else None)})
    extras = [c for i, c in enumerate(ours) if i not in used]
    result = _metrics(rows, extras, len(ours))
    result.update(_strict(truth, ours, matches))
    if by_image:
        labels = {c.get("image") or "." for c in truth + ours}
        result["images"] = {
            label: _metrics([r for r in rows if (r["image"] or ".") == label],
                            [c for c in extras if (c.get("image") or ".") == label],
                            sum(1 for c in ours if (c.get("image") or ".") == label))
            for label in sorted(labels)
        }
    return result


def _metrics(rows: list[dict], extras: list[dict], our_count: int) -> dict[str, Any]:
    found = sum(r["found"] for r in rows)
    versioned = [r for r in rows if r["version_known"] and r["found"]]
    return {
        "truth_components": len(rows), "our_components": our_count,
        "recall": round(found / len(rows), 3) if rows else None,
        "version_accuracy_of_found": round(sum(r["version_match"] for r in versioned) / len(versioned), 3)
        if versioned else None,
        "missed": [r["truth"] for r in rows if not r["found"]],
        "version_mismatch": [f"{r['truth']} -> {r['ours']}" for r in versioned if not r["version_match"]],
        "extras": [f"{c['name']} {c.get('version') or ''}".strip() for c in extras],
    }
