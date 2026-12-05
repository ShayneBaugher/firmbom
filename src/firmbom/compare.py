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

from .compose.compose import ALIASES, _base, upstream_version, versions_agree


def _walk_cdx(cs: Iterable[dict]) -> Iterable[dict]:
    for c in cs or []:
        yield c
        yield from _walk_cdx(c.get("components", []))


def load_components(path: Path) -> list[dict[str, Any]]:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    if d.get("bomFormat") == "CycloneDX":
        for c in _walk_cdx(d.get("components", [])):
            props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
            out.append({"name": c.get("name") or "", "version": c.get("version"), "purl": c.get("purl"),
                        "cpe": c.get("cpe"), "type": c.get("type"),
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
    return out


def keys(c: dict[str, Any]) -> set[str]:
    ks = set()
    n = c["name"]
    ks.add(_base(n))
    first = re.split(r"[\s(/]", n.strip(), maxsplit=1)[0]
    if first:
        ks.add(_base(first))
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


def compare(truth_path: Path, ours_path: Path, partition: str = "all") -> dict[str, Any]:
    truth = [c for c in load_components(truth_path) if (c.get("type") or "").lower() not in ("file", "data")]
    # certificates, keys and algorithm inventories are findings about the image, not software a reference lists
    ours = [c for c in load_components(ours_path) if (c.get("type") or "").lower() != "cryptographic-asset"]
    if partition in ("tune", "heldout"):
        want = partition == "heldout"
        truth = [c for c in truth if in_heldout(c["name"]) == want]
        ours = [c for c in ours if in_heldout(c["name"]) == want]
    index: dict[str, list[int]] = {}
    for i, c in enumerate(ours):
        for k in keys(c):
            index.setdefault(k, []).append(i)

    # --- lenient view: best candidate per reference row, ours may be reused
    rows = []
    used: set[int] = set()
    cands_of: list[list[int]] = []
    for t in truth:
        cand = sorted({i for k in keys(t) for i in index.get(k, [])})
        cands_of.append(cand)
        tv = t.get("version")
        best = None
        for i in cand:
            tier = _version_tier(tv, ours[i])
            score = 2 if tier else 1
            if best is None or score > best[0]:
                best = (score, i, bool(tier), tier)
        if best:
            used.add(best[1])
        rows.append({"truth": _label(t), "found": bool(best), "version_match": bool(best and best[2]),
                     "version_known": bool(tv), "ours": (_label(ours[best[1]]) if best else None)})
    found = sum(r["found"] for r in rows)
    vk = [r for r in rows if r["version_known"] and r["found"]]
    extras = [_label(ours[i]) for i in range(len(ours)) if i not in used]

    # --- strict view: one-to-one, best pairs first
    pairs = []
    for ti, cand in enumerate(cands_of):
        tname = _base(truth[ti]["name"])
        for i in cand:
            tier = _version_tier(truth[ti].get("version"), ours[i])
            same_name = _base(ours[i]["name"]) == tname
            pairs.append((tier, same_name, ti, i))
    pairs.sort(key=lambda p: (-p[0], not p[1], p[2], p[3]))
    t_taken: dict[int, tuple[int, int, bool]] = {}
    o_taken: set[int] = set()
    for tier, same_name, ti, i in pairs:
        if ti in t_taken or i in o_taken:
            continue
        t_taken[ti] = (i, tier, same_name)
        o_taken.add(i)
    matched = len(t_taken)
    with_version = [ti for ti in t_taken if truth[ti].get("version")]
    exact = sum(1 for ti in with_version if t_taken[ti][1] == 2)
    prefix = sum(1 for ti in with_version if t_taken[ti][1] >= 1)

    cpe_rows = [(truth[ti], ours[i]) for ti, (i, _, _) in t_taken.items() if _cpe_vp(truth[ti]) and _cpe_vp(ours[i])]
    purl_rows = [(truth[ti], ours[i]) for ti, (i, _, _) in t_taken.items() if _purl_np(truth[ti]) and _purl_np(ours[i])]
    cpe_ok = sum(1 for t, o in cpe_rows if _cpe_vp(t) == _cpe_vp(o))
    purl_ok = sum(1 for t, o in purl_rows if _purl_np(t) == _purl_np(o))
    precision = matched / len(ours) if ours else None
    recall_strict = matched / len(truth) if truth else None
    f1 = (2 * precision * recall_strict / (precision + recall_strict)
          if precision and recall_strict else (0.0 if truth and ours else None))
    ours_versioned = [i for i, o in enumerate(ours) if o.get("version")]
    wrong_versioned = [i for ti, (i, tier, _) in t_taken.items() if truth[ti].get("version") and not tier]

    def r3(x):
        return None if x is None else round(x, 3)

    return {
        "truth_components": len(truth), "our_components": len(ours),
        "recall": round(found / len(truth), 3) if truth else None,
        "version_accuracy_of_found": round(sum(r["version_match"] for r in vk) / len(vk), 3) if vk else None,
        "missed": [r["truth"] for r in rows if not r["found"]],
        "version_mismatch": [f"{r['truth']} -> {r['ours']}" for r in vk if not r["version_match"]],
        "extras": extras,
        # strict, one-to-one
        "matched_strict": matched,
        "recall_strict": r3(recall_strict),
        "precision": r3(precision),
        "f1": r3(f1),
        "version_exact_of_matched": r3(exact / len(with_version)) if with_version else None,
        "version_prefix_of_matched": r3(prefix / len(with_version)) if with_version else None,
        "cpe_correct_of_comparable": r3(cpe_ok / len(cpe_rows)) if cpe_rows else None,
        "cpe_comparable": len(cpe_rows),
        "purl_correct_of_comparable": r3(purl_ok / len(purl_rows)) if purl_rows else None,
        "purl_comparable": len(purl_rows),
        "unclaimed_with_version": len([i for i in ours_versioned if i not in o_taken]),
        "wrong_version_pairs": [f"{_label(truth[ti])} -> {_label(ours[i])}"
                                for ti, (i, tier, _) in t_taken.items() if truth[ti].get("version") and not tier],
        "wrong_version_count": len(wrong_versioned),
    }
