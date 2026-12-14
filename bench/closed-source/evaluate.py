"""Score firmbom scans of the closed-source vendor corpus against the hand-assessed truth.

    python bench/closed-source/evaluate.py SCANS_DIR [--truth bench/closed-source/truth] [--json out.json] [--strict]

SCANS_DIR holds one firmbom output directory per image (``<name>/sbom.cdx.json``); the truth directory one
``<name>.cdx.json`` per image (see TRUTH_SPEC.md). Per image, and in total:

* third-party recall: truth components (``truth:class=third-party``) matched one-to-one by a component of ours
  (name keys as ``firmbom compare`` builds them: name, purl name, CPE product, aliases);
* version exact: of the matched truth components with a version, the share whose version we state identically
  (upstream form); a version we state where the truth says the image states none is an error too;
* false identities: components of ours that claim an identity (anything but the unattributed groups of
  unclaimed files, cryptographic assets, data and devices) that match no truth component; a part of a found
  component (``firmbom:part_of``: ESP-IDF's own hal or esp_wifi nested in esp-idf) is not one;
* vendor coverage: the share of the vendor components' files that some component of ours lists.

``--strict`` exits with status 3 unless every image scores 100% / 100% / 0 / 100%.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from firmbom.sbomtools.compare import _version_tier, keys, load_components
from firmbom.compose.compose import _base

SKIP_TYPES = {"cryptographic-asset", "data", "file", "device"}


def _props(c: dict) -> dict:
    return {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}


def _walk(cs):
    for c in cs or []:
        yield c
        yield from _walk(c.get("components"))


def load_truth(path: Path) -> tuple[list[dict], list[dict]]:
    d = json.loads(path.read_text(encoding="utf-8"))
    third, vendor = [], []
    for c in _walk(d.get("components")):
        p = _props(c)
        row = {"name": c.get("name") or "", "version": c.get("version"), "purl": c.get("purl"), "cpe": c.get("cpe"),
               "type": c.get("type"), "alt": [a.strip() for a in (p.get("truth:aliases") or "").split(",") if a.strip()],
               # (a parenthesised entry is the assessor's note that the component has no code files)
               "files": [f.strip().lstrip("/") for f in (p.get("truth:files") or "").split(",")
                         if f.strip() and not f.strip().startswith("(")],
               "confidence": p.get("truth:confidence", "high"), "external": p.get("truth:external_version"),
               # present, but nothing in the scanned bytes says so (code without identifying text, a version only
               # in build artefacts): not required, and not an error when reported
               "detectable": (p.get("truth:detectable") or "true").lower() != "false",
               # other spellings of the same release that the image states (an ipk's "2.0.20-1" for libevent's
               # "2.0.20-stable"): stating one of them is exact
               "version_alt": [a.strip() for a in (p.get("truth:version_alternatives") or "").split(",") if a.strip()],
               # the release is only in code (an immediate operand, a binary-coded constant): not stating it is
               # no error, stating it wrongly still is
               "version_detectable": (p.get("truth:version_detectable") or "true").lower() != "false"}
        (vendor if p.get("truth:class") == "vendor" else third).append(row)
    # one component per name and release: the assessors listed some once per place it occurs (zlib 1.2.8 in a
    # kernel module and again in a library); an SBOM states it once, with all its files
    merged: dict[tuple[str, str], dict] = {}
    for row in third:
        k = (row["name"].lower(), (row["version"] or "").lower())
        if k in merged:
            m = merged[k]
            m["files"] += [f for f in row["files"] if f not in m["files"]]
            m["alt"] += [a for a in row["alt"] if a not in m["alt"]]
            m["version_alt"] += [a for a in row["version_alt"] if a not in m["version_alt"]]
            m["detectable"] = m["detectable"] or row["detectable"]
        else:
            merged[k] = row
    return list(merged.values()), vendor


def load_ours(path: Path) -> list[dict]:
    d = json.loads(path.read_text(encoding="utf-8"))
    raw = list(_walk(d.get("components")))
    rows = load_components(path)
    out = []
    for c, r in zip(raw, rows):
        p = _props(c)
        r["group"] = (p.get("firmbom:origin_basis") or "").startswith("unattributed")
        r["skip"] = (c.get("type") or "") in SKIP_TYPES
        # the lead policy of the other scorers (bench/scorers/_tiers.py): a lead names a file or a grouping, not an
        # identity, so it is neither a found component nor a wrong one. A scan made before tiers has no leads.
        r["lead"] = p.get("firmbom:tier") == "lead"
        # a part of another component (ESP-IDF's hal inside esp-idf): no identity of its own
        r["part_of"] = p.get("firmbom:part_of")
        r["file_count"] = int(p.get("firmbom:file_count") or len(r["files"]))
        out.append(r)
    return out


def _norm_path(p: str) -> str:
    return p.replace("\\", "/").lstrip("/")


def _covered(truth_file: str, our_files: set[str]) -> bool:
    """A vendor file is covered when a component of ours lists it, or (a whole-image blob) anything inside it."""
    t = _norm_path(truth_file)
    if t.startswith("npk:"):
        # a file of a RouterOS package outside its SquashFS ("npk:FileContainer/boot/kernel"): ours runs through
        # the package ("routeros-7.16.2-mipsbe.npk/FileContainer/boot/kernel")
        t = t[4:]
        if t.startswith("FileContainer/"):
            # the package's file records are "FileContainer/..." in a generic carving of the package and
            # "npk-files/..." from the RouterOS handler (extract/handlers/mikrotik_npk.py): either names the file
            return _covered(t, our_files) or _covered("npk-files/" + t[len("FileContainer/"):], our_files)
    if "#" in t:
        # a region of a file: "boot/kernel#initrd.cpio.xz(@0x169ea4)/init" is a file inside the stream at that
        # offset of the kernel file; "boot/kernel#loader-stub(.text ...)" is code of the file itself (covered
        # when the file or anything unpacked from it is)
        base, region = t.split("#", 1)
        at = re.search(r"\(@(0x[0-9a-f]+)\)(?:/(.+))?$", region)
        if at and at.group(2):
            return any(("/" + base + "/@" + at.group(1)) in ("/" + f) and f.endswith("/" + at.group(2))
                       for f in our_files)
        t = base
    if "!" in t:
        # a file inside an archive ("rom/x.ipk!/opt/bin/y"): our path runs through the unpacked archive
        # (".../rom/x.ipk/x.ipk.out/data.tar.gz/data.tar/opt/bin/y")
        outer, inner = t.split("!", 1)
        inner = inner.lstrip("/")
        return any((f.startswith(outer + "/") or ("/" + outer + "/") in f) and f.endswith("/" + inner)
                   for f in our_files)
    return any(f == t or f.endswith("/" + t) or f.startswith(t + "/") or ("/" + t + "/") in f for f in our_files)


def _owned_files(sbom_path: Path) -> set[str]:
    """Paths some component owns: tree.jsonl when the scan wrote it (complete), else the SBOM's occurrences
    (capped per component). The scanned image itself counts: the document's root component lists it."""
    out: set[str] = set()
    tree = sbom_path.parent / "tree.jsonl"
    if tree.exists():
        with tree.open(encoding="utf-8") as fh:
            for line in fh:
                n = json.loads(line)
                if n.get("component") and n.get("kind") == "file":
                    out.add(_norm_path(n["path"]))
    for o in load_ours(sbom_path):
        out.update(_norm_path(f) for f in o["files"] if f)
    d = json.loads(sbom_path.read_text(encoding="utf-8"))
    root = (d.get("metadata") or {}).get("component") or {}
    for p in root.get("properties") or []:
        if p.get("name") == "firmbom:input_file" and p.get("value"):
            out.add(_norm_path(p["value"]))
    return out


def score_image(truth_path: Path, sbom_path: Path, with_leads: bool = True) -> dict:
    third, vendor = load_truth(truth_path)
    ours = [o for o in load_ours(sbom_path) if not o["skip"] and (with_leads or not o["lead"])]
    index: dict[str, list[int]] = {}
    for i, o in enumerate(ours):
        for k in keys(o):
            index.setdefault(k, []).append(i)
    pairs = []
    def tier_of(t, o) -> int:
        return max([_version_tier(t.get("version"), o)] + [_version_tier(v, o) for v in t["version_alt"]])

    for ti, t in enumerate(third):
        for i in sorted({i for k in keys(t) for i in index.get(k, [])}):
            tier = tier_of(t, ours[i])
            pairs.append((-tier, ours[i]["group"], _base(ours[i]["name"]) != _base(t["name"]), ti, i))
    pairs.sort()
    t_taken: dict[int, int] = {}
    o_taken: set[int] = set()
    for _, _, _, ti, i in pairs:
        if ti in t_taken or i in o_taken:
            continue
        t_taken[ti] = i
        o_taken.add(i)

    def label(c):
        return f"{c['name']}@{c.get('version') or '-'}"

    missed = [label(third[ti]) for ti in range(len(third)) if ti not in t_taken and third[ti]["detectable"]]
    wrong_version, unsupported_version, exact = [], [], 0
    with_version = 0
    for ti, i in list(t_taken.items()):
        t, o = third[ti], ours[i]
        if not t["detectable"]:
            del t_taken[ti]  # reported although undetectable: neither credit nor error
            continue
        if t.get("version"):
            with_version += 1
            if tier_of(t, o) == 2 or (not t["version_detectable"] and not o.get("version")):
                exact += 1
            else:
                wrong_version.append(f"{label(t)} -> {label(o)}")
        elif o.get("version"):
            unsupported_version.append(f"{label(t)} -> {label(o)}" + (f" (external {t['external']})" if t["external"] else ""))
    # vendor components: an identified component of ours may name one (e.g. a vendor SDK we know)
    vendor_keys = set()
    for v in vendor:
        vendor_keys |= keys(v)
    # the truth states one component per name and release (load_truth): a second listing of a found component's
    # release (an ipk's "bzip2 1.0.6-1" beside a static copy of bzip2 1.0.6) is a duplicate, not a false identity
    found_rows = [third[ti] for ti in t_taken]
    duplicates = [label(o) for i, o in enumerate(ours)
                  if i not in o_taken and not o["group"]
                  and any(keys(o) & keys(t) and t.get("version") and tier_of(t, o) == 2 for t in found_rows)]
    # a part nested in a found component (ESP-IDF's own hal, esp_wifi inside esp-idf) is that component's content,
    # not a separate identity: neither found nor false while its parent is right
    found_keys = set().union(*(keys(t) for t in found_rows)) if found_rows else set()
    parts = [label(o) for i, o in enumerate(ours)
             if i not in o_taken and o["part_of"] and keys({"name": o["part_of"]}) & found_keys]
    false_ids = [label(o) for i, o in enumerate(ours)
                 if i not in o_taken and not o["group"] and not (keys(o) & vendor_keys) and label(o) not in duplicates
                 and label(o) not in parts]
    our_files = _owned_files(sbom_path)
    vfiles = [f for v in vendor for f in v["files"]]
    uncovered = [f for f in vfiles if not _covered(f, our_files)]
    n3 = sum(1 for t in third if t["detectable"])
    versioned_checks = with_version + sum(1 for ti, i in t_taken.items() if not third[ti].get("version"))
    version_ok = exact + sum(1 for ti, i in t_taken.items() if not third[ti].get("version") and not ours[i].get("version"))
    return {
        "third_party": n3, "matched": len(t_taken),
        "recall": round(len(t_taken) / n3, 4) if n3 else None,
        "version_exact": round(version_ok / versioned_checks, 4) if versioned_checks else None,
        "false_identities": len(false_ids),
        "vendor_files": len(vfiles),
        "vendor_coverage": round(1 - len(uncovered) / len(vfiles), 4) if vfiles else None,
        "missed": missed, "wrong_version": wrong_version, "unsupported_version": unsupported_version,
        "false_identity_list": false_ids, "duplicate_list": duplicates, "part_list": parts,
        "vendor_uncovered": uncovered[:50],
        "groups_unmatched": [label(o) for i, o in enumerate(ours) if o["group"] and i not in o_taken][:80],
    }


def main(argv=None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser()
    ap.add_argument("scans", type=Path)
    ap.add_argument("--truth", type=Path, default=here / "truth")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--no-leads", action="store_true",
                    help="leave leads out (firmbom:tier lead: neither found nor wrong, as bench/scorers/_tiers.py does); "
                         "the default scores every component, as before tiers")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    results = {}
    for tp in sorted(a.truth.glob("*.cdx.json")):
        name = tp.name[:-len(".cdx.json")]
        if a.only and name not in a.only:
            continue
        sb = a.scans / name / "sbom.cdx.json"
        if not sb.exists():
            results[name] = {"error": "no scan"}
            continue
        results[name] = score_image(tp, sb, not a.no_leads)
    tot = {"third_party": 0, "matched": 0, "version_bad": 0, "false_identities": 0, "vendor_files": 0, "vendor_uncovered": 0}
    print(f"{'image':22} {'recall':>13} {'version':>8} {'falseID':>7} {'vendor':>7}")
    ok = True
    for name, r in results.items():
        if "error" in r:
            print(f"{name:22} {r['error']}")
            ok = False
            continue
        tot["third_party"] += r["third_party"]
        tot["matched"] += r["matched"]
        tot["version_bad"] += len(r["wrong_version"]) + len(r["unsupported_version"])
        tot["false_identities"] += r["false_identities"]
        tot["vendor_files"] += r["vendor_files"]
        tot["vendor_uncovered"] += round(r["vendor_files"] * (1 - (r["vendor_coverage"] or 1)))
        rec = f"{r['matched']}/{r['third_party']}"
        print(f"{name:22} {rec:>8} {r['recall'] or 0:>5.0%} {r['version_exact'] if r['version_exact'] is not None else 1:>8.0%} "
              f"{r['false_identities']:>7} {r['vendor_coverage'] if r['vendor_coverage'] is not None else 1:>7.0%}")
        perfect = (r["recall"] in (None, 1.0) and r["version_exact"] in (None, 1.0) and not r["false_identities"]
                   and r["vendor_coverage"] in (None, 1.0))
        ok &= perfect
        if a.verbose and not perfect:
            for k in ("missed", "wrong_version", "unsupported_version", "false_identity_list", "duplicate_list",
                  "vendor_uncovered"):
                if r[k]:
                    print(f"    {k}: {r[k]}")
    print(f"TOTAL third-party {tot['matched']}/{tot['third_party']}, version errors {tot['version_bad']}, "
          f"false identities {tot['false_identities']}, vendor files uncovered {tot['vendor_uncovered']}/{tot['vendor_files']}")
    if a.json:
        a.json.write_text(json.dumps(results, indent=1), encoding="utf-8")
    return 3 if a.strict and not ok else 0


if __name__ == "__main__":
    sys.exit(main())
