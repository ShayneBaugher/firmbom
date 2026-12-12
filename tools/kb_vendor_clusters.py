"""Cluster the executables firmbom leaves unidentified across many images (Phase 4 of
docs/KNOWLEDGE_BASE_PLAN.md).

    python tools/kb_vendor_clusters.py --images images.json -o clusters.json [--min-vendors 2]

``images.json`` lists the scanned images: ``[{"image": "...", "vendor": "acme", "chipset": "bcm4908",
"unidentified": "<scan --unidentified FILE>"}]`` (vendor and chipset are optional; an image without a vendor counts
as its own).

No public archive names chipset-vendor SDK code; the firmware itself does. A file that stays unidentified in images
of several vendors is a shared component (an SDK library, a reference daemon). Two cluster kinds:

- ``hash``: the same file content (SHA-256) in several images. Exact; names one build.
- ``name``: the same library or program name (version digits removed: ``libwlcsm.so.1.2`` and ``libwlcsm.so`` are
  one name) in several images, whatever the content. Wider; a name shared by unrelated code is possible, so these
  are leads for a person, never identities.

Clusters are ranked by the number of vendors, then images, then bytes. The output is for naming by hand: each
named cluster becomes an ``sdk_map`` entry or a signature, with its evidence (copyright strings, SDK path names, a
public SDK drop). Nothing here reads file content and nothing leaves the machine.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

GENERIC_NAMES = frozenset({"init", "main", "a.out", "app", "daemon", "server", "test", "run", "start", "busybox"})


def norm_name(path: str) -> str | None:
    """A file's name without version digits: ``libwlcsm.so.1.2`` -> ``libwlcsm.so``; ``wl_server_1.0`` ->
    ``wl_server``. None for a generic name (``init``, ``main``) that would join unrelated files."""
    base = path.rstrip("/").rsplit("/", 1)[-1].lower()
    base = re.sub(r"(\.so)(\.\d+)+$", r"\1", base)
    base = re.sub(r"-\d+(\.\d+)+(?=\.so$)", "", base)  # libuclibc-0.9.33.2.so -> libuclibc.so
    base = re.sub(r"[-_.]v?\d+(\.\d+)*$", "", base)
    if len(base) < 3 or base in GENERIC_NAMES:
        return None
    return base


def load_images(path: Path) -> list[dict]:
    images = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for i, im in enumerate(images):
        unid = Path(im["unidentified"])
        if not unid.is_absolute():
            unid = path.parent / unid
        doc = json.loads(unid.read_text(encoding="utf-8"))
        out.append({"image": im.get("image") or str(unid), "vendor": im.get("vendor") or f"(image {i})",
                    "chipset": im.get("chipset") or "", "records": doc.get("unidentified", [])})
    return out


def _unexplained(props: dict) -> bool:
    """A component that does not explain its files: a lead (tiers.py), or, in a scan made before tiers existed, a
    grouping of unattributed binaries named after the file."""
    tier = props.get("firmbom:tier")
    if tier is not None:
        return tier not in ("confirmed", "likely")
    return props.get("firmbom:origin_basis") == "unattributed-binaries"


def records_from_scan(out_dir: Path) -> list[dict]:
    """The unidentified executables of one finished scan, from its tree.jsonl (every file, its hash and its owner
    component) and scan.json (the owners' tiers): the same set ``scan --unidentified`` lists, for scans made
    before that option existed."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from firmbom.extract.identify import EXECUTABLE_FORMATS  # noqa: PLC0415
    comps = json.loads((out_dir / "scan.json").read_text(encoding="utf-8")).get("components", [])
    weak = {c["bom_ref"]: c["name"] for c in comps
            if _unexplained(c.get("properties") or {})}
    known = {c["bom_ref"] for c in comps}
    recs = []
    with open(out_dir / "tree.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("kind") != "file" or r.get("extracted") or r.get("fmt") not in EXECUTABLE_FORMATS:
                continue
            if (r.get("meta") or {}).get("false_carve"):
                continue
            owner = r.get("component")
            if owner in known and owner not in weak:
                continue
            rec = {"path": r["path"], "size": r.get("size") or 0, "tier": "lead" if owner in weak else "unclaimed"}
            if r.get("sha256"):
                rec["sha256"] = r["sha256"]
            if owner in weak:
                rec["lead"] = weak[owner]
            recs.append(rec)
    return recs


def load_runs(root: Path) -> list[dict]:
    """Images from a bench run directory: ``<root>/<item>/out/{scan.json,tree.jsonl}`` and ``row.json`` (vendor)."""
    out = []
    for item in sorted(p for p in root.iterdir() if (p / "out" / "tree.jsonl").exists()):
        row = json.loads((item / "row.json").read_text(encoding="utf-8")) if (item / "row.json").exists() else {}
        out.append({"image": item.name, "vendor": row.get("vendor") or f"({item.name})", "chipset": "",
                    "records": records_from_scan(item / "out")})
    return out


def cluster(images: list[dict], min_vendors: int = 2, min_images: int = 2) -> list[dict]:
    groups: dict[tuple[str, str], dict] = {}
    for im in images:
        for r in im["records"]:
            keys = []
            if r.get("sha256"):
                keys.append(("hash", r["sha256"]))
            nm = norm_name(r["path"])
            if nm:
                keys.append(("name", nm))
            for k in keys:
                g = groups.setdefault(k, {"kind": k[0], "key": k[1], "images": set(), "vendors": set(),
                                          "chipsets": set(), "bytes": 0, "paths": set(), "hashes": set(),
                                          "leads": set(), "exposed": False})
                if im["image"] not in g["images"]:
                    g["bytes"] += r.get("size") or 0
                g["images"].add(im["image"])
                g["vendors"].add(im["vendor"])
                if im["chipset"]:
                    g["chipsets"].add(im["chipset"])
                g["paths"].add(r["path"].split("/", 1)[-1] if "/" in r["path"] else r["path"])
                if r.get("sha256"):
                    g["hashes"].add(r["sha256"])
                if r.get("lead"):
                    g["leads"].add(r["lead"])
                g["exposed"] |= bool(r.get("listens") or r.get("starts_at_boot") or r.get("setuid")
                                     or r.get("setgid"))
    out = []
    for g in groups.values():
        if len(g["vendors"]) < min_vendors or len(g["images"]) < min_images:
            continue
        out.append({"kind": g["kind"], "key": g["key"], "vendors": sorted(g["vendors"]),
                    "images": len(g["images"]), "chipsets": sorted(g["chipsets"]), "bytes": g["bytes"],
                    "distinct_files": len(g["hashes"]), "exposed": g["exposed"], "leads": sorted(g["leads"]),
                    "paths": sorted(g["paths"])[:10]})
    # a hash cluster whose files also form a name cluster of the same images adds nothing: keep the name one
    names = {(c["key"], c["images"]) for c in out if c["kind"] == "name"}
    out = [c for c in out if c["kind"] == "name" or (norm_name(c["paths"][0]), c["images"]) not in names]
    out.sort(key=lambda c: (-len(c["vendors"]), -c["images"], -c["bytes"], c["kind"], c["key"]))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--images", type=Path, help="listing of images and their --unidentified files")
    src.add_argument("--runs", type=Path, help="a bench run directory of finished scans (<item>/out/tree.jsonl)")
    ap.add_argument("-o", "--output", type=Path, required=True)
    ap.add_argument("--min-vendors", type=int, default=2)
    ap.add_argument("--min-images", type=int, default=2)
    a = ap.parse_args(argv)
    images = load_images(a.images) if a.images else load_runs(a.runs)
    clusters = cluster(images, a.min_vendors, a.min_images)
    total = sum(r.get("size") or 0 for im in images for r in im["records"])
    in_clusters = {(im["image"], r["path"]) for c in clusters for im in images for r in im["records"]
                   if (c["kind"] == "hash" and r.get("sha256") == c["key"])
                   or (c["kind"] == "name" and norm_name(r["path"]) == c["key"])}
    shared = sum(r.get("size") or 0 for im in images for r in im["records"] if (im["image"], r["path"]) in in_clusters)
    doc = {"format": "firmbom-vendor-clusters/1", "images": len(images),
           "vendors": len({im["vendor"] for im in images}), "unidentified_bytes": total,
           "unidentified_bytes_in_clusters": shared, "clusters": clusters}
    a.output.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{a.output}: {len(clusters)} clusters over {len(images)} images, {doc['vendors']} vendors")
    for c in clusters[:15]:
        print(f"  {c['kind']:4} {c['key'][:40]:40} vendors {len(c['vendors'])} images {c['images']} "
              f"bytes {c['bytes']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
