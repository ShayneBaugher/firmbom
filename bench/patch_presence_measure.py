"""P3 measurement: patch presence decisions against corpus F's tracker truth, on the TUNING items only.

For every tuning item of corpus F (the items the F scorer assigns to the tuning split in both F and A) the script
reads the stripped library from the item's rootfs (the tar of corpus A, read in memory, never extracted, never run),
judges every fix entry of a patch pack that the library's machine matches, and compares each CVE's decision with
the tracker truth of the item's source package (``vulns-truth.json``):

* a truth CVE that is listed as affected at the installed version is "affected";
* a CVE the tracker lists as unimportant or undetermined is excluded (the F scorer does the same);
* any other pack CVE is "fixed" at the installed version (not affected).

No package database is read: the decision is the binary's own. Held-out items are never opened: the item list is
the scorer's tuning list (``bench.scorers.F._items``).

Usage (worktree root, the venv with capstone, FIRMBOM_BENCH set)::

    python bench/patch_presence_measure.py --pack D:\\firmbom-work\\packs\\patch\\out\\patch-pack-expat.json.xz --source expat
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tarfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from firmbom.analyze import patch_presence as pp  # noqa: E402
from firmbom.core import elf as elfmap  # noqa: E402
from bench import common  # noqa: E402
from bench.scorers import F as scorer_f  # noqa: E402


def library_bytes(tar_path: Path, name_re: str) -> tuple[str, bytes] | None:
    """The first regular file of the rootfs tar whose basename matches ``name_re`` (read in memory)."""
    pat = re.compile(name_re)
    with tarfile.open(tar_path, "r:") as tf:
        for m in tf.getmembers():
            if m.isfile() and pat.search(m.name.rsplit("/", 1)[-1]) and "/lib" in "/" + m.name:
                return m.name, tf.extractfile(m).read()
    return None


def judge_item(pack: dict, source: str, elf, cves_in_pack: set[str]) -> dict[str, dict]:
    """CVE -> decision of every pack entry of ``source`` that matches the file's machine."""
    decided: dict[str, dict] = {}
    idx = pp.Index(elf)
    for e in pack["entries"]:
        if e["source"] != source or (e["machine"], e["bits"], e["big_endian"]) != (elf.machine, elf.bits,
                                                                                    elf.big_endian):
            continue
        res = pp.judge(pp.entry_pairs(e), idx)
        for cve in e["cves"]:
            if cve in cves_in_pack:
                decided[cve] = {"entry": e["id"], "decision": res["decision"], "detail": res["detail"]}
    return decided


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pack", type=Path, required=True)
    ap.add_argument("--source", required=True, help="source package name, as the pack names it")
    ap.add_argument("--library", default=r"^libexpat\.so\.[0-9.]+$", help="basename regex of the library")
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args(argv)
    pack = pp.load(str(a.pack))
    pack_cves = {c for e in pack["entries"] if e["source"] == a.source for c in e["cves"]}
    counts: Counter = Counter()
    rows = []
    for item, _img, _tr in scorer_f._items("tuning"):
        vt = json.loads((common.corpus_dir("F") / "items" / item / "vulns-truth.json").read_text(encoding="utf-8"))
        sp = vt["source_packages"].get(a.source) or {}
        affected = {c for c in sp.get("affected", []) if c.startswith("CVE-")}
        excluded = ({c for c in sp.get("unimportant", []) if c.startswith("CVE-")}
                    | {c for c in sp.get("undetermined", []) if c.startswith("CVE-")})
        rootfs = common.corpus_dir("A") / "items" / item / "rootfs-nodb.tar"
        found = library_bytes(rootfs, a.library)
        if found is None:
            rows.append({"item": item, "library": None, "note": "library not in the rootfs"})
            counts["no_library"] += 1
            continue
        path, raw = found
        elf = elfmap.parse(raw)
        if elf is None or not pp.sweepable(elf):
            rows.append({"item": item, "library": path, "note": "machine not decoded by the code-level reader"})
            counts["not_decoded"] += 1
            continue
        decided = judge_item(pack, a.source, elf, pack_cves)
        for cve in sorted(pack_cves):
            truth = "excluded" if cve in excluded and cve not in affected else (
                "affected" if cve in affected else "fixed")
            d = decided.get(cve, {"decision": "not_decided"})
            counts[(d["decision"], truth)] += 1
            rows.append({"item": item, "library": path, "cve": cve, "decision": d["decision"], "truth": truth,
                         "entry": d.get("entry")})
    fix = sum(v for k, v in counts.items() if isinstance(k, tuple) and k[0] == pp.FIX_PRESENT)
    fix_ok = sum(v for k, v in counts.items() if isinstance(k, tuple) and k == (pp.FIX_PRESENT, "fixed"))
    aff = sum(v for k, v in counts.items() if isinstance(k, tuple) and k[0] == pp.AFFECTED)
    aff_ok = sum(v for k, v in counts.items() if isinstance(k, tuple) and k == (pp.AFFECTED, "affected"))
    truth_n = sum(v for k, v in counts.items() if isinstance(k, tuple) and k[1] in ("fixed", "affected"))
    decided_n = fix + aff
    summary = {
        "source": a.source, "pack_cves": len(pack_cves), "tuning_items": len(scorer_f._items("tuning")),
        "decisions": {f"{k[0]}|{k[1]}": v for k, v in sorted(counts.items(), key=str) if isinstance(k, tuple)},
        "other": {k: v for k, v in counts.items() if not isinstance(k, tuple)},
        "decided_share": round(decided_n / truth_n, 4) if truth_n else None,
        "precision_fix_present": round(fix_ok / fix, 4) if fix else None,
        "fix_present_wrongly_not_affected_checks": fix - fix_ok,
        "precision_affected": round(aff_ok / aff, 4) if aff else None,
        "rows": rows,
    }
    text = json.dumps(summary, indent=1, sort_keys=True)
    if a.out:
        a.out.write_text(text, encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "rows"}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
