"""Leave-one-build-out (LOBO): patch presence on the F tuning items with the scanned image's own build left out.

For each library and each tuning item of corpus F (the scorer's tuning list), the script reads the library from the
item's rootfs (in memory), takes its GNU build-id, and builds the pack again with that build excluded
(``tools/build_patch_pack.py --exclude-build``): a build of the image is never a fingerprint of its own decision.
The pack is then judged on the image's library, and each CVE the pack names for the source is compared with the
tracker truth (the same rules as ``bench/patch_presence_measure.py``).

The truth is used for scoring only. Held-out items are not opened.

Usage (worktree root, venv with capstone, FIRMBOM_BENCH set)::

    python bench/patch_lobo.py --dl D:\\firmbom-work\\packs\\patch\\dl --out D:\\...\\lobo.json
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from firmbom.analyze import patch_presence as pp  # noqa: E402
from firmbom.core import elf as elfmap  # noqa: E402
from bench import common  # noqa: E402
from bench.scorers import F as scorer_f  # noqa: E402
from bench.patch_presence_measure import library_bytes, judge_item  # noqa: E402

LIBS = {
    "expat": r"^libexpat\.so\.[0-9.]+$",
    "sqlite3": r"^libsqlite3\.so\.0\.[0-9.]+$",
    "libxml2": r"^libxml2\.so\.2\.[0-9.]+$",
}
ARCH_OF_MACHINE = {(62, 64): "amd64", (3, 32): "i386", (183, 64): "arm64"}


def builder():
    spec = importlib.util.spec_from_file_location("build_patch_pack", ROOT / "tools" / "build_patch_pack.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dl", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--item", action="append", default=[], help="only these tuning items (repeatable)")
    a = ap.parse_args(argv)
    bp = builder()
    results = []
    tmp = Path("D:/firmbom-work/tmp-int/patch/lobo")
    tmp.mkdir(parents=True, exist_ok=True)
    for item, _img, _tr in scorer_f._items("tuning"):
        if a.item and item not in a.item:
            continue
        rootfs = common.corpus_dir("A") / "items" / item / "rootfs-nodb.tar"
        libs = {}  # lib -> (library path, ELF, own build-id)
        for lib, name_re in LIBS.items():
            found = library_bytes(rootfs, name_re)
            if found is None:
                continue
            elf = elfmap.parse(found[1])
            if elf is None or not pp.sweepable(elf):
                results.append({"lib": lib, "item": item, "note": "not decoded"})
                continue
            libs[lib] = (found[0], elf, pp.build_id(elf))
        if not libs:
            results.append({"item": item, "note": "no library of the pack in the rootfs"})
            continue
        machines = {(e.machine, e.bits) for _p, e, _b in libs.values()}
        arch = ARCH_OF_MACHINE.get(next(iter(machines)))
        if arch is None or len(machines) != 1:
            results.append({"item": item, "note": "machine not in any pack"})
            continue
        # leave out every build this image ships of the packed libraries: none of them is its own evidence
        own = sorted({b for _p, _e, b in libs.values() if b})
        out = tmp / f"{item}.json.xz"
        args = ["--dl", str(a.dl), "--out", str(out), "--arch", arch]
        for b in own:
            args += ["--exclude-build", b]
        rc = bp.main(args)
        pack = pp.load(str(out))
        vt = json.loads((common.corpus_dir("F") / "items" / item / "vulns-truth.json").read_text(encoding="utf-8"))
        for lib, (path, elf, bid) in libs.items():
            src = lib
            sp = vt["source_packages"].get(src) or {}
            affected = {c for c in sp.get("affected", []) if c.startswith("CVE-")}
            excluded = ({c for c in sp.get("unimportant", []) if c.startswith("CVE-")}
                        | {c for c in sp.get("undetermined", []) if c.startswith("CVE-")})
            pack_cves = {c for e in pack["entries"] if e["source"] == src for c in e["cves"]}
            decided = judge_item(pack, src, elf, pack_cves)
            rows = []
            for cve in sorted(pack_cves):
                truth = ("excluded" if cve in excluded and cve not in affected
                         else "affected" if cve in affected else "fixed")
                d = decided.get(cve, {"decision": "not_decided"})
                rows.append({"cve": cve, "decision": d["decision"], "truth": truth})
            results.append({"lib": lib, "item": item, "arch": arch, "own_build": bid, "library": path,
                            "pack_entries": len([e for e in pack["entries"] if e["source"] == src]),
                            "pack_rc": rc, "decisions": dict(Counter(f"{r['decision']}|{r['truth']}"
                                                                     for r in rows)), "rows": rows})
            print(lib, item, arch, results[-1]["decisions"], flush=True)
    out = {"results": results}
    a.out.write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
