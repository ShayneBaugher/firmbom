"""P1/P3 cross-toolchain measurement: fingerprints from one build of expat judged on the others.

The inputs are compiled objects of upstream expat 2.5.0 (the three library translation units, xmlparse.c, xmltok.c,
xmlrole.c), "before" (no fix) and "after" (the six Debian CVE patches applied), built by the Zephyr GCC 12.2 cross
toolchains (``arm``, ``aarch64``, ``mips``, ``x86_64``) at -O2 and -Os. Each build is a set of relocatable objects.

A source build S = (toolchain, optimisation) yields a fix entry: the functions whose fingerprints differ between its
before and after objects (names held by two objects are not claims). A target build T = (toolchain, optimisation,
state) is judged with that entry: the decision for the target's objects must be ``affected`` when T is "before" and
``fix_present`` when T is "after". Two targets of the same machine are judged this way; the Debian amd64 pack entry
is also judged on the x86_64 cross builds (a different compiler on the same machine).

For each (source, target) cell: decided share (decisions over target builds), and precision of ``fix_present`` and
of ``affected`` over the decisions made. Each target build counts once (its own decision).

Usage (worktree root, the venv with capstone)::

    python bench/patch_cross_measure.py --objs D:\\firmbom-work\\tmp-int\\patch\\cross\\obj --pack D:\\...\\patch-pack-all.json.xz
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from firmbom.analyze import patch_presence as pp  # noqa: E402
from firmbom.core import elf as elfmap  # noqa: E402

TOOLCHAINS = ("arm", "aarch64", "mips", "x86_64")
OPTS = ("O2", "Os")
STATES = ("before", "after")


def load_objects(directory: Path) -> list:
    return [elfmap.parse(p.read_bytes()) for p in sorted(directory.glob("*.o"))]


def build_objects(root: Path, tc: str, opt: str, state: str) -> list:
    objs = load_objects(root / tc / opt / state)
    if not objs or any(o is None for o in objs):
        raise ValueError(f"no objects for {tc} {opt} {state}")
    return objs


def fingerprints(objs: list) -> dict[str, pp.Fn]:
    """name -> Fn over every object of one build; a name held by two objects is left out."""
    out: dict[str, pp.Fn] = {}
    seen: defaultdict[str, int] = defaultdict(int)
    for o in objs:
        fns, _sk = pp.functions(o, o)
        for name, fn in fns.items():
            seen[name] += 1
            out[name] = fn
    return {n: f for n, f in out.items() if seen[n] == 1}


def entry_of(src_before: list, src_after: list) -> list[tuple[str, pp.Fn, list[pp.Fn]]]:
    b, a = fingerprints(src_before), fingerprints(src_after)
    return [(n, b[n], [a[n]]) for n in sorted(set(b) & set(a)) if b[n] != a[n]]


def judge_build(pairs, objs: list) -> str:
    return pp.judge(pairs, pp.Index(*objs))["decision"] if pairs else pp.UNKNOWN


def judge_consts(pairs, objs: list) -> str:
    """Tier C (constants only, needs the function bounds of the target's symbols): a changed function is in its
    fixed form when its distinct constants equal the fixed form's and not the vulnerable form's, and the reverse for
    the vulnerable form. Equal sets for both forms, a missing function, or constants equal to neither: no claim for
    that function, so the build is ``unknown`` (fix_present needs every changed function to say fixed)."""
    if not pairs:
        return pp.UNKNOWN
    fns = fingerprints(objs)
    states = []
    for name, b, afters in pairs:
        t = fns.get(name)
        if t is None:
            states.append("absent")
            continue
        cb = t.consts == b.consts
        ca = any(t.consts == a.consts for a in afters)
        states.append("ambiguous" if cb and ca else "after" if ca else "before" if cb else "neither")
    kinds = set(states)
    if kinds & {"absent", "ambiguous"} or ({"after", "before"} <= kinds):
        return pp.UNKNOWN
    if kinds == {"after"}:
        return pp.FIX_PRESENT
    if kinds == {"before"}:
        return pp.AFFECTED
    return pp.POSSIBLY


def debian_pairs(pack_path: Path) -> list:
    doc = pp.load(str(pack_path))
    out = {}
    for e in doc["entries"]:
        if e["source"] == "expat" and e["arch"] == "amd64":
            out = pp.entry_pairs(e)
    return out


def tally(rows: list[dict]) -> dict:
    fp_ok = fp_n = af_ok = af_n = decided = 0
    for r in rows:
        d = r["decision"]
        if d == pp.FIX_PRESENT:
            fp_n += 1
            fp_ok += r["state"] == "after"
        elif d == pp.AFFECTED:
            af_n += 1
            af_ok += r["state"] == "before"
        if d in (pp.FIX_PRESENT, pp.AFFECTED):
            decided += 1
    return {"builds": len(rows), "decided": decided,
            "decided_share": round(decided / len(rows), 3) if rows else None,
            "fix_present": {"decisions": fp_n, "correct": fp_ok,
                            "precision": round(fp_ok / fp_n, 3) if fp_n else None},
            "affected": {"decisions": af_n, "correct": af_ok,
                         "precision": round(af_ok / af_n, 3) if af_n else None}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--objs", type=Path, required=True)
    ap.add_argument("--pack", type=Path, default=None, help="also judge the Debian amd64 expat entry")
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args(argv)
    cells: dict[str, list[dict]] = defaultdict(list)
    sources = [(tc, opt) for tc in TOOLCHAINS for opt in OPTS]
    targets = [(tc, opt, st) for tc in TOOLCHAINS for opt in OPTS for st in STATES]
    cache = {t: build_objects(a.objs, *t) for t in targets}
    judges = {"masked": judge_build, "consts": judge_consts}
    for tc_s, opt_s in sources:
        pairs = entry_of(cache[(tc_s, opt_s, "before")], cache[(tc_s, opt_s, "after")])
        for tc_t, opt_t, st in targets:
            if tc_t != tc_s:
                continue
            for tier, judge in judges.items():
                d = judge(pairs, cache[(tc_t, opt_t, st)])
                cells[f"{tier}: {tc_s}-{opt_s} -> {tc_t}-{opt_t}"].append(
                    {"state": st, "decision": d, "changed": len(pairs)})
    if a.pack:
        dp = debian_pairs(a.pack)
        for tc_t, opt_t, st in targets:
            if tc_t != "x86_64":
                continue
            for tier, judge in judges.items():
                d = judge(dp, cache[(tc_t, opt_t, st)])
                cells[f"{tier}: debian-gcc12-O2 -> x86_64-{opt_t}"].append(
                    {"state": st, "decision": d, "changed": len(dp)})
    table = {k: tally(v) for k, v in sorted(cells.items())}
    for k, v in table.items():
        print(f"{k}: {json.dumps(v, sort_keys=True)}")
    if a.out:
        a.out.write_text(json.dumps(table, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
