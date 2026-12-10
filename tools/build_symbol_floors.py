"""Build and validate data/symbol_floors.json from distribution images whose package versions are known.

    python tools/build_symbol_floors.py collect IMAGE.tar TRUTH.json OUT.json     # once per image
    python tools/build_symbol_floors.py build OUT.json... --table TABLE.json
    python tools/build_symbol_floors.py check HELDOUT.json --table TABLE.json

A symbol enters the table for a library (SONAME) with release A when every observed release up to A lacks it, every
later one has it, and at least two later observations do. Exporting it then means "newer than A": a lower bound, never a version."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tarfile
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from firmbom.analyze.detectors.symbol_versions import vkey  # noqa: E402
from firmbom.analyze.elf import elf_facts  # noqa: E402
from firmbom.compose.compose import upstream_version  # noqa: E402

SYMBOLS_PER_BOUND = 6
MIN_HAVE = 2  # releases that must export the symbol: one build's extra symbol is not a release's


def release(v: str) -> str | None:
    v = upstream_version(v or "")
    v = re.split(r"[+~_-]", v)[0]
    return v if re.fullmatch(r"\d+(?:\.\d+){1,3}[a-z]?", v) else None


def collect(tar: str, truth: str, out: str) -> None:
    wanted = {}
    for c in json.load(open(truth, encoding="utf-8"))["components"]:
        v = release(c.get("version"))
        for f in c.get("files") or []:
            if v and ".so" in f:
                wanted[f.lstrip("./")] = v
    libs = {}
    with tempfile.TemporaryDirectory() as td, tarfile.open(tar) as t:
        tmp = Path(td) / "lib.bin"
        for m in t:
            name = m.name.lstrip("./")
            if not m.isreg() or name not in wanted or m.size > 80 << 20:
                continue
            tmp.write_bytes(t.extractfile(m).read())
            try:
                e = elf_facts(tmp)
            except Exception:  # noqa: BLE001 - a malformed library is skipped
                continue
            if e and e.get("soname") and e.get("defined_symbols"):
                libs[e["soname"]] = [wanted[name], sorted(e["defined_symbols"])]
    json.dump(libs, open(out, "w", encoding="utf-8"))
    print(out, len(libs), "libraries")


def build(inputs: list[str], table: str) -> None:
    seen: dict[str, list[tuple[str, set[str]]]] = {}
    for p in inputs:
        for soname, (v, syms) in json.load(open(p, encoding="utf-8")).items():
            seen.setdefault(soname, []).append((v, set(syms)))
    out = {}
    for soname, obs in sorted(seen.items()):
        releases = sorted({v for v, _ in obs}, key=vkey)
        if len(releases) < 2:
            continue
        bounds: dict[str, str] = {}
        taken: dict[str, int] = {}
        for sym in sorted(set().union(*(s for _, s in obs))):
            if sym.startswith("_"):
                continue
            have = [vkey(v) for v, s in obs if sym in s]
            lack = [v for v, s in obs if sym not in s]
            if len(have) < MIN_HAVE or not lack:
                continue
            top = max(lack, key=vkey)
            if vkey(top) < min(have) and taken.get(top, 0) < SYMBOLS_PER_BOUND:
                bounds[sym] = top
                taken[top] = taken.get(top, 0) + 1
        if bounds:
            out[soname] = bounds
    json.dump(out, open(table, "w", encoding="utf-8"), separators=(",", ":"), sort_keys=True)
    print(table, len(out), "libraries,", sum(map(len, out.values())), "symbols")


def check(heldout: str, table: str) -> None:
    t = json.load(open(table, encoding="utf-8"))
    claims = wrong = 0
    examples = []
    for soname, (v, syms) in json.load(open(heldout, encoding="utf-8")).items():
        hit = [t[soname][s] for s in syms if soname in t and s in t[soname]]
        if not hit:
            continue
        bound = max(hit, key=vkey)
        claims += 1
        if not vkey(v) > vkey(bound):
            wrong += 1
            examples.append((soname, f"is {v}", f"claimed newer than {bound}"))
    print(f"held out: {claims} libraries get a bound, {wrong} of those bounds are false", examples[:10])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["collect", "build", "check"])
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--table")
    a = ap.parse_args()
    if a.cmd == "collect":
        collect(*a.paths)
    elif a.cmd == "build":
        build(a.paths, a.table)
    else:
        check(a.paths[0], a.table)
