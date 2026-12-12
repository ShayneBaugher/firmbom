"""python -m bench build|verify|score|card ...

  build  CORPUS [--limit N]          download or build a corpus into the data root, record its manifest and split
  verify CORPUS                      check every stored item against its manifest hash
  score  CORPUS --split S [--tool T] run the tool on the corpus items of split S (if not run yet) and score them
  card   --split S [--commit C]      print the computed 1-5 scorecard
  gate   --phase N                   held-out run of every available corpus, scorecard, ledger entry
  fuzz   HANDLER|all --seconds N --seed S [--out DIR]   coverage-guided fuzzing of one extraction handler (bench/fuzz.py)
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys

from .common import append_ledger, git_commit, kb_tag, verify_manifest, with_kb


def _mod(kind: str, corpus: str):
    return importlib.import_module(f"bench.{kind}.{corpus}")


def available_corpora() -> list[str]:
    """Every corpus with a scorer module (bench/scorers/<X>.py), A included: the gate's default list."""
    from pathlib import Path
    return sorted(p.stem for p in (Path(__file__).resolve().parent / "scorers").glob("*.py")
                  if not p.stem.startswith("_") and p.stem.isupper())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("corpus")
    b.add_argument("--limit", type=int)
    v = sub.add_parser("verify")
    v.add_argument("corpus")
    s = sub.add_parser("score")
    s.add_argument("corpus")
    s.add_argument("--split", default="tuning", choices=["tuning", "heldout"])
    s.add_argument("--tool", default="firmbom")
    s.add_argument("--commit")
    c = sub.add_parser("card")
    c.add_argument("--split", default="tuning", choices=["tuning", "heldout"])
    c.add_argument("--commit")
    cmp_ = sub.add_parser("compare", help="two result labels side by side (knowledge base off and on)")
    cmp_.add_argument("base", help="label, e.g. the commit")
    cmp_.add_argument("other", help="label, e.g. <commit>+kb-<id>")
    cmp_.add_argument("--split", default="tuning", choices=["tuning", "heldout"])
    cmp_.add_argument("--only", nargs="*", default=[], help="metric id prefixes (A. KB. C.)")
    g = sub.add_parser("gate")
    g.add_argument("--phase", type=int, required=True)
    g.add_argument("--corpora", nargs="*", help="default: every corpus with a scorer")
    f = sub.add_parser("fuzz")
    f.add_argument("handler", help="a firmbom handler name, or 'all'")
    f.add_argument("--seconds", type=float, default=300)
    f.add_argument("--seed", type=int, default=1)
    f.add_argument("--out", help="output root (default: data root / fuzz / today)")
    f.add_argument("--hang-seconds", type=float, default=10.0)
    f.add_argument("--mem-mib", type=int, default=1024)
    a = ap.parse_args(argv)

    if a.cmd == "build":
        _mod("corpora", a.corpus).build(limit=a.limit)
        return 0
    if a.cmd == "verify":
        bad = verify_manifest(a.corpus)
        for x in bad[:50]:
            print(x)
        print(f"{a.corpus}: {'OK' if not bad else f'{len(bad)} problems'}")
        return 1 if bad else 0
    if a.cmd == "score":
        commit = with_kb(a.commit or git_commit())
        scorer = _mod("scorers", a.corpus)
        if a.tool == "firmbom" and a.corpus in ("A", "B", "C", "D", "F"):
            # the lead policy (scorers/_tiers.py): headline without leads, with_leads for the same scans
            from .common import runs_dir
            from .scorers import _tiers
            m = _tiers.two_pass(a.corpus, a.split, commit, lambda s, c: scorer.score(s, c, tool=a.tool),
                                runs_dir(a.corpus, "firmbom", commit),
                                units_key="found_units" if a.corpus == "A" else None)
        else:
            m = scorer.score(a.split, commit, tool=a.tool)
        print(json.dumps(m, indent=1, sort_keys=True))
        return 0
    if a.cmd == "card":
        from .scorecard import main as card
        return card(["--commit", with_kb(a.commit or git_commit()), "--split", a.split])
    if a.cmd == "compare":
        from .scorecard import compare
        rows = compare(a.split, a.base, a.other, tuple(a.only))
        print(f"{'metric':44} {a.base[:18]:>18} {a.other[:18]:>18} {'delta':>9}")
        for r in rows:
            fmt = lambda v: "-" if v is None else (f"{v:.4f}" if isinstance(v, float) else str(v))  # noqa: E731
            mark = {True: " better", False: " WORSE", None: ""}[r["better"]]
            print(f"{r['id'][:44]:44} {fmt(r[a.base]):>18} {fmt(r[a.other]):>18} {fmt(r['delta']):>9}{mark}")
        return 0
    if a.cmd == "fuzz":
        from .fuzz import run_cli
        return run_cli(a)
    if a.cmd == "gate":
        from .scorecard import compute, load_metrics
        commit = git_commit()
        if commit.endswith("-dirty"):
            print("gate: commit the source first; a gate run must name a clean commit", file=sys.stderr)
            return 2
        if os.environ.get("FIRMBOM_FP_THRESHOLDS", "").strip():
            # thresholds are tried on the tuning split only; a gate run uses the ones committed in the source
            print("gate: unset FIRMBOM_FP_THRESHOLDS; commit the chosen thresholds instead", file=sys.stderr)
            return 2
        if os.environ.get("FIRMBOM_BENCH_BASELINES", "").strip() or os.environ.get("FIRMBOM_BENCH_NO_BASELINES"):
            print("gate: unset FIRMBOM_BENCH_BASELINES; a gate run scores the baselines too", file=sys.stderr)
            return 2
        label = with_kb(commit)
        corpora = a.corpora if a.corpora is not None else available_corpora()
        for corpus in corpora:
            _mod("scorers", corpus).score("heldout", label)
        areas = compute(load_metrics("heldout", label))
        append_ledger({"phase": a.phase, "commit": commit, "corpora": corpora, "kb": kb_tag(),
                       "scores": {k: v["score"] for k, v in areas.items()}})
        for k, v in areas.items():
            print(f"{k:16} {v['score']}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
