"""Weekly knowledge-base refresh and the regression check before publishing (Phase 6 of
docs/KNOWLEDGE_BASE_PLAN.md).

    python tools/kb_refresh.py run   --root D:\\firmbom-work\\packs\\kb2 [--sign-key K] [--corpora A]
    python tools/kb_refresh.py check --root D:\\firmbom-work\\packs\\kb2 --release 2026-12-14 [--corpora A]

``run`` does the whole cycle:

1. re-reads every source index of ``tools/kb_targets.json`` and ingests what is new (``build_kb_all.py
   --rebuild``: a package read before is not fetched again; its state is kept);
2. stages the packs as a dated release, ``<root>/releases/<date>/``, with a manifest (signed with ``--sign-key``)
   and each pack's row counts in ``release.json``;
3. runs the regression check against the previous release.

``check`` scores the tuning split of each corpus (``python -m bench score <X> --split tuning``) with the new
release's packs and with the previous release's packs (``FIRMBOM_BENCH_KB``), and compares every metric
``bench/thresholds.json`` gates: a metric that moves the wrong way by more than ``--tolerance`` fails the release.
The outcome goes into ``release.json`` (``"check": {"passed": ..., "regressions": [...]}``) and the exit status.
Held-out items are never read here.

Publishing stays a separate, manual step (packs are not published yet; docs/KNOWLEDGE_BASE_PLAN.md decision 1):
only a release whose check passed is a candidate. To run weekly on this machine, a scheduled task can call
``run`` (for example ``schtasks /Create /SC WEEKLY /D SUN /ST 03:17 /TN firmbom-kb-refresh /TR "..."``); this
script does not register one.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
THRESHOLDS = ROOT / "bench" / "thresholds.json"


def gated_metrics() -> dict[str, str]:
    """metric id -> direction ("up" or "down") of every metric the scorecard gates."""
    th = json.loads(THRESHOLDS.read_text(encoding="utf-8"))
    return {m["id"]: m["dir"] for area, ms in th.items() if not area.startswith("_") for m in ms}


def regressions(old: dict[str, float], new: dict[str, float], dirs: dict[str, str],
                tolerance: float = 0.0) -> list[dict]:
    """Gated metrics that got worse from ``old`` to ``new`` by more than ``tolerance``. A metric present before and
    missing now is a regression too (a scorer that stopped reporting it)."""
    out = []
    for mid, d in sorted(dirs.items()):
        if mid not in old or old[mid] is None:
            continue
        nv = new.get(mid)
        if nv is None:
            out.append({"metric": mid, "old": old[mid], "new": None})
            continue
        worse = (old[mid] - nv) if d == "up" else (nv - old[mid])
        if worse > tolerance:
            out.append({"metric": mid, "old": old[mid], "new": nv, "dir": d})
    return out


def releases(root: Path) -> list[Path]:
    d = root / "releases"
    return sorted(p for p in d.iterdir() if p.is_dir()) if d.exists() else []


def stage(root: Path, sign_key: Path | None, base_url: str) -> Path:
    sys.path.insert(0, str(ROOT / "src"))
    from firmbom import kbdist, kbpack  # noqa: PLC0415
    rel = root / "releases" / time.strftime("%Y-%m-%d")
    rel.mkdir(parents=True, exist_ok=True)
    info = {}
    for p in sorted((root / "packs").glob("*.kb")):
        dest = rel / p.name
        if not dest.exists() or dest.stat().st_size != p.stat().st_size:
            shutil.copy2(p, dest)
        pk = kbpack.Pack(dest)
        try:
            info[p.name] = pk.info()
        finally:
            pk.close()
    m = kbdist.build_manifest(rel, base_url, sign_key)
    doc = {"date": rel.name, "packs": info, "manifest": {"packs": m["packs"], "signed": m["signed"]}}
    (rel / "release.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return rel


def score(corpus: str, packs: list[Path], commit: str | None) -> dict[str, float]:
    """Metrics of the tuning split of one corpus with these packs (bench results are reused when present)."""
    env = dict(os.environ, FIRMBOM_BENCH_KB=os.pathsep.join(str(p) for p in packs),
               PYTHONPATH=str(ROOT / "src") + os.pathsep + str(ROOT))
    cmd = [sys.executable, "-m", "bench", "score", corpus, "--split", "tuning"] + (["--commit", commit] if commit else [])
    r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"bench score {corpus}: {r.stderr[-2000:]}")
    return last_json(r.stdout)


def last_json(text: str) -> dict:
    """The last JSON object printed (``bench score`` prints its metrics last, indented)."""
    i = text.rfind("\n{")
    return json.loads(text[i + 1 if i >= 0 else text.index("{"):])


def check(root: Path, release: Path, corpora: list[str], tolerance: float, commit: str | None) -> bool:
    prev = [r for r in releases(root) if r.name < release.name]
    doc = json.loads((release / "release.json").read_text(encoding="utf-8"))
    if not prev:
        doc["check"] = {"passed": True, "note": "first release: nothing to compare with"}
        (release / "release.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return True
    base = prev[-1]
    dirs = gated_metrics()
    found = []
    for c in corpora:
        old = score(c, sorted(base.glob("*.kb")), commit)
        new = score(c, sorted(release.glob("*.kb")), commit)
        found += [{"corpus": c, **r} for r in regressions(old, new, dirs, tolerance)]
    doc["check"] = {"passed": not found, "against": base.name, "corpora": corpora, "tolerance": tolerance,
                    "regressions": found}
    (release / "release.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return not found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "check"])
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--release", help="release date (check); default the newest")
    ap.add_argument("--corpora", nargs="+", default=["A"])
    ap.add_argument("--tolerance", type=float, default=0.0)
    ap.add_argument("--sign-key", type=Path)
    ap.add_argument("--base-url", default="")
    ap.add_argument("--commit", help="firmbom commit to score with (default: the current one)")
    a = ap.parse_args(argv)
    if a.cmd == "run":
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "build_kb_all.py"), "--root", str(a.root),
                            "--rebuild"], env=dict(os.environ, PYTHONPATH=str(ROOT / "src")))
        if r.returncode not in (0, 1):  # 1: some target failed; the others are still staged
            return r.returncode
        rel = stage(a.root, a.sign_key, a.base_url)
    else:
        rels = releases(a.root)
        rel = next((r for r in rels if r.name == a.release), None) if a.release else (rels[-1] if rels else None)
        if rel is None:
            ap.error("no such release")
    ok = check(a.root, rel, a.corpora, a.tolerance, a.commit)
    print(f"{rel}: check {'passed' if ok else 'FAILED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
