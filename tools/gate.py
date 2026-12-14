"""Pre-push gate (docs/CONTRIBUTING.md, "The gates"). Runs the checks the change at hand needs.

    python tools/gate.py                    # against origin/main
    python tools/gate.py --base main --fast # skip the closed-source bench and the golden check

Steps, each only when it applies:

1. lint for real errors (``ruff``, when installed);
2. the test suite (timing-sensitive tests run afterwards, alone);
3. scope: every changed path is inside the scope this branch's row in BRANCHES.md declares (when it declares one);
4. golden outputs: commits whose message starts with ``refactor:`` must not change any scan output
   (``tools/refactor_check.py``);
5. signature rules, when data/signatures/ changed (``tools/rules_check.py``: schema, regexes, references,
   samples on every added or changed entry);
6. closed-source bench, when detection, knowledge, labeling or rule data changed: no lost component, no new
   version error, no new false identity against the base.

Exit status 0 when every step that ran passed.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import refactor_check as rc  # noqa: E402

BENCH_PATHS = ("src/firmbom/analyze/", "src/firmbom/compose/", "src/firmbom/knowledge/", "src/firmbom/data/",
               "src/firmbom/known_files.py", "src/firmbom/packs.py", "src/firmbom/scan.py", "src/firmbom/core/")


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout.strip()


def step(name: str) -> None:
    print(f"\n== {name}", flush=True)


def changed_paths(base: str) -> list[str]:
    return [p for p in git("diff", "--name-only", f"{base}...HEAD").splitlines() if p] + \
        [p[3:] for p in git("status", "--porcelain").splitlines() if p]


def branch_scope() -> list[str] | None:
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    text = (ROOT / "BRANCHES.md").read_text(encoding="utf-8")
    header: list[str] | None = None
    for line in text.splitlines():
        if not line.startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if header is None:
            header = [c.lower() for c in cells]
            continue
        if "scope" not in header or set("".join(cells)) <= set("-: "):
            continue
        si = header.index("scope")
        if len(cells) > si and re.search(rf"`{re.escape(branch)}`", cells[0]):
            return re.findall(r"`([^`]+)`", cells[si]) or None
    return None


def run_tests(fast: bool) -> bool:
    py = sys.executable
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    base = Path(tempfile.mkdtemp(prefix="fb-gate-"))
    args = [py, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={base}"]
    try:
        import xdist  # noqa: F401
        args += ["-n", "4"]
    except ImportError:
        pass
    ok = subprocess.run(args + ["-m", "not timing"], cwd=ROOT, env=env).returncode == 0
    if not fast:
        ok &= subprocess.run([py, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={base}-t",
                              "-m", "timing"], cwd=ROOT, env=env).returncode in (0, 5)
    shutil.rmtree(base, ignore_errors=True)
    return ok


def closed_bench(base: str, cache: Path) -> bool:
    items = rc.closed_inputs(None)
    if not items:
        print("closed-source corpus not found: skipped")
        return True
    totals = {}
    for label, rev in (("base", base), ("head", "worktree")):
        _, out, failed = rc.run(rev, items, cache, 3)
        view = Path(tempfile.mkdtemp(prefix=f"fb-cs-{label}-"))
        for item, _ in items:
            src = out / item / "sbom.cdx.json"
            if src.exists():
                (view / item[3:]).mkdir()
                shutil.copy2(src, view / item[3:] / "sbom.cdx.json")
        js = view / "results.json"
        subprocess.run([sys.executable, str(ROOT / "bench" / "closed-source" / "evaluate.py"), str(view),
                        "--json", str(js)], check=False, cwd=ROOT)
        res = json.loads(js.read_text(encoding="utf-8")) if js.exists() else {}
        t = {"matched": 0, "version_bad": 0, "false_identities": 0, "errors": len(failed)}
        for r in res.values():
            if "error" in r:
                t["errors"] += 1
                continue
            t["matched"] += r["matched"]
            t["version_bad"] += len(r["wrong_version"]) + len(r["unsupported_version"])
            t["false_identities"] += r["false_identities"]
        totals[label] = t
        shutil.rmtree(view, ignore_errors=True)
    b, h = totals["base"], totals["head"]
    print(f"closed-source base {b}  head {h}")
    return (h["matched"] >= b["matched"] and h["version_bad"] <= b["version_bad"]
            and h["false_identities"] <= b["false_identities"] and h["errors"] <= b["errors"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--fast", action="store_true", help="skip timing tests, the golden check and the bench")
    ap.add_argument("--cache", type=Path, default=Path(os.environ.get("FIRMBOM_GOLDEN", r"D:\firmbom-bench\golden")))
    a = ap.parse_args(argv)
    results: dict[str, bool] = {}
    paths = changed_paths(a.base)

    if shutil.which("ruff"):
        step("lint")
        results["lint"] = subprocess.run(["ruff", "check", "src", "tests", "tools", "bench"], cwd=ROOT).returncode == 0

    step("tests")
    results["tests"] = run_tests(a.fast)

    scope = branch_scope()
    if scope:
        step(f"scope {scope}")
        outside = [p for p in paths if not any(fnmatch.fnmatch(p, g) for g in scope)]
        for p in outside:
            print("  outside scope:", p)
        results["scope"] = not outside

    msgs = git("log", "--format=%s", f"{a.base}..HEAD").splitlines()
    if not a.fast and any(m.startswith("refactor:") for m in msgs):
        step("golden outputs")
        if all(m.startswith("refactor:") for m in msgs):
            results["golden"] = rc.main(["--base", a.base, "--set", "quick", "--cache", str(a.cache)]) == 0
        else:
            print("  mixed refactor and behaviour commits: check each refactor commit with "
                  "tools/refactor_check.py --base <commit>~1 --head <commit>")
            results["golden"] = False

    if any(p.startswith("src/firmbom/data/signatures/") for p in paths):
        step("signature rules")
        import rules_check
        results["rules"] = rules_check.main(["--base", a.base]) == 0

    if not a.fast and any(p.startswith(BENCH_PATHS) for p in paths):
        step("closed-source bench")
        results["closed-source"] = closed_bench(a.base, a.cache)

    print("\n== result")
    for k, v in results.items():
        print(f"  {k:14} {'ok' if v else 'FAILED'}")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
