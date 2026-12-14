"""Build the exact-layer packs of tools/kb_targets.json, one after another (Phase 2 of docs/KNOWLEDGE_BASE_PLAN.md).

    set PYTHONPATH=<worktree>\\src
    python tools\\build_kb_all.py --root D:\\firmbom-work\\packs\\kb2 [--only debian-bookworm-arm64 ...] [--manifest]

Each target is built by firmbom.knowledge.distro_pool into ``<root>/packs/<name>.kb`` with its state in ``<root>/state/<name>``,
so a rerun resumes where it stopped (packages already read are not fetched again) and a finished target whose pack
exists is skipped unless ``--rebuild``. ``--manifest`` writes ``<root>/packs/manifest.json`` (kbdist) at the end.
A target that fails is logged and the next one starts; the summary lists every target's outcome in
``<root>/summary.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import kbdist

TARGETS = Path(__file__).resolve().parent / "kb_targets.json"


def name_of(t: dict) -> str:
    return f"{t['distro']}-{t['release']}-{t['arch']}".replace("/", "_")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--targets", type=Path, default=TARGETS)
    ap.add_argument("--only", nargs="+", help="target names (distro-release-arch) or prefixes")
    ap.add_argument("--budget", type=int, default=0, help="names per target (0: every package; for trial runs)")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--rebuild", action="store_true", help="rebuild packs that exist (state is kept: no refetch)")
    ap.add_argument("--retry-failed", action="store_true",
                    help="only the targets the summary records as failed, stopped, or done with downloads that failed "
                         "or were rejected, rebuilt (packages already read are not fetched again)")
    ap.add_argument("--manifest", action="store_true", help="write packs/manifest.json at the end")
    ap.add_argument("--base-url", default="")
    ap.add_argument("--sign-key", type=Path)
    a = ap.parse_args(argv)
    targets = json.loads(a.targets.read_text(encoding="utf-8"))["targets"]
    if a.only:
        targets = [t for t in targets if any(name_of(t).startswith(o) for o in a.only)]
    packs = a.root / "packs"
    packs.mkdir(parents=True, exist_ok=True)
    summary_path = a.root / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}

    def log(msg: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        print(line, flush=True)
        with open(a.root / "build.log", "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def needs_retry(name: str) -> bool:
        s = summary.get(name) or {}
        return s.get("status") in ("failed", "stopped") or bool(s.get("failed")) or bool(s.get("rejected"))

    for t in targets:
        name = name_of(t)
        out = packs / f"{name}.kb"
        if a.retry_failed and not needs_retry(name):
            continue
        if out.exists() and not a.rebuild and not a.retry_failed:
            log(f"{name}: pack exists, skipped")
            continue
        cfg = dp.Config(distro=t["distro"], release=t["release"], arch=t["arch"], budget=int(t.get("budget", a.budget)),
                        state_dir=a.root / "state" / name, output=out, workers=a.workers,
                        manifest=a.root / "manifests" / f"{name}.json", archive=bool(t.get("archive")),
                        feeds=tuple(t["feeds"]) if "feeds" in t else None,
                        target=t.get("target", ""), history_names=int(t.get("history_names", 0)))
        log(f"{name}: start")
        t0 = time.time()
        fetch = dp.HttpFetcher()
        try:
            rep = dp.run(cfg, fetch, lambda m, n=name: log(f"{n}: {m}"))
            summary[name] = {"status": "stopped" if rep.stopped else "done", "fetched": rep.done_now,
                             "before": rep.done_before, "rejected": rep.rejected, "failed": rep.failed,
                             "problems": rep.problems[:20], "stopped": rep.stopped,
                             "mb": round(fetch.bytes_total / 1e6), "minutes": round((time.time() - t0) / 60, 1)}
        except Exception as e:  # noqa: BLE001 - one target failing must not stop the others
            summary[name] = {"status": "failed", "error": f"{type(e).__name__}: {e}"}
            log(f"{name}: FAILED {type(e).__name__}: {e}")
        summary_path.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        log(f"{name}: {summary[name]['status']}")
    if a.manifest:
        r = kbdist.build_manifest(packs, a.base_url, a.sign_key)
        log(f"manifest: {r['packs']} packs" + (", signed" if r["signed"] else ", unsigned"))
    return 0 if all(v.get("status") == "done" for v in summary.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
