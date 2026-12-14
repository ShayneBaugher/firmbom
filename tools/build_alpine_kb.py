"""Build a known-file database from one Alpine repository (apk-tools 2 packages; see firmbom.knowledge.distro_apk).

    set PYTHONPATH=<worktree>\\src
    python tools\\build_alpine_kb.py --release v3.20 --repo main --arch x86_64 \\
        --dl-dir D:\\firmbom-work\\packs\\k3\\dl\\alpine\\v3.20-main-x86_64 \\
        --state-dir D:\\firmbom-work\\packs\\k3\\state\\alpine-v3.20-main-x86_64 \\
        --output D:\\firmbom-work\\packs\\k3\\alpine-v3.20-main-x86_64.json \\
        --manifest D:\\firmbom-work\\packs\\k3\\dl\\alpine\\v3.20-main-x86_64\\manifest.json

Every package file is downloaded from the mirror, checked against the index's size and SHA-1, learned, and kept in
--dl-dir (the manifest records its URL and SHA-256). Rerunning resumes: a package whose part file exists is skipped.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import sys
import threading
import time
from pathlib import Path

from firmbom.knowledge import distro_apk as da
from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import known_files as kf


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--release", required=True, help="e.g. v3.20")
    ap.add_argument("--repo", default="main", help="main, community (default main)")
    ap.add_argument("--arch", required=True, help="x86_64, aarch64, armv7, riscv64")
    ap.add_argument("--dl-dir", type=Path, required=True)
    ap.add_argument("--state-dir", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0, help="first N packages in name order (0: all; for tests)")
    args = ap.parse_args(argv)
    if not 1 <= args.workers <= 4:
        ap.error("--workers must be 1 to 4")
    if args.release not in da.RELEASE_VERSIONS:
        ap.error(f"release must be one of {', '.join(da.RELEASE_VERSIONS)}")

    fetch = dp.HttpFetcher()
    log_lock = threading.Lock()
    args.state_dir.mkdir(parents=True, exist_ok=True)
    (args.state_dir / "parts").mkdir(exist_ok=True)
    args.dl_dir.mkdir(parents=True, exist_ok=True)

    def log(msg: str) -> None:
        line = f"{time.strftime('%H:%M:%S')} {msg}"
        with log_lock:
            print(line, flush=True)
            with open(args.state_dir / "run.log", "a", encoding="utf-8") as f:
                f.write(line + "\n")

    base = f"{da.MIRROR}/{args.release}/{args.repo}/{args.arch}"
    idx_path = args.dl_dir / "APKINDEX.tar.gz"
    try:
        idx_sha, _n = fetch(f"{base}/APKINDEX.tar.gz", idx_path)
    except dp.FetchError as e:
        log(f"FAILED: index: {e}")
        return 2
    items = da.parse_apkindex(da.read_apkindex(idx_path.read_bytes()), args.release, args.repo, args.arch)
    items = sorted({(it.name, it.version): it for it in items}.values(), key=lambda it: (it.name, it.version))
    if args.limit:
        items = items[:args.limit]
    log(f"{base}: index {idx_sha}; {len(items)} package files for {args.arch}")

    results: dict[str, dict] = {}
    rejected: list[str] = []

    def process(it: da.Item) -> None:
        dest = args.dl_dir / it.filename
        try:
            if not dest.exists() or not da.verify_package(dest, it)[0]:
                fetch(it.url(), dest)
            ok, why = da.verify_package(dest, it)
            if not ok:
                rejected.append(f"{it.url()}: {why}")
                log(f"ERROR rejected {it.url()}: {why}")
                dest.unlink(missing_ok=True)
                return
            sha, n = hashlib.sha256(dest.read_bytes()).hexdigest(), dest.stat().st_size
            part = args.state_dir / "parts" / f"{sha}.json"
            if not part.exists():
                db = kf.empty()
                kf.learn_apk(dest, db)
                da.annotate(db, it)
                dp._write_atomic(part, lambda p: kf.save(p, db))
            with log_lock:
                results[sha] = {"url": it.url(), "sha256": sha, "size": n, "sha1": it.sha1, "name": it.name,
                                "version": it.version}
        except dp.FetchError as e:
            rejected.append(f"{it.url()}: {e}")
            log(f"ERROR {it.url()}: {e}")
        except (ValueError, OSError, EOFError) as e:
            rejected.append(f"{it.url()}: not read: {e}")
            log(f"ERROR {it.name} {it.version}: not read: {type(e).__name__}: {e}")

    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for i, _ in enumerate(ex.map(process, items), 1):
            if i % 200 == 0:
                log(f"progress {i}/{len(items)}")
    db = kf.empty()
    for sha in sorted(results):
        kf.merge(db, kf.load(args.state_dir / "parts" / f"{sha}.json"))
    db["distribution"] = {"namespace": "alpine", "release": args.release, "arch": args.arch,
                          "version": da.RELEASE_VERSIONS[args.release]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    kf.save(args.output, db)
    usable = sum(1 for v in db["files"].values() if isinstance(v, dict))
    log(f"{args.output}: {usable} known files, {len(db.get('build_ids') or {})} build IDs, "
        f"{len(db['files']) - usable} ambiguous, from {len(results)} package files in {(time.time() - t0) / 60:.1f} min")
    doc = {"format": "firmbom-distro-pool-manifest/1", "distro": "alpine", "release": args.release,
           "repo": args.repo, "arch": args.arch, "index_url": f"{base}/APKINDEX.tar.gz", "index_sha256": idx_sha,
           "trust": "APKINDEX fetched over HTTPS; each package checked against its size and SHA-1 in the index; "
                    "index signature not checked",
           "files_listed": len(items), "files_done": len(results), "rejected": rejected,
           "bytes": sum(r["size"] for r in results.values()), "packages": sorted(results.values(), key=lambda r: r["url"])}
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0 if not rejected else 1


if __name__ == "__main__":
    sys.exit(main())
