"""Build a known-file database from Debian or Ubuntu binary packages (resumable; see firmbom.knowledge.distro_pool).

    set PYTHONPATH=<worktree>\\src
    python tools\\build_distro_pool_kb.py --distro debian --release bookworm --arch amd64 --budget 2000 \\
        --state-dir D:\\firmbom-work\\packs\\distro-pool\\state\\bookworm-amd64 \\
        --output D:\\firmbom-work\\packs\\distro-pool\\debian12-amd64.json \\
        --manifest <worktree>\\bench\\manifests\\distro-pool-debian12-amd64.json

Rerunning with the same arguments resumes: packages whose state part exists are skipped.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from firmbom.knowledge import distro_pool as dp


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--distro", required=True, choices=sorted(dp.MIRRORS))
    ap.add_argument("--release", required=True,
                    help="Debian/Ubuntu suite (bookworm, noble), Alpine release (3.20, edge), OpenWrt release (23.05.5)")
    ap.add_argument("--arch", required=True,
                    help="Debian/Ubuntu: amd64, arm64...; Alpine: x86_64, aarch64, armv7...; OpenWrt: mips_24kc...")
    ap.add_argument("--pockets", default=",".join(dp.POCKETS), help="base,updates,security (default: all)")
    ap.add_argument("--budget", type=int,
                    help="number of package names to take, in rank order; 0 takes every name the indexes list")
    ap.add_argument("--state-dir", type=Path)
    ap.add_argument("--stamp-only", action="store_true",
                    help="write the release record (distribution: namespace, release, version, arch) into an "
                         "existing --output database and stop: nothing is downloaded, no entry changes")
    ap.add_argument("--output", type=Path, required=True, help="a .kb pack, or a JSON database")
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--workers", type=int, default=4, help="parallel downloads (at most 4)")
    ap.add_argument("--archive", action="store_true",
                    help="Debian/Ubuntu: read an end-of-life release from archive.debian.org / old-releases.ubuntu.com")
    ap.add_argument("--target", default="", help="OpenWrt: <target>/<subtarget> for the kernel module feed")
    ap.add_argument("--history-names", type=int, default=0,
                    help="Ubuntu only: also index every build Launchpad published (any status, Release/Updates/"
                         "Security) for the first N names of the pool, in rank order; the pack lacks these builds "
                         "when the mirrors dropped them (0: off)")
    args = ap.parse_args(argv)
    if args.stamp_only:
        try:
            rec = dp.stamp(args.output, args.distro, args.release, args.arch)
        except (OSError, ValueError) as e:
            print(f"FAILED: {e}", file=sys.stderr)
            return 2
        print(f"{args.output}: distribution {rec}")
        return 0
    if args.budget is None or args.state_dir is None:
        ap.error("--budget and --state-dir are required to build")
    if not 1 <= args.workers <= 4:
        ap.error("--workers must be 1 to 4")
    if args.budget < 0:
        ap.error("--budget must be 0 (all) or more")
    if args.history_names and args.distro != "ubuntu":
        ap.error("--history-names is served for ubuntu only (Launchpad)")
    pockets = tuple(p.strip() for p in args.pockets.split(",") if p.strip())
    if not set(pockets) <= set(dp.POCKETS):
        ap.error(f"--pockets must be among {','.join(dp.POCKETS)}")

    cfg = dp.Config(distro=args.distro, release=args.release, arch=args.arch, budget=args.budget,
                    state_dir=args.state_dir, output=args.output, pockets=pockets, workers=args.workers,
                    manifest=args.manifest, archive=args.archive, target=args.target,
                    history_names=args.history_names)
    fetch = dp.HttpFetcher()
    t0 = time.time()

    def log(msg: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        line = f"{stamp} {msg}"
        print(line, flush=True)
        args.state_dir.mkdir(parents=True, exist_ok=True)
        with open(args.state_dir / "run.log", "a", encoding="utf-8") as f:
            f.write(line + "\n")

    try:
        report = dp.run(cfg, fetch, log)
    except (RuntimeError, dp.FetchError) as e:
        log(f"FAILED: {e}")
        return 2
    dt = time.time() - t0
    log(f"summary: {report.done_now} fetched now, {report.done_before} done before, {report.rejected} rejected, "
        f"{report.failed} failed, {fetch.bytes_total / 1e6:.0f} MB in {dt / 60:.1f} min"
        + (f"; STOPPED: {report.stopped}" if report.stopped else ""))
    return 3 if report.stopped else (0 if not report.problems else 1)


if __name__ == "__main__":
    sys.exit(main())
