"""Command line interface."""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
import tempfile
from pathlib import Path

from . import __version__

FORMATS = ["cyclonedx", "spdx", "json", "html", "tree"]


def _cmd_scan(a: argparse.Namespace) -> int:
    from .extract.base import Limits
    from .scan import scan, write_outputs

    src = Path(a.image)
    if not src.exists():
        print(f"firmbom: {src}: no such file or directory", file=sys.stderr)
        return 2
    out = Path(a.output)
    formats = FORMATS if a.format == ["all"] else a.format
    limits = Limits()
    if a.timeout:
        limits.container_timeout_s = a.timeout
    if a.max_depth:
        limits.max_depth = a.max_depth
    if a.max_bytes:
        limits.max_total_bytes = int(a.max_bytes * (1 << 30))
    known = None
    if getattr(a, "known_files", None):
        from .known_files import load as kb_load, merge as kb_merge
        known = None
        for kp in a.known_files:
            try:
                doc = kb_load(Path(kp))
            except (OSError, ValueError) as exc:
                print(f"firmbom: {exc}", file=sys.stderr)
                return 2
            # later databases add to earlier ones; a hash they give to different packages becomes ambiguous
            known = doc if known is None else kb_merge(known, doc)
    tmp = None
    if a.workdir:
        work = Path(a.workdir)
    else:
        tmp = tempfile.mkdtemp(prefix="firmbom-", dir=str(out.parent if out.parent.exists() else Path.cwd()))
        work = Path(tmp)
    try:
        res = scan(src, work, limits=limits, isolate=not a.no_isolate, known_files=known,
                   debuginfod=a.debuginfod, debuginfod_cache=Path(a.debuginfod_cache) if a.debuginfod_cache else None)
        written = write_outputs(res, out, formats, timings=a.timings)
    finally:
        if tmp and not a.keep_work:
            shutil.rmtree(tmp, ignore_errors=True)
    oss = sum(1 for c in res.components if c.origin == "open-source")
    prop = sum(1 for c in res.components if c.origin == "proprietary")
    unk = len(res.components) - oss - prop
    cov = res.coverage
    print(f"{src.name}: {len(res.components)} components ({oss} open source, {prop} proprietary, {unk} unknown origin); "
          f"platform {res.info['platforms']}; executables identified {cov['executables_identified']}/{cov['executables']}; "
          f"{cov['unextracted_containers']} containers not extracted; {res.timings.get('seconds_total')} s")
    for k, p in written.items():
        print(f"  {k}: {p}")
    if res.errors and a.verbose:
        for e in res.errors[:50]:
            print(f"  error: {e}", file=sys.stderr)
    return 0


def _cmd_kb(a: argparse.Namespace) -> int:
    """Learn file content -> package from images that have a package database."""
    from .known_files import build, empty, is_package_index, learn_index, learn_package, load, package_files, save
    from .scan import scan

    out = Path(a.output)
    db = empty()
    if a.append and out.exists():
        try:
            db = load(out)
        except (OSError, ValueError) as exc:
            print(f"firmbom: {exc}", file=sys.stderr)
            return 2
    for image in a.images:  # before any work: a missing later input must not discard the earlier ones
        if not Path(image).exists():
            print(f"firmbom: {image}: no such file or directory", file=sys.stderr)
            return 2
    for image in a.images:
        src = Path(image)
        before = len(db["files"])
        if src.is_file() and is_package_index(src):  # a Packages index of debug packages: their build IDs
            try:
                n = learn_index(src, db)
            except (OSError, ValueError, EOFError) as exc:
                print(f"firmbom: {src}: not read: {exc}", file=sys.stderr)
                return 2
            print(f"{src.name}: {n} build IDs learned")
            continue
        pkgs = package_files(src)
        if pkgs:  # package files are read directly
            failed = 0
            for pkg in pkgs:
                try:
                    learn_package(pkg, db)
                except (Exception, MemoryError) as exc:  # noqa: BLE001 - one bad package must not lose the rest
                    failed += 1
                    print(f"firmbom: {pkg.name}: not read: {type(exc).__name__}: {exc}", file=sys.stderr)
            print(f"{src.name}: {len(db['files']) - before} files learned from {len(pkgs) - failed} package files"
                  + (f" ({failed} could not be read)" if failed else ""))
            continue
        tmp = tempfile.mkdtemp(prefix="firmbom-kb-", dir=str(out.parent if out.parent.exists() else Path.cwd()))
        try:
            res = scan(src, Path(tmp), isolate=not a.no_isolate)
            build(res, db)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        print(f"{src.name}: {len(db['files']) - before} files learned")
    if a.namespace:  # the distribution the packages come from (a package file does not say)
        for part in ("files", "links", "build_ids"):
            for rec in (db.get(part) or {}).values():
                if isinstance(rec, dict):
                    for e in rec["alternatives"] if "alternatives" in rec else [rec]:
                        e.setdefault("namespace", a.namespace)
    save(out, db)
    usable = sum(1 for v in db["files"].values() if isinstance(v, dict))
    print(f"{out}: {usable} known files ({len(db['files']) - usable} ambiguous), "
          f"{len(db.get('build_ids') or {})} build IDs")
    return 0


def _cmd_formats(a: argparse.Namespace) -> int:
    from .extract.registry import IMPORT_ERRORS, handlers

    for h in handlers():
        flags = ",".join(f for f, on in (("fs", h.is_filesystem), ("isolated", h.isolate), ("carvable", h.carvable)) if on)
        print(f"{h.name:22} {flags}")
    for k, v in IMPORT_ERRORS.items():
        print(f"! {k}: {v}")
    return 0


def _cmd_compare(a: argparse.Namespace) -> int:
    import json

    from .compare import compare

    r = compare(Path(a.reference), Path(a.sbom))
    if a.json:
        print(json.dumps(r, indent=1))
        return 0
    print(f"reference {r['truth_components']} components, ours {r['our_components']}")
    print(f"recall {r['recall']}, version accuracy (of found, versioned) {r['version_accuracy_of_found']}")
    for k in ("missed", "version_mismatch"):
        print(f"{k} ({len(r[k])}):")
        for x in r[k][: a.limit]:
            print(f"  {x}")
    print(f"extras: {len(r['extras'])}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="firmbom", description="Firmware binary composition analysis: SBOM of open-source and proprietary components.")
    p.add_argument("--version", action="version", version=f"firmbom {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a firmware image (file) or an extracted root filesystem (directory)")
    s.add_argument("image")
    s.add_argument("-o", "--output", default="firmbom-out", help="output directory")
    s.add_argument("-f", "--format", nargs="+", default=["cyclonedx", "spdx", "json", "html"], choices=FORMATS + ["all"])
    s.add_argument("-w", "--workdir", help="extraction work directory (default: temporary, deleted afterwards)")
    s.add_argument("--keep-work", action="store_true", help="keep the extraction work directory")
    s.add_argument("--timeout", type=float, help="per-container extraction timeout in seconds (default 1800)")
    s.add_argument("--max-depth", type=int, help="maximum nesting depth (default 16)")
    s.add_argument("--max-bytes", type=float, help="maximum total extracted size in GiB (default 64)")
    s.add_argument("--no-isolate", action="store_true", help="run all parsers in-process (faster, less robust)")
    s.add_argument("--timings", action="store_true",
                   help="include wall-clock durations in scan.json (outputs are otherwise byte-reproducible; "
                        "the document timestamp is SOURCE_DATE_EPOCH or the input's modification time)")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=_cmd_scan)
    s.add_argument("--known-files", nargs="+", metavar="DB",
                   help="known-file databases (firmbom kb build): identify files by content hash")
    s.add_argument("--debuginfod", nargs="+", metavar="URL",
                   help="identify ELF files by build ID through these debuginfod servers (e.g. "
                        "https://debuginfod.ubuntu.com). Sends the build IDs to the servers: public builds only")
    s.add_argument("--debuginfod-cache", metavar="FILE", help="JSON cache of debuginfod answers (reused by later scans)")

    k = sub.add_parser("kb", help="known-file database: learn file hash -> package from images with a package database")
    ksub = k.add_subparsers(dest="kb_cmd", required=True)
    kb = ksub.add_parser("build", help="scan images and record the code files their package databases own")
    kb.add_argument("images", nargs="+")
    kb.add_argument("-o", "--output", default="known-files.json")
    kb.add_argument("--append", action="store_true", help="add to an existing database")
    kb.add_argument("--namespace", help="distribution of the packages (purl namespace), e.g. ubuntu or debian")
    kb.add_argument("--no-isolate", action="store_true")
    kb.set_defaults(fn=_cmd_kb)

    c = sub.add_parser("compare", help="compare an SBOM with a reference SBOM (CycloneDX or SPDX JSON)")
    c.add_argument("reference")
    c.add_argument("sbom")
    c.add_argument("--json", action="store_true")
    c.add_argument("--limit", type=int, default=60)
    c.set_defaults(fn=_cmd_compare)
    f = sub.add_parser("formats", help="list supported container formats")
    f.set_defaults(fn=_cmd_formats)
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if getattr(a, "verbose", False) else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
