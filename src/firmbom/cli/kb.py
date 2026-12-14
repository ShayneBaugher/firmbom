"""``firmbom kb`` and ``firmbom yara``: knowledge packs and YARA rules."""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path


def _cmd_kb_convert(a: argparse.Namespace) -> int:
    from ..knowledge import kbpack
    out = Path(a.output)
    if out.exists():
        print(f"firmbom: {out} exists (a pack is written once; remove it first)", file=sys.stderr)
        return 2
    try:
        info = kbpack.convert([Path(p) for p in a.databases], out)
    except (OSError, ValueError) as exc:
        out.unlink(missing_ok=True)
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    r = info["rows"]
    print(f"{out}: {r['files']} files, {r['build_ids']} build IDs, {r['links']} links, {info['packages']} packages")
    return 0


def _cmd_kb_fp_convert(a: argparse.Namespace) -> int:
    import json
    import lzma
    from ..analyze.detectors import fingerprints as fp
    src = Path(a.pack) if a.pack else fp.PACK_FILE
    out = Path(a.output)
    if out.exists():
        print(f"firmbom: {out} exists (a pack is written once; remove it first)", file=sys.stderr)
        return 2
    try:
        doc = json.loads(lzma.decompress(src.read_bytes()).decode("utf-8"))
        r = fp.write_db_pack(doc, out, {"source": src.name})
    except (OSError, ValueError, KeyError, lzma.LZMAError) as exc:
        out.unlink(missing_ok=True)
        print(f"firmbom: {src}: {exc}", file=sys.stderr)
        return 2
    print(f"{out}: {r['projects']} projects, {r['features']} features")
    return 0


def _cmd_kb_info(a: argparse.Namespace) -> int:
    import json
    from ..knowledge import kbpack
    status = 0
    for p in a.packs:
        try:
            pk = kbpack.Pack(Path(p))
        except (OSError, ValueError) as exc:
            print(f"firmbom: {exc}", file=sys.stderr)
            status = 2
            continue
        try:
            print(json.dumps(pk.info(), indent=1, sort_keys=True))
        finally:
            pk.close()
    return status


def _cmd_kb_manifest(a: argparse.Namespace) -> int:
    from ..knowledge import kbdist
    try:
        r = kbdist.build_manifest(Path(a.directory), a.base_url, Path(a.sign_key) if a.sign_key else None)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"{r['path']}: {r['packs']} packs" + (", signed" if r["signed"] else ", unsigned"))
    return 0


def _cmd_kb_fetch(a: argparse.Namespace) -> int:
    from ..knowledge import kbdist
    _deprecated("fetch", "firmbom kb pull MANIFEST --pack-dir DIR")
    try:
        r = kbdist.fetch(a.manifest, Path(a.directory), Path(a.pubkey) if a.pubkey else None, a.only)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"manifest: {r['trust']}")
    for p in r["packs"]:
        print(f"  {p['name']}: {p['status']}" + (f" ({p['error']})" if p.get("error") else ""))
    return 1 if any(p["status"] == "failed" for p in r["packs"]) else 0


def _cmd_kb_update(a: argparse.Namespace) -> int:
    from ..knowledge import kbdist
    _deprecated("update", "firmbom kb pull --update --pack-dir DIR")
    try:
        r = kbdist.update(Path(a.directory), Path(a.pubkey) if a.pubkey else None)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"manifest: {r['trust']}")
    for p in r["packs"]:
        print(f"  {p['name']}: {p['status']}" + (f" ({p['error']})" if p.get("error") else ""))
    for name in r["stale"]:
        print(f"  {name}: no longer in the manifest (kept)")
    return 1 if any(p["status"] == "failed" for p in r["packs"]) else 0


def _cmd_kb_verify_manifest(a: argparse.Namespace) -> int:
    from ..knowledge import kbdist
    _deprecated("verify-manifest", "firmbom kb verify --pack-dir DIR")
    try:
        r = kbdist.verify(Path(a.directory), Path(a.pubkey) if a.pubkey else None)
    except (OSError, ValueError) as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"{a.directory}: {r['packs']} packs, manifest {r['trust']}" + ("" if r["ok"] else ": PROBLEMS"))
    for p in r["problems"]:
        print(f"  {p}")
    return 0 if r["ok"] else 1


def _pack_dir(a: argparse.Namespace) -> Path:
    from ..knowledge.packs import default_dir

    return Path(a.pack_dir) if getattr(a, "pack_dir", None) else default_dir()


def _cmd_kb_pull(a: argparse.Namespace) -> int:
    from ..knowledge.packs import PackError, pull_report

    if (a.source is None) != bool(a.update):
        print("firmbom: give a pack set to pull, or --update to read again the one the store came from",
              file=sys.stderr)
        return 2
    store = _pack_dir(a)
    try:
        from ..analyze.rules.yara import check_pack_file
        r = pull_report(a.source, store, Path(a.pubkey) if a.pubkey else None, a.only, yara_check=check_pack_file)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    got = r["packs"]
    print(f"manifest: {r['trust']}")
    print(f"pulled {len(got)} pack(s) into {store} ({sum(e['size'] for e in got)} bytes); "
          f"{len(r['current'])} already up to date")
    return 0


def _cmd_yara_export(a: argparse.Namespace) -> int:
    from ..analyze.rules import yara as yr
    from ..analyze.rules.index import load_database
    if not yr.available():
        print("firmbom: yara-python is not installed", file=sys.stderr)
        return 2
    text, counts = yr.export_signatures(load_database(None, ""))
    Path(a.output).write_text(text, encoding="utf-8", newline="\n")
    print(f"{a.output}: {counts['exported']} of {counts['signatures']} signatures as YARA rules "
          f"({counts['untranslatable']} use regex features YARA lacks, {counts['no_patterns']} have no version "
          f"pattern: markers, exports or file names only)")
    return 0


def _cmd_yara_check(a: argparse.Namespace) -> int:
    from ..analyze.rules import yara as yr
    from ..analyze.rules.index import load_database
    if not yr.available():
        print("firmbom: yara-python is not installed", file=sys.stderr)
        return 2
    files = yr.rule_files(a.paths)
    if not files:
        print("firmbom: no .yar files found", file=sys.stderr)
        return 1
    try:
        rs = yr.compile_files(files, yr.base_ids(load_database(None, "")))
    except yr.RuleError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 1
    for key, ri in sorted(rs.info.items(), key=lambda kv: (kv[1].source, kv[1].identifier)):
        what = f"extends {ri.sig}" if ri.entry is None else f"names {ri.entry['name']} ({ri.sig})"
        print(f"{ri.source}: {ri.identifier}: {what}" + ("" if ri.version else ", no version pattern"))
    print(f"{len(files)} file(s), {len(rs.info)} rule(s) naming components")
    return 0


def _deprecated(old: str, new: str) -> None:
    print(f"firmbom: `kb {old}` is deprecated and will be removed in the next release; use `{new}`", file=sys.stderr)


def _cmd_kb_list(a: argparse.Namespace) -> int:
    from ..knowledge.packs import PackError, read_index

    store = _pack_dir(a)
    try:
        rows = read_index(store)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    if not rows:
        print(f"no packs in {store}")
        return 0
    for e in sorted(rows, key=lambda e: e["name"]):
        d = e.get("distribution") or {}
        dist = " ".join(str(d[k]) for k in ("namespace", "version", "arch") if d.get(k)) or "-"
        print(f"{e['name']}\t{e['kind']}\t{e['version']}\t{dist}\t{e['size']}\t{e['sha256'][:16]}")
    return 0


def _cmd_kb_verify(a: argparse.Namespace) -> int:
    from ..knowledge.packs import PackError, verify

    store = _pack_dir(a)
    try:
        res = verify(store)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    for r in res["packs"]:
        print(f"{'ok  ' if r['ok'] else 'FAIL'} {r['name']}" + (f": {r['problem']}" if r["problem"] else ""))
    for name in res["untracked"]:
        print(f"FAIL {name}: not listed in {store / 'store.json'}")
    print("verified" if res["ok"] else "verification failed")
    return 0 if res["ok"] else 1


def _cmd_kb_add(a: argparse.Namespace) -> int:
    from ..knowledge.packs import PackError, add

    try:
        from ..analyze.rules.yara import check_pack_file
        e = add(Path(a.file), a.kind, _pack_dir(a), a.version, yara_check=check_pack_file)
    except PackError as exc:
        print(f"firmbom: {exc}", file=sys.stderr)
        return 2
    print(f"added {e['name']} ({e['kind']}, sha256 {e['sha256']})")
    return 0


def _cmd_kb(a: argparse.Namespace) -> int:
    """Learn file content -> package from images that have a package database."""
    from ..knowledge.known_files import build, empty, is_package_index, learn_index, learn_package, load, package_files, save
    from ..scan import scan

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
