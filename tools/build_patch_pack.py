"""Build the patch-presence pack (``firmbom-patch-pack/1``) from two builds of a library: before and after a fix.

For every source pair in ``tools/patch_pack_sources.json`` and every architecture it names:

1. the stripped library and its debug file are read from the binary packages (``.deb`` / ``.ddeb``, read in Python
   only: nothing is unpacked to disk or run). The debug file is matched by GNU build-id; its symbol table names the
   functions and gives their bounds, the stripped library gives the code bytes (a stripped copy keeps the code at
   the same addresses);
2. the functions of both builds are fingerprinted (``firmbom.analyze.patch_presence.functions``); a function present
   in both builds with a different fingerprint is a changed function of the fix;
3. the CVE ids are read from the Debian changelog between the two versions (the entries newer than ``from``).

The output is canonical (sorted keys, entries sorted, no timestamps): the same inputs give the same bytes. A
self-test is run on the two builds before the pack is written: the after build must judge ``fix_present`` and the
before build ``affected`` for every entry. A failure is reported and the entry is left out.

Usage (from the worktree root, with the venv that has capstone)::

    python tools/build_patch_pack.py --dl D:\\firmbom-work\\packs\\patch\\dl --out D:\\firmbom-work\\packs\\patch\\out\\patch-pack.json.xz
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from firmbom.analyze import patch_presence as pp  # noqa: E402
from firmbom.core import elf as elfmap  # noqa: E402

SOURCES = ROOT / "tools" / "patch_pack_sources.json"


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_ar(path: Path) -> dict[str, bytes]:
    """Members of a Debian ar archive (.deb, .ddeb), by name. GNU long names are resolved."""
    data = path.read_bytes()
    if data[:8] != b"!<arch>\n":
        raise ValueError(f"{path}: not an ar archive")
    pos, members, long_names = 8, {}, b""
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode("latin-1").strip()
        size = int(hdr[48:58].decode("ascii").strip())
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name == "//":
            long_names = body
            continue
        if name.startswith("/") and name[1:].strip().isdigit() and long_names:
            off = int(name[1:].strip())
            name = long_names[off:].split(b"/\n", 1)[0].decode("latin-1")
        members[name.rstrip("/")] = body
    return members


def data_tar_files(members: dict[str, bytes]):
    """(path, bytes) of every regular file of the package's data archive (xz, gz or plain tar)."""
    raw = next((v for k, v in members.items() if k.startswith("data.tar")), None)
    if raw is None:
        raise ValueError("no data archive in the package")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
        for m in tf.getmembers():
            if m.isfile():
                yield m.name.lstrip("./"), tf.extractfile(m).read()


def load_side(deb: Path, dbg: Path, name_re: str) -> dict:
    """The library (stripped ELF) of one build, its debug ELF, and their names and build-id."""
    lib_name, lib_raw = None, None
    for name, raw in data_tar_files(read_ar(deb)):
        if re.search(name_re, name.rsplit("/", 1)[-1]):
            lib_name, lib_raw = name, raw
            break
    if lib_raw is None:
        raise ValueError(f"{deb.name}: no file matching {name_re}")
    lib = elfmap.parse(lib_raw)
    if lib is None:
        raise ValueError(f"{deb.name}: {lib_name} is not an ELF file")
    bid = pp.build_id(lib)
    dbg_elf, dbg_name = None, None
    for name, raw in data_tar_files(read_ar(dbg)):
        if ".build-id/" in name and name.endswith(".debug"):
            tail = name.split(".build-id/", 1)[1]
            if tail.replace("/", "")[:-len(".debug")] == bid:
                dbg_elf, dbg_name = elfmap.parse(raw), name
                break
    if dbg_elf is None:
        raise ValueError(f"{dbg.name}: no debug file with build-id {bid}")
    return {"lib": lib, "dbg": dbg_elf, "lib_name": lib_name, "dbg_name": dbg_name, "build_id": bid,
            "sha256": {"package": sha256_bytes(deb.read_bytes()), "debug_package": sha256_bytes(dbg.read_bytes())},
            "files": {"package": deb.name, "debug_package": dbg.name}}


def changelog_cves(path: Path, from_version: str, fixed_in: str) -> list[str]:
    """CVE ids named in the changelog entries after ``from_version`` up to and including ``fixed_in`` (the source
    package's debian.tar may be a later release: its newer entries belong to later fixes, not to this pair)."""
    with tarfile.open(path, "r:*") as tf:
        m = next(x for x in tf.getmembers() if x.name.endswith("debian/changelog"))
        text = tf.extractfile(m).read().decode("utf-8", "replace")
    out: set[str] = set()
    started = False
    for entry in re.split(r"\n(?=\S+ \(\S+\) )", text):
        head = re.match(r"\S+ \(([^)]+)\)", entry)
        if not head:
            continue
        if not started:
            if head.group(1) != fixed_in:
                continue
            started = True
        if head.group(1) == from_version:
            break
        out.update(re.findall(r"CVE-\d{4}-\d+", entry))
    return sorted(out)


def _count(reasons: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in reasons:
        out[r] = out.get(r, 0) + 1
    return dict(sorted(out.items()))


def entry_for(pair: dict, arch: str, spec: dict, dl: Path, use_chain: bool = True,
              exclude: frozenset = frozenset()) -> dict:
    """One pack entry. ``exclude`` holds GNU build-ids to leave out (leave-one-build-out): a before or fix build in
    it makes the pair unavailable (ValueError), a later build in it is not added as a fixed form."""
    before = load_side(dl / spec["before"], dl / spec["before_dbg"], pair["name_re"])
    after = load_side(dl / spec["after"], dl / spec["after_dbg"], pair["name_re"])
    if {before["build_id"], after["build_id"]} & exclude:
        raise ValueError("a build of the pair is excluded")
    b_lib, a_lib = before["lib"], after["lib"]
    if (b_lib.machine, b_lib.bits, b_lib.big_endian) != (a_lib.machine, a_lib.bits, a_lib.big_endian):
        raise ValueError(f"{pair['source']} {arch}: the two builds differ in machine")
    bf, bskip = pp.functions(b_lib, before["dbg"])
    af, askip = pp.functions(a_lib, after["dbg"])
    shared = sorted(set(bf) & set(af))
    changed = [n for n in shared if bf[n] != af[n]]
    pairs = [(n, bf[n], af[n]) for n in changed]
    idx_after = pp.Index(a_lib)
    idx_before = pp.Index(b_lib)
    self_after = pp.judge(pairs, idx_after)["decision"]
    self_before = pp.judge(pairs, idx_before)["decision"]
    ok = self_after == pp.FIX_PRESENT and self_before == pp.AFFECTED
    # later builds of the same upstream version carry the fix as well: each of their forms of a changed function is
    # another fixed form. A later build is checked the same way (its own self-test must read fix_present)
    later: dict[str, list] = {n: [] for n in changed}
    chain_tests = []
    for link in (pair.get("chain") or []) if use_chain else []:
        sides = link["arches"].get(arch)
        if not sides:
            continue
        side = load_side(dl / sides["package"], dl / sides["debug"], pair["name_re"])
        if side["build_id"] in exclude:
            continue
        if (side["lib"].machine, side["lib"].bits, side["lib"].big_endian) != (b_lib.machine, b_lib.bits,
                                                                              b_lib.big_endian):
            raise ValueError(f"{link['version']} {arch}: a different machine")
        cf_, _cskip = pp.functions(side["lib"], side["dbg"])
        for n in changed:
            f = cf_.get(n)
            if f is not None and f != bf[n] and f != af[n] and f not in later[n]:
                later[n].append(f)
        self_chain = pp.judge([(n, bf[n], [af[n]] + [g for g in later[n]]) for n in changed],
                              pp.Index(side["lib"]))["decision"]
        chain_tests.append({"version": link["version"], "self_test": self_chain,
                            "build_id": side["build_id"]})
    return {
        "id": f"{pair['source']}|{pair['fixed_in']}|{arch}",
        "source": pair["source"], "from": pair["from"], "fixed_in": pair["fixed_in"], "arch": arch,
        "soname": pair["soname"], "name_re": pair["name_re"], "machine": b_lib.machine, "bits": b_lib.bits,
        "big_endian": b_lib.big_endian,
        "cves": pair["cves"],
        "changed": [{"n": n, "b": bf[n].to_dict(), "a": af[n].to_dict(),
                     **({"later": [f.to_dict() for f in sorted(later[n], key=lambda g: (g.seq, g.consts))]}
                        if later[n] else {})} for n in changed],
        "shared_functions": len(shared), "only_before": len(set(bf) - set(af)), "only_after": len(set(af) - set(bf)),
        "skipped": _count(list(bskip.values()) + list(askip.values())),
        "provenance": {"before": {"build_id": before["build_id"], "files": before["files"],
                                  "sha256": before["sha256"], "lib": before["lib_name"]},
                       "after": {"build_id": after["build_id"], "files": after["files"],
                                 "sha256": after["sha256"], "lib": after["lib_name"]},
                       "chain": [{"version": c["version"], "build_id": c["build_id"]} for c in chain_tests]},
        "self_test": {"after": self_after, "before": self_before, "ok": ok},
        "chain_test": chain_tests,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dl", type=Path, required=True, help="download root the sources file's paths are relative to")
    ap.add_argument("--out", type=Path, required=True, help="output pack (.json.xz)")
    ap.add_argument("--report", type=Path, default=None, help="optional JSON report (self-tests, counts)")
    ap.add_argument("--no-chain", action="store_true",
                    help="only the fix pair: later builds of the same version are not added as fixed forms")
    ap.add_argument("--arch", action="append", default=[], metavar="ARCH",
                    help="only these Debian architectures (repeatable; default all)")
    ap.add_argument("--exclude-build", action="append", default=[], metavar="BUILD_ID",
                    help="leave this GNU build-id out of the pack (repeatable): leave-one-build-out")
    a = ap.parse_args(argv)
    spec = json.loads(SOURCES.read_text(encoding="utf-8"))
    exclude = frozenset(x.lower() for x in a.exclude_build)
    entries, report = [], []
    for pair in spec["pairs"]:
        pair = dict(pair, cves=changelog_cves(a.dl / pair["changelog"], pair["from"], pair["fixed_in"]))
        for arch, sides in sorted(pair["arches"].items()):
            if a.arch and arch not in a.arch:
                continue
            try:
                e = entry_for(pair, arch, sides, a.dl, use_chain=not a.no_chain, exclude=exclude)
            except (ValueError, OSError) as exc:
                report.append({"id": f"{pair['source']}|{pair['fixed_in']}|{arch}", "error": str(exc)})
                print(f"skip {pair['source']} {arch}: {exc}")
                continue
            report.append({k: e[k] for k in ("id", "changed", "shared_functions", "only_before", "only_after",
                                              "skipped", "self_test", "chain_test")} | {"cves": len(e["cves"]),
                                                                                      "changed": len(e["changed"])})
            print(f"{e['id']}: {len(e['changed'])} changed of {e['shared_functions']} shared functions; "
                  f"self-test {e['self_test']}; chain {[c['version'] + '=' + c['self_test'] for c in e['chain_test']]}")
            if e["self_test"]["ok"] and e["changed"]:
                entries.append(e)
    entries.sort(key=lambda e: e["id"])
    doc = {"format": pp.FORMAT, "entries": entries}
    blob = pp.encode(doc)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_bytes(blob)
    print(f"wrote {a.out} ({len(blob)} bytes, {len(entries)} entries, sha256 {sha256_bytes(blob)})")
    if a.report:
        a.report.write_text(json.dumps(report, indent=1, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
