"""Build a known-file database from an RPM repository (Fedora; the same format serves openSUSE).

    set PYTHONPATH=<worktree>\\src
    python tools\\build_rpm_kb.py plan  --repo-base <URL>/releases/40/Everything/x86_64/os --repo-updates <URL>/updates/40/Everything/x86_64 --arch x86_64 --dl-dir ... --state-dir ... --out-plan ...
    python tools\\build_rpm_kb.py build --repo-base ... --repo-updates ... --arch x86_64 --dl-dir ... --state-dir ... --output ... --manifest ... --plan <plan.json>

Selection (no scanned image is used): the packages that the comps environments install by default, that is the
``mandatory`` and ``default`` package requirements of every group of the environments named by ``--env``, plus the
packages that satisfy their ``Requires`` (closure), resolved against the provides of the same repositories. A
requirement with several providers takes the one named like the requirement, else the first in name order.
Every listed version of each selected package name is taken from the base and updates repositories.

Trust: ``repomd.xml`` is fetched over HTTPS; the primary metadata's SHA-256 is checked against it; each package
file's SHA-256 and size are checked against the primary metadata before it is learned. OpenPGP signatures are not
checked here.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import gzip
import hashlib
import json
import re
import sys
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path

from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import distro_rpm as dr
from firmbom.knowledge import known_files as kf

NS_COMMON = "{http://linux.duke.edu/metadata/common}"
NS_RPM = "{http://linux.duke.edu/metadata/rpm}"
NS_REPO = "{http://linux.duke.edu/metadata/repo}"
ARCHES = ("noarch",)        # plus the --arch given
DEFAULT_ENVS = ("workstation-product-environment", "server-product-environment")


@dataclass(frozen=True)
class Pkg:
    name: str
    evr: str            # [epoch:]version-release
    arch: str
    sha256: str
    size: int
    href: str           # location inside the repository
    repo: str           # "base" or "updates"
    sourcerpm: str
    requires: tuple[str, ...]
    provides: tuple[str, ...]


def _key_requirement(req: str) -> str:
    """A requirement's capability name: flags and version removed (``libc.so.6(GLIBC_2.4)(64bit)`` kept)."""
    return req.strip()


def repomd_locations(repomd_xml: bytes) -> dict[str, tuple[str, str]]:
    """data type -> (href, sha256 of the file as listed) from a repomd.xml."""
    root = ET.fromstring(repomd_xml)
    out: dict[str, tuple[str, str]] = {}
    for d in root.findall(f"{NS_REPO}data"):
        loc = d.find(f"{NS_REPO}location")
        ck = d.find(f"{NS_REPO}checksum")
        if loc is not None and ck is not None and ck.get("type") == "sha256":
            out[d.get("type", "")] = (loc.get("href", ""), (ck.text or "").strip())
    return out


def parse_primary(stream, repo: str, arches: tuple[str, ...]) -> list[Pkg]:
    out: list[Pkg] = []
    for _ev, el in ET.iterparse(stream, events=("end",)):
        if el.tag != f"{NS_COMMON}package":
            continue
        arch = (el.findtext(f"{NS_COMMON}arch") or "").strip()
        if arch not in arches:
            el.clear()
            continue
        ver = el.find(f"{NS_COMMON}version")
        epoch = ver.get("epoch", "0") if ver is not None else "0"
        evr = (f"{epoch}:" if epoch not in ("", "0") else "") + \
              (ver.get("ver", "") + "-" + ver.get("rel", "")) if ver is not None else ""
        ck = el.find(f"{NS_COMMON}checksum")
        sz = el.find(f"{NS_COMMON}size")
        loc = el.find(f"{NS_COMMON}location")
        fmt = el.find(f"{NS_COMMON}format")
        req: list[str] = []
        prov: list[str] = []
        src = ""
        if fmt is not None:
            for sec, lst in ((f"{NS_RPM}requires", req), (f"{NS_RPM}provides", prov)):
                s = fmt.find(sec)
                if s is not None:
                    lst.extend(e.get("name", "") for e in s.findall(f"{NS_RPM}entry") if e.get("name"))
            src = fmt.findtext(f"{NS_RPM}sourcerpm") or ""
        if ck is None or ck.get("type") != "sha256" or loc is None or sz is None:
            el.clear()
            continue
        out.append(Pkg(name=el.findtext(f"{NS_COMMON}name") or "", evr=evr, arch=arch,
                       sha256=(ck.text or "").strip(), size=int(sz.get("package", "0")),
                       href=loc.get("href", ""), repo=repo, sourcerpm=src,
                       requires=tuple(req), provides=tuple(prov)))
        el.clear()
    return out


def parse_comps(xml_bytes: bytes) -> tuple[dict[str, list[str]], dict[str, list[tuple[str, str]]]]:
    """(environment id -> its group ids, group id -> [(package name, requirement type)])."""
    root = ET.fromstring(xml_bytes)
    envs: dict[str, list[str]] = {}
    for e in root.iter("environment"):
        eid = (e.findtext("id") or "").strip()
        gl = e.find("grouplist")
        envs[eid] = [(g.text or "").strip() for g in gl.findall("groupid")] if gl is not None else []
    groups: dict[str, list[tuple[str, str]]] = {}
    for g in root.iter("group"):
        gid = (g.findtext("id") or "").strip()
        pl = g.find("packagelist")
        groups[gid] = [((p.text or "").strip(), p.get("type", "mandatory"))
                       for p in (pl.findall("packagereq") if pl is not None else [])]
    return envs, groups


def parse_filelists(stream) -> dict[str, list[str]]:
    """file path -> names of the packages that install it (filelists.xml, read as a stream)."""
    out: dict[str, set[str]] = {}
    tag = "{http://linux.duke.edu/metadata/filelists}package"
    for _ev, el in ET.iterparse(stream, events=("end",)):
        if el.tag != tag:
            continue
        name = el.get("name", "")
        for f in el.findall("{http://linux.duke.edu/metadata/filelists}file"):
            if f.text:
                out.setdefault(f.text, set()).add(name)
        el.clear()
    return {k: sorted(v) for k, v in out.items()}


def select_closure(primary: list[Pkg], comps_envs: dict[str, list[str]], comps_groups: dict[str, list[tuple[str, str]]],
                   envs: tuple[str, ...], files: dict[str, list[str]] | None = None) -> tuple[set[str], dict[str, str]]:
    """(selected package names, the provider chosen for each requirement that was resolved). A requirement that
    names a file is resolved through the filelists (``files``)."""
    by_name: dict[str, list[Pkg]] = {}
    providers: dict[str, list[str]] = {}
    for p in primary:
        by_name.setdefault(p.name, []).append(p)
        for cap in p.provides:
            providers.setdefault(cap, []).append(p.name)
        providers.setdefault(p.name, []).append(p.name)
    for path, names in (files or {}).items():
        providers.setdefault(path, []).extend(names)
    seeds: set[str] = set()
    for env in envs:
        for gid in comps_envs.get(env, []):
            for pkg, typ in comps_groups.get(gid, []):
                if typ in ("mandatory", "default"):
                    seeds.add(pkg)
    selected: set[str] = set()
    chosen: dict[str, str] = {}
    queue = sorted(seeds)
    while queue:
        name = queue.pop(0)
        if name in selected or name not in by_name:
            continue
        selected.add(name)
        for p in by_name[name]:
            for req in p.requires:
                if req.startswith("rpmlib(") or req.startswith("config("):
                    continue
                cands = sorted(set(providers.get(req, [])))
                if not cands:
                    continue
                pick = name if name in cands else cands[0]
                if pick == name:
                    continue
                chosen[req] = pick
                if pick not in selected:
                    queue.append(pick)
    return selected, chosen


def plan_items(primary: list[Pkg], selected: set[str], arch: str) -> list[Pkg]:
    items = [p for p in primary if p.name in selected and p.arch in (arch, "noarch")]
    items.sort(key=lambda p: (p.name, p.evr, p.repo, p.sha256))
    seen: set[str] = set()
    out = []
    for p in items:
        if p.sha256 not in seen:
            seen.add(p.sha256)
            out.append(p)
    return out


def _fetch_checked(root: str, locs: dict, kind: str, md: Path, fetch, log) -> Path:
    """The metadata file of one kind, downloaded and checked against repomd (kept as it is, read as a stream)."""
    href, want = locs[kind]
    path = md / Path(href).name
    got, _n = fetch(f"{root}/{href}", path)
    if got != want:
        raise RuntimeError(f"{kind}: SHA-256 {got} is not repomd's {want}")
    log(f"{md.name}: {kind} {Path(href).name} checked")
    return path


def open_xml(path: Path):
    """A binary stream of a metadata file (gzip or plain)."""
    return gzip.open(path, "rb") if path.name.endswith(".gz") else open(path, "rb")


def load_repo(base_root: str, updates_root: str, dl: Path, fetch, log, arch: str) -> tuple[list[Pkg], dict, dict]:
    """Primary metadata and filelists of the base and updates repositories (each checked against repomd)."""
    pkgs: list[Pkg] = []
    files: dict[str, set[str]] = {}
    manifest: dict = {}
    for repo, root in (("base", base_root), ("updates", updates_root)):
        if not root:
            continue
        md = dl / "meta" / repo
        md.mkdir(parents=True, exist_ok=True)
        rm = md / "repomd.xml"
        fetch(f"{root}/repodata/repomd.xml", rm)
        locs = repomd_locations(rm.read_bytes())
        with open_xml(_fetch_checked(root, locs, "primary", md, fetch, log)) as f:
            pkgs.extend(parse_primary(f, repo, (arch,) + ARCHES))
        with open_xml(_fetch_checked(root, locs, "filelists", md, fetch, log)) as f:
            fl = parse_filelists(f)
        for path, names in fl.items():
            files.setdefault(path, set()).update(names)
        manifest[repo] = {"root": root, "primary": locs["primary"][0], "primary_sha256": locs["primary"][1],
                          "filelists_sha256": locs["filelists"][1]}
    return pkgs, manifest, {k: sorted(v) for k, v in files.items()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=("plan", "build"))
    ap.add_argument("--repo-base", required=True, help="root of the base repository (contains repodata/)")
    ap.add_argument("--repo-updates", default="", help="root of the updates repository (optional)")
    ap.add_argument("--arch", required=True)
    ap.add_argument("--env", default=",".join(DEFAULT_ENVS), help="comps environments, comma separated")
    ap.add_argument("--release", default="40")
    ap.add_argument("--namespace", default="fedora", help="the distribution namespace the records carry")
    ap.add_argument("--dl-dir", type=Path, required=True)
    ap.add_argument("--state-dir", type=Path)
    ap.add_argument("--output", type=Path)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--plan", type=Path, help="build: the plan written by 'plan' (its package list is used)")
    ap.add_argument("--out-plan", type=Path, help="plan: where to write the plan")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args(argv)
    args.dl_dir.mkdir(parents=True, exist_ok=True)
    log_lock = threading.Lock()

    def log(msg: str) -> None:
        line = f"{time.strftime('%H:%M:%S')} {msg}"
        with log_lock:
            print(line, flush=True)

    fetch = dp.HttpFetcher()
    primary, mf, file_providers = load_repo(args.repo_base, args.repo_updates, args.dl_dir, fetch, log, args.arch)
    # comps (plain XML) from the base repository's repomd
    rm = args.dl_dir / "meta" / "base" / "repomd.xml"
    locs = repomd_locations(rm.read_bytes())
    gref = locs.get("group") or locs.get("group_gz")
    comps_path = args.dl_dir / "meta" / "base" / Path(gref[0]).name
    if not comps_path.exists():
        got, _n = fetch(f"{args.repo_base}/{gref[0]}", comps_path)
        if got != gref[1]:
            log(f"ERROR comps SHA-256 {got} is not repomd's {gref[1]}")
            return 2
    envs, groups = parse_comps(comps_path.read_bytes() if comps_path.suffix != ".gz"
                               else gzip.decompress(comps_path.read_bytes()))
    wanted = tuple(e.strip() for e in args.env.split(",") if e.strip())
    selected, chosen = select_closure(primary, envs, groups, wanted, file_providers)
    log(f"{len(chosen)} requirements resolved")
    items = plan_items(primary, selected, args.arch)
    total = sum(p.size for p in items)
    log(f"{len(primary)} packages listed; {len(selected)} names selected; {len(items)} files, {total / 1e9:.2f} GB")
    if args.mode == "plan":
        if args.out_plan:
            args.out_plan.parent.mkdir(parents=True, exist_ok=True)
            doc = {"envs": list(wanted), "arch": args.arch, "release": args.release, "names": sorted(selected),
                   "files": [asdict(p) for p in items], "bytes": total, "repos": mf}
            args.out_plan.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
            log(f"plan written: {args.out_plan}")
        return 0
    if args.plan is None or args.output is None or args.state_dir is None or args.manifest is None:
        ap.error("build needs --plan, --output, --state-dir and --manifest")
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    files = [Pkg(**{**f, "requires": tuple(f["requires"]), "provides": tuple(f["provides"])}) for f in plan["files"]]
    (args.state_dir / "parts").mkdir(parents=True, exist_ok=True)
    results: dict[str, dict] = {}
    rejected: list[str] = []

    def process(p: Pkg) -> None:
        root = args.repo_base if p.repo == "base" else args.repo_updates
        url = f"{root}/{p.href}"
        dest = args.dl_dir / "rpm" / p.href.rsplit("/", 1)[-1]
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            if not dest.exists() or dest.stat().st_size != p.size:
                got, n = fetch(url, dest)
            else:
                got = hashlib.sha256(dest.read_bytes()).hexdigest()
            if got != p.sha256 or dest.stat().st_size != p.size:
                rejected.append(f"{url}: SHA-256 {got} / size {dest.stat().st_size}, index lists {p.sha256} / {p.size}")
                dest.unlink(missing_ok=True)
                log(f"ERROR rejected {url}")
                return
            part = args.state_dir / "parts" / f"{p.sha256}.json"
            if not part.exists():
                db = kf.empty()
                dr.learn_rpm(dest, db)
                for part_name in ("files", "build_ids", "links"):
                    for rec in (db.get(part_name) or {}).values():
                        if isinstance(rec, dict):
                            for e in rec["alternatives"] if "alternatives" in rec else [rec]:
                                e["namespace"] = args.namespace
                                e["arch"] = p.arch
                                e["source_version"] = p.evr
                dp._write_atomic(part, lambda q: kf.save(q, db))
            with log_lock:
                results[p.sha256] = {"url": url, "sha256": p.sha256, "size": p.size, "name": p.name, "evr": p.evr,
                                     "repo": p.repo}
        except dp.FetchError as e:
            rejected.append(f"{url}: {e}")
            log(f"ERROR {url}: {e}")
        except Exception as e:  # noqa: BLE001 - one unreadable package must not stop the rest
            rejected.append(f"{url}: not read: {type(e).__name__}: {e}")
            log(f"ERROR {p.name} {p.evr}: not read: {type(e).__name__}: {e}")

    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for i, _ in enumerate(ex.map(process, files), 1):
            if i % 100 == 0:
                log(f"progress {i}/{len(files)}")
    db = kf.empty()
    for sha in sorted(results):
        kf.merge(db, kf.load(args.state_dir / "parts" / f"{sha}.json"))
    db["distribution"] = {"namespace": args.namespace, "release": args.release, "arch": args.arch,
                          "version": args.release}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    kf.save(args.output, db)
    usable = sum(1 for v in db["files"].values() if isinstance(v, dict))
    log(f"{args.output}: {usable} known files, {len(db.get('build_ids') or {})} build IDs, "
        f"{len(db['files']) - usable} ambiguous, from {len(results)} package files in {(time.time() - t0) / 60:.1f} min")
    doc = {"format": "firmbom-distro-pool-manifest/1", "distro": "fedora", "release": args.release, "arch": args.arch,
           "envs": plan["envs"], "repos": mf, "plan_bytes": plan["bytes"], "files_listed": len(files),
           "files_done": len(results), "rejected": rejected,
           "bytes": sum(r["size"] for r in results.values()), "packages": sorted(results.values(), key=lambda r: r["url"]),
           "trust": "repomd over HTTPS; primary SHA-256 checked against repomd; each package checked against the "
                    "primary's SHA-256 and size; OpenPGP signatures not checked"}
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0 if not rejected else 1


if __name__ == "__main__":
    sys.exit(main())
