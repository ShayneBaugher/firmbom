"""Build the code-level reference pack (``firmbom-code-pack/1``) from upstream source releases.

For every project and release listed in ``tools/code_pack_sources.json``:

1. the release archive is downloaded from the project's release location into ``<work>/src/_dl`` and its SHA-256 is
   recorded (provenance); it is unpacked into a new directory under ``<work>/src/<project>/<version>``;
2. each listed source file is compiled to an object file WITH symbols (``-c`` only: nothing is linked or run) for
   every architecture and optimisation level of the configuration, inside the Zephyr SDK cross toolchains of the
   image ``firmbom-bench-d-zephyr:1`` (``docker run --rm``, host directories mounted); a file that does not compile
   in a configuration is counted, not patched;
3. every function symbol of each object file is read (its name and size); its constants are the ones
   ``firmbom.analyze.code_features`` extracts from the function's machine code, filtered by ``keep_value``.

Each distinct (function, constant set) is one variant. A function identical across configurations is one variant;
a function that differs between optimisation levels or architectures has several. The pack records, per release,
the functions and their variants, the names that changed against the previous release, and the compile counts.

The output is deterministic: the same sources and the same toolchain give the same bytes (sorted keys, no
timestamps, a fixed xz preset). The reference side never sees the test corpora: the sources come from the upstream
archives only and the image is the one that builds the references (the corpus image is never used).

Usage (from the worktree root, with the venv that has capstone)::

    python tools/build_code_pack.py --work D:\\firmbom-work\\packs\\code --projects cjson lz4
    python tools/build_code_pack.py --work D:\\firmbom-work\\packs\\code --bundle   # also writes src/firmbom/data
"""

from __future__ import annotations

import argparse
import bisect
import glob
import hashlib
import json
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from firmbom.analyze import code_features as cf  # noqa: E402
from firmbom.core import elf as elfmap  # noqa: E402

FORMAT = "firmbom-code-pack/1"
IMAGE = "firmbom-bench-d-zephyr:1"
MIN_VALUES = 3  # a variant with fewer kept constants cannot be told from other code
BUNDLE_LIMIT = 3 * 1024 * 1024
SHT_SYMTAB = 2
STT_FUNC = 2
SOURCES = ROOT / "tools" / "code_pack_sources.json"
BUNDLED = ROOT / "src" / "firmbom" / "data" / "code_pack.json.xz"


def version_key(v: str) -> tuple:
    return tuple((0, int(x)) if x.isdigit() else (1, x) for x in __import__("re").findall(r"\d+|[A-Za-z]+", v))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists() or dest.stat().st_size == 0:
        tmp = dest.with_suffix(dest.suffix + ".part")
        req = urllib.request.Request(url, headers={"User-Agent": "firmbom-code-pack-builder"})
        with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f)
        os.replace(tmp, dest)
    return sha256_file(dest)


def unpack(archive: Path, dest: Path) -> Path:
    """Unpack a release tarball into a new empty directory; returns its single top directory."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with tarfile.open(archive) as tf:
        tf.extractall(dest, filter="data")  # the data filter refuses links and paths outside dest
    tops = [p for p in dest.iterdir() if p.is_dir()]
    return tops[0] if len(tops) == 1 else dest


CONTAINER_TOOLCHAINS = "/opt/toolchains/zephyr-sdk-0.16.9"


def config_names(sources: dict, runner: str = "container") -> list[tuple[str, str, list[str]]]:
    """(config name, arch key, compiler flags) for every architecture and optimisation level, in sorted order.
    The native runner skips architectures whose toolchain is not unpacked natively (``"native": false``)."""
    out = []
    for arch in sorted(sources["configurations"]["archs"]):
        spec = sources["configurations"]["archs"][arch]
        if runner == "native" and spec.get("native") is False:
            continue
        for opt in sources["configurations"]["opts"]:
            out.append((f"{arch}{opt}", arch, spec["flags"] + [opt]))
    return out


def container_cc(triple: str) -> str:
    return f"{CONTAINER_TOOLCHAINS}/{triple}/bin/{triple}-gcc"


def native_cc(root: Path, triple: str) -> Path:
    return root / triple / "bin" / f"{triple}-gcc.exe"


def obj_base(work: Path, runner: str) -> Path:
    return work / ("obj-native" if runner == "native" else "obj")


def _read_status(path: Path) -> dict[tuple[str, str], str]:
    """(config, file) -> 'ok' or 'fail' from a status file (empty when there is none)."""
    out: dict[tuple[str, str], str] = {}
    if path.exists():
        for line in path.read_text(encoding="ascii").splitlines():
            parts = line.split(" ", 2)
            if len(parts) == 3:
                out[(parts[1], parts[2])] = parts[0]
    return out


def native_compile(work: Path, project: dict, version: str, tree: Path, sources: dict, root: Path,
                   jobs: int = 1) -> None:
    """Compile the listed sources natively: the cross GCC is run directly (argument lists, no shell), one object per
    file and configuration under obj-native/<project>/<version>/<config>/, status 'ok' or 'fail' per pair. A pair
    already in the status file is not compiled again, so a new optimisation level or a new configuration only
    compiles what is new. Up to ``jobs`` compiles run at once; a failed compile is recorded and the build goes on."""
    from concurrent.futures import ThreadPoolExecutor

    files = []
    for pat in project["sources"]:
        files += sorted(os.path.relpath(p, tree).replace("\\", "/") for p in glob.glob(str(tree / pat)))
    files = sorted(set(files))
    out = work / "obj-native" / project["name"] / version
    out.mkdir(parents=True, exist_ok=True)
    done = _read_status(out / "status.txt")
    incs = []
    for i in project.get("includes", ["."]):
        incs += ["-I", str(tree / i)]
    todo = []
    for cfg, arch, flags in config_names(sources, "native"):
        spec = sources["configurations"]["archs"][arch]
        cc = native_cc(root, spec["triple"])
        for rel in files:
            if (cfg, rel) not in done:
                todo.append((cfg, rel, cc, spec, flags, incs))

    def one(item):
        cfg, rel, cc, spec, flags, incs_ = item
        obj = out / cfg / f"{rel}.o"
        obj.parent.mkdir(parents=True, exist_ok=True)
        cmd = [str(cc), "-c", "-w", *spec["flags"], flags[-1], *incs_, rel, "-o", str(obj)]
        r = subprocess.run(cmd, cwd=str(tree), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return cfg, rel, "ok" if r.returncode == 0 and obj.exists() else "fail"

    if todo:
        with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
            for cfg, rel, st in ex.map(one, todo):
                done[(cfg, rel)] = st
    lines = [f"{st} {cfg} {rel}" for (cfg, rel), st in sorted(done.items())]
    (out / "status.txt").write_text("\n".join(lines) + "\n", encoding="ascii")

def compiler_banner(root: Path, sources: dict) -> dict[str, str]:
    """First line of --version for each native toolchain used (recorded in the pack)."""
    out = {}
    for arch, spec in sorted(sources["configurations"]["archs"].items()):
        if spec.get("native") is False:
            continue
        cc = native_cc(root, spec["triple"])
        r = subprocess.run([str(cc), "--version"], capture_output=True, text=True)
        out[spec["triple"]] = (r.stdout.splitlines() or [""])[0].strip()
    return out


def write_compile_script(work: Path, project: dict, version: str, tree: Path, sources: dict) -> tuple[Path, list[str]]:
    """A shell script (run inside the image) that compiles each listed source in each configuration to an object
    file under /code/obj/<project>/<version>/<config>/. Returns (script path on the host, the source list)."""
    files = []
    for pat in project["sources"]:
        files += sorted(os.path.relpath(p, tree).replace("\\", "/") for p in glob.glob(str(tree / pat)))
    files = sorted(set(files))
    base = f"/code/obj/{project['name']}/{version}"
    lines = ["#!/bin/sh", "# generated by tools/build_code_pack.py: compile only (-c), nothing linked or run",
             f"SRC=/code/src/{project['name']}/{version}/{tree.relative_to(work / 'src' / project['name'] / version).as_posix()}",
             f"OUT={base}", "mkdir -p $OUT", ": > $OUT/status.txt"]
    for cfg, arch, flags in config_names(sources):
        spec = sources["configurations"]["archs"][arch]
        cc = container_cc(spec["triple"])
        incs = " ".join(f"-I$SRC/{i}" for i in project.get("includes", ["."]))
        cflags = " ".join(spec["flags"] + [flags[-1]])
        lines.append(f"mkdir -p $OUT/{cfg}")
        for rel in files:
            obj = f"$OUT/{cfg}/{rel}.o"
            lines.append(f"mkdir -p $(dirname {obj}) && cd $SRC && {cc} -c -w {cflags} {incs} {rel} -o {obj} "
                         f"&& echo 'ok {cfg} {rel}' >> $OUT/status.txt || echo 'fail {cfg} {rel}' >> $OUT/status.txt")
    script = work / "work" / f"{project['name']}-{version}.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_bytes(("\n".join(lines) + "\n").encode("ascii"))  # LF only: the shell runs in the image
    return script, files


def _complete(work: Path, project: dict, version: str, sources: dict, files: list[str],
              runner: str = "container") -> bool:
    """True when a previous run compiled every file in every configuration (its status has one line each): the
    compile is then not repeated (an interrupted run is redone from its start)."""
    status = obj_base(work, runner) / project["name"] / version / "status.txt"
    if not status.exists():
        return False
    n = len(config_names(sources, runner)) * len(files)
    lines = status.read_text(encoding="ascii").splitlines()
    return n > 0 and len(lines) == n


def run_image(work: Path, script: Path) -> None:
    rel = script.relative_to(work).as_posix()
    cmd = ["docker", "run", "--rm", "-v", f"{work}:/code", IMAGE, "sh", f"/code/{rel}"]
    subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=7200)


def _symbols(elf: elfmap.Elf) -> list[tuple[str, int, int, int]]:
    """(name, section index, value, size) of the defined function symbols of a relocatable ELF."""
    e = ">" if elf.big_endian else "<"
    out = []
    for si, s in enumerate(elf.sections):
        if s.type != SHT_SYMTAB:
            continue
        strs = elf.sections[s.link]
        raw = elf.data[s.offset:s.offset + s.size]
        strraw = elf.data[strs.offset:strs.offset + strs.size]
        if elf.bits == 64:
            fmt, sz = e + "IBBHQQ", 24
        else:
            fmt, sz = e + "IIIBBH", 16
        for i in range(len(raw) // sz):
            if elf.bits == 64:
                name_off, info, _o, shndx, value, size = struct.unpack_from(fmt, raw, i * sz)
            else:
                name_off, value, size, info, _o, shndx = struct.unpack_from(fmt, raw, i * sz)
            if info & 0xF != STT_FUNC or shndx == 0 or shndx >= 0xFF00 or size == 0:
                continue
            end = strraw.find(b"\0", name_off)
            name = strraw[name_off:end].decode("latin-1") if end > name_off else ""
            if name:
                out.append((name, shndx, value, size))
    return out


def object_functions(path: Path, arch: str) -> dict[str, tuple[int, frozenset[int]]]:
    """name -> (size, constants) for the function symbols of one object file compiled for ``arch``. Functions with
    the same name in one object (static helpers) are kept apart by their constants and merged by the caller."""
    data = path.read_bytes()
    elf = elfmap.parse(data)
    if elf is None:
        return {}
    bits = cf.word_bits(arch)
    hits_by_sec: dict[int, list[tuple[int, int]]] = {}
    for si, s in enumerate(elf.sections):
        if not s.executable or s.type == elfmap.SHT_NOBITS or s.size == 0:
            continue
        sec = cf.Section(addr=0, data=elf.data[s.offset:s.offset + s.size], loaded=False)
        hits_by_sec[si] = [(a, v) for a, v in cf.section_constants(sec, arch) if cf.keep_value(v, bits)]
    out: dict[str, tuple[int, frozenset[int]]] = {}
    for name, shndx, value, size in _symbols(elf):
        hits = hits_by_sec.get(shndx)
        if not hits:
            continue
        addrs = [a for a, _ in hits]
        lo, hi = bisect.bisect_left(addrs, value), bisect.bisect_left(addrs, value + size)
        vals = frozenset(v for _a, v in hits[lo:hi])
        if name in out:
            ps, pv = out[name]
            out[name] = (max(ps, size), pv | vals)
        else:
            out[name] = (size, vals)
    return out


def collect_project(work: Path, project: dict, version: str, sources: dict, files: list[str],
                    runner: str = "container") -> dict:
    """Variants per function for one release, from the object files of every configuration."""
    obj_root = obj_base(work, runner) / project["name"] / version
    status = (obj_root / "status.txt").read_text(encoding="ascii").splitlines() if (obj_root / "status.txt").exists() else []
    ok = defaultdict(set)  # file -> configs that compiled
    for line in status:
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[0] == "ok":
            ok[parts[2]].add(parts[1])
    cfgs = config_names(sources, runner)
    compiled_all = [f for f in files if len(ok[f]) == len(cfgs)]
    variants: dict[str, dict[frozenset, int]] = defaultdict(dict)  # name -> {constants: size}
    for cfg, arch, _flags in cfgs:
        for rel in files:
            if cfg not in ok[rel]:
                continue
            path = obj_root / cfg / f"{rel}.o"
            if not path.exists():
                continue
            for name, (size, vals) in object_functions(path, arch).items():
                if len(vals) < MIN_VALUES:
                    continue
                prev = variants[name].get(vals)
                variants[name][vals] = size if prev is None else max(prev, size)
    functions = []
    for name in sorted(variants):
        for vals, size in sorted(variants[name].items(), key=lambda kv: sorted(kv[0])):
            functions.append({"n": name, "s": size, "v": sorted(vals)})
    return {"version": version,
            "files": {"ok_all_configs": len(compiled_all), "total": len(files),
                      "configs": len(cfgs), "failed": sorted(f for f in files if len(ok[f]) < len(cfgs))},
            "functions": functions}


def changed_names(prev: dict | None, cur: dict) -> list[str]:
    def sets(rel):
        out: dict[str, set] = defaultdict(set)
        for f in rel["functions"]:
            out[f["n"]].add(tuple(f["v"]))
        return out
    if prev is None:
        return []
    a, b = sets(prev), sets(cur)
    return sorted(n for n in set(a) | set(b) if a.get(n) != b.get(n))


def build(work: Path, sources: dict, projects: list[str] | None, releases: dict[str, list[str]] | None,
          do_compile: bool, do_download: bool, runner: str = "container", root: Path | None = None,
          jobs: int = 1) -> dict:
    """The pack document. ``runner`` is 'container' (the firmbom-bench-d-zephyr image, docker run) or 'native' (the
    unpacked SDK at ``root``, run directly); the document records which one built it and the compiler banner."""
    if runner == "native" and root is None:
        raise ValueError("native runner needs --toolchain-root")
    proj_out = []
    provenance = []
    for project in sources["projects"]:
        if projects and project["name"] not in projects:
            continue
        rels = releases.get(project["name"]) if releases and project["name"] in releases else project["releases"]
        built = []
        for version in sorted(rels, key=version_key):
            url = project["url"].format(version=version)
            archive = work / "src" / "_dl" / f"{project['name']}-{version}.tar.gz"
            if do_download:
                digest = download(url, archive)
            else:
                digest = sha256_file(archive)
            provenance.append({"project": project["name"], "version": version, "url": url, "sha256": digest})
            tree = unpack(archive, work / "src" / project["name"] / version)
            script, files = write_compile_script(work, project, version, tree, sources)
            if do_compile:
                if runner == "native":
                    native_compile(work, project, version, tree, sources, root, jobs)  # skips done pairs
                elif not _complete(work, project, version, sources, files, runner):
                    shutil.rmtree(obj_base(work, runner) / project["name"] / version, ignore_errors=True)
                    run_image(work, script)
            built.append(collect_project(work, project, version, sources, files, runner))
            print(f"  {project['name']} {version}: {built[-1]['files']['ok_all_configs']}/"
                  f"{built[-1]['files']['total']} files in all configs, {len(built[-1]['functions'])} variants",
                  flush=True)
        prev = None
        for rel in built:
            rel["changed"] = changed_names(prev, rel)
            prev = rel
        cpe_vendor, cpe_product = project["cpe"]
        proj_out.append({"name": project["name"], "cpe": f"{cpe_vendor}:{cpe_product}",
                         "license": project["license"], "supplier": project["supplier"], "releases": built})
    if runner == "native":
        banner = compiler_banner(root, sources)
    else:
        banner = {"runner": "docker run " + IMAGE, "compiler": "Zephyr SDK 0.16.9 GCC 12.2.0 (in the image)"}
    build_info = {"runner": runner, "compilers": banner}
    return {"format": FORMAT, "min_values": MIN_VALUES, "build": build_info,
            "configurations": [c for c, _a, _f in config_names(sources, runner)],
            "projects": proj_out, "provenance": provenance}

def encode(doc: dict) -> bytes:
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return lzma.compress(raw, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=9)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work", type=Path, required=True, help="work directory (downloads, sources, objects, output)")
    ap.add_argument("--projects", nargs="*", help="only these projects (default: all in the sources file)")
    ap.add_argument("--releases", nargs="*", default=None,
                    help="project=version,version ... to restrict releases (default: all listed)")
    ap.add_argument("--runner", choices=["container", "native"], default="container",
                    help="container: docker run of the reference image; native: the unpacked SDK run directly")
    ap.add_argument("--toolchain-root", type=Path, default=None,
                    help="native runner: directory holding <triple>/bin/<triple>-gcc.exe")
    ap.add_argument("--jobs", type=int, default=1, help="native runner: compiles at once")
    ap.add_argument("--no-docker", action="store_true", help="reuse existing objects (no compile)")
    ap.add_argument("--no-download", action="store_true", help="reuse existing archives")
    ap.add_argument("--bundle", action="store_true", help="also write src/firmbom/data/code_pack.json.xz if < 3 MB")
    ap.add_argument("--out", type=Path, default=None, help="output file (default: <work>/out/code-pack.json.xz)")
    a = ap.parse_args(argv)
    sources = json.loads(SOURCES.read_text(encoding="utf-8"))
    releases = None
    if a.releases:
        releases = {}
        for item in a.releases:
            name, _, vs = item.partition("=")
            releases[name] = vs.split(",")
    work = a.work
    doc = build(work, sources, a.projects, releases, not a.no_docker, not a.no_download,
                runner=a.runner, root=a.toolchain_root, jobs=a.jobs)
    blob = encode(doc)
    out = a.out or (work / "out" / "code-pack.json.xz")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blob)
    print(f"wrote {out} ({len(blob)} bytes, sha256 {hashlib.sha256(blob).hexdigest()})")
    if a.bundle:
        if len(blob) < BUNDLE_LIMIT:
            BUNDLED.write_bytes(blob)
            print(f"bundled {BUNDLED}")
        else:
            print(f"not bundled: {len(blob)} bytes is over 3 MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
