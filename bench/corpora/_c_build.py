"""Corpus C builder (runs inside the builder container, bench/docker/C).

For every (library, version, architecture, optimisation) it extracts the release tarball, builds the static library
with the cross toolchain of the architecture, compiles the neutral test program ``prog`` against it, links it with
``-static`` and strips it (``strip --strip-all``). Output per item: ``items/<id>/prog`` and ``items/<id>/truth.json``.
Truth comes from construction: the library, the version of the tarball and the architecture/optimisation chosen.

Inputs: ``/src`` (bench/corpora, read-only: _c_recipes.py), ``/cache`` (downloaded release tarballs, read-only;
``sources.json`` maps each file to its URL and SHA-256), ``/out`` (writable corpus directory).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, "/src")
import _c_recipes as R  # noqa: E402

WORK = Path("/work")
RULE = ("static library built from the release tarball named in truth.source with the cross toolchain of the "
        "architecture and the optimisation flags named in truth; prog is a neutral test program that calls a few "
        "public functions, linked with -static, stripped with strip --strip-all and with the toolchain's "
        ".note.package section removed")


def run(cmd: list[str], cwd: Path | None, env: dict, log: Path) -> None:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("$ " + " ".join(cmd) + "\n")
        fh.flush()
        p = subprocess.run(cmd, cwd=cwd, env=env, stdout=fh, stderr=subprocess.STDOUT, text=True)
    if p.returncode != 0:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
        errs = [x for x in lines if "error" in x.lower() or "undefined" in x.lower() or "no such" in x.lower()]
        keep = (errs[-12:] if errs else lines[-12:])
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd[:3])} :: " + " | ".join(keep))


def find_by_name(root: Path, name: str) -> list[Path]:
    return sorted(p for p in root.rglob(name) if p.is_file())


def find_header_dir(root: Path, header: str) -> Path | None:
    best = None
    for p in root.rglob(Path(header).name):
        if not p.is_file():
            continue
        s = p.as_posix()
        if s.endswith("/" + header) or s == header:
            base = Path(s[: -len(header)].rstrip("/") or ".")
            if best is None or len(base.parts) < len(best.parts):
                best = base
    return best


def build_one(lib: str, ver: str, arch: str, opt: str, tarball: Path, src_meta: dict, out: Path) -> dict:
    spec = R.LIBS[lib]
    a = R.ARCHES[arch]
    item = f"{lib}-{ver}-{arch}-{opt}"
    wd = WORK / item
    shutil.rmtree(wd, ignore_errors=True)
    wd.mkdir(parents=True)
    log = wd / "build.log"
    log.write_text("", encoding="utf-8")

    # extract: the tarball has exactly one top-level directory
    with tarfile.open(tarball, "r:*") as tf:
        names = tf.getnames()
        top = names[0].split("/")[0]
        tf.extractall(wd, filter="data")
    src = wd / "src"
    (wd / top).rename(src)
    build = wd / "build"
    build.mkdir()

    cflags = f"{R.OPTS[opt]} {spec.get('cflags_extra', '')} -ffile-prefix-map={wd}=. -fdebug-prefix-map={wd}=.".strip()
    env = dict(os.environ)
    env.update({"CC": a["cc"], "AR": a["ar"], "RANLIB": a["ranlib"], "CFLAGS": cflags, "LC_ALL": "C"})
    env.pop("LDFLAGS", None)

    kind = spec["kind"]
    if kind == "autotools":
        host = [f"--host={a['host']}"] if a["host"] else []
        run(["sh", "./configure", *host, *spec.get("configure", [])], src, env, log)
        run(["make", "-j4", *spec.get("make_targets", [])], src, env, log)
    elif kind == "make":
        ar_arg = f"{a['ar']} {spec['ar_flags']}" if spec.get("ar_flags") else a["ar"]
        run(["make", "-j4", *spec.get("make_targets", []), f"CC={a['cc']}", f"AR={ar_arg}",
             f"RANLIB={a['ranlib']}", f"CFLAGS={cflags}"], src, env, log)
    elif kind == "zlib":
        # zlib's own configure (not autoconf): CHOST selects the cross compiler prefix
        if a["host"]:
            env["CHOST"] = a["host"]
        run(["sh", "./configure", "--static"], src, env, log)
        run(["make", "-j4", "libz.a", f"CC={a['cc']}", f"AR={a['ar']}", f"RANLIB={a['ranlib']}",
             f"CFLAGS={cflags}"], src, env, log)
    elif kind == "cmake":
        cm = ["cmake", "-S", str(src), "-B", str(build), "-DCMAKE_SYSTEM_NAME=Linux",
              f"-DCMAKE_SYSTEM_PROCESSOR={a['proc']}", f"-DCMAKE_C_COMPILER={a['cc']}",
              f"-DCMAKE_AR={shutil.which(a['ar']) or a['ar']}", f"-DCMAKE_RANLIB={shutil.which(a['ranlib']) or a['ranlib']}",
              f"-DCMAKE_C_FLAGS={cflags}", "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
              "-DCMAKE_POSITION_INDEPENDENT_CODE=OFF", *spec.get("cmake", [])]
        run(cm, None, env, log)
        run(["cmake", "--build", str(build), "-j4"], None, env, log)
    else:
        raise RuntimeError(f"unknown kind {kind}")

    # static libraries and include directories
    libs: list[str] = []
    for name in spec["libs"]:
        found = [p for p in find_by_name(src, name)] + [p for p in find_by_name(build, name)]
        if not found:
            raise RuntimeError(f"library {name} not produced")
        libs.append(str(found[0]))
    incs = {str(src), str(build)}
    for h in spec["headers"]:
        d = find_header_dir(src, h)
        if d is None:
            raise RuntimeError(f"header {h} not found")
        incs.add(str(d))
    for extra in ("include", "build/include"):
        if (src / extra).is_dir():
            incs.add(str(src / extra))

    # neutral test program
    prog_c = wd / "prog.c"
    prog_c.write_text(spec["program"], encoding="utf-8")
    prog = wd / "prog"
    cc_cmd = [a["cc"], *cflags.split(), *[f"-I{i}" for i in sorted(incs)], str(prog_c), "-o", str(prog),
              "-static", "-Wl,--start-group", *libs, "-Wl,--end-group", "-lm", "-lpthread", "-ldl"]
    run(cc_cmd, wd, env, log)
    run([a["strip"], "--strip-all", str(prog)], wd, env, log)
    # Debian's cross gcc stamps an ELF packaging note (.note.package) naming the build host's package
    # (e.g. cross-toolchain-base). It describes the toolchain, not the embedded library, so it is removed to keep
    # the subject of each item to the library and the test program.
    objcopy = a["strip"].replace("strip", "objcopy")
    run([objcopy, "--remove-section=.note.package", str(prog)], wd, env, log)

    dest = out / "items" / item
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(prog, dest / "prog")
    src_info = src_meta[f"{lib}-{ver}"]
    truth = {
        "item": item, "corpus": "C", "library": lib, "version": ver, "arch": arch, "opt": opt,
        "triplet": a["host"] or "x86_64-linux-gnu",
        "cpe": f"cpe:2.3:a:{spec['vendor']}:{spec['product']}:{ver}:*:*:*:*:*:*:*",
        "purl": f"pkg:generic/{spec['purl']}@{ver}",
        "source": {"url": src_info["url"], "sha256": src_info["sha256"], "file": src_info["file"]},
        "rule": RULE,
    }
    (dest / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    shutil.rmtree(wd, ignore_errors=True)
    return truth


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--libs", nargs="+", required=True)
    ap.add_argument("--arches", nargs="+", default=list(R.ARCHES))
    ap.add_argument("--opts", nargs="+", default=list(R.OPTS))
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--skip-existing", action="store_true",
                    help="keep items that already have prog and truth.json (same recipe, same builder)")
    a = ap.parse_args()
    out = Path(a.out)
    meta = json.loads((Path(a.cache) / "sources.json").read_text(encoding="utf-8"))
    WORK.mkdir(exist_ok=True)

    jobs = []
    kept: list[str] = []
    for lib in a.libs:
        for ver in R.LIBS[lib]["versions"]:
            tarball = Path(a.cache) / meta[f"{lib}-{ver}"]["file"]
            for arch in a.arches:
                for opt in a.opts:
                    item = f"{lib}-{ver}-{arch}-{opt}"
                    d = out / "items" / item
                    if a.skip_existing and (d / "prog").exists() and (d / "truth.json").exists():
                        kept.append(item)
                        continue
                    jobs.append((lib, ver, arch, opt, tarball))

    failed: dict[str, str] = {}
    built: list[str] = list(kept)
    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {ex.submit(build_one, *j, meta, out): j for j in jobs}
        for f in as_completed(futs):
            lib, ver, arch, opt, _ = futs[f]
            item = f"{lib}-{ver}-{arch}-{opt}"
            try:
                f.result()
                built.append(item)
                print("OK", item, flush=True)
            except Exception as exc:  # noqa: BLE001 - a failed item is recorded, the run continues
                failed[item] = str(exc)[-800:]
                print("FAILED", item, str(exc)[-200:].replace("\n", " | "), flush=True)
    (out / "build_report.json").write_text(json.dumps({"built": sorted(built), "failed": failed}, indent=1),
                                           encoding="utf-8")
    print(f"built {len(built)} failed {len(failed)}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)

