"""Corpus J, Juliet part (runs inside the firmbom-bench-j:1 builder container).

Input: the NIST SARD Juliet C/C++ 1.3 test cases, mounted read-only at ``--src`` (the ``C`` directory of the zip;
only ``testcasesupport`` and the selected ``testcases/<CWE>`` directories are used).

For each selected CWE the orchestrator
1. samples candidate ``.c`` test-case files with a seeded shuffle (``--candidates`` per CWE),
2. compiles every candidate for every architecture twice: ``bad`` (``-DOMITGOOD``, only the flawed function remains)
   and ``good`` (``-DOMITBAD``, only the fixed function remains), at ``-O2`` and stripped; a candidate that fails to
   compile for any architecture or variant is dropped,
3. keeps the first ``--per-cwe`` candidates that compile everywhere (in shuffled order) and groups them five at a
   time into items ``<CWE>-<arch>-g<n>``: a rootfs tar with ``usr/bin/jt-<hash>`` binaries (bad and good per test
   case), plus ``truth.json`` with the label, CWE, source file hash and the ``checksec`` reading of each binary.

The printLine messages that name the variant ("Calling bad()...") are rewritten to "Calling entry..." in the copy
that is compiled, so the binary does not carry the label as a string. The original test cases are not changed.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import io
import json
import random
import re
import shutil
import subprocess
import tarfile
import zlib
from pathlib import Path

ARCHES = {
    "x86_64": {"cc": "gcc", "readelf": "readelf"},
    "aarch64": {"cc": "aarch64-linux-gnu-gcc", "readelf": "aarch64-linux-gnu-readelf"},
    "armv7hf": {"cc": "arm-linux-gnueabihf-gcc", "readelf": "arm-linux-gnueabihf-readelf"},
    "mipsel": {"cc": "mipsel-linux-gnu-gcc", "readelf": "mipsel-linux-gnu-readelf"},
}
# Juliet v1.3 C directories that build on Linux. Not usable on Linux: CWE120 and CWE798 (no such directories),
# CWE259, CWE321, CWE256, CWE327, CWE328, CWE338, CWE780 and CWE676 (every C test case is a w32_ Windows variant, or
# C++ only). The list is the report's "cwes" keys.
CWE_DIRS = [
    "CWE78_OS_Command_Injection",
    "CWE121_Stack_Based_Buffer_Overflow",
    "CWE122_Heap_Based_Buffer_Overflow",
    "CWE134_Uncontrolled_Format_String",
    "CWE190_Integer_Overflow",
    "CWE377_Insecure_Temporary_File",
    "CWE401_Memory_Leak",
    "CWE416_Use_After_Free",
    "CWE457_Use_of_Uninitialized_Variable",
    "CWE476_NULL_Pointer_Dereference",
]
GROUP = 5
LABEL_RE = re.compile(r"(Calling|Finished) (good|bad)\(\)")
BAD_FN = re.compile(r"void\s+(\w+_bad)\s*\(\s*(void)?\s*\)")
GOOD_FN = re.compile(r"void\s+(\w+_good)\s*\(\s*(void)?\s*\)")


def sanitize(text: str) -> str:
    return LABEL_RE.sub(r"\1 entry", text)


def is_windows_only(path: Path) -> bool:
    """Juliet's w32_ variants call Windows APIs; they never compile on Linux, so they are not candidates."""
    return "w32" in path.name.lower()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_path(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def cwe_number(d: str) -> str:
    return "CWE" + re.match(r"CWE(\d+)_", d).group(1)


def run(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def checksec_reading(path: Path, arch: str) -> dict:
    """The reference hardening reading: checksec (Debian package, version recorded in the manifest) run as a
    program. Only the fields compared against firmbom are kept."""
    cmd = ["checksec", "--format=json", f"--file={path}"]
    p = run(cmd, timeout=120)
    if p.returncode != 0 or not p.stdout.strip():
        return {"error": (p.stderr or p.stdout)[-300:]}
    doc = json.loads(p.stdout)
    # checksec's JSON is keyed by file path; take the single entry
    entry = next(iter(doc.values())) if isinstance(doc, dict) else doc[0]
    return entry


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="Juliet C directory (read-only)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--per-cwe", type=int, default=40)
    ap.add_argument("--candidates", type=int, default=60)
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--mode", choices=["cwe", "hardening"], default="cwe")
    a = ap.parse_args()

    src = Path(a.src)
    support = src / "testcasesupport"
    out = Path(a.out)
    if a.mode == "hardening":
        return hardening_main(src, support, out, a.seed, a.jobs)
    work = Path("/work/j")
    shutil.rmtree(work, ignore_errors=True)
    (work / "obj").mkdir(parents=True)
    (work / "bin").mkdir(parents=True)
    (work / "src").mkdir(parents=True)

    # 1. support objects per arch (io.c, std_thread.c)
    def support_obj(job):
        arch, cc, name = job
        obj = work / "obj" / arch / f"{name}.o"
        obj.parent.mkdir(parents=True, exist_ok=True)
        p = run([cc, "-c", "-O2", "-w", "-I", str(support), str(support / f"{name}.c"), "-o", str(obj)])
        if p.returncode != 0:
            raise RuntimeError(f"support {arch} {name}: {p.stderr[-400:]}")
        return obj

    jobs = [(arch, v["cc"], name) for arch, v in ARCHES.items() for name in ("io", "std_thread")]
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        support_objs = {}
        for (arch, _, name), obj in zip(jobs, ex.map(support_obj, jobs)):
            support_objs.setdefault(arch, []).append(obj)

    # 2. candidate selection, sanitized copies
    candidates: dict[str, list[dict]] = {}
    for d in CWE_DIRS:
        files = sorted(f for f in (src / "testcases" / d).rglob("*.c") if not is_windows_only(f))
        rng = random.Random(a.seed ^ zlib.crc32(d.encode()))
        rng.shuffle(files)
        cands = []
        for f in files:
            if len(cands) >= a.candidates:
                break
            text = f.read_text(encoding="utf-8", errors="replace")
            bad = BAD_FN.search(text)
            good = GOOD_FN.search(text)
            if not bad or not good:
                continue  # every candidate must define both variants
            i = len(cands)
            rel = f.relative_to(src).as_posix()
            (work / "src" / d).mkdir(parents=True, exist_ok=True)
            sani = work / "src" / d / f"c{i:03d}.c"
            sani.write_text(sanitize(text), encoding="utf-8")
            cands.append({"cwe_dir": d, "cwe": cwe_number(d), "index": i, "source_rel": rel,
                          "source_sha256": sha256_path(f), "sanitized": str(sani),
                          "has_main": "INCLUDEMAIN" in text,
                          "bad_fn": bad.group(1), "good_fn": good.group(1)})
        candidates[d] = cands

    # 3. compile every candidate for every arch and variant
    def compile_job(job):
        c, arch, variant = job
        cc = ARCHES[arch]["cc"]
        obj_dir = work / "bin" / arch / c["cwe_dir"]
        obj_dir.mkdir(parents=True, exist_ok=True)
        out_bin = obj_dir / f"c{c['index']:03d}-{variant}"
        flag = "-DOMITGOOD" if variant == "bad" else "-DOMITBAD"
        cmd = [cc, "-O2", "-s", "-w", flag, "-I", str(support)]
        srcs = [c["sanitized"]]
        if c["has_main"]:
            cmd.append("-DINCLUDEMAIN")
        else:
            # Juliet's main is in testcasesupport/main_linux.cpp for these files; a stub calls the variant instead
            fn = c["bad_fn"] if variant == "bad" else c["good_fn"]
            stub = work / "src" / c["cwe_dir"] / f"c{c['index']:03d}-{variant}-main.c"
            stub.write_text(f"void {fn}(void);\nint main(void) {{ {fn}(); return 0; }}\n", encoding="utf-8")
            srcs.append(str(stub))
        cmd += srcs + [*[str(o) for o in support_objs[arch]], "-lpthread", "-lm", "-o", str(out_bin)]
        p = run(cmd)
        ok = p.returncode == 0 and out_bin.exists()
        return (c["cwe_dir"], c["index"], arch, variant), (str(out_bin) if ok else None)

    all_jobs = [(c, arch, variant) for d in CWE_DIRS for c in candidates[d] for arch in ARCHES
                for variant in ("bad", "good")]
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        results = dict(ex.map(compile_job, all_jobs))

    # 4. choose compilable candidates, group, and write items
    report: dict = {"seed": a.seed, "per_cwe": a.per_cwe, "candidates": a.candidates, "cwes": {}, "items": []}
    items_root = out / "items"
    items_root.mkdir(parents=True, exist_ok=True)
    for old in items_root.glob("CWE*"):  # only the Juliet items; the IoTGoat and DVRF items are kept
        shutil.rmtree(old)
    for d in CWE_DIRS:
        ok_cands = [c for c in candidates[d]
                    if all(results[(d, c["index"], arch, v)] for arch in ARCHES for v in ("bad", "good"))]
        chosen = ok_cands[: a.per_cwe]
        report["cwes"][d] = {"candidates": len(candidates[d]), "compile_everywhere": len(ok_cands),
                             "chosen": len(chosen)}
        for arch in ARCHES:
            for g in range(0, len(chosen), GROUP):
                group = chosen[g:g + GROUP]
                item = f"{cwe_number(d)}-{arch}-g{g // GROUP + 1}"
                item_dir = items_root / item
                item_dir.mkdir()
                tar_path = item_dir / "rootfs.tar"
                binaries = []
                with tarfile.open(tar_path, "w", format=tarfile.GNU_FORMAT) as t:
                    di = tarfile.TarInfo("usr")
                    di.type, di.mode, di.mtime = tarfile.DIRTYPE, 0o755, 0
                    t.addfile(di)
                    di = tarfile.TarInfo("usr/bin")
                    di.type, di.mode, di.mtime = tarfile.DIRTYPE, 0o755, 0
                    t.addfile(di)
                    for c in group:
                        for variant in ("bad", "good"):
                            src_bin = Path(results[(d, c["index"], arch, variant)])
                            name = "jt-" + hashlib.sha1(
                                f"{d}|{c['index']}|{variant}|{arch}|{a.seed}".encode()).hexdigest()[:10]
                            data = src_bin.read_bytes()
                            ti = tarfile.TarInfo(f"usr/bin/{name}")
                            ti.size, ti.mode, ti.mtime, ti.uid, ti.gid = len(data), 0o755, 0, 0, 0
                            ti.uname = ti.gname = "root"
                            t.addfile(ti, io.BytesIO(data))
                            # checksec of the staged binary, extracted from the image layout
                            ck = checksec_reading(src_bin, arch)
                            binaries.append({
                                "path": f"usr/bin/{name}", "label": variant,
                                "cwe": c["cwe"], "cwe_dir": d,
                                "source": c["source_rel"], "source_sha256": c["source_sha256"],
                                "omit_flag": "OMITGOOD" if variant == "bad" else "OMITBAD",
                                "arch": arch, "sha256": sha256_bytes(data), "size": len(data),
                                "checksec": ck,
                            })
                truth = {"item": item, "kind": "juliet", "suite": "NIST SARD Juliet C/C++ 1.3 (C subset)",
                         "cwe": cwe_number(d), "arch": arch, "group": f"g{g // GROUP + 1}",
                         "checksec_version": checksec_version(), "binaries": binaries}
                (item_dir / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n",
                                                     encoding="utf-8")
                report["items"].append({"item": item, "binaries": len(binaries)})
    report["compiler"] = {arch: run([v["cc"], "--version"]).stdout.splitlines()[0] for arch, v in ARCHES.items()}
    (out / "juliet_build_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"juliet: {len(report['items'])} items")
    return 0


# ---- hardening variants -----------------------------------------------------------------------------------------
# Five flag sets that differ in every mitigation, so that the checksec comparison can disagree. Five test cases from
# one CWE, built bad-only (the label is not used here), for each architecture and variant: items HARD-<arch>-<variant>-g1.
HARD_VARIANTS = {
    "full": ["-O2", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-fPIE", "-pie", "-Wl,-z,relro,-z,now"],
    "none": ["-O2", "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-fno-pie", "-no-pie", "-Wl,-z,norelro"],
    "partial": ["-O2", "-fno-stack-protector", "-fPIE", "-pie", "-Wl,-z,relro"],
    "execstack": ["-O2", "-fno-stack-protector", "-fno-pie", "-no-pie", "-Wl,-z,execstack", "-Wl,-z,norelro"],
    "static": ["-O2", "-fno-stack-protector", "-static", "-fno-pie", "-no-pie"],
}
HARD_CWE_DIR = "CWE121_Stack_Based_Buffer_Overflow"
HARD_CASES = 5


def hardening_main(src: Path, support: Path, out: Path, seed: int, jobs: int) -> dict:
    work = Path("/work/h")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    rng = random.Random(seed ^ zlib.crc32(b"hardening"))
    files = sorted(f for f in (src / "testcases" / HARD_CWE_DIR).rglob("*.c") if not is_windows_only(f))
    rng.shuffle(files)

    def compile_one(c, arch, variant):
        cc = ARCHES[arch]["cc"]
        flags = HARD_VARIANTS[variant]
        objs = []
        for name in ("io", "std_thread"):  # support objects built with the same flags as the test case
            o = work / "obj" / arch / variant / f"{name}.o"
            o.parent.mkdir(parents=True, exist_ok=True)
            p = run([cc, *flags, "-c", "-w", "-I", str(support), str(support / f"{name}.c"), "-o", str(o)])
            if p.returncode != 0:
                return None
            objs.append(str(o))
        out_bin = work / "bin" / arch / variant / f"c{c['index']:03d}"
        out_bin.parent.mkdir(parents=True, exist_ok=True)
        cmd = [cc, *flags, "-s", "-w", "-DOMITGOOD", "-I", str(support)]
        srcs = [c["sanitized"]]
        if c["has_main"]:
            cmd.append("-DINCLUDEMAIN")
        else:
            stub = work / "src" / f"c{c['index']:03d}-{variant}-{arch}-main.c"
            stub.parent.mkdir(parents=True, exist_ok=True)
            stub.write_text(f"void {c['bad_fn']}(void);\nint main(void) {{ {c['bad_fn']}(); return 0; }}\n",
                            encoding="utf-8")
            srcs.append(str(stub))
        cmd += srcs + objs + ["-lpthread", "-lm", "-o", str(out_bin)]
        p = run(cmd)
        return str(out_bin) if p.returncode == 0 and out_bin.exists() else None

    chosen: list[dict] = []
    tried = 0
    for f in files:
        if len(chosen) >= HARD_CASES or tried >= 60:
            break
        text = f.read_text(encoding="utf-8", errors="replace")
        bad = BAD_FN.search(text)
        if not bad:
            continue
        tried += 1
        i = tried
        (work / "src").mkdir(parents=True, exist_ok=True)
        sani = work / "src" / f"h{i:03d}.c"
        sani.write_text(sanitize(text), encoding="utf-8")
        c = {"index": i, "source_rel": f.relative_to(src).as_posix(), "source_sha256": sha256_path(f),
             "sanitized": str(sani), "has_main": "INCLUDEMAIN" in text, "bad_fn": bad.group(1)}
        jobs_list = [(arch, v) for arch in ARCHES for v in HARD_VARIANTS]
        with cf.ThreadPoolExecutor(jobs) as ex:
            res = dict(zip(jobs_list, ex.map(lambda j: compile_one(c, j[0], j[1]), jobs_list)))
        if all(res.values()):
            chosen.append({**c, "bins": res})

    items_root = out / "items"
    for old in items_root.glob("HARD-*"):
        shutil.rmtree(old)
    report = {"mode": "hardening", "cwe_dir": HARD_CWE_DIR, "cases": len(chosen), "tried": tried,
              "variants": HARD_VARIANTS, "items": []}
    for arch in ARCHES:
        for variant in HARD_VARIANTS:
            item = f"HARD-{arch}-{variant}-g1"
            item_dir = items_root / item
            item_dir.mkdir(parents=True)
            binaries = []
            with tarfile.open(item_dir / "rootfs.tar", "w", format=tarfile.GNU_FORMAT) as t:
                for d in ("usr", "usr/bin"):
                    di = tarfile.TarInfo(d)
                    di.type, di.mode, di.mtime = tarfile.DIRTYPE, 0o755, 0
                    t.addfile(di)
                for c in chosen:
                    src_bin = Path(c["bins"][(arch, variant)])
                    name = "jt-" + hashlib.sha1(f"HARD|{c['index']}|{variant}|{arch}|{seed}".encode()).hexdigest()[:10]
                    data = src_bin.read_bytes()
                    ti = tarfile.TarInfo(f"usr/bin/{name}")
                    ti.size, ti.mode, ti.mtime, ti.uid, ti.gid = len(data), 0o755, 0, 0, 0
                    ti.uname = ti.gname = "root"
                    t.addfile(ti, io.BytesIO(data))
                    binaries.append({
                        "path": f"usr/bin/{name}", "label": "hardening", "cwe": None, "cwe_dir": HARD_CWE_DIR,
                        "source": c["source_rel"], "source_sha256": c["source_sha256"], "arch": arch,
                        "variant": variant, "flags": HARD_VARIANTS[variant],
                        "sha256": sha256_bytes(data), "size": len(data),
                        "checksec": checksec_reading(src_bin, arch),
                    })
            truth = {"item": item, "kind": "juliet_hardening", "suite": "NIST SARD Juliet C/C++ 1.3 (C subset)",
                     "arch": arch, "variant": variant, "flags": HARD_VARIANTS[variant],
                     "checksec_version": checksec_version(), "binaries": binaries}
            (item_dir / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n",
                                                 encoding="utf-8")
            report["items"].append({"item": item, "binaries": len(binaries)})
    (out / "hardening_build_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(f"hardening: {len(report['items'])} items, {len(chosen)} test cases")
    return 0


def checksec_version() -> str:
    p = run(["checksec", "--version"], timeout=60)
    return (p.stdout or p.stderr).strip().splitlines()[0] if (p.stdout or p.stderr).strip() else "unknown"


if __name__ == "__main__":
    raise SystemExit(main())
