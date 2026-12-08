"""Corpus J: weaknesses. Juliet C/C++ binaries (CWE detection, hardening agreement) and deliberately vulnerable images
with documented planted flaws (IoTGoat v1.0 Raspberry Pi 2, DVRF v0.3).

Items
* ``CWE<n>-<arch>-g<k>``: a rootfs tar of five Juliet test cases built for one architecture, each as a bad-only and a
  good-only stripped binary (``usr/bin/jt-<hash>``). ``truth.json`` gives each binary's label, CWE, source, and the
  checksec reading recorded at build time. Built by ``_j_juliet.py`` in the ``firmbom-bench-j:1`` builder.
* ``IOTGOAT-RPI2-1.0``: the original release image, with ``truth.json`` (``_j_flaws.py``). Each documented flaw has
  its static evidence checked against the unpacked rootfs at build time (``evidence_present``).
* ``DVRF-0.3``: the original firmware (unblob-extracted for the evidence check), with ``truth.json``.

Build: ``python -m bench build J``. Needs Docker and the ``firmbom-bench-j:1`` image (``bench/docker/J/Dockerfile``).
Downloads are verified against the SHA-256 digests below before use.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import urllib.request
import zipfile
from pathlib import Path

from ..common import REPO, assign, corpus_dir, data_root, load_manifest, save_manifest, sha256_file
from . import _j_flaws as flaws
from ._j_juliet import CWE_DIRS

CORPUS = "J"
IMAGE = "firmbom-bench-j:1"
DOCKER_DIR = REPO / "bench" / "docker" / "J"
CORPORA_DIR = REPO / "bench" / "corpora"
SEED = 20261208
PER_CWE = 40
CANDIDATES = 60

JULIET_URL = "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"
JULIET_SHA256 = "ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb"
JULIET_BYTES = 152957342
IOT_ITEM = "IOTGOAT-RPI2-1.0"
DVRF_ITEM = "DVRF-0.3"
DVRF_SQUASH_GLOB = "*squashfs_v3_broadcom_extract"


def _downloads() -> Path:
    p = corpus_dir(CORPUS) / "downloads"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _fetch(url: str, dest: Path, sha256: str) -> None:
    if not dest.exists() or sha256_file(dest) != sha256:
        tmp = dest.with_suffix(dest.suffix + ".part")
        with urllib.request.urlopen(url, timeout=900) as r, open(tmp, "wb") as o:
            shutil.copyfileobj(r, o)
        tmp.replace(dest)
    got = sha256_file(dest)
    if got != sha256:
        raise RuntimeError(f"{dest.name}: sha256 {got} != {sha256}")


def _docker(args: list[str], timeout: int = 7200) -> str:
    p = subprocess.run(["docker", "run", "--rm", *args], capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"docker run failed: {(p.stderr or p.stdout)[-2000:]}")
    return p.stdout


def _image_id() -> str:
    return subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE], capture_output=True,
                          text=True, check=True).stdout.strip()


def _juliet_subset(zip_path: Path, dest: Path) -> Path:
    """Extract testcasesupport and the selected CWE directories of the Juliet C tree into dest."""
    shutil.rmtree(dest, ignore_errors=True)
    wanted_prefixes = ["C/testcasesupport/"] + [f"C/testcases/{d}/" for d in CWE_DIRS]
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            if any(info.filename.startswith(p) for p in wanted_prefixes) and not info.is_dir():
                z.extract(info, dest.parent / "_extract_tmp")
    tmp = dest.parent / "_extract_tmp" / "C"
    tmp.rename(dest)
    shutil.rmtree(dest.parent / "_extract_tmp", ignore_errors=True)
    return dest


def _checksec_readings(tree: Path, rels: list[str]) -> dict[str, dict]:
    """checksec (Debian 2.6.0) run in the builder container on files of an extracted tree (read-only mount)."""
    out: dict[str, dict] = {}
    script = "\n".join(f"echo '@@{r}'; checksec --format=json --file=/r/{r} 2>/dev/null | tr -d '\\n'; echo"
                       for r in rels)
    tmp = data_root() / "tmp" / "J-checksec.sh"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    with open(tmp, "w", encoding="ascii", newline="\n") as fh:  # LF: the script runs under sh in the container
        fh.write("cd /r\n" + script + "\n")
    text = _docker(["-v", f"{tree.as_posix()}:/r:ro", "-v", f"{tmp.parent.as_posix()}:/s:ro", IMAGE, "sh", "/s/J-checksec.sh"])
    cur = None
    for line in text.splitlines():
        if line.startswith("@@"):
            cur = line[2:]
            continue
        if cur and line.strip().startswith("{"):
            doc = json.loads(line.strip())
            out[cur] = next(iter(doc.values()))
    return out


def _evidence_check(tree: Path, flaw_list: list[dict]) -> list[dict]:
    """Whether each evidence path exists in the unpacked tree. lexists, not stat: the tree holds symlinks, which
    Windows cannot stat."""
    out = []
    for f in flaw_list:
        present = {e: os.path.lexists(tree / e) for e in f.get("evidence", [])}
        out.append({**f, "evidence_present": present})
    return out


def _build_iot(manifest: dict) -> None:
    img = _downloads() / flaws.IOTGOAT_IMAGE["name"]
    _fetch(flaws.IOTGOAT_IMAGE["url"], img, flaws.IOTGOAT_IMAGE["sha256"])
    work = data_root() / "tmp" / "J-iot"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    _docker(["-v", f"{img.parent.as_posix()}:/in:ro", "-v", f"{work.as_posix()}:/out",
             "-v", f"{CORPORA_DIR.as_posix()}:/gen:ro", IMAGE, "python3", "/gen/_j_unpack.py",
             f"/in/{img.name}", "/out"])
    rootfs = work / "rootfs2"
    item = corpus_dir(CORPUS) / "items" / IOT_ITEM
    shutil.rmtree(item, ignore_errors=True)
    item.mkdir(parents=True)
    shutil.copyfile(img, item / "image.img")
    checked = _evidence_check(rootfs, flaws.IOTGOAT_FLAWS)
    truth = {
        "item": IOT_ITEM, "kind": "planted_flaws", "image": {k: v for k, v in flaws.IOTGOAT_IMAGE.items()},
        "unpacking": "static: _j_unpack.py (MBR carve, unsquashfs, 7z); nothing executed",
        "flaws": checked,
        "observed_extra": flaws.IOTGOAT_OBSERVED,
    }
    (item / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    manifest["items"][IOT_ITEM] = {"kind": "planted_flaws", "files": {
        f"items/{IOT_ITEM}/image.img": sha256_file(item / "image.img"),
        f"items/{IOT_ITEM}/truth.json": sha256_file(item / "truth.json")}}


def _build_dvrf(manifest: dict) -> None:
    fw = _downloads() / "dvrf" / flaws.DVRF_IMAGE["name"]
    fw.parent.mkdir(parents=True, exist_ok=True)
    _fetch(flaws.DVRF_IMAGE["url"], fw, flaws.DVRF_IMAGE["sha256"])
    work = data_root() / "tmp" / "J-dvrf"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    subprocess.run(["docker", "run", "--rm", "-v", f"{fw.parent.as_posix()}:/in:ro",
                    "-v", f"{work.as_posix()}:/out", "--entrypoint", "unblob", "ghcr.io/onekey-sec/unblob:latest",
                    "--extract-dir", "/out", f"/in/{fw.name}"], capture_output=True, encoding="utf-8", errors="replace", check=True, timeout=3600)
    trees = sorted(work.rglob(DVRF_SQUASH_GLOB))
    if len(trees) != 1:
        raise RuntimeError(f"DVRF: expected one squashfs tree, found {len(trees)}")
    tree = trees[0]
    item = corpus_dir(CORPUS) / "items" / DVRF_ITEM
    shutil.rmtree(item, ignore_errors=True)
    item.mkdir(parents=True)
    shutil.copyfile(fw, item / "image.bin")
    checked = _evidence_check(tree, flaws.DVRF_FLAWS)
    pwn = [p for p, _, _ in flaws.PWNABLE_BINARIES]
    readings = _checksec_readings(tree, pwn)
    truth = {
        "item": DVRF_ITEM, "kind": "planted_flaws", "image": dict(flaws.DVRF_IMAGE),
        "unpacking": "static: unblob 26.11.26 (TRX_V1, SquashFS v3 Broadcom); nothing executed",
        "checksec": readings, "checksec_version": "2.6.0-2 (Debian trixie)",
        "flaws": checked, "observed_extra": flaws.DVRF_OBSERVED,
    }
    (item / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    manifest["items"][DVRF_ITEM] = {"kind": "planted_flaws", "files": {
        f"items/{DVRF_ITEM}/image.bin": sha256_file(item / "image.bin"),
        f"items/{DVRF_ITEM}/truth.json": sha256_file(item / "truth.json")}}


def build(limit: int | None = None) -> None:
    root = corpus_dir(CORPUS)
    dl = _downloads()
    juliet_zip = dl / "juliet-c-cpp-v1.3.zip"
    _fetch(JULIET_URL, juliet_zip, JULIET_SHA256)
    src = _juliet_subset(juliet_zip, data_root() / "tmp" / "J-juliet" / "C")

    m = load_manifest(CORPUS)
    m["items"] = {}
    m["sources"] = {
        "juliet": {"url": JULIET_URL, "sha256": JULIET_SHA256, "bytes": JULIET_BYTES,
                   "subset": CWE_DIRS, "excluded_note": "CWE120, CWE798, CWE259, CWE321, CWE256, CWE327, CWE328, "
                   "CWE338, CWE780 and CWE676 have no Linux-buildable C test cases in v1.3 (w32_ or C++ only)"},
        "iotgoat": {"url": flaws.IOTGOAT_IMAGE["url"], "sha256": flaws.IOTGOAT_IMAGE["sha256"],
                    "bytes": flaws.IOTGOAT_IMAGE["bytes"]},
        "dvrf": {"url": flaws.DVRF_IMAGE["url"], "sha256": flaws.DVRF_IMAGE["sha256"],
                 "bytes": flaws.DVRF_IMAGE["bytes"]},
    }
    m["builder"] = {"image": IMAGE, "image_id": _image_id(),
                    "dockerfile_sha256": sha256_file(DOCKER_DIR / "Dockerfile"),
                    "orchestrators_sha256": {n: sha256_file(CORPORA_DIR / n)
                                             for n in ("_j_juliet.py", "_j_unpack.py", "_j_flaws.py")}}
    m["parameters"] = {"seed": SEED, "per_cwe": PER_CWE, "candidates": CANDIDATES, "group": 5}

    # Juliet items. FIRMBOM_J_REUSE_JULIET=1 keeps the CWE items of a finished orchestrator run (same parameters)
    # and only rebuilds the manifest and the two image items; every item is still hashed into the manifest.
    if os.environ.get("FIRMBOM_J_REUSE_JULIET") == "1" and (root / "juliet_build_report.json").exists():
        pass
    else:
        _docker(["-v", f"{src.as_posix()}:/src:ro", "-v", f"{root.as_posix()}:/out",
                 "-v", f"{CORPORA_DIR.as_posix()}:/gen:ro", IMAGE, "python3", "/gen/_j_juliet.py",
                 "--src", "/src", "--out", "/out", "--seed", str(SEED), "--per-cwe", str(PER_CWE),
                 "--candidates", str(CANDIDATES), "--jobs", "8"], timeout=8 * 3600)
    report = json.loads((root / "juliet_build_report.json").read_text(encoding="utf-8"))
    m["juliet_build"] = {"compiler": report["compiler"], "cwes": report["cwes"]}
    # Hardening-variant items (same test cases, five flag sets, four architectures)
    if not (os.environ.get("FIRMBOM_J_REUSE_JULIET") == "1" and (root / "hardening_build_report.json").exists()):
        _docker(["-v", f"{src.as_posix()}:/src:ro", "-v", f"{root.as_posix()}:/out",
                 "-v", f"{CORPORA_DIR.as_posix()}:/gen:ro", IMAGE, "python3", "/gen/_j_juliet.py",
                 "--src", "/src", "--out", "/out", "--seed", str(SEED), "--mode", "hardening", "--jobs", "8"],
                timeout=3600)
    m["hardening_build"] = json.loads((root / "hardening_build_report.json").read_text(encoding="utf-8"))["variants"]
    ids = []
    for pattern, kind in (("CWE*", "juliet"), ("HARD-*", "juliet_hardening")):
        for d in sorted((root / "items").glob(pattern)):
            truth = d / "truth.json"
            if not (d / "rootfs.tar").exists() or not truth.exists():
                continue
            ids.append(d.name)
            m["items"][d.name] = {"kind": kind, "files": {
                f"items/{d.name}/rootfs.tar": sha256_file(d / "rootfs.tar"),
                f"items/{d.name}/truth.json": sha256_file(truth)}}
    # Planted-flaw images
    _build_iot(m)
    _build_dvrf(m)
    ids += [IOT_ITEM, DVRF_ITEM]
    save_manifest(CORPUS, m)
    assigned = assign(CORPUS, ids)
    counts = {s: sum(1 for v in assigned.values() if v == s) for s in ("tuning", "heldout")}
    print(f"J: {len(ids)} items, split {counts}")


def items() -> list[tuple[str, Path, Path]]:
    root = corpus_dir(CORPUS) / "items"
    out = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []:
        truth = d / "truth.json"
        image = next((p for p in (d / "rootfs.tar", d / "image.img", d / "image.bin") if p.exists()), None)
        if image is not None and truth.exists():
            out.append((d.name, image, truth))
    return out

