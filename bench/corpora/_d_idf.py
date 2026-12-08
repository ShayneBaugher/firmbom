"""Corpus D ESP-IDF builder (runs inside the espressif/idf image; mounted from bench/corpora at run time).

Usage (container): python3 /src/_d_idf.py --version 5.4.5 --plan /out/plans/idf-5.4.5.json --out /out

The IDF tree shipped in the image (/opt/esp/idf, the pinned release) is used as is. For each planned item the
builder copies the example into a scratch project (/work/idf-proj), runs ``idf.py set-target`` and
``idf.py build`` with two compile jobs, then ``idf.py merge-bin`` (the merged flash image a vendor ships) and
``esp-idf-sbom create`` on the build's ``project_description.json`` (the truth source, see ``_d_truth.py``).
Artifacts go to ``/out/items/<item>/``: app .bin, bootloader.bin, partition-table.bin, merged-binary.bin, the ELF,
project_description.json and the SBOM output. A failing item is recorded and the run continues.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import time
from pathlib import Path

IDF_PATH = "/opt/esp/idf"
SBOM_BIN = "/opt/sbom/bin/esp-idf-sbom"


def sh(script: str, log: Path, timeout: int = 5400) -> int:
    p = subprocess.run(["bash", "-c", f"set -o pipefail; source {IDF_PATH}/export.sh >/dev/null 2>&1; {script}"],
                       capture_output=True, text=True, timeout=timeout)
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "a", encoding="utf-8") as f:
        f.write(f"$ {script}\n{(p.stdout or '')[-100000:]}\n--- stderr ---\n{(p.stderr or '')[-100000:]}\n")
    return p.returncode


def build_item(item: dict, work: Path, out_items: Path, logdir: Path) -> dict:
    iid = item["id"]
    proj = work / "idf-proj" / iid
    bdir = work / "idf-build" / iid
    for d in (proj, bdir):
        if d.exists():
            shutil.rmtree(d)
    proj.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(Path(IDF_PATH) / item["example"], proj)
    log = logdir / f"{iid}.log"
    rec: dict = {"item": iid, "status": "failed", "stage": "set-target"}
    t0 = time.time()
    rc = sh(f"cd {proj} && idf.py -B {bdir} set-target {item['target']}", log)
    if rc != 0:
        rec["error"] = f"set-target exit {rc}"
        return rec
    rec["stage"] = "build"
    # idf.py in this release has no parallel-jobs option; the configured build tree is built with two jobs
    rc = sh(f"cmake --build {bdir} -j 2", log)
    if rc != 0:
        rec["error"] = f"build exit {rc}"
        return rec
    rec["stage"] = "merge-bin"
    rc = sh(f"cd {proj} && idf.py -B {bdir} merge-bin", log)
    rec["merge_ok"] = rc == 0
    rec["stage"] = "sbom"
    out = out_items / iid
    out.mkdir(parents=True, exist_ok=True)
    pd = bdir / "project_description.json"
    sbom = bdir / "esp-idf-sbom.cdx.json"
    rc = sh(f"{SBOM_BIN} create --format cyclonedx-json --rem-unused -o {sbom} {pd}", log)
    rec["sbom_ok"] = rc == 0 and sbom.exists()
    kept = []
    for src, name in [
        (bdir / "merged-binary.bin", "merged-binary.bin"),
        (bdir / "bootloader" / "bootloader.bin", "bootloader.bin"),
        (bdir / "partition_table" / "partition-table.bin", "partition-table.bin"),
        (pd, "project_description.json"),
    ]:
        if src.exists():
            shutil.copyfile(src, out / name)
            kept.append(name)
    for app_src in sorted(bdir.glob("*.bin")):
        if app_src.name != "merged-binary.bin" and app_src.name not in kept:
            shutil.copyfile(app_src, out / app_src.name)
            kept.append(app_src.name)
    for elf in bdir.glob("*.elf"):
        shutil.copyfile(elf, out / elf.name)
        kept.append(elf.name)
        break
    for f in bdir.glob("*sbom*"):
        if f.is_file():
            shutil.copyfile(f, out / f.name)
            kept.append(f.name)
    rec.update({"status": "ok" if rec.get("sbom_ok") and "merged-binary.bin" in kept else "partial",
                "stage": "done", "artifacts": kept, "seconds": round(time.time() - t0, 1)})
    if rec["status"] == "partial":
        rec["error"] = "no merged image or no SBOM"
    shutil.rmtree(bdir, ignore_errors=True)
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", default="/work")
    a = ap.parse_args()
    plan = json.loads(Path(a.plan).read_text(encoding="utf-8"))
    out = Path(a.out)
    logdir = out / "logs" / f"idf-{a.version}"
    report = {"version": a.version, "items": []}
    for item in plan["items"]:
        rec = build_item(item, Path(a.work), out / "items", logdir)
        report["items"].append(rec)
        print(rec["item"], rec["status"], rec.get("error", ""), flush=True)
    (out / f"build_report-idf-{a.version}.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
