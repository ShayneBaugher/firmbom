"""Corpus D Zephyr builder (runs inside the Zephyr CI image; mounted from bench/corpora at run time).

Usage (container): python3 /src/_d_zephyr.py --version 3.7.2 --plan /out/plans/zephyr-3.7.2.json --out /out

The west workspace lives in /work (a named Docker volume, a cache). For each planned item the builder:
  1. ``west spdx --init`` into a fresh build directory (Zephyr's SBOM initialisation, before the build);
  2. ``west build`` the sample for the board with at most two compile jobs;
  3. ``west spdx`` to write the module SBOM (the truth source);
  4. copies the flashable artifacts (zephyr.elf, zephyr.bin, zephyr.hex when the board makes them) and the SPDX
     documents into ``/out/items/<item>/``, and records the outcome in ``/out/build_report-zephyr-<version>.json``.

A failing item is recorded and the run continues. Nothing here reads firmbom output.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

REPO_URL = "https://github.com/zephyrproject-rtos/zephyr"
JOBS = "2"


# Output options the vendor image has (a flashable .bin and .hex next to the ELF) and the kernel meta file that
# ``west spdx`` reads (zephyr_meta.yml, written only with CONFIG_BUILD_OUTPUT_META). They change the outputs written,
# not the code built.
OVERLAY = "/work/d-output-overlay.conf"
OVERLAY_TEXT = "CONFIG_BUILD_OUTPUT_BIN=y\nCONFIG_BUILD_OUTPUT_HEX=y\nCONFIG_BUILD_OUTPUT_META=y\n"


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, log: Path | None = None,
        timeout: int = 7200) -> int:
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, errors="replace", timeout=timeout)
    if log is not None:
        log.parent.mkdir(parents=True, exist_ok=True)
        with open(log, "a", encoding="utf-8") as f:
            f.write(f"$ {' '.join(cmd)}\n" + (p.stdout or "")[-200000:] + "\n--- stderr ---\n"
                    + (p.stderr or "")[-200000:] + f"\n=== exit {p.returncode}\n")
    return p.returncode


def ensure_workspace(version: str, ws: Path, logdir: Path) -> None:
    """West init + update at the pinned Zephyr tag (narrow, shallow). Re-running is cheap once it exists."""
    tag = f"v{version}"
    if not (ws / ".west").exists():
        ws.mkdir(parents=True, exist_ok=True)
        rc = run(["west", "init", "-m", REPO_URL, "--mr", tag, str(ws)], log=logdir / "west-init.log")
        if rc != 0:
            raise RuntimeError(f"west init failed (see {logdir / 'west-init.log'})")
    rc = run(["west", "update", "--narrow", "-o=--depth=1"], cwd=ws, log=logdir / "west-update.log",
             timeout=7000)
    if rc != 0:
        raise RuntimeError(f"west update failed (see {logdir / 'west-update.log'})")


def build_item(ws: Path, item: dict, out_items: Path, logdir: Path) -> dict:
    build = ws / "build" / item["id"]
    if build.exists():
        shutil.rmtree(build)
    build.parent.mkdir(parents=True, exist_ok=True)
    sample = ws / "zephyr" / item["sample"]
    env = {"CMAKE_BUILD_PARALLEL_LEVEL": JOBS, "ZEPHYR_BASE": str(ws / "zephyr")}
    log = logdir / f"{item['id']}.log"
    rec: dict = {"item": item["id"], "status": "failed", "stage": "spdx-init"}
    if not (sample / "CMakeLists.txt").exists():
        rec["error"] = f"sample {item['sample']} not in this Zephyr tag"
        return rec
    t0 = time.time()
    rc = run(["west", "spdx", "--init", "-d", str(build)], cwd=ws, env=env, log=log)
    if rc != 0:
        rec["error"] = f"west spdx --init exit {rc}"
        return rec
    rec["stage"] = "build"
    Path(OVERLAY).write_text(OVERLAY_TEXT, encoding="utf-8")
    cmd = ["west", "build", "-b", item["board"], "-d", str(build), str(sample)]
    cmd += ["--", f"-DOVERLAY_CONFIG={OVERLAY}"] + item.get("cmake", [])
    rc = run(cmd, cwd=ws, env=env, log=log)
    if rc != 0:
        rec["error"] = f"west build exit {rc}"
        return rec
    rec["stage"] = "spdx"
    rc = run(["west", "spdx", "-d", str(build)], cwd=ws, env=env, log=log)
    if rc != 0:
        rec["error"] = f"west spdx exit {rc}"
        return rec
    out = out_items / item["id"]
    out.mkdir(parents=True, exist_ok=True)
    kept = []
    for name in ("zephyr.elf", "zephyr.bin", "zephyr.hex", "zephyr.uf2"):
        src = build / "zephyr" / name
        if src.exists():
            shutil.copyfile(src, out / name)
            kept.append(name)
    meta = build / "zephyr_meta.yml"
    if meta.exists():
        shutil.copyfile(meta, out / "zephyr_meta.yml")
        kept.append("zephyr_meta.yml")
    spdx_src = build / "spdx"
    spdx_names = []
    if spdx_src.exists():
        (out / "spdx").mkdir(exist_ok=True)
        for f in sorted(spdx_src.iterdir()):
            if f.is_file() and (f.suffix in (".spdx", ".json", ".dot") or f.name.endswith(".spdx")):
                shutil.copyfile(f, out / "spdx" / f.name)
                spdx_names.append(f.name)
    rec.update({"status": "ok", "stage": "done", "artifacts": kept, "spdx": spdx_names,
                "seconds": round(time.time() - t0, 1)})
    shutil.rmtree(build, ignore_errors=True)  # the build tree is large; the artifacts are kept
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--ws", default="/work/zephyr")
    a = ap.parse_args()
    plan = json.loads(Path(a.plan).read_text(encoding="utf-8"))
    out = Path(a.out)
    logdir = out / "logs" / f"zephyr-{a.version}"
    logdir.mkdir(parents=True, exist_ok=True)
    ws = Path(a.ws) / a.version
    ensure_workspace(a.version, ws, logdir)
    report = {"version": a.version, "items": []}
    for item in plan["items"]:
        rec = build_item(ws, item, out / "items", logdir)
        report["items"].append(rec)
        print(rec["item"], rec["status"], rec.get("error", ""), flush=True)
    (out / f"build_report-zephyr-{a.version}.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
