"""Run the official SBOM validators over scan outputs and report pass/fail per file and the sbomqs score.

Validators (none is committed; install them under ``--tools``, default ``FIRMBOM_TOOLS`` or ``D:\\firmbom-work\\tools``):

- ``cyclonedx/cyclonedx.exe validate`` (cyclonedx-cli) for CycloneDX 1.4 to 1.7 JSON;
- ``spdx-venv/Scripts/pyspdxtools`` (spdx-tools for Python, installed in its own venv) for SPDX 2.x JSON;
- ``sbomqs/sbomqs.exe score --json`` (interlynk sbomqs) for the quality score, reported for every format;
- optional: ``jre/**/java.exe`` with ``tools-java`` (``Verify``) for SPDX 2.x, when a JRE is present.

Items come either from explicit directories (``--dirs``) or from a frozen split: ``--split bench/splits/A.json``
selects the tuning items (or ``--heldout``), and ``--runs`` names the run roots that are searched for each item
(newest output wins). Nothing here runs a scan; it reads files only.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_SRC = Path(__file__).resolve().parent.parent / "src"
DEFAULT_TOOLS = Path(os.environ.get("FIRMBOM_TOOLS", r"D:\firmbom-work\tools"))
SBOM_NAMES = ("sbom.cdx.json", "sbom.spdx.json", "sbom.spdx3.json")


def _run(args: list[str], timeout: int = 600) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def validate_cyclonedx(path: Path, tools: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    spec = str(doc.get("specVersion", "1.6"))
    ver = "v" + spec.replace(".", "_")
    rc, out = _run([str(tools / "cdxcli" / "cyclonedx.exe"), "validate", "--input-file", str(path),
                    "--input-version", ver, "--fail-on-errors"])
    return {"ok": rc == 0, "detail": out.strip().splitlines()[-4:] if rc else [], "spec": spec}


def validate_spdx2(path: Path, tools: Path) -> dict[str, Any]:
    rc, out = _run([str(tools / "spdx-venv" / "Scripts" / "pyspdxtools.exe"), "-i", str(path)])
    return {"ok": rc == 0, "detail": out.strip().splitlines()[-4:] if rc else []}


def validate_tools_java(path: Path, tools: Path) -> dict[str, Any] | None:
    javas = list((tools / "jre").glob("**/bin/java.exe"))
    jars = list((tools / "spdxjava").glob("tools-java-*-jar-with-dependencies.jar"))
    if not javas or not jars:
        return None
    rc, out = _run([str(javas[0]), "-jar", str(jars[0]), "Verify", str(path)])
    errors = [ln for ln in out.splitlines() if ln.strip() and not ln.lower().startswith(("info", "log4j"))]
    bad = rc != 0 or any("error" in ln.lower() or "invalid" in ln.lower() for ln in errors)
    return {"ok": not bad, "detail": errors[-4:] if bad else []}


def sbomqs_score(path: Path, tools: Path) -> float | None:
    _, out = _run([str(tools / "sbomqs" / "sbomqs.exe"), "score", "--json", str(path)])
    start = out.find("{\n")
    while start != -1:
        try:
            data = json.loads(out[start:])
            return round(float(data["files"][0]["sbom_quality_score"]), 2)
        except (ValueError, KeyError, IndexError, TypeError):
            start = out.find("{\n", start + 1)
    return None


def schema_check(path: Path, key: str) -> dict[str, Any]:
    """The bundled published schema (firmbom.sbomtools.schemas): a second, in-process check of the same documents."""
    sys.path.insert(0, str(REPO_SRC))
    from firmbom.sbomtools import schemas

    errs = schemas.errors(key, json.loads(path.read_text(encoding="utf-8")))
    return {"ok": not errs, "detail": errs[:4]}


def check_item(item_dir: Path, tools: Path) -> dict[str, Any]:
    rec: dict[str, Any] = {"item": str(item_dir)}
    cdx = item_dir / "sbom.cdx.json"
    cdx17 = item_dir / "sbom.cdx17.json"
    spdx = item_dir / "sbom.spdx.json"
    spdx3 = item_dir / "sbom.spdx3.json"
    if cdx.exists():
        rec["cyclonedx"] = validate_cyclonedx(cdx, tools)
        rec["schema_cdx16"] = schema_check(cdx, "cyclonedx-1.6")
        rec["sbomqs_cdx"] = sbomqs_score(cdx, tools)
    if cdx17.exists():
        rec["cyclonedx17"] = validate_cyclonedx(cdx17, tools)
        rec["schema_cdx17"] = schema_check(cdx17, "cyclonedx-1.7")
        rec["sbomqs_cdx17"] = sbomqs_score(cdx17, tools)
    if spdx.exists():
        rec["spdx2"] = validate_spdx2(spdx, tools)
        rec["schema_spdx23"] = schema_check(spdx, "spdx-2.3")
        jv = validate_tools_java(spdx, tools)
        if jv is not None:
            rec["spdx2_tools_java"] = jv
        rec["sbomqs_spdx"] = sbomqs_score(spdx, tools)
    if spdx3.exists():
        rec["schema_spdx3"] = schema_check(spdx3, "spdx-3.0.1")
        rec["sbomqs_spdx3"] = sbomqs_score(spdx3, tools)
    return rec

def tuning_items(split: Path, heldout: bool) -> list[str]:
    data = json.loads(split.read_text(encoding="utf-8"))
    want = "heldout" if heldout else "tuning"
    return sorted(k for k, v in data["items"].items() if v == want)


def find_item_dirs(runs: list[Path], items: list[str]) -> list[Path]:
    """For each item name, the newest directory under any run root that holds SBOM output."""
    found: list[Path] = []
    for item in items:
        best: tuple[float, Path] | None = None
        for root in runs:
            for d in root.glob(f"*/{item}"):
                files = [d / n for n in SBOM_NAMES if (d / n).exists()]
                if not files:
                    continue
                mt = max(f.stat().st_mtime for f in files)
                if best is None or mt > best[0]:
                    best = (mt, d)
        if best is not None:
            found.append(best[1])
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dirs", nargs="*", default=[], type=Path, help="item directories holding sbom.*.json")
    ap.add_argument("--split", type=Path, help="frozen split file (bench/splits/X.json)")
    ap.add_argument("--heldout", action="store_true", help="use the held-out items instead of the tuning items")
    ap.add_argument("--runs", nargs="*", default=[], type=Path, help="run roots searched for each split item")
    ap.add_argument("--tools", type=Path, default=DEFAULT_TOOLS)
    ap.add_argument("--out", type=Path, help="write the JSON report here")
    args = ap.parse_args(argv)

    dirs = list(args.dirs)
    if args.split:
        if not args.runs:
            ap.error("--split needs --runs")
        dirs += find_item_dirs(args.runs, tuning_items(args.split, args.heldout))
    if not dirs:
        ap.error("no item directories")

    records = [check_item(d, args.tools) for d in dirs]
    report = {"items": records}
    for key in ("cyclonedx", "spdx2"):
        ok = [r for r in records if key in r]
        report[f"{key}_pass"] = sum(1 for r in ok if r[key]["ok"])
        report[f"{key}_total"] = len(ok)
    scores = [r[k] for r in records for k in ("sbomqs_cdx", "sbomqs_spdx") if r.get(k) is not None]
    report["sbomqs_mean"] = round(sum(scores) / len(scores), 2) if scores else None
    report["sbomqs_min"] = min(scores) if scores else None

    for r in records:
        parts = []
        for key in ("cyclonedx", "spdx2"):
            if key in r:
                parts.append(f"{key}={'PASS' if r[key]['ok'] else 'FAIL'}")
        for key in ("sbomqs_cdx", "sbomqs_spdx"):
            if r.get(key) is not None:
                parts.append(f"{key}={r[key]}")
        print(f"{Path(r['item']).name:32s} " + " ".join(parts))
    print(f"cyclonedx {report['cyclonedx_pass']}/{report['cyclonedx_total']}  "
          f"spdx2 {report['spdx2_pass']}/{report['spdx2_total']}  sbomqs mean {report['sbomqs_mean']} "
          f"min {report['sbomqs_min']}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    failed = any(r.get(k, {}).get("ok") is False for r in records for k in ("cyclonedx", "spdx2"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
