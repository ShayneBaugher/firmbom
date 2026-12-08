"""Baseline for corpus C: cve-bin-tool 3.4 (pip package ``cve-bin-tool``) run on the same binaries.

cve-bin-tool runs in the Linux container bench/docker/C/Dockerfile.cvebin (its database update needs 7z, which the
Windows host lacks). The database lives in the Docker volume ``firmbom-bench-cvebin-db``. ``init_db`` fetches it once
(``-u now``, default public mirror); ``run`` then scans each binary read-only with ``-u never`` and asks for a
CycloneDX SBOM of the products it detected; ``components`` reads that SBOM back. Nothing is written to the repository.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

IMAGE = "firmbom-bench-cvebin:1"
VOLUME = "firmbom-bench-cvebin-db"


def init_db(sample: Path, work: Path) -> dict[str, Any]:
    """Fetch the cve-bin-tool database into the volume (once). ``sample`` is any binary, only used as input."""
    work.mkdir(parents=True, exist_ok=True)
    cmd = ["docker", "run", "--rm", "-v", f"{VOLUME}:/root/.cache", "-v", f"{sample.parent.as_posix()}:/in:ro",
           "-v", f"{work.as_posix()}:/out", IMAGE, "-u", "now", "--disable-version-check", "-d", "OSV,REDHAT,GAD,RSD,PURL2CPE,EPSS",
           "-f", "json", "-o", "/out/init.json", f"/in/{sample.name}"]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=7200)
    rec = {"exit": p.returncode, "seconds": round(time.time() - t0, 1), "stderr_tail": p.stderr[-3000:]}
    (work / "init_run.json").write_text(json.dumps(rec, indent=1), encoding="utf-8")
    return rec


def run(tool: str, binary: Path, out: Path) -> dict[str, Any]:
    if (out / "baseline_run.json").exists():
        return json.loads((out / "baseline_run.json").read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    cmd = ["docker", "run", "--rm", "-v", f"{VOLUME}:/root/.cache", "-v", f"{binary.parent.as_posix()}:/in:ro",
           "-v", f"{out.as_posix()}:/out", IMAGE, "-u", "never", "--disable-version-check",
           "--sbom", "cyclonedx", "--sbom-output", "/out/sbom.cdx.json", "--sbom-type", "cyclonedx",
           "--sbom-format", "json", "-f", "json", "-o", "/out/cve.json", f"/in/{binary.name}"]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=900)
        code, err = p.returncode, p.stderr[-2000:]
    except subprocess.TimeoutExpired:
        code, err = -9, "timeout"
    rec = {"tool": tool, "exit": code, "seconds": round(time.time() - t0, 1), "stderr_tail": err}
    (out / "baseline_run.json").write_text(json.dumps(rec, indent=1), encoding="utf-8")
    return rec


def components(out: Path) -> list[dict[str, Any]]:
    sbom = out / "sbom.cdx.json"
    if not sbom.exists():
        return []
    doc = json.loads(sbom.read_text(encoding="utf-8"))
    return [{"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl"), "cpe": c.get("cpe")}
            for c in doc.get("components") or []]
