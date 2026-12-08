"""Baseline for corpus C: cve-bin-tool 3.4 (pip package ``cve-bin-tool``) run on the same binaries.

Runs on the Windows host from the bench venv. Its vulnerability database is kept under D: by pointing the user profile
at ``CACHE_HOME`` (cve-bin-tool caches in ``~/.cache/cve-bin-tool``). ``init_db`` fetches the database once (``-u now``,
NVD API 2.0, no OSV/Red Hat/GAD/RSD/PURL2CPE/EPSS sources). ``run`` scans each binary with ``-u never`` and asks for a
CycloneDX SBOM of the detected products; ``components`` reads that SBOM back. Nothing is written to the repository.

Known blocker (see the coordinator report): with cve-bin-tool 3.4 the NVD update stalls after its metadata call, so the
database has never been built; ``run`` fails with "Database does not exist" until ``init_db`` succeeds.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

CACHE_HOME = Path("D:/firmbom-bench/tmp/cvebin-db/home")
EXE = Path(sys.executable).parent / "cve-bin-tool.exe"
NO_SOURCES = "OSV,REDHAT,GAD,RSD,PURL2CPE,EPSS"


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env["USERPROFILE"] = str(CACHE_HOME)  # Path("~").expanduser() reads USERPROFILE on Windows
    return env


def init_db(sample: Path, work: Path) -> dict[str, Any]:
    """Fetch the cve-bin-tool database into CACHE_HOME (once). ``sample`` is any binary, only used as input."""
    CACHE_HOME.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    cmd = [str(EXE), "-u", "now", "-n", "api2", "-l", "info", "--disable-version-check", "-d", NO_SOURCES,
           "-f", "json", "-o", str(work / "init.json"), str(sample)]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=7200, env=_env())
    rec = {"exit": p.returncode, "seconds": round(time.time() - t0, 1), "stderr_tail": p.stderr[-3000:]}
    (work / "init_run.json").write_text(json.dumps(rec, indent=1), encoding="utf-8")
    return rec


def run(tool: str, binary: Path, out: Path) -> dict[str, Any]:
    if (out / "baseline_run.json").exists():
        return json.loads((out / "baseline_run.json").read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    cmd = [str(EXE), "-u", "never", "--disable-version-check", "--sbom", "cyclonedx",
           "--sbom-output", str(out / "sbom.cdx.json"), "--sbom-type", "cyclonedx", "--sbom-format", "json",
           "-f", "json", "-o", str(out / "cve.json"), str(binary)]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=900, env=_env())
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
