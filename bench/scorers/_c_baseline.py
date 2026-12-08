"""Baseline for corpus C: cve-bin-tool 3.4 (pip package ``cve-bin-tool``) run on the same binaries.

Runs on the Windows host from the bench venv. Its vulnerability database is kept under D: by pointing the user profile
at ``CACHE_HOME`` (cve-bin-tool caches in ``~/.cache/cve-bin-tool``). ``init_db`` fetches the database once (``-u now``,
NVD API 2.0, no OSV/Red Hat/GAD/RSD/PURL2CPE/EPSS sources). ``run`` scans each binary with ``-u never`` and asks for a
CycloneDX SBOM of the detected products; ``components`` reads that SBOM back. Nothing is written to the repository.

Database: with cve-bin-tool 3.4 the NVD API 2.0 update stalls after its metadata call and the json-mirror source
returned no entries (2026-12-08), so ``ensure_db`` builds an identification-only database instead: the schema
cve-bin-tool creates itself, one placeholder ``cve_severity`` row (cve-bin-tool refuses to scan with an empty
table) and no ``cve_range`` rows. Corpus C compares component identification only (name and version), which comes
from cve-bin-tool's own checkers (their version patterns and VENDOR_PRODUCT pairs), not from the database; checked
on 2026-12-08: expat, sqlite and zlib are reported with their versions. Its vulnerability output is not used.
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


PLACEHOLDER = ("CVE-0000-0000", "NONE", "placeholder row: identification-only baseline database", 0, 3, "", "NVD",
               "2026-12-08T00:00:00")


def ensure_db() -> Path:
    """Create the identification-only database (see the module docstring) if no database exists yet."""
    dbpath = CACHE_HOME / ".cache" / "cve-bin-tool" / "cve.db"
    if dbpath.exists():
        return dbpath
    CACHE_HOME.mkdir(parents=True, exist_ok=True)
    code = ("import os, sqlite3, sys\n"
            "from cve_bin_tool.cvedb import CVEDB\n"
            "db = CVEDB(); db.init_database()\n"
            "con = sqlite3.connect(db.dbpath)\n"
            "con.execute('INSERT OR REPLACE INTO cve_severity VALUES (?,?,?,?,?,?,?,?)', tuple(sys.argv[1:9]))\n"
            "con.commit(); print(db.dbpath)\n")
    subprocess.run([sys.executable, "-c", code, *map(str, PLACEHOLDER)], check=True, capture_output=True,
                   encoding="utf-8", env=_env())
    return dbpath


def run(tool: str, binary: Path, out: Path) -> dict[str, Any]:
    if (out / "baseline_run.json").exists():
        rec = json.loads((out / "baseline_run.json").read_text(encoding="utf-8"))
        if rec.get("exit") == 0 or (out / "sbom.cdx.json").exists():
            return rec
    ensure_db()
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
    # cve-bin-tool lists the scanned file itself as a component "CVEBINTOOL-<file name>": not a detection
    return [{"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl"), "cpe": c.get("cpe")}
            for c in doc.get("components") or [] if not str(c.get("name") or "").startswith("CVEBINTOOL-")]
