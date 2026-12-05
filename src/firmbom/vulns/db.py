"""The local vulnerability database: NVD CVE records with their CPE match criteria, OSV advisories (distribution
security trackers and language ecosystems), CISA's Known Exploited Vulnerabilities and FIRST's EPSS scores,
built offline into one SQLite file from downloaded feeds.

Nothing here contacts a server except :func:`fetch`, which only downloads the public feeds; nothing about a
scanned image ever leaves the machine.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import lzma
import sqlite3
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Iterator

log = logging.getLogger("firmbom.vulns")

SCHEMA_VERSION = "firmbom-vulndb/1"
SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE cve(id TEXT PRIMARY KEY, published TEXT, modified TEXT, status TEXT, description TEXT,
                 cvss3_score REAL, cvss3_vector TEXT, cvss3_severity TEXT, cvss2_score REAL, cvss2_vector TEXT,
                 cwes TEXT, kev INTEGER DEFAULT 0, kev_added TEXT, epss REAL, epss_percentile REAL);
CREATE TABLE cpe(vendor TEXT, product TEXT, cve TEXT, part TEXT, version TEXT, upd TEXT,
                 vsi TEXT, vse TEXT, vei TEXT, vee TEXT, target_sw TEXT);
CREATE TABLE osv(ecosystem TEXT, name TEXT, id TEXT, ranges TEXT, versions TEXT);
CREATE TABLE advisory(id TEXT PRIMARY KEY, aliases TEXT, summary TEXT, severity TEXT, published TEXT,
                      modified TEXT);
CREATE TABLE kfile(cve TEXT, path TEXT);
CREATE TABLE kver(cve TEXT PRIMARY KEY, data TEXT);
-- platforms a CVE is conditional on, per vulnerable product, for the CVEs that have such a condition:
-- one row per NVD configuration; platforms '' = that configuration has none (the product is affected anywhere)
CREATE TABLE env(cve TEXT, vendor TEXT, product TEXT, platforms TEXT);
"""
INDEXES = """
CREATE INDEX cpe_pv ON cpe(product, vendor);
CREATE INDEX osv_en ON osv(ecosystem, name);
CREATE INDEX kfile_cve ON kfile(cve);
CREATE INDEX env_cve ON env(cve);
"""

NVD_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
# the ecosystems a firmware image's components come from (distributions and language package managers)
DEFAULT_ECOSYSTEMS = ("Debian", "Ubuntu", "Alpine", "AlmaLinux", "Rocky Linux", "PyPI", "npm", "Go", "crates.io", "Maven", "RubyGems",
                      "Packagist", "NuGet", "Hex", "Pub", "OSS-Fuzz")


def fetch(outdir: Path, ecosystems=DEFAULT_ECOSYSTEMS, nvd: bool = True, kev: bool = True, epss: bool = True) -> list[Path]:
    """Download the public feeds into ``outdir`` (one file each). Only these public URLs are requested."""
    outdir.mkdir(parents=True, exist_ok=True)
    jobs = []
    if nvd:
        jobs.append((NVD_URL, outdir / "nvd-CVE-all.json.xz"))
    for eco in ecosystems:
        jobs.append((OSV_URL.format(eco=urllib.request.quote(eco)), outdir / f"osv-{eco}-all.zip"))
    if kev:
        jobs.append((KEV_URL, outdir / "kev.json"))
    if epss:
        jobs.append((EPSS_URL, outdir / "epss.csv.gz"))
    got = []
    for url, dest in jobs:
        tmp = dest.with_suffix(dest.suffix + ".part")
        req = urllib.request.Request(url, headers={"User-Agent": "firmbom-vulndb"})
        with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as f:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                f.write(b)
        tmp.replace(dest)
        got.append(dest)
        log.info("fetched %s", dest)
    return got


# ---------------------------------------------------------------------------------------------------------------
# NVD


def _iter_json_array(stream, key: str, chunk: int = 1 << 22) -> Iterator[dict]:
    """The objects of the array under ``key`` in a large JSON document, decoded one at a time."""
    dec = json.JSONDecoder()
    buf = ""
    marker = f'"{key}"'
    # find the array's opening bracket
    while True:
        part = stream.read(chunk)
        if not part:
            return
        buf += part
        i = buf.find(marker)
        if i >= 0:
            j = buf.find("[", i + len(marker))
            if j >= 0:
                buf = buf[j + 1:]
                break
            buf = buf[i:]  # the key is here, its array starts in the next chunk
        else:
            buf = buf[-len(marker):]
    pos = 0
    eof = False
    while True:
        while pos < len(buf) and buf[pos] in " \t\r\n,":
            pos += 1
        if pos < len(buf) and buf[pos] == "]":
            return
        try:
            obj, end = dec.raw_decode(buf, pos)
        except json.JSONDecodeError:
            if eof:
                return
            part = stream.read(chunk)
            if not part:
                eof = True
            buf = buf[pos:] + part
            pos = 0
            continue
        yield obj
        pos = end
        if pos > chunk:
            buf = buf[pos:]
            pos = 0


def _open_text(path: Path):
    if path.suffix == ".xz":
        return lzma.open(path, "rt", encoding="utf-8")
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def _split_cpe(c: str) -> list[str] | None:
    # cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
    parts = []
    cur = ""
    esc = False
    for ch in c:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            cur += ch
            esc = True
        elif ch == ":":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return parts


def _metric(item: dict, key: str) -> dict | None:
    rows = (item.get("metrics") or {}).get(key) or []
    for r in rows:
        if r.get("type") == "Primary":
            return r
    return rows[0] if rows else None


_NO_VERSION = {"", "0", "*", "-", "n/a", "unspecified", "unknown"}


def _cna_cpe_rows(item: dict, cid: str) -> list[tuple]:
    """CPE rows from the CNA's own ``affected`` data, for a CVE the NVD has not (yet) given match criteria: since
    2024 many CVEs wait months for analysis, and a CNA that states ``cpes`` and version ranges has said exactly
    what the criteria would. Only entries that name CPEs count (a vendor/product name is no CPE); the Linux kernel
    CNA is handled by its own tables."""
    rows, seen = [], set()
    for a in item.get("affected") or []:
        for d in a.get("affectedData") or []:
            if d.get("vendor") == "Linux" and d.get("product") == "Linux":
                continue
            cpes = [p for p in (_split_cpe(c) for c in d.get("cpes") or [] if isinstance(c, str)) if p and p[2] != "h"]
            if not cpes:
                continue
            for v in d.get("versions") or []:
                if not isinstance(v, dict) or v.get("status") != "affected" or v.get("versionType") == "git":
                    continue
                ver = str(v.get("version") or "")
                lt, le = str(v.get("lessThan") or ""), str(v.get("lessThanOrEqual") or "")
                lt = "" if lt.lower() in _NO_VERSION else lt
                le = "" if le.lower() in _NO_VERSION else le
                if lt or le:
                    start = None if ver.lower() in _NO_VERSION else ver
                    spec = (start, None, le or None, lt or None, "*")
                elif ver.lower() not in _NO_VERSION and not ver.startswith("<"):
                    spec = (None, None, None, None, ver)
                else:
                    continue
                for p in cpes:
                    row = (p[3], p[4], cid, p[2], spec[4], p[6], spec[0], spec[1], spec[2], spec[3], p[10])
                    if row not in seen:
                        seen.add(row)
                        rows.append(row)
    return rows


def _nvd_rows(item: dict):
    cid = item.get("id")
    desc = next((d.get("value") for d in item.get("descriptions") or [] if d.get("lang") == "en"), "")
    m3 = _metric(item, "cvssMetricV31") or _metric(item, "cvssMetricV30") or _metric(item, "cvssMetricV40")
    m2 = _metric(item, "cvssMetricV2")
    d3 = (m3 or {}).get("cvssData") or {}
    d2 = (m2 or {}).get("cvssData") or {}
    cwes = sorted({d.get("value") for w in item.get("weaknesses") or [] for d in w.get("description") or []
                   if str(d.get("value", "")).startswith("CWE-")})
    cve = (cid, item.get("published"), item.get("lastModified"), item.get("vulnStatus"), desc,
           d3.get("baseScore"), d3.get("vectorString"), d3.get("baseSeverity") or (m3 or {}).get("baseSeverity"),
           d2.get("baseScore"), d2.get("vectorString"), ",".join(cwes))
    cpes = []
    seen = set()
    for conf in item.get("configurations") or []:
        for node in conf.get("nodes") or []:
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue  # a platform the vulnerable software runs on, not the vulnerable software
                p = _split_cpe(m.get("criteria") or "")
                if p is None or p[2] == "h":
                    continue
                row = (p[3], p[4], cid, p[2], p[5], p[6], m.get("versionStartIncluding"),
                       m.get("versionStartExcluding"), m.get("versionEndIncluding"), m.get("versionEndExcluding"),
                       p[10])
                if row not in seen:
                    seen.add(row)
                    cpes.append(row)
    if not cpes:
        cpes = _cna_cpe_rows(item, cid)
    # the Linux kernel CNA names the source files a fix touches (kernel configuration VEX needs them)
    kfiles = sorted({(cid, p) for a in item.get("affected") or [] for d in a.get("affectedData") or []
                     if d.get("vendor") == "Linux" and d.get("product") == "Linux"
                     for p in d.get("programFiles") or [] if isinstance(p, str) and p})
    # and the releases it affects, stable branches included (often before the NVD has analysed the CVE)
    # (one block says where the bug is from mainline on, another lists stable releases a backport broke)
    blocks = []
    for a in item.get("affected") or []:
        for d in a.get("affectedData") or []:
            if d.get("vendor") != "Linux" or d.get("product") != "Linux":
                continue
            vs = [{k: e[k] for k in ("version", "lessThan", "lessThanOrEqual", "status") if e.get(k)}
                  for e in d.get("versions") or [] if e.get("versionType") != "git" and e.get("version")]
            block = {"default": d.get("defaultStatus") or "unaffected", "versions": vs}
            if vs and block not in blocks:
                blocks.append(block)
    kver = [(cid, json.dumps({"blocks": blocks}, sort_keys=True, separators=(",", ":")))] if blocks else []
    return cve, cpes, kfiles, kver


def _nvd_env(item: dict) -> list[tuple]:
    """(cve, vendor, product, platforms) rows: what each vulnerable product must be running on, per NVD
    configuration ("cpe:... vulnerable" AND "cpe:... not vulnerable": the second is the platform). Only for a
    CVE with at least one such condition; its unconditional configurations are kept too (platforms ''), so a
    product with one of those is known to be affected anywhere."""
    cid = item.get("id")
    rows: set[tuple] = set()
    conditional = False
    for conf in item.get("configurations") or []:
        vuln: set[tuple[str, str]] = set()
        plat: set[str] = set()
        clean = True
        for node in conf.get("nodes") or []:
            if node.get("negate"):
                clean = False  # "not running on X": not modelled, so this configuration conditions nothing
                continue
            for m in node.get("cpeMatch") or []:
                p = _split_cpe(m.get("criteria") or "")
                if p is None:
                    continue
                if m.get("vulnerable"):
                    if p[2] != "h":
                        vuln.add((p[3], p[4]))
                else:
                    plat.add(f"{p[2]}:{p[3]}:{p[4]}")
        cond = clean and plat and str(conf.get("operator") or "").upper() == "AND"
        conditional = conditional or bool(cond and vuln)
        for v, pr in vuln:
            rows.add((cid, v, pr, ",".join(sorted(plat)) if cond else ""))
    return sorted(rows) if conditional else []


# ---------------------------------------------------------------------------------------------------------------
# OSV


def _osv_rows(rec: dict):
    """(advisory row, affected rows) of one OSV record."""
    rid = rec.get("id")
    if not rid or rec.get("withdrawn"):
        return None, []
    aliases = sorted({a for a in [rid, *(rec.get("aliases") or []), *(rec.get("upstream") or [])]
                      if str(a).startswith("CVE-")})
    sev = next((s.get("score") for s in rec.get("severity") or [] if s.get("type", "").startswith("CVSS")), None)
    summary = (rec.get("summary") or rec.get("details") or "")[:500]
    rows = []
    for a in rec.get("affected") or []:
        pkg = a.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not name:
            continue
        ranges = [{"type": r.get("type"), "events": r.get("events") or []} for r in a.get("ranges") or []
                  if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        # the explicit version list repeats what an ECOSYSTEM or SEMVER range already says; it is kept only
        # where no such range exists (records with GIT ranges alone)
        versions = [] if ranges else (a.get("versions") or [])
        if not ranges and not versions:
            continue
        rows.append((eco, name, rid, json.dumps(ranges, sort_keys=True, separators=(",", ":")),
                     json.dumps(versions, separators=(",", ":")) if versions else ""))
    if not rows:
        return None, []
    return (rid, ",".join(aliases), summary, sev, rec.get("published"), rec.get("modified")), rows


def build(out: Path, nvd: list[Path] = (), osv: list[Path] = (), kev: Path | None = None,
          epss: Path | None = None, progress=None) -> dict[str, int]:
    """Write the database to ``out`` (replaced) from the given feed files."""
    tmp = out.with_suffix(out.suffix + ".part")
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(tmp)
    con.executescript(SCHEMA)
    counts = {"cve": 0, "cpe": 0, "kfile": 0, "env": 0, "osv": 0, "kev": 0, "epss": 0}
    meta = {"schema": SCHEMA_VERSION}
    for path in nvd:
        with _open_text(Path(path)) as f:
            head = f.read(600)
            ts = None
            try:
                ts = json.loads(head.split('"cve_items"')[0].rstrip().rstrip(",") + "}").get("timestamp")
            except (ValueError, IndexError):
                pass
            if ts:
                meta[f"nvd:{Path(path).name}"] = ts
        with _open_text(Path(path)) as f:
            batch_c, batch_p, batch_k, batch_v = [], [], [], []
            for item in _iter_json_array(f, "cve_items"):
                if (item.get("vulnStatus") or "").lower() == "rejected":
                    continue
                c, p, k, kv = _nvd_rows(item)
                e = _nvd_env(item)
                if e:
                    con.executemany("INSERT INTO env VALUES (?,?,?,?)", e)
                    counts["env"] += len(e)
                batch_v.extend(kv)
                batch_c.append(c)
                batch_p.extend(p)
                batch_k.extend(k)
                if len(batch_c) >= 5000:
                    con.executemany("INSERT OR REPLACE INTO cve(id,published,modified,status,description,cvss3_score,"
                                    "cvss3_vector,cvss3_severity,cvss2_score,cvss2_vector,cwes) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                                    batch_c)
                    con.executemany("INSERT INTO cpe VALUES (?,?,?,?,?,?,?,?,?,?,?)", batch_p)
                    con.executemany("INSERT INTO kfile VALUES (?,?)", batch_k)
                    con.executemany("INSERT OR REPLACE INTO kver VALUES (?,?)", batch_v)
                    counts["cve"] += len(batch_c)
                    counts["cpe"] += len(batch_p)
                    counts["kfile"] += len(batch_k)
                    batch_c, batch_p, batch_k, batch_v = [], [], [], []
                    if progress:
                        progress(f"nvd {counts['cve']} CVEs")
            con.executemany("INSERT OR REPLACE INTO cve(id,published,modified,status,description,cvss3_score,"
                            "cvss3_vector,cvss3_severity,cvss2_score,cvss2_vector,cwes) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            batch_c)
            con.executemany("INSERT INTO cpe VALUES (?,?,?,?,?,?,?,?,?,?,?)", batch_p)
            con.executemany("INSERT INTO kfile VALUES (?,?)", batch_k)
            con.executemany("INSERT OR REPLACE INTO kver VALUES (?,?)", batch_v)
            counts["cve"] += len(batch_c)
            counts["cpe"] += len(batch_p)
            counts["kfile"] += len(batch_k)
    for path in osv:
        path = Path(path)
        n = 0
        with zipfile.ZipFile(path) as z:
            for name in sorted(z.namelist()):
                if not name.endswith(".json"):
                    continue
                try:
                    rec = json.loads(z.read(name))
                except ValueError:
                    continue
                adv, rows = _osv_rows(rec)
                if rows:
                    con.execute("INSERT OR REPLACE INTO advisory VALUES (?,?,?,?,?,?)", adv)
                    con.executemany("INSERT INTO osv VALUES (?,?,?,?,?)", rows)
                    n += len(rows)
        counts["osv"] += n
        meta[f"osv:{path.name}"] = str(n)
        if progress:
            progress(f"osv {path.name}: {n}")
    if kev:
        data = json.loads(Path(kev).read_text(encoding="utf-8"))
        rows = [(v.get("dateAdded"), v.get("cveID")) for v in data.get("vulnerabilities") or [] if v.get("cveID")]
        for added, cid in rows:
            con.execute("INSERT OR IGNORE INTO cve(id) VALUES (?)", (cid,))
        con.executemany("UPDATE cve SET kev=1, kev_added=? WHERE id=?", rows)
        counts["kev"] = len(rows)
        meta["kev"] = str(data.get("catalogVersion") or data.get("dateReleased") or "")
    if epss:
        with gzip.open(epss, "rt", encoding="utf-8") if str(epss).endswith(".gz") else open(epss, encoding="utf-8") as f:
            first = f.readline()
            if first.startswith("#"):
                meta["epss"] = first.strip("#\n ")
            else:
                f = io.StringIO(first + f.read())
            rows = []
            for r in csv.DictReader(f):
                try:
                    rows.append((float(r["epss"]), float(r["percentile"]), r["cve"]))
                except (KeyError, ValueError):
                    continue
        con.executemany("UPDATE cve SET epss=?, epss_percentile=? WHERE id=?", rows)
        counts["epss"] = len(rows)
    con.executescript(INDEXES)
    con.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", sorted(meta.items()))
    con.commit()
    con.close()
    tmp.replace(out)
    return counts


def open_db(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)
    row = con.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
    if not row or row[0] != SCHEMA_VERSION:
        con.close()
        raise ValueError(f"{path}: not a {SCHEMA_VERSION} database")
    return con


def meta(con: sqlite3.Connection) -> dict[str, Any]:
    return dict(con.execute("SELECT key, value FROM meta ORDER BY key").fetchall())
