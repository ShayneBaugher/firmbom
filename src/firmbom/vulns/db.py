"""The local vulnerability database: NVD CVE records with their CPE match criteria, OSV advisories (distribution
security trackers and language ecosystems), CISA's Known Exploited Vulnerabilities and FIRST's EPSS scores,
built offline into one SQLite file from downloaded feeds.

Nothing here contacts a server except :func:`fetch`, which only downloads the public feeds; nothing about a
scanned image ever leaves the machine.
"""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import logging
import re
import shutil
import tempfile
from contextlib import closing
import lzma
import sqlite3
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Iterator

log = logging.getLogger("firmbom.vulns")

# Tables added after the first build of schema /1 are optional: a database without them still opens and matches
# (the matcher checks for each one), so an older file keeps working until it is rebuilt.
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
CREATE TABLE cpe_platform(cve TEXT, vendor TEXT, product TEXT, platforms TEXT);
-- platforms a CVE is conditional on, per vulnerable product, for the CVEs that have such a condition:
-- one row per NVD configuration; platforms '' = that configuration has none (the product is affected anywhere)
CREATE TABLE env(cve TEXT, vendor TEXT, product TEXT, platforms TEXT);
CREATE TABLE kevx(cve TEXT PRIMARY KEY, due TEXT, ransomware TEXT);
CREATE TABLE exploit(cve TEXT, source TEXT, ref TEXT, title TEXT);
CREATE TABLE eol(product TEXT, cycle TEXT, eol_from TEXT, release_date TEXT, latest TEXT, PRIMARY KEY(product, cycle));
"""
INDEXES = """
CREATE INDEX cpe_pv ON cpe(product, vendor);
CREATE INDEX cpe_platform_cve ON cpe_platform(cve);
CREATE INDEX env_cve ON env(cve);
CREATE INDEX osv_en ON osv(ecosystem, name);
CREATE INDEX kfile_cve ON kfile(cve);
CREATE INDEX exploit_cve ON exploit(cve);
"""

NVD_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"  # FIRST's EPSS daily scores (gzipped CSV)
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
EOL_URL = "https://endoflife.date/api/v1/products/{product}"
# CVE List V5 (the CVE Project): the latest release's daily full bundle, one zip of every CVE record
CVE5_RELEASE_API = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
CVE5_ASSET = re.compile(r"_all_CVEs_at_midnight\.zip(?:\.zip)?$")
CVE5_SCHEMA = """
CREATE TABLE cve5(cve TEXT PRIMARY KEY, state TEXT, assigner TEXT, published TEXT, modified TEXT,
                  description TEXT, cvss_score REAL, cvss_vector TEXT, cvss_severity TEXT, cvss_source TEXT,
                  cwes TEXT);
CREATE TABLE cve5_affected(cve TEXT, source TEXT, org TEXT, vendor TEXT, product TEXT, cpe_vendor TEXT,
                           cpe_product TEXT, via TEXT, default_status TEXT, versions TEXT, package TEXT,
                           collection TEXT);
CREATE INDEX cve5_aff_cpe ON cve5_affected(cpe_product, cpe_vendor);
"""
# the ecosystems a firmware image's components come from (distributions and language package managers)
DEFAULT_ECOSYSTEMS = ("Debian", "Ubuntu", "Alpine", "AlmaLinux", "Rocky Linux", "PyPI", "npm", "Go", "crates.io", "Maven", "RubyGems",
                      "Packagist", "NuGet", "Hex", "Pub", "OSS-Fuzz")
_DATA = Path(__file__).resolve().parent.parent / "data"


def eol_products() -> dict[str, str]:
    """Component names (CPE product or package name) -> endoflife.date product id (data/eol_products.json)."""
    raw = json.loads((_DATA / "eol_products.json").read_text(encoding="utf-8"))
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def _today() -> str:
    return dt.datetime.now(dt.timezone.utc).date().isoformat()


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "firmbom-vulndb"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def fetch(outdir: Path, ecosystems=DEFAULT_ECOSYSTEMS, nvd: bool = True, kev: bool = True, epss: bool = True,
          exploitdb: bool = True, msf: bool = True, eol: bool = True, cve5: bool = False) -> list[Path]:
    """Download the public feeds into ``outdir`` (one file each) and record each one's URL and retrieval date in
    ``outdir/manifest.json``; the build copies them into the database with each file's sha256. ``cve5`` adds the
    CVE List V5 bundle of the latest release (about 0.7 GB; the release is found through the GitHub API)."""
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
    if exploitdb:
        jobs.append((EXPLOITDB_URL, outdir / "files_exploits.csv"))
    if msf:
        jobs.append((MSF_URL, outdir / "modules_metadata_base.json"))
    if cve5:
        rel = json.loads(_get(CVE5_RELEASE_API).decode("utf-8"))
        asset = next((a for a in rel.get("assets") or [] if CVE5_ASSET.search(a.get("name") or "")), None)
        if asset is None or not asset.get("browser_download_url"):
            raise OSError("the latest CVE List V5 release has no full bundle")
        jobs.append((asset["browser_download_url"], outdir / f"cve5-{asset['name']}"))
    got = []
    urls = {}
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
        urls[dest.name] = url
        log.info("fetched %s", dest)
    if eol:
        # only the products the reviewed table maps components to (one small API document each)
        products = {}
        for product in sorted(set(eol_products().values())):
            body = json.loads(_get(EOL_URL.format(product=urllib.request.quote(product))).decode("utf-8"))
            res = body.get("result") or {}
            products[product] = {"releases": [
                {"name": r.get("name"), "releaseDate": r.get("releaseDate"), "eolFrom": r.get("eolFrom"),
                 "latest": {"name": (r.get("latest") or {}).get("name")}}
                for r in res.get("releases") or [] if r.get("name")]}
        dest = outdir / "eol.json"
        dest.write_text(json.dumps(products, sort_keys=True, indent=1), encoding="utf-8")
        got.append(dest)
        urls[dest.name] = " ".join(EOL_URL.format(product=p) for p in sorted(products))
    _write_manifest(outdir, got, urls)
    return got


def _write_manifest(outdir: Path, files: list[Path], urls: dict[str, str]) -> None:
    mf = outdir / "manifest.json"
    man = json.loads(mf.read_text(encoding="utf-8")) if mf.exists() else {}
    today = _today()
    for p in files:
        man[p.name] = {"url": urls.get(p.name), "retrieved": today}
    mf.write_text(json.dumps(man, sort_keys=True, indent=1), encoding="utf-8")


def _provenance(path: Path, rows: int) -> str:
    """The meta value recorded for one feed: its URL and retrieval date (from manifest.json beside it, when
    fetched by firmbom), and its sha256 and size as built."""
    p = Path(path)
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    man: dict[str, Any] = {}
    mf = p.parent / "manifest.json"
    if mf.exists():
        try:
            man = json.loads(mf.read_text(encoding="utf-8")).get(p.name) or {}
        except ValueError:
            man = {}
    return json.dumps({"url": man.get("url"), "retrieved": man.get("retrieved"), "sha256": h.hexdigest(),
                       "bytes": p.stat().st_size, "rows": rows}, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------------------------------------------
# NVD


def _iter_json_array(stream, chunk: int = 1 << 22) -> Iterator[dict]:
    """Stream records from either of the supported NVD feed envelopes."""
    decoder = json.JSONDecoder()
    header = stream.read(chunk)
    marker = re.search(r'"(cve_items|vulnerabilities)"\s*:\s*\[', header)
    if not marker:
        raise ValueError("unrecognized NVD feed envelope")
    official = marker.group(1) == "vulnerabilities"
    buf = header[marker.end():]
    pos = 0
    separator = False
    after_comma = False
    while True:
        while pos < len(buf) and buf[pos].isspace():
            pos += 1
        if pos == len(buf):
            buf = stream.read(chunk)
            pos = 0
            if not buf:
                raise ValueError("incomplete NVD array")
            continue
        if buf[pos] == "]":
            if after_comma:
                raise ValueError("trailing comma in NVD array")
            tail = buf[pos + 1:] + stream.read(chunk)
            if stream.read(1):
                raise ValueError("oversized NVD feed trailer")
            decoder.decode(header[:marker.end()] + "]" + tail)
            return
        if separator:
            if buf[pos] != ",":
                raise ValueError("missing NVD record separator")
            separator = False
            after_comma = True
            pos += 1
            continue
        try:
            obj, end = decoder.raw_decode(buf, pos)
        except json.JSONDecodeError as exc:
            more = stream.read(chunk)
            if not more:
                raise ValueError("incomplete or invalid NVD record") from exc
            buf = buf[pos:] + more
            pos = 0
            continue
        if official and isinstance(obj, dict):
            obj = obj.get("cve")
        if not isinstance(obj, dict) or not isinstance(obj.get("id"), str) or not obj["id"]:
            raise ValueError("NVD record has no CVE identifier")
        yield obj
        pos = end
        separator = True
        after_comma = False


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
                # "*" as the upper bound is an open range ("this version and every later one"), not an exact version
                open_end = "*" in (lt.strip(), le.strip())
                lt = "" if lt.lower() in _NO_VERSION else lt
                le = "" if le.lower() in _NO_VERSION else le
                if open_end and not (lt or le):
                    if ver.lower() in _NO_VERSION or ver.startswith("<"):
                        continue  # every version: too broad to report, as an NVD criterion with no bound
                    spec = (ver, None, None, None, "*")
                elif lt or le:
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
    platforms: dict[tuple[str, str], set[str]] = {}  # (vendor, product) -> platform alternatives; "" = any
    for conf in item.get("configurations") or []:
        nodes = conf.get("nodes") or []
        # an AND configuration: the vulnerable software only when running on one of the platforms listed
        # beside it ("curl on Windows"); the platform entries are the non-vulnerable criteria
        plat = sorted({":".join(q[2:5]) for node in nodes if not node.get("negate") for m in node.get("cpeMatch") or []
                       if not m.get("vulnerable") for q in [_split_cpe(m.get("criteria") or "")] if q is not None}) \
            if (conf.get("operator") or "").upper() == "AND" and len(nodes) > 1 else []
        for node in nodes:
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue  # a platform the vulnerable software runs on, not the vulnerable software
                p = _split_cpe(m.get("criteria") or "")
                if p is None or p[2] == "h":
                    continue
                platforms.setdefault((p[3], p[4]), set()).update(plat or [""])
                row = (p[3], p[4], cid, p[2], p[5], p[6], m.get("versionStartIncluding"),
                       m.get("versionStartExcluding"), m.get("versionEndIncluding"), m.get("versionEndExcluding"),
                       p[10])
                if row not in seen:
                    seen.add(row)
                    cpes.append(row)
    # recorded only where every configuration naming the software restricts the platform
    cplat = [(cid, v, p, ",".join(sorted(ps))) for (v, p), ps in sorted(platforms.items()) if "" not in ps]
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
    return cve, cpes, kfiles, kver, cplat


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
        raw_ranges = a.get("ranges") or []
        ranges = [{"type": r.get("type"), "events": r.get("events") or []} for r in raw_ranges
                  if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        # Explicit releases can extend the range, and are often the only release evidence in GIT-only entries.
        versions = a.get("versions") or []
        # A repository range supplies no version verdict. Prefer applicable release ranges when present.
        unsupported = [{"type": r.get("type"), "events": []} for r in raw_ranges
                       if r.get("type") not in ("ECOSYSTEM", "SEMVER") and (r.get("type") != "GIT" or not ranges)]
        ranges.extend(unsupported)
        if not ranges and not versions:
            continue
        rows.append((eco, name, rid, json.dumps(ranges, sort_keys=True, separators=(",", ":")),
                     json.dumps(versions, separators=(",", ":")) if versions else ""))
    if not rows:
        return None, []
    return (rid, ",".join(aliases), summary, sev, rec.get("published"), rec.get("modified")), rows


# ---------------------------------------------------------------------------------------------------------------
# CVE List V5 (V3): the CNA's and CISA's (ADP) affected version ranges, for CVEs the NVD has no configuration for


def _cve5_product_map() -> dict[str, str]:
    """CNA free-text "vendor|product" -> CPE "vendor:product", reviewed by hand (data/cve5_product_map.json).
    Only entries with no CPE of their own use it; there is no fuzzy matching."""
    raw = json.loads((_DATA / "cve5_product_map.json").read_text(encoding="utf-8"))
    return {k.lower(): v for k, v in raw.items() if not k.startswith("_") and ":" in v}


def _cve5_archive(path: Path, scratch: Path) -> zipfile.ZipFile:
    """The per-CVE archive. The release bundle nests it as cves.zip: that member is copied to the scratch directory
    (streamed, so memory stays bounded) and opened from there. A bare per-CVE archive is read as it is."""
    outer = zipfile.ZipFile(path)
    if "cves.zip" not in outer.namelist():
        return outer
    inner_path = scratch / "cves.zip"
    with outer.open("cves.zip") as src, open(inner_path, "wb") as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
    outer.close()
    return zipfile.ZipFile(inner_path)


def _cve5_rows(rec: dict, product_map: dict[str, str]):
    """(cve5 row, affected rows) of one CVE List V5 record: the CNA's container and CISA's ADP container (the
    "CISA-ADP" provider). A record that is not PUBLISHED gives (None, [])."""
    md = rec.get("cveMetadata") or {}
    cid = md.get("cveId")
    if not isinstance(cid, str) or md.get("state") != "PUBLISHED":
        return None, []
    cont = rec.get("containers") or {}
    cna = cont.get("cna") or {}
    cna_org = (cna.get("providerMetadata") or {}).get("shortName") or ""
    adp = [a for a in cont.get("adp") or [] if isinstance(a, dict)
           and (a.get("providerMetadata") or {}).get("shortName") == "CISA-ADP"]
    sources = [("CISA ADP", "CISA-ADP", a) for a in adp] + [("CNA", cna_org, cna)]  # CISA's CVSS first
    desc = next((d.get("value") for d in cna.get("descriptions") or []
                 if isinstance(d, dict) and d.get("lang") == "en"), "") or ""
    cvss = None
    for label, _org, c in sources:
        for m in c.get("metrics") or []:
            for key in ("cvssV3_1", "cvssV3_0"):
                d = m.get(key) if isinstance(m, dict) else None
                if isinstance(d, dict) and isinstance(d.get("baseScore"), (int, float)) and cvss is None:
                    cvss = (float(d["baseScore"]), d.get("vectorString"),
                            (d.get("baseSeverity") or "").lower() or None, label)
    cwes = sorted({d["cweId"] for _l, _o, c in sources for pt in c.get("problemTypes") or []
                   for d in (pt.get("descriptions") or []) if isinstance(d, dict)
                   and str(d.get("cweId", "")).startswith("CWE-")})
    row = (cid, "PUBLISHED", md.get("assignerShortName"), md.get("datePublished"), md.get("dateUpdated"),
           desc[:500], cvss[0] if cvss else None, cvss[1] if cvss else None, cvss[2] if cvss else None,
           cvss[3] if cvss else None, ",".join(cwes))
    aff = []
    for label, org, c in sources:
        for a in c.get("affected") or []:
            if not isinstance(a, dict):
                continue
            vendor, product = str(a.get("vendor") or ""), str(a.get("product") or "")
            pairs = sorted({(p[3], p[4]) for x in a.get("cpes") or [] if isinstance(x, str)
                            for p in [_split_cpe(x)] if p is not None})
            via = "cpe" if pairs else None
            if not pairs and product_map.get(f"{vendor}|{product}".lower()):
                pairs = [tuple(product_map[f"{vendor}|{product}".lower()].split(":", 1))]
                via = "map"
            default = a.get("defaultStatus") or ""
            versions = json.dumps(a.get("versions") or [], sort_keys=True, separators=(",", ":"))
            pkg, coll = a.get("packageName") or "", a.get("collectionURL") or ""
            for cv, cp in pairs or [(None, None)]:
                aff.append((cid, label, org, vendor, product, cv, cp, via, default, versions, pkg, coll))
    return row, aff


def _ingest_cve5(con, path: Path, scratch: Path, progress=None) -> dict[str, Any]:
    """Load the CVE List V5 bundle into cve5 and cve5_affected, one record at a time (bounded memory); records
    are read in name order, so the tables are the same on every build."""
    con.executescript(CVE5_SCHEMA)
    product_map = _cve5_product_map()
    zf = _cve5_archive(path, scratch)
    try:
        names = sorted(n for n in zf.namelist() if re.search(r"(^|/)CVE-\d{4}-\d+\.json$", n))
        rows, aff, skipped, n_rows, n_aff = [], [], 0, 0, 0
        for name in names:
            try:
                rec = json.loads(zf.read(name))
            except ValueError:
                skipped += 1
                continue
            if not isinstance(rec, dict):
                skipped += 1
                continue
            row, a = _cve5_rows(rec, product_map)
            if row is None:
                continue
            rows.append(row)
            aff.extend(a)
            if len(rows) >= 5000:
                con.executemany("INSERT INTO cve5 VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
                con.executemany("INSERT INTO cve5_affected VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", aff)
                n_rows, n_aff = n_rows + len(rows), n_aff + len(aff)
                rows, aff = [], []
                if progress:
                    progress(f"cve5 {n_rows} records")
        con.executemany("INSERT INTO cve5 VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
        con.executemany("INSERT INTO cve5_affected VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", aff)
    finally:
        zf.close()
    return {"cve5": n_rows + len(rows), "cve5_affected": n_aff + len(aff), "skipped": skipped,
            "files": len(names)}


def extend(db: Path, cve5: Path) -> dict[str, Any]:
    """Add the CVE List V5 tables to an existing database (replaced atomically), keeping everything else. The
    result is the same as a build with the bundle, for the tables the bundle fills."""
    db = Path(db)
    with tempfile.TemporaryDirectory(prefix=".firmbom-vulndb-", dir=db.absolute().parent) as scratch:
        tmp = Path(scratch) / "vulndb.sqlite"
        shutil.copyfile(db, tmp)
        with closing(sqlite3.connect(tmp)) as con:
            con.execute("DROP TABLE IF EXISTS cve5_affected")
            con.execute("DROP TABLE IF EXISTS cve5")
            info = _ingest_cve5(con, Path(cve5), Path(scratch))
            con.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", sorted(_cve5_meta(Path(cve5), info).items()))
            con.commit()
        tmp.replace(db)
    return info


def _cve5_meta(path: Path, info: dict[str, Any]) -> dict[str, str]:
    """The meta entries for the bundle: its provenance (URL, retrieval date, sha256, size) and what was skipped."""
    return {f"source:{path.name}": _provenance(path, info["cve5"]), "cve5:skipped": str(info["skipped"])}


def build(out: Path, nvd: list[Path] = (), osv: list[Path] = (), kev: Path | None = None,
          epss: Path | None = None, progress=None, exploitdb: Path | None = None, msf: Path | None = None,
          eol: Path | None = None, cve5: Path | None = None) -> dict[str, int]:
    """Write the database to ``out`` (replaced) from the given feed files."""
    out = Path(out)
    # Build next to the destination for atomic replacement, with independent paths for concurrent builds.
    with tempfile.TemporaryDirectory(prefix=".firmbom-vulndb-", dir=out.absolute().parent) as scratch:
        tmp = Path(scratch) / "vulndb.sqlite"
        with closing(sqlite3.connect(tmp)) as con:
            counts = _populate(con, nvd, osv, kev, epss, progress, exploitdb, msf, eol, cve5=cve5,
                               scratch=Path(scratch))
        tmp.replace(out)
    return counts


def _populate(con, nvd, osv, kev, epss, progress, exploitdb=None, msf=None, eol=None, cve5=None,
              scratch=None) -> dict[str, int]:
    con.executescript(SCHEMA)
    counts = {"cve": 0, "cpe": 0, "kfile": 0, "env": 0, "osv": 0, "kev": 0, "epss": 0, "exploit": 0, "eol": 0}
    meta = {"schema": SCHEMA_VERSION}
    # the feed files' provenance (URL, retrieval date, sha256, size, rows), written once per feed
    prov: dict[str, str] = {}
    for path in nvd:
        before = counts["cve"]
        with _open_text(Path(path)) as f:
            head = f.read(600)
            ts = None
            try:
                ts = json.loads(re.split(r'"(?:cve_items|vulnerabilities)"', head, maxsplit=1)[0].rstrip().rstrip(",") + "}").get("timestamp")
            except (ValueError, IndexError):
                pass
            if ts:
                meta[f"nvd:{Path(path).name}"] = ts
        with _open_text(Path(path)) as f:
            batch_c, batch_p, batch_k, batch_v, batch_pl, batch_e = [], [], [], [], [], []
            for item in _iter_json_array(f):
                if (item.get("vulnStatus") or "").lower() == "rejected":
                    continue
                c, p, k, kv, pl = _nvd_rows(item)
                batch_v.extend(kv)
                batch_pl.extend(pl)
                batch_e.extend(_nvd_env(item))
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
                    con.executemany("INSERT INTO cpe_platform VALUES (?,?,?,?)", batch_pl)
                    con.executemany("INSERT INTO env VALUES (?,?,?,?)", batch_e)
                    counts["cve"] += len(batch_c)
                    counts["cpe"] += len(batch_p)
                    counts["kfile"] += len(batch_k)
                    counts["env"] += len(batch_e)
                    batch_c, batch_p, batch_k, batch_v, batch_pl, batch_e = [], [], [], [], [], []
                    if progress:
                        progress(f"nvd {counts['cve']} CVEs")
            con.executemany("INSERT OR REPLACE INTO cve(id,published,modified,status,description,cvss3_score,"
                            "cvss3_vector,cvss3_severity,cvss2_score,cvss2_vector,cwes) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            batch_c)
            con.executemany("INSERT INTO cpe VALUES (?,?,?,?,?,?,?,?,?,?,?)", batch_p)
            con.executemany("INSERT INTO kfile VALUES (?,?)", batch_k)
            con.executemany("INSERT OR REPLACE INTO kver VALUES (?,?)", batch_v)
            con.executemany("INSERT INTO cpe_platform VALUES (?,?,?,?)", batch_pl)
            con.executemany("INSERT INTO env VALUES (?,?,?,?)", batch_e)
            counts["cve"] += len(batch_c)
            counts["cpe"] += len(batch_p)
            counts["kfile"] += len(batch_k)
            counts["env"] += len(batch_e)
        if counts["cve"] == before:
            raise ValueError(f"{path}: no usable CVE records")
        prov[f"source:{Path(path).name}"] = _provenance(Path(path), counts["cve"] - before)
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
        prov[f"source:{path.name}"] = _provenance(path, n)
        if progress:
            progress(f"osv {path.name}: {n}")
    if not (counts["cve"] or counts["osv"]):
        raise ValueError("no usable NVD or OSV records")
    if kev:
        data = json.loads(Path(kev).read_text(encoding="utf-8"))
        vulns = [v for v in data.get("vulnerabilities") or [] if v.get("cveID")]
        rows = [(v.get("dateAdded"), v.get("cveID")) for v in vulns]
        for added, cid in rows:
            con.execute("INSERT OR IGNORE INTO cve(id) VALUES (?)", (cid,))
        con.executemany("UPDATE cve SET kev=1, kev_added=? WHERE id=?", rows)
        # the catalogue's due date and ransomware flag (the same entries, one row each)
        con.executemany("INSERT OR REPLACE INTO kevx VALUES (?,?,?)",
                        sorted({(v["cveID"], v.get("dueDate") or "", v.get("knownRansomwareCampaignUse") or "")
                                for v in vulns}))
        counts["kev"] = len(rows)
        meta["kev"] = str(data.get("catalogVersion") or data.get("dateReleased") or "")
        prov[f"source:{Path(kev).name}"] = _provenance(Path(kev), len(rows))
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
        prov[f"source:{Path(epss).name}"] = _provenance(Path(epss), len(rows))
    if exploitdb:
        # public exploit records naming a CVE (ExploitDB's files_exploits.csv: the "codes" column)
        rows = set()
        with open(exploitdb, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                for code in (r.get("codes") or "").split(";"):
                    code = code.strip()
                    if code.startswith("CVE-"):
                        rows.add((code, "exploitdb", str(r.get("id") or ""), (r.get("description") or "")[:200]))
        con.executemany("INSERT INTO exploit VALUES (?,?,?,?)", sorted(rows))
        counts["exploit"] += len(rows)
        prov[f"source:{Path(exploitdb).name}"] = _provenance(Path(exploitdb), len(rows))
    if msf:
        # Metasploit modules: the CVE references of each module's metadata
        data = json.loads(Path(msf).read_text(encoding="utf-8"))
        rows = set()
        for key, mod in data.items():
            if not isinstance(mod, dict):
                continue
            name = mod.get("fullname") or key
            for ref in mod.get("references") or []:
                if isinstance(ref, str) and ref.startswith("CVE-"):
                    rows.add((ref, "metasploit", name, str(mod.get("name") or "")[:200]))
        con.executemany("INSERT INTO exploit VALUES (?,?,?,?)", sorted(rows))
        counts["exploit"] += len(rows)
        prov[f"source:{Path(msf).name}"] = _provenance(Path(msf), len(rows))
    if eol:
        data = json.loads(Path(eol).read_text(encoding="utf-8"))
        rows = set()
        for product, body in data.items():
            for rel in (body or {}).get("releases") or []:
                if rel.get("name"):
                    rows.add((product, str(rel["name"]), rel.get("eolFrom") or "", rel.get("releaseDate") or "",
                              (rel.get("latest") or {}).get("name") or ""))
        con.executemany("INSERT INTO eol VALUES (?,?,?,?,?)", sorted(rows))
        counts["eol"] = len(rows)
        prov[f"source:{Path(eol).name}"] = _provenance(Path(eol), len(rows))
    if cve5:
        if scratch is None:
            raise ValueError("a CVE List V5 build needs a scratch directory")
        info = _ingest_cve5(con, Path(cve5), Path(scratch), progress)
        counts["cve5"], counts["cve5_affected"] = info["cve5"], info["cve5_affected"]
        meta.update(_cve5_meta(Path(cve5), info))
        if progress:
            progress(f"cve5 {info['cve5']} records, {info['cve5_affected']} affected entries")
    con.executescript(INDEXES)
    meta.update(prov)
    con.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", sorted(meta.items()))
    con.commit()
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
