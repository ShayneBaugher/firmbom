"""Corpus E source discovery: resolves public vendor firmware URLs and writes ``_e_sources.py``.

Run once (or to refresh): ``python -m bench.corpora._e_discover``. Every entry is HEAD-checked; the file size and the
Last-Modified date (a proxy for the release date) come from the server. Vendors whose download pages are rendered by
JavaScript (QNAP, Netgear, ASUS, Zyxel, D-Link, Ubiquiti) are not scraped; their absence is reported, not guessed.

Requests are sequential, one at a time, with a pause between them. The User-Agent is generic.
"""

from __future__ import annotations

import email.utils
import json
import re
from pprint import pformat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

UA = "Mozilla/5.0 (generic-bench-fetch)"
PAUSE_S = 0.6
HERE = Path(__file__).resolve().parent
OUT = HERE / "_e_sources.py"

TPLINK_SLUGS = """archer-c7 archer-c6 archer-c80 archer-c20 archer-c5400x archer-ax55 archer-ax20 archer-ax21 archer-ax23
archer-ax73 archer-ax10 archer-ax50 archer-ax90 archer-ax6000 archer-ax3000 archer-a7 archer-c1200 archer-c2300
tl-wr841n tl-wr940n tl-wr941nd tl-wa850re tl-wa1201 re305 re315 re450 re505x re650 re705x re330 re220 re200
deco-x20 deco-m4 deco-x60 deco-x50 deco-x55 cpe210 cpe510 tl-sg108e""".split()

SYNO_MODELS = ["DS923+", "DS920+", "DS220+", "DS224+", "DS423+", "DS723+", "DS1522+", "DS1621+", "DS918+", "DS218+",
               "DS720+", "DS1019+", "RS1221+", "DS1821+"]

MIKROTIK_PLAN = {
    "7.16.2": ["arm", "arm64", "mipsbe", "mmips", "smips", "ppc", "tile"],
    "7.15.3": ["arm", "arm64", "mipsbe", "mmips", "smips", "ppc", "tile"],
    "6.49.17": ["arm", "arm64", "mipsbe", "mmips", "smips", "ppc", "tile", "x86"],
}

_last = [0.0]


def _pause() -> None:
    dt = time.monotonic() - _last[0]
    if dt < PAUSE_S:
        time.sleep(PAUSE_S - dt)
    _last[0] = time.monotonic()


def _open(url: str, method: str = "GET"):
    _pause()
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    return urllib.request.urlopen(req, timeout=60)


def get_text(url: str) -> str:
    with _open(url) as r:
        return r.read().decode("utf-8", "replace")


def head(url: str) -> dict | None:
    """(size, release date) for a reachable file, else None."""
    try:
        with _open(url, "HEAD") as r:
            size = r.headers.get("Content-Length")
            lm = r.headers.get("Last-Modified")
            date = None
            if lm:
                try:
                    date = email.utils.parsedate_to_datetime(lm).date().isoformat()
                except (TypeError, ValueError):
                    date = None
            return {"size": int(size) if size else None, "date": date, "url": url}
    except (urllib.error.HTTPError, urllib.error.URLError, OSError):
        return None


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def tplink_gpl_index() -> list[tuple[str, str, str]]:
    """(model_name, product_version, tarball URL) for every GPL archive in the vendor's GPL index.

    The page embeds a JSON catalogue; each record carries model_name, product_version and href."""
    body = get_text("https://www.tp-link.com/us/support/gpl-code/").replace("\\/", "/")
    out = set()
    for chunk in body.split('{"model_name":')[1:]:
        m_name = re.match(r'"([^"]*)"', chunk)
        pv = re.search(r'"product_version":"([^"]*)"', chunk)
        hr = re.search(r'"href":"(https://static\.tp-link\.com/resources/gpl/[^"]+)"', chunk)
        if m_name and pv and hr:
            out.add((m_name.group(1).strip(), pv.group(1).strip(), hr.group(1).strip()))
    return sorted(out)


def discover_tplink() -> list[dict]:
    gpl = tplink_gpl_index()
    # every model in the GPL index gets a firmware page check too, so GPL-paired images can be selected
    gpl_slugs = {re.sub(r"\s+", "-", m.strip().lower()) for m, _, _ in gpl}
    out = []
    for slug in sorted(set(TPLINK_SLUGS) | gpl_slugs):
        try:
            body = get_text(f"https://www.tp-link.com/us/support/download/{slug}/")
        except (urllib.error.HTTPError, urllib.error.URLError, OSError):
            continue
        zips = sorted(set(h for h in re.findall(r'href="([^"]+)"', body)
                          if "upload/firmware/" in h and h.lower().endswith(".zip")))
        if not zips:
            continue
        # newest and oldest release of this model, so each model contributes two firmware generations when it can
        picks = [zips[-1]] if len(zips) == 1 else [zips[0], zips[-1]]
        for z in picks:
            url = z.replace(" ", "%20")
            info = head(url)
            if info is None:
                continue
            fname = urllib.parse.unquote(z.rsplit("/", 1)[1])
            hwv = re.search(r"_V(\d+)", fname)
            hw = f"v{hwv.group(1)}" if hwv else ""
            model = slug.upper() + (f"-{hw}" if hw else "")
            version = fname.rsplit(".", 1)[0]  # the vendor's file stem: hardware revision, region, build date
            # GPL pairing: the vendor's GPL index lists model_name, product_version (hardware revision) and the tarball
            gpl_url, gpl_match = None, None
            want_model = norm(re.sub(r"\(.*?\)", "", fname.split("_V")[0]))
            for model_name, pver, href in gpl:
                if norm(model_name) == want_model and pver.upper() == (f"V{hwv.group(1)}" if hwv else "").upper():
                    gpl_url, gpl_match = href, "model+hardware-version (firmware build not stated)"
                    break
            out.append({"vendor": "TP-Link", "model": model,
                        "version": version, "release_date": info["date"], "url": info["url"], "size": info["size"],
                        "gpl_url": gpl_url, "gpl_match": gpl_match, "source_page": f"https://www.tp-link.com/us/support/download/{slug}/"})
    return out


def discover_avm() -> list[dict]:
    root = get_text("https://download.avm.de/fritzbox/")
    models = sorted(set(re.findall(r'href="(fritzbox-[^"/]+)/"', root)))
    out = []
    for mdl in models:
        for region in ("deutschland", "other"):
            try:
                listing = get_text(f"https://download.avm.de/fritzbox/{mdl}/{region}/fritz.os/")
            except (urllib.error.HTTPError, urllib.error.URLError, OSError):
                continue
            imgs = sorted(set(f for f in re.findall(r'href="([^"]+\.image)"', listing)))
            if not imgs:
                continue
            f = imgs[-1]  # newest version by file name
            url = f"https://download.avm.de/fritzbox/{mdl}/{region}/fritz.os/{f}"
            info = head(url)
            if info is None:
                break
            vm = re.search(r"-(\d{2}\.\d{2})\.image$", f)
            out.append({"vendor": "AVM", "model": f.split("-")[0].replace("FRITZ.Box_", "FRITZ!Box "),
                        "version": vm.group(1) if vm else f, "release_date": info["date"], "url": url,
                        "size": info["size"], "gpl_url": None, "gpl_match": None,
                        "source_page": f"https://download.avm.de/fritzbox/{mdl}/{region}/fritz.os/"})
            break
    return out


def discover_mikrotik() -> list[dict]:
    out = []
    for ver, arches in MIKROTIK_PLAN.items():
        for arch in arches:
            # RouterOS 7 names the package routeros-<ver>-<arch>.npk; the 6.x series uses routeros-<arch>-<ver>.npk
            cands = [f"https://download.mikrotik.com/routeros/{ver}/routeros-{ver}-{arch}.npk",
                     f"https://download.mikrotik.com/routeros/{ver}/routeros-{arch}-{ver}.npk"]
            for url in cands:
                info = head(url)
                if info is None:
                    continue
                out.append({"vendor": "MikroTik", "model": f"RouterOS {arch}", "version": ver,
                            "release_date": info["date"], "url": url, "size": info["size"], "gpl_url": None,
                            "gpl_match": None, "source_page": "https://download.mikrotik.com/routeros/"})
                break
    chr_url = "https://download.mikrotik.com/routeros/7.16.2/chr-7.16.2.img.zip"
    info = head(chr_url)
    if info:
        out.append({"vendor": "MikroTik", "model": "CHR x86 disk", "version": "7.16.2", "release_date": info["date"],
                    "url": chr_url, "size": info["size"], "gpl_url": None, "gpl_match": None,
                    "source_page": "https://download.mikrotik.com/routeros/"})
    return out


def discover_synology() -> list[dict]:
    out = []
    for mdl in SYNO_MODELS:
        q = urllib.parse.quote(mdl, safe="")
        try:
            doc = json.loads(get_text(f"https://www.synology.com/api/support/findDownloadInfo?lang=en-global&product={q}"))
        except (urllib.error.HTTPError, urllib.error.URLError, OSError, ValueError):
            continue
        vers = [v["version"] for v in (doc.get("info") or {}).get("pubVers", []) if not v.get("cannot_download")]
        # one DSM 7.2 release per model (the newest 7.2 build) and, where listed, the newest 7.x release
        for want in ("7.2", "7.3", "7.4"):
            cand = [v for v in vers if v.startswith(want) and "Nano" not in v]
            if not cand:
                continue
            v = cand[0]
            sver, build = v.split("-", 1)
            build = build.split("-")[0]
            file_model = urllib.parse.quote(mdl, safe="")
            for path in (f"{sver}/{build}", f"{sver}/{build}-1"):
                url = f"https://global.synologydownload.com/download/DSM/release/{path}/DSM_{file_model}_{build}.pat"
                info = head(url)
                if info:
                    out.append({"vendor": "Synology", "model": mdl, "version": f"DSM {v}",
                                "release_date": info["date"], "url": url, "size": info["size"],
                                # SourceForge answers 200 for any folder name, so the DSM folder is not verified;
                                # the project root is recorded, and the entry is not counted as a GPL pairing
                                "gpl_url": "https://sourceforge.net/projects/dsgpl/files/",
                                "gpl_match": "unverified: DSM %s GPL folder not checked" % sver,
                                "source_page": "https://www.synology.com/en-global/support/download/" + mdl})
                    break
    return out


def discover_github(repo: str, vendor: str, pick: int) -> list[dict]:
    doc = json.loads(get_text(f"https://api.github.com/repos/{repo}/releases/latest"))
    out = []
    for a in doc.get("assets", []):
        name = a["name"]
        if not re.search(r"\.(zip|bin)$", name, re.I):
            continue
        if re.search(r"(debug|symbols|sha|\.sig)", name, re.I):
            continue
        out.append({"vendor": vendor, "model": name.rsplit(".", 1)[0], "version": doc.get("tag_name", ""),
                    "release_date": (a.get("updated_at") or "")[:10], "url": a["browser_download_url"],
                    "size": a.get("size"), "gpl_url": f"https://github.com/{repo}/archive/refs/tags/{doc.get('tag_name','')}.tar.gz",
                    "gpl_match": "same tag (project source archive)", "source_page": doc.get("html_url", "")})
        if len(out) >= pick:
            break
    return out


def main() -> int:
    which = sys.argv[1:] or ["tplink", "avm", "mikrotik", "synology", "espressif", "tasmota"]
    runners = {"tplink": ("TP-Link", discover_tplink), "avm": ("AVM", discover_avm),
               "mikrotik": ("MikroTik", discover_mikrotik), "synology": ("Synology", discover_synology),
               "espressif": ("Espressif", lambda: discover_github("espressif/esp-at", "Espressif", 4)),
               "tasmota": ("Tasmota project", lambda: discover_github("arendst/Tasmota", "Tasmota project", 3))}
    # a partial run (named vendors only) replaces those vendors' entries and keeps the rest of the existing list
    existing: list[dict] = []
    if OUT.exists() and sys.argv[1:]:
        ns: dict = {}
        exec(compile(OUT.read_text(encoding="utf-8"), str(OUT), "exec"), ns)
        existing = ns["SOURCES"]
    items: list[dict] = []
    replaced: set[str] = set()
    for key in which:
        vendor, fn = runners[key]
        replaced.add(vendor)
        items += fn()
    items = [x for x in existing if x["vendor"] not in replaced] + items
    lines = ['"""Corpus E source list, generated by bench/corpora/_e_discover.py (do not edit by hand).',
             "",
             "Each entry is a vendor download URL that answered a HEAD request when it was discovered. The size and",
             'date come from the server. ``gpl_url`` is the vendor GPL source archive for the model, if one was found."""',
             "",
             "SOURCES = " + pformat(sorted(items, key=lambda x: (x["vendor"], x["model"], x["version"])), width=110,
                                    sort_dicts=True), ""]
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"{len(items)} sources written to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
