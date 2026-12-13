#!/usr/bin/env python3
"""Source list of OpenWrt's own components (procd, ubus, uci, ...) for ``tools/kb_yara_rules.py extract``.

    python tools/kb_openwrt_sources.py -o openwrt-sources.json [--arch mipsel_24kc] [--releases 23.05.5 ...]

OpenWrt builds these projects itself; no Debian or Ubuntu release carries them, so the fingerprint sources hold none.
Each OpenWrt release publishes its base feed (``packages/<arch>/base/Packages``) with every package's file name and
SHA-256, but not the source a package was built from, so ``SEEDS`` names, per project, the binary packages it
builds (a regular expression over the package name; ABI-suffixed library names such as ``libubox20230523`` match too).
The output has the shape of the other source lists: one entry per project and release, each listing the release's
packages (role ``ipk``: every ELF file of the package) with their URL and SHA-256.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://downloads.openwrt.org/releases"
RELEASES = ("19.07.10", "21.02.7", "22.03.7", "23.05.5", "24.10.4")
ARCH = "mipsel_24kc"
TARGET = "ramips/mt7621"  # a target of that architecture: fstools and mtd are built per target

# project -> the binary packages it builds (full-match regex). Projects of OpenWrt's own git (git.openwrt.org)
# only: a project Debian also packages comes from the fingerprint sources instead.
SEEDS: dict[str, str] = {
    "libubox": r"libubox\d*|libblobmsg-json\d*|libjson-script\d*|jshn",
    "ubus": r"ubus|ubusd|libubus\d*",
    "uci": r"uci|libuci\d*",
    "procd": r"procd(?:-ujail|-seccomp)?",
    "netifd": r"netifd",
    "rpcd": r"rpcd(?:-mod-[a-z0-9-]+)?",
    "uhttpd": r"uhttpd(?:-mod-[a-z0-9-]+)?",
    "odhcpd": r"odhcpd(?:-ipv6only)?",
    "odhcp6c": r"odhcp6c",
    "fstools": r"fstools|block-mount|snapshot-tool|libfstools\d*|libblkid-tiny\d*",
    "ubox": r"ubox|logd|getrandom",
    "opkg": r"opkg",
    "jsonfilter": r"jsonfilter",
    "firewall3": r"firewall",  # fw3; firewall4 (nftables) is ucode scripts, no ELF
    "uclient": r"uclient-fetch|libuclient\d*",
    "ustream-ssl": r"libustream-(?:openssl|wolfssl|mbedtls)\d*",
    "iwinfo": r"iwinfo|libiwinfo\d*",
    "libnl-tiny": r"libnl-tiny\d*",
    "ucode": r"ucode|libucode\d*|ucode-mod-[a-z0-9-]+",
    "umdns": r"umdns",
    "swconfig": r"swconfig",
    "uqmi": r"uqmi",
    "umbim": r"umbim",
    "relayd": r"relayd",
    "usign": r"usign",
    "urngd": r"urngd",
    "mtd": r"mtd",
    "ugps": r"ugps",
}


def _get(url: str, attempts: int = 4) -> str:
    last: Exception | None = None
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "firmbom-kb/1"})
            with urllib.request.urlopen(req, timeout=90) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = e
        time.sleep(3 * (i + 1))
    raise RuntimeError(f"{url}: {last}")


def parse_packages(text: str) -> list[dict[str, str]]:
    """The stanzas of an opkg ``Packages`` index (``Field: value`` lines, blank-line separated)."""
    out, cur, key = [], {}, None
    for line in text.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
            cur, key = {}, None
        elif line[0] in " \t" and key:
            cur[key] += "\n" + line.strip()
        elif ":" in line:
            key, _, val = line.partition(":")
            cur[key] = val.strip()
    if cur:
        out.append(cur)
    return out


def upstream(version: str) -> str:
    """The upstream part of an OpenWrt package version (the trailing ``-<release>`` dropped)."""
    return re.sub(r"-r?\d+$", "", version)


def select(stanzas: list[dict[str, str]], seeds: dict[str, str], base_url: str) -> dict[str, dict]:
    """project -> one release entry (its packages) for one feed index."""
    rx = {p: re.compile(r) for p, r in seeds.items()}
    out: dict[str, dict] = {}
    for st in sorted(stanzas, key=lambda s: s.get("Package", "")):
        name = st.get("Package", "")
        for proj, r in rx.items():
            if r.fullmatch(name) and st.get("Filename"):
                rel = out.setdefault(proj, {"upstream": "", "debs": []})
                rel["debs"].append({"name": st["Filename"], "url": f"{base_url}/{st['Filename']}",
                                    "sha256": st.get("SHA256sum", ""), "role": "ipk", "package": name})
                if name == proj or not rel["upstream"]:
                    rel["upstream"] = upstream(st.get("Version", ""))
                break
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", type=Path, required=True)
    ap.add_argument("--arch", default=ARCH)
    ap.add_argument("--target", default=TARGET, help="target/subtarget whose feed holds the target packages "
                    "(fstools, mtd); its architecture must be --arch")
    ap.add_argument("--releases", nargs="+", default=list(RELEASES))
    a = ap.parse_args(argv)
    projects: dict[str, list[dict]] = {}
    for release in a.releases:
        merged: dict[str, dict] = {}
        for feed in (f"packages/{a.arch}/base", f"targets/{a.target}/packages"):
            base_url = f"{BASE}/{release}/{feed}"
            try:
                stanzas = parse_packages(_get(f"{base_url}/Packages"))
            except (urllib.error.HTTPError, RuntimeError) as e:
                print(f"{release} {feed}: {e}", file=sys.stderr)
                continue
            for proj, rel in select(stanzas, SEEDS, base_url).items():
                into = merged.setdefault(proj, {"upstream": rel["upstream"], "debs": []})
                into["debs"] += rel["debs"]
            print(f"{release} {feed}: {len(stanzas)} packages", flush=True)
        for proj, rel in sorted(merged.items()):
            rel["release"] = f"openwrt-{release}"
            projects.setdefault(proj, []).append(rel)
    a.output.write_text(json.dumps({"projects": dict(sorted(projects.items()))}, indent=1, sort_keys=True) + "\n",
                        encoding="utf-8", newline="\n")
    print(f"{a.output}: {len(projects)} projects, {sum(len(v) for v in projects.values())} releases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
