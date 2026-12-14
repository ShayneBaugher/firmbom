"""QNAP QTS / QuTS app packages (QPKG).

QNAP firmware records every installed app in ``/etc/config/qpkg.conf``: an INI file with one ``[section]``
per app (the internal QPKG name) and ``Key = Value`` lines. Fields read: Name (the section name is the
fallback), Display_Name, Version, Author, Install_Path (usually ``/share/<volume>/.qpkg/<name>``), Enable,
Status. The app's files are the image paths under Install_Path. When Install_Path also holds the app's
build-time ``qpkg.cfg`` (QDK input, ``KEY="value"`` lines), its QPKG_VER, QPKG_AUTHOR and QPKG_LICENSE fill
the fields the registry lacks.

Format: QDK https://github.com/qnap-dev/QDK ; QPKG configuration file reference
https://cheng-yuan-hong.gitbook.io/qdk-qpkg-development-kit/qpkg-configuration-file
"""

from __future__ import annotations

import logging
import re

from ...model import Candidate
from ._util import SMALL_LIMIT, build_package, detection_roots, parse_kv, read_text

log = logging.getLogger("firmbom.detect.qpkg")

CONF = "/etc/config/qpkg.conf"
MAX_SECTIONS = 512
MAX_VALUE = 4096
MAX_FILES = 20000
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+~:-]{0,63}$")


def parse_ini(text: str) -> list[tuple[str, dict[str, str]]]:
    """``[section]`` blocks of ``Key = Value`` lines. ``#``/``;`` comments skipped, first key wins,
    values over MAX_VALUE characters dropped."""
    out: list[tuple[str, dict[str, str]]] = []
    cur: dict[str, str] | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = {}
            out.append((s[1:-1].strip(), cur))
            continue
        k, sep, v = s.partition("=")
        if cur is None or not sep:
            continue
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        if k and k not in cur and len(v) <= MAX_VALUE:
            cur[k] = v
    return out


def detect_qpkg(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        try:
            text = read_text(root, CONF, SMALL_LIMIT)
            if text:
                out.extend(_scan(root, text))
        except Exception:  # noqa: BLE001 - a broken registry must not stop the scan
            log.exception("qpkg scan of %s failed", root.label)
    return out


DETECTORS = [detect_qpkg]


def _scan(root, text: str) -> list[Candidate]:
    if "\x00" in text:  # binary, or UTF-16 text: not a qpkg.conf
        return []
    index = list(root.paths())  # virtual paths of the whole root, read once
    out: list[Candidate] = []
    for section, fields in parse_ini(text)[:MAX_SECTIONS]:
        try:
            c = _package(root, section, fields, index)
        except Exception:  # noqa: BLE001
            log.debug("skipping malformed qpkg record %r", section, exc_info=True)
            continue
        if c is not None:
            out.append(c)
    return out


def _install_path(value: str | None) -> str | None:
    """An absolute path of at least two components, without '..' or NUL."""
    if not value or "\x00" in value or not value.startswith("/"):
        return None
    parts = [p for p in value.split("/") if p]
    if len(parts) < 2 or ".." in parts:
        return None
    return "/" + "/".join(parts)


def _qpkg_cfg(root, install: str) -> dict[str, str]:
    """The app's own qpkg.cfg (QDK build input), when it was shipped with the install."""
    t = read_text(root, f"{install}/qpkg.cfg", SMALL_LIMIT)
    return {k: v for k, v in parse_kv(t).items() if v} if t else {}


def _package(root, section: str, f: dict[str, str], index: list[str]) -> Candidate | None:
    name = f.get("Name", "")
    if not _NAME.match(name):
        name = section
    if not _NAME.match(name):
        return None
    install = _install_path(f.get("Install_Path"))
    cfg = _qpkg_cfg(root, install) if install else {}
    version = f.get("Version") or cfg.get("QPKG_VER", "")
    if not _VERSION.match(version):
        version = ""
    files = [p for p in index if install and p.startswith(install + "/")][:MAX_FILES]
    c = build_package(
        root, CONF, name=name, version=version or None, purl_type="generic", namespace=None,
        method="package-db:qpkg", rel_paths=files, supplier=f.get("Author") or cfg.get("QPKG_AUTHOR"),
        licenses=[cfg.get("QPKG_LICENSE")])
    if f.get("Display_Name"):
        c.properties["firmbom:display_name"] = f["Display_Name"][:200]
    for key, prop in (("Enable", "firmbom:qpkg_enabled"), ("Status", "firmbom:qpkg_status")):
        if f.get(key):
            c.properties[prop] = f[key][:64]
    return c
