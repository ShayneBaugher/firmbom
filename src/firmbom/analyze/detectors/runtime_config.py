"""Shipped configuration, for the applicability checks (firmbom.applic.checks.runtime_config).

Read from each filesystem in the image, as the program would read it, into flat keys:

  sshd      /etc/ssh/sshd_config and the files it includes: keyword (lower case) -> value; the first value
            wins, as in sshd. Keywords inside a ``Match`` block are conditional and listed apart.
  dnsmasq   /etc/dnsmasq.conf: option -> values ("" for a bare flag). A file that pulls in others
            (``conf-dir``, ``conf-file``) is marked open: an option absent from it may be set elsewhere.
  uci       /etc/config/<file> (OpenWrt): "<file>.<section type>.<option>" -> values, over every section of
            that type.

This detector names no component. It records, sorted:

    facts.applicability["configs"] = [{"family", "path", "file", "values": {key: [values]},
                                       "conditional": [keys], "open": bool}]
"""

from __future__ import annotations

import fnmatch
import posixpath
import re

from ._util import item

MAX_CONFIG = 512 << 10
MAX_FILES = 300
MAX_KEYS = 5000
MAX_INCLUDES = 200
MAX_PATTERNS = 16  # file patterns of one Include line
MAX_PATTERN = 1024


def parse_sshd(text: str, include=None, depth: int = 0, budget: list[int] | None = None,
               ) -> tuple[dict[str, list[str]], list[str], bool]:
    """(values, conditional keywords, open): open when an Include could not be read. ``budget``: the Include lines
    and included files still followed (files that include each other would otherwise be read exponentially often)."""
    budget = [MAX_INCLUDES] if budget is None else budget
    values: dict[str, list[str]] = {}
    cond: list[str] = []
    opened = False
    in_match = False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)$", line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip().strip('"')
        if key == "match":
            in_match = val.lower() != "all"
            continue
        if key == "include":
            got = include(val) if include and depth < 4 and budget[0] > 0 else None
            budget[0] -= 1
            if got is None:
                opened = True
                continue
            for sub in got:
                if budget[0] <= 0:
                    opened = True
                    break
                budget[0] -= 1
                v2, c2, o2 = parse_sshd(sub, include, depth + 1, budget)
                opened = opened or o2
                for k, vs in v2.items():
                    (cond.append(k) if in_match else values.setdefault(k, vs))
                cond.extend(c2)
            continue
        if in_match:
            cond.append(key)
        elif key not in values and len(values) < MAX_KEYS:
            values[key] = [val]
    return values, sorted(set(cond)), opened


def parse_dnsmasq(text: str) -> tuple[dict[str, list[str]], bool]:
    values: dict[str, list[str]] = {}
    opened = False
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, val = line.partition("=")
        key = key.strip().lower()
        if not re.fullmatch(r"[a-z0-9-]+", key):
            continue
        if key in ("conf-dir", "conf-file"):
            opened = True
        if len(values) < MAX_KEYS:
            values.setdefault(key, []).append(val.strip())
    return values, opened


def parse_uci(text: str, name: str) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    section = None
    for line in text.splitlines():
        t = line.strip()
        m = re.match(r"^config\s+['\"]?([A-Za-z0-9_-]+)['\"]?", t)
        if m:
            section = m.group(1)
            values.setdefault(f"{name}.{section}", []).append("")
            continue
        m = re.match(r"^(?:option|list)\s+['\"]?([A-Za-z0-9_-]+)['\"]?\s+(.*)$", t)
        if m and section and len(values) < MAX_KEYS:
            val = m.group(2).strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
                val = val[1:-1]
            values.setdefault(f"{name}.{section}.{m.group(1)}", []).append(val)
    return values


def _text(root, path: str) -> str | None:
    try:
        return root.text(path, MAX_CONFIG)
    except Exception:  # noqa: BLE001
        return None


def _node_path(root, path: str) -> str:
    try:
        n = root.get(path)
    except Exception:  # noqa: BLE001
        n = None
    return n.path if n is not None else path


def _record(root, family: str, path: str, values: dict, conditional: list[str], opened: bool) -> dict:
    return {"family": family, "path": _node_path(root, path), "file": path,
            "values": dict(sorted(values.items())), "conditional": conditional, "open": opened}


def _sshd(root) -> dict | None:
    text = _text(root, "/etc/ssh/sshd_config")
    if not text:
        return None

    def include(pattern: str):
        got = []
        for pat in pattern.split()[:MAX_PATTERNS]:
            if len(pat) > MAX_PATTERN:  # no path is that long (and a pattern of "[" takes fnmatch quadratic time)
                return None
            pat = pat if pat.startswith("/") else posixpath.join("/etc/ssh", pat)
            d = posixpath.dirname(pat)
            try:
                names = sorted(root.listdir(d))
            except Exception:  # noqa: BLE001
                return None
            for n in names:
                if fnmatch.fnmatchcase(n, posixpath.basename(pat)):
                    t = _text(root, f"{d}/{n}")
                    if t is None:
                        return None
                    got.append(t)
                    if len(got) >= MAX_INCLUDES:
                        return got
        return got
    values, cond, opened = parse_sshd(text, include)
    return _record(root, "sshd", "/etc/ssh/sshd_config", values, cond, opened)


def _dnsmasq(root) -> dict | None:
    text = _text(root, "/etc/dnsmasq.conf")
    if text is None:
        return None
    values, opened = parse_dnsmasq(text)
    return _record(root, "dnsmasq", "/etc/dnsmasq.conf", values, [], opened)


def _uci(root, name: str) -> dict | None:
    path = f"/etc/config/{name}"
    text = _text(root, path)
    if not text or not re.search(r"^config\s", text, re.M):
        return None
    return _record(root, "uci", path, parse_uci(text, name), [], False)


def root_configs(root, facts=None) -> list[dict]:
    out: list[dict] = []
    try:
        names = sorted(root.listdir("/etc/config"))
    except Exception:  # noqa: BLE001
        names = []
    readers = [("/etc/ssh/sshd_config", _sshd), ("/etc/dnsmasq.conf", _dnsmasq)] + [
        (f"/etc/config/{n}", lambda r, n=n: _uci(r, n))
        for n in names[:MAX_FILES] if re.fullmatch(r"[A-Za-z0-9_.-]+", n)]
    for path, reader in readers:
        with item(facts, f"{getattr(root, 'label', '')}{path}"):
            got = reader(root)
            if got is not None:
                out.append(got)
    return out


def detect_runtime_config(view, facts) -> list:
    store = getattr(facts, "applicability", None)
    if store is None:
        return []
    found: list[dict] = []
    for root in list(view.fs_roots):
        found.extend(root_configs(root, facts))
    if found:
        store["configs"] = sorted(found, key=lambda c: (c["family"], c["path"]))
    return []


DETECTORS = [detect_runtime_config]
