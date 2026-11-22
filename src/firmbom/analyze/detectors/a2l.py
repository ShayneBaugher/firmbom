"""ASAM MCD-2 MC (A2L) calibration descriptions delivered with ECU software.

An A2L file describes the measurement and calibration objects of one ECU software build. Its ``MOD_PAR``
block identifies that build: ``VERSION``, ``SUPPLIER``, ``CUSTOMER``/``CUSTOMER_NO``, ``ECU``, ``CPU_TYPE`` and
the ``EPK`` (EPROM identifier: the build id the calibration tool compares with the one in ECU memory). The ECU
software becomes a firmware component named by its ``MODULE`` (or ``PROJECT``), with these fields as
properties; the A2L file is its evidence.
"""

from __future__ import annotations

import mmap
import re

from ..textscan import blocks
from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence

A2L_NAME = re.compile(r"(?i)\.a2l$")
HEAD = 8 << 20
_PROJECT = re.compile(r'/begin\s+PROJECT\s+(\S{1,256})\s+"([^"]{0,4096})"')
_MODULE = re.compile(r'/begin\s+MODULE\s+(\S{1,256})\s+"([^"]{0,4096})"')
_MOD_PAR = re.compile(r'/begin\s+MOD_PAR\s+"([^"]{0,4096})"')
_MOD_PAR_END = re.compile(r"/end\s+MOD_PAR")
_FIELD = re.compile(r'\b(VERSION|SUPPLIER|CUSTOMER|CUSTOMER_NO|USER|ECU|CPU_TYPE|EPK)\s+"([^"]{0,4096})"')
_ASAP2 = re.compile(r"\bASAP2_VERSION\s+(\d+)\s+(\d+)")


def strip_comments(text: str) -> str:
    """Remove /* */ and // comments outside strings, in one linear pass (a regex is quadratic on a file full of
    unterminated comments)."""
    out: list[str] = []
    i, n = 0, len(text)
    nxt = {'"': -1, "/*": -1, "//": -1}  # next occurrence of each token, searched again only once passed

    def ahead(tok: str) -> int:
        if nxt[tok] < i:
            k = text.find(tok, i)
            nxt[tok] = n if k < 0 else k
        return nxt[tok]
    while i < n:
        j = min(ahead('"'), ahead("/*"), ahead("//"))
        out.append(text[i:j])
        if j >= n:
            break
        if text.startswith('"', j):
            k = j + 1
            while True:
                k = text.find('"', k)
                if k < 0 or text[k - 1] != "\\":
                    break
                k += 1
            k = n if k < 0 else k + 1
            out.append(text[j:k])
            i = k
        elif text.startswith("/*", j):
            k = text.find("*/", j + 2)
            out.append(" ")
            i = n if k < 0 else k + 2
        else:
            k = text.find("\n", j)
            i = n if k < 0 else k
    return "".join(out)


def parse_a2l(text: str) -> dict[str, str] | None:
    text = strip_comments(text)
    proj = _PROJECT.search(text)
    mod = _MODULE.search(text)
    if not proj and not mod:
        return None
    out: dict[str, str] = {}
    if proj:
        out["project"], out["project_long"] = proj.group(1), proj.group(2)
    if mod:
        out["module"], out["module_long"] = mod.group(1), mod.group(2)
    for mp, body, _end in blocks(text, _MOD_PAR, _MOD_PAR_END):
        if mp.group(1):
            out["comment"] = mp.group(1)
        for k, v in _FIELD.findall(body):
            out.setdefault(k.lower(), v.strip())
        break  # the first MOD_PAR
    a = _ASAP2.search(text)
    if a:
        out["asap2_version"] = f"{a.group(1)}.{a.group(2)}"
    return out


MAX_IMAGE = 64 << 20


def _images_with_epk(view, a2l_path: str, epk: str) -> list[str]:
    """Files delivered beside the A2L (same directory, or unpacked from a file there: hex segments) whose bytes
    hold the EPK: the ECU software build the description belongs to."""
    if len(epk.strip()) < 6:
        return []
    needle = epk.encode("latin-1", "replace")
    d = a2l_path.rsplit("/", 1)[0] + "/"
    out = []
    for n in view.leaf_files():
        if not n.path.startswith(d) or n.path == a2l_path or A2L_NAME.search(n.path) or not 0 < (n.size or 0) <= MAX_IMAGE:
            continue
        try:
            with open(view.blob_path(n), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                if mm.find(needle) >= 0:
                    out.append(n.path)
        except (OSError, ValueError):
            continue
    return sorted(out)


def detect_a2l(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        node = nodes[0]
        if not any(A2L_NAME.search(n.path) for n in nodes) or not node.size:
            continue
        try:
            info = parse_a2l(view.read(node, HEAD).decode("latin-1"))
        except OSError:
            continue
        if not info:
            continue
        name = info.get("module") or info.get("project")
        if name in (None, "", "NONE"):
            continue
        props = {f"firmbom:a2l_{k}": v for k, v in sorted(info.items()) if v and k not in ("module",)}
        images = _images_with_epk(view, node.path, info.get("epk") or "")
        if images:
            props["firmbom:a2l_epk_found_in"] = ", ".join(images[:5])
        version = info.get("version") or info.get("epk") or None
        out.append(Candidate(
            name=name, version=version, type="firmware", supplier=info.get("supplier") or None,
            origin=ORIGIN_PROPRIETARY, purl_type="generic", files=[n.path for n in nodes] + images, owns_files=True,
            group_key=f"a2l:{name}:{version or ''}", properties=props,
            description=info.get("module_long") or info.get("project_long") or None,
            evidence=[Evidence("a2l:mod-par", "ECU software identification in an ASAM A2L description", node.path,
                               "; ".join(f"{k}={info[k]}" for k in ("module", "version", "epk", "supplier", "ecu")
                                         if info.get(k))[:200], 0.85)]))
    return out


DETECTORS = [detect_a2l]
