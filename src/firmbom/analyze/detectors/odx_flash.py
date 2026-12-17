"""ECU flashware described by ASAM ODX-F: one component per flash session.

A SESSION is what a tester programs together (bootloader, application, calibration data). Its identity comes
from the description, not the payload: the session name, the identifications it expects and the
``OWN-IDENTS`` of its data blocks (software version, part numbers), the block types and start addresses and
the payload format, including whether the payload is encrypted or compressed. The payload files the ODX-F
handler unpacked (internal flash data) and the package files external flash data name are its files, so what
is detected inside them is reported as embedded in the session.
"""

from __future__ import annotations

import posixpath
import re

from ...extract.handlers.odx import MAX_ODX, file_name, parse_flash
from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence
from ._util import item

ODX_NAME = re.compile(r"(?i)\.odx(?:-f)?$")
_VERSION_IDENT = re.compile(r"(?i)(?:^|[_\W])(?:sw|software|app|appl|application)?[_\W]?(?:version|vers|ver)(?:$|[_\W])")


def _version(idents: list[tuple[str, str]]) -> str | None:
    for name, value in idents:
        if _VERSION_IDENT.search(name) and value and re.search(r"\d", value):
            return value
    return None


def detect_odx_flash(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    files = [n for n in view.files() if n.fmt == "odx-f" or (ODX_NAME.search(n.path) and not n.extracted)]
    by_parent: dict[int, dict[str, str]] = {}
    for n in view.tree.nodes:
        if n.parent is not None and n.kind == "file":
            by_parent.setdefault(n.parent, {})[posixpath.basename(n.path)] = n.path
    for node in sorted(files, key=lambda n: n.path):
        with item(facts, node.path):
            if not 0 < (node.size or 0) <= MAX_ODX:
                continue
            info = parse_flash(view.read(node, MAX_ODX).decode("utf-8", "replace"))
            if not info:
                continue
            children = by_parent.get(node.id, {})
            siblings = by_parent.get(node.parent, {}) if node.parent is not None else {}
            for mem in info["ecu_mems"]:
                for ses in mem["sessions"]:
                    if not ses.get("short"):
                        continue
                    dbs = [mem["datablocks"][d] for d in ses["datablocks"] if d in mem["datablocks"]]
                    idents = list(ses["expected_idents"]) + [i for db in dbs for i in db["own_idents"]]
                    paths, formats, encrypted = [], set(), False
                    for db in dbs:
                        fd = mem["flashdatas"].get(db.get("flashdata"))
                        if not fd:
                            continue
                        formats.add(fd["format"] or "unknown")
                        encrypted |= bool(fd.get("encrypt_compress") and fd["encrypt_compress"].strip("0 "))
                        p = children.get(file_name(fd["short"], fd["format"])) if fd["intern"] else \
                            siblings.get(posixpath.basename((fd.get("datafile") or "").replace("\\", "/")))
                        if p:
                            paths.append(p)
                    props = {"firmbom:odx_flash": info.get("flash") or "", "firmbom:odx_ecu_mem": mem.get("name") or "",
                             "firmbom:odx_datablocks": ", ".join(
                                 f"{db['short']}({db.get('type') or '?'}" + (f"@0x{db['start']}" if db.get("start") else "")
                                 + ")" for db in dbs),
                             "firmbom:odx_data_formats": ", ".join(sorted(formats))}
                    if idents:
                        props["firmbom:odx_idents"] = "; ".join(f"{k}={v}" for k, v in idents)[:500]
                    if encrypted:
                        props["firmbom:odx_encrypted_or_compressed"] = "true"
                    if info.get("revision"):
                        props["firmbom:odx_revision"] = info["revision"]
                    out.append(Candidate(
                        name=ses["short"], version=_version(idents), type="firmware", origin=ORIGIN_PROPRIETARY,
                        purl_type="generic", files=sorted(set(paths)), owns_files=True, description=ses.get("long"),
                        group_key=f"odx:{info.get('flash')}:{mem.get('name')}:{ses['short']}",
                        properties={k: v for k, v in props.items() if v},
                        evidence=[Evidence("odx-f", "ASAM ODX-F flash session", node.path,
                                           f"SESSION {ses['short']}; " + "; ".join(f"{k}={v}" for k, v in idents)[:150],
                                           0.85)]))
    return out


DETECTORS = [detect_odx_flash]
