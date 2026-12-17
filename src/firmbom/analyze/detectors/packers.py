"""Executables packed with a runtime packer (UPX). The packed program's code and strings are compressed, so
the signature scan sees none of the libraries linked into it; the file is recorded in ``facts.packed`` and the scan
says so, instead of listing the program as identified by its (packer stub) strings alone.

UPX leaves the marker ``UPX!`` in its header and, in ELF/PE files, section names ``UPX0``/``UPX1`` or the
"This file is packed with the UPX executable packer" notice; a packed ELF keeps almost no section table."""

from __future__ import annotations

import re

from ...model import Candidate
from ._util import item

_UPX = re.compile(rb"UPX!|UPX0|UPX1|This file is packed with the UPX|\$Id: UPX ")
HEAD = 4096


def _packer_of(head: bytes) -> str | None:
    m = _UPX.search(head)
    if not m:
        return None
    ver = re.search(rb"\$Id: UPX (\d+\.\d+\w*)", head) or re.search(rb"UPX (\d+\.\d+\w*) Copyright", head)
    return "UPX " + ver.group(1).decode() if ver else "UPX"


def detect_packers(view, facts) -> list[Candidate]:
    packed = getattr(facts, "packed", None)
    if packed is None:
        return []
    for node in view.leaf_files():
        with item(facts, node.path):
            if node.fmt not in ("elf", "pe", "mz", "macho") or not node.size or node.size < 512:
                continue
            # a UPX executable that was unpacked is analysed through its unpacked child, not reported as unexamined
            if (node.meta.get("format_info") or {}).get("upx", {}).get("unpacked"):
                continue
            head = view.read(node, HEAD)
            # the packer's marker sits in the first bytes of the stub; "UPX!" alone appears in unrelated text rarely
            # enough that it must also come with an executable header
            p = _packer_of(head)
            if p and len(packed) < 2000:
                packed.append({"path": node.path, "packer": p})
    return []


DETECTORS = [detect_packers]
