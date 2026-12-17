"""Patch presence, for the applicability checks (firmbom.applic.checks.patch_presence).

A fix pack (``firmbom-patch-pack/1``, built by ``tools/build_patch_pack.py``) names, per fix update of a library, the
functions the update changed and their fingerprints before and after. This detector judges every fix entry against
the library files the scan read, and records the decision per file in ``facts.applicability["patch_presence"]``:

    {"packs": [{"name", "sha256"}],
     "files": {path: [{"entry", "source", "fixed_in", "cves", "decision", "detail", "unmatched": [names]}]}}

It names no component and no finding; the check joins the decisions to the findings of the components that own the
file. The packs come from the environment (``FIRMBOM_PATCH_PACK``, os.pathsep separated); without a pack the
capability is recorded as "no pack" and nothing else happens. Without Capstone it is recorded as unavailable.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import time
from pathlib import Path

from ...model import Candidate
from ...core import elf as elfmap
from .. import patch_presence as pp
from ..code_features import available as capstone_available
from .signature_scan import _wanted
from ._util import item

log = logging.getLogger("firmbom.patch_presence")
PACK_ENV = "FIRMBOM_PATCH_PACK"
MIN_FILE = 2048


def _load_packs() -> list[tuple[dict, str, str]]:
    """(document, file name, sha256 of the pack file) for every pack the environment names."""
    out = []
    for x in (os.environ.get(PACK_ENV) or "").split(os.pathsep):
        if x.strip():
            path = Path(x.strip()).resolve()
            out.append((pp.load(str(path)), path.name, hashlib.sha256(path.read_bytes()).hexdigest()))
    return out


def _judge_file(packs: list[dict], elf, name: str) -> list[dict]:
    idx = None
    records = []
    for doc in packs:
        for e in doc["entries"]:
            if (e["machine"], e["bits"], e["big_endian"]) != (elf.machine, elf.bits, elf.big_endian):
                continue
            if not re.search(e["name_re"], name):
                continue
            if idx is None:
                idx = pp.Index(elf)
            res = pp.judge(pp.entry_pairs(e), idx)
            records.append({"entry": e["id"], "source": e["source"], "fixed_in": e["fixed_in"],
                            "cves": list(e["cves"]), "decision": res["decision"], "detail": res["detail"],
                            "unmatched": sorted(f["name"] for f in res["functions"] if f["state"] != "after")})
    return records


def detect_patch_presence(view, facts) -> list[Candidate]:
    caps = getattr(facts, "optional_capabilities", None)
    store = getattr(facts, "applicability", None)
    if not capstone_available():
        if caps is not None:
            caps["patch_presence"] = {"status": "unavailable", "reason": "capstone is not installed: patch presence "
                                      "was not decided"}
        return []
    try:
        loaded = _load_packs()
    except (OSError, ValueError) as exc:
        if caps is not None:
            caps["patch_presence"] = {"status": "error", "reason": str(exc)}
        return []
    if not loaded:
        if caps is not None:
            caps["patch_presence"] = {"status": "no pack", "reason": f"{PACK_ENV} names no patch pack"}
        return []
    packs = [d for d, _n, _s in loaded]
    identity = [{"name": n, "sha256": s} for _d, n, s in loaded]
    names = [re.compile(e["name_re"]) for d in packs for e in d["entries"]]
    t0 = time.monotonic()
    files: dict[str, list[dict]] = {}
    seen = skipped = 0
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if not sha or node.size < MIN_FILE or not _wanted(node) or node.fmt != "elf":
                continue
            base = node.path.rsplit("/", 1)[-1]
            if not any(r.search(base) for r in names):
                continue
            with open(view.blob_path(node), "rb") as f:
                elf = elfmap.parse(f.read())
            if elf is None:
                continue
            if not pp.sweepable(elf):
                skipped += 1
                continue
            seen += 1
            recs = _judge_file(packs, elf, base)
            if recs:
                for n in nodes:
                    files[n.path] = recs
    if store is not None and files:
        store["patch_presence"] = {"packs": identity, "files": files}
    if caps is not None:
        caps["patch_presence"] = {"status": "ran", "packs": identity, "files": seen,
                                  "files_not_decoded": skipped, "files_with_decisions": len(files)}
    if getattr(facts, "timing", None) is not None:
        facts.timing["patch_presence"] = {"seconds": round(time.monotonic() - t0, 2)}
    return []


DETECTORS = [detect_patch_presence]
