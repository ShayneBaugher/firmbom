"""Hardware the image is built for, from its flattened device trees (DTB).

A board DTB's root node names the board (``model``) and lists ``compatible`` strings from the most
specific (the board) to the most generic (the SoC). Boot partitions often carry DTBs for every board of
a family (a Raspberry Pi image ships ~30), so DTBs are grouped per SoC: one ``device`` component per SoC,
listing the board models. FIT images (handled by the extractor and secure-boot detector) and overlays
(no root model, fragment nodes) are left out.
"""

from __future__ import annotations

from ...model import Candidate, Evidence
from .secure_boot import _read_fdt
from ._util import item

MAX_MODELS = 40


def _strings(raw: bytes | None) -> list[str]:
    if not raw:
        return []
    return [s.decode("utf-8", "replace") for s in raw.rstrip(b"\0").split(b"\0") if s and s.isascii()]


def board_identity(root) -> tuple[str | None, list[str]] | None:
    """(model, compatible list) of a board DTB root node; None for FIT images and overlays."""
    if root.child("images") is not None or any(c.name.startswith("fragment@") for c in root.children):
        return None
    compatible = _strings(root.props.get("compatible"))
    model = (_strings(root.props.get("model")) or [None])[0]
    if not compatible:
        return None
    return model, compatible


def detect_device_tree(view, facts) -> list[Candidate]:
    socs: dict[str, dict] = {}
    seen: set[str] = set()
    for n in view.leaf_files():
        with item(facts, n.path):
            if not n.sha256 or n.sha256 in seen or not (40 <= (n.size or 0) <= 4 << 20):
                continue
            if n.fmt not in (None, "data", "fdt", "fdt-fit", "dtb") and not n.path.endswith((".dtb", ".dtbo")):
                continue
            seen.add(n.sha256)
            root = _read_fdt(view.blob_path(n), n.size or 0)
            ident = board_identity(root) if root is not None else None
            if ident is None:
                continue
            model, compatible = ident
            soc = compatible[-1]
            g = socs.setdefault(soc, {"models": set(), "files": [], "compatible": set(), "first": n.path})
            if model:
                g["models"].add(model)
            g["compatible"].update(compatible)
            g["files"].append(n.path)
    out: list[Candidate] = []
    for soc in sorted(socs):
        g = socs[soc]
        vendor = soc.split(",", 1)[0] if "," in soc else None
        models = sorted(g["models"])
        out.append(Candidate(
            name=soc, type="device", supplier=vendor, origin="unknown", files=sorted(g["files"]),
            group_key=f"dt-soc:{soc}", owns_files=False,
            evidence=[Evidence("device-tree", "root compatible/model of a board device tree", g["first"],
                               f"compatible = {soc}" + (f"; model = {models[0]}" if models else ""), 0.8)],
            properties={k: v for k, v in {
                "firmbom:dt_models": "; ".join(models[:MAX_MODELS]),
                "firmbom:dt_boards": str(len(g["files"])),
                "firmbom:dt_compatible": ", ".join(sorted(g["compatible"]))[:1000],
            }.items() if v},
            description="SoC the image's device trees describe"))
    return out


DETECTORS = [detect_device_tree]
