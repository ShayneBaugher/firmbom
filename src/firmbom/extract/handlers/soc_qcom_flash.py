"""Qualcomm flash programmer descriptions: Firehose ``rawprogram*.xml`` and ``patch*.xml``.

These are the XML files a Qualcomm factory or EDL flashing package carries next to the images: ``rawprogram`` lists, per
physical partition, which file goes to which sector range (``<program label=... filename=... start_sector=...
num_partition_sectors=...>``), ``patch`` lists the 32/64-bit fix-ups applied after writing (partition-table CRCs, sizes:
``<patch ... byte_offset= size_in_bytes= start_sector= value=...>``). Source: the format as used by the QDL, edl and
Firehose tooling; the field names are the ones those tools read (``SECTOR_SIZE_IN_BYTES``, ``file_sparse_ID``,
``physical_partition_number``, ``start_sector``, ``start_byte_hex``, ``num_partition_sectors``, ``sparse``). The handler
reads with regular expressions rather than an XML parser, so a hostile file cannot reach an entity expansion.

What is produced: ``programs.tsv`` / ``patches.tsv`` with one row per element, and metadata with the counts, sector
sizes, physical partitions and the file names the package refers to (``qcom_flash_files``). Whether the named files are
present is for the caller (the package directory is not visible from one file). Verified on constructed files only; no
vendor package was available, so this is **not verified on a real sample**.
"""

from __future__ import annotations

import re

from ..base import Handler, NotThisFormat, read_at
from .soc_util import safe_name

MAX_XML = 4 << 20
_ELEM = re.compile(r"<(program|patch|read|erase|zeroout)\b([^<>]*?)/?>", re.S)
_ATTR = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"')
PROGRAM_KEYS = ("label", "filename", "physical_partition_number", "start_sector", "num_partition_sectors",
                "SECTOR_SIZE_IN_BYTES", "sparse", "file_sparse_ID", "start_byte_hex")
PATCH_KEYS = ("filename", "physical_partition_number", "start_sector", "byte_offset", "size_in_bytes", "value", "what")
MAX_ROWS = 4096


def parse_flash_xml(text: str) -> dict[str, list[dict[str, str]]]:
    out: dict[str, list[dict[str, str]]] = {}
    for m in _ELEM.finditer(text):
        rows = out.setdefault(m.group(1), [])
        if len(rows) < MAX_ROWS:
            rows.append({k: v for k, v in _ATTR.findall(m.group(2))})
    return out


def looks_like_flash_xml(text: str) -> bool:
    head = text[:65536]
    if "<data" not in head:
        return False
    # a program element with a start sector, or a patch with a byte offset, is what no other XML dialect has
    return bool(re.search(r"<program\b[^<>]*\bstart_sector\s*=", head) or
                re.search(r"<patch\b[^<>]*\bbyte_offset\s*=", head))


class QcomFlashXml(Handler):
    name = "qcom-flash-xml"
    fmt = "qcom-flash-xml"
    magics = [(0, b"<?xml"), (0, b"<data"), (0, b"\xef\xbb\xbf<?xml")]
    carvable = False
    priority = 30

    @staticmethod
    def _text(f, offset: int, size: int) -> str:
        raw = read_at(f, offset, min(size - offset, MAX_XML))
        if b"\0" in raw[:4096]:
            raise NotThisFormat("binary")
        text = raw.decode("utf-8-sig", "replace")
        if not looks_like_flash_xml(text):
            raise NotThisFormat("not a flash XML")
        return text

    def probe(self, f, offset, size):
        try:
            self._text(f, offset, size)
        except NotThisFormat:
            return None
        return self.match(offset, size - offset)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            text = self._text(f, offset, f.seek(0, 2))
        elems = parse_flash_xml(text)
        progs, patches = elems.get("program", []), elems.get("patch", [])
        sectors = sorted({p.get("SECTOR_SIZE_IN_BYTES", "") for p in progs + patches if p.get("SECTOR_SIZE_IN_BYTES")})
        phys = sorted({p.get("physical_partition_number", "") for p in progs + patches
                       if p.get("physical_partition_number")})
        files = sorted({safe_name(p["filename"], "", 80) for p in progs if p.get("filename")} - {""})
        ctx.meta.update({"qcom_flash_programs": len(progs), "qcom_flash_patches": len(patches),
                         "qcom_flash_other": sum(len(v) for k, v in elems.items() if k not in ("program", "patch")),
                         "qcom_flash_sector_sizes": sectors, "qcom_flash_physical_partitions": phys,
                         "qcom_flash_files": files[:512],
                         "qcom_flash_sparse_files": sum(1 for p in progs if p.get("sparse", "").lower() == "true")})
        if progs:
            rows = ["\t".join(PROGRAM_KEYS)] + ["\t".join(p.get(k, "") for k in PROGRAM_KEYS) for p in progs]
            ctx.add_file("programs.tsv", ("\n".join(rows) + "\n").encode(), meta={"rows": len(progs)})
        if patches:
            rows = ["\t".join(PATCH_KEYS)] + ["\t".join(p.get(k, "") for k in PATCH_KEYS) for p in patches]
            ctx.add_file("patches.tsv", ("\n".join(rows) + "\n").encode(), meta={"rows": len(patches)})
        if not re.search(r"</data\s*>\s*\Z", text):
            ctx.warn("qcom-flash-xml: the document does not end with </data> (cut short?): elements after the cut are "
                     "not listed")
        if len(progs) >= MAX_ROWS or len(patches) >= MAX_ROWS:
            ctx.warn(f"qcom-flash-xml: more than {MAX_ROWS} elements, the rest are not listed")


HANDLERS = [QcomFlashXml]
