"""Boot configuration (bootconfig) and vendor_boot details.

* **bootconfig appended to an initrd**: the kernel's extra boot configuration is a ``key = value`` text added to the
  end of an initial ramdisk, followed by a footer ``[size u32 le][checksum u32 le]"#BOOTCONFIG\\n"``. ``size`` counts
  the text with its NUL terminator and padding, ``checksum`` is the sum of those bytes. The footer is validated
  (size within the file and the 32 KiB limit, checksum equal), then the ramdisk (``initrd``, which is opened as
  usual) and the text (``bootconfig.txt``) are emitted and the parsed entries are recorded.
  Layout and syntax: Linux ``Documentation/admin-guide/bootconfig.rst``, ``tools/bootconfig/main.c`` and
  ``include/linux/bootconfig.h`` (limits 32767 bytes, 1024 nodes, 256-character keys, depth 16). Checked against
  ``bootconfig -a`` output of the kernel tool and against its ``-l`` listing.
* **vendor_boot** (header v3/v4): the ordinary handler in ``partitions.py`` runs first; this one adds the
  ramdisk-table entry types (none, platform, recovery, dlkm) and board ids, and parses the bootconfig section
  (plain ``key = value`` text, no footer) into the same entry list. Layout: AOSP ``system/tools/mkbootimg``
  (``vendor_boot`` header and ``vendor_ramdisk_table_entry_v4``,
  https://source.android.com/docs/core/architecture/bootloader/vendor-boot-partitions).
"""

from __future__ import annotations

import re
import struct
from typing import Any

from ..base import ExtractContext, Handler, NotThisFormat, read_at
from .partitions import VendorBoot, _parse_vendor_boot, copy_region

MAGIC = b"#BOOTCONFIG\n"
FOOTER = 8 + len(MAGIC)
DATA_MAX = 32767
DATA_MAX_PADDED = DATA_MAX + 3
NODE_MAX = 1024
KEY_MAX = 256
DEPTH_MAX = 16
KEY_RE = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")
RAMDISK_TYPES = {0: "none", 1: "platform", 2: "recovery", 3: "dlkm"}


# ----------------------------------------------------------------------------------------------- the text

def _tokens(text: str) -> list[tuple[str, str]]:
    """Lexical tokens: ('w', word) (quoted or bare), ('c', ',') , ('s', separator newline/;), ('o', '='/':='/'+='),
    ('b', '{'), ('e', '}')."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r":
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch in "\n;":
            out.append(("s", ch))
            i += 1
        elif ch == ",":
            out.append(("c", ch))
            i += 1
        elif ch == "{":
            out.append(("b", ch))
            i += 1
        elif ch == "}":
            out.append(("e", ch))
            i += 1
        elif ch in "\"'":
            j = text.find(ch, i + 1)
            if j < 0:
                raise ValueError("unterminated quote")
            out.append(("q", text[i + 1:j]))
            i = j + 1
        elif text.startswith(":=", i) or text.startswith("+=", i):
            out.append(("o", text[i:i + 2]))
            i += 2
        elif ch == "=":
            out.append(("o", "="))
            i += 1
        else:
            j = i
            while j < n and text[j] not in " \t\r\n;,{}#=\"'" and not text.startswith(":=", j) \
                    and not text.startswith("+=", j):
                j += 1
            if j == i:
                raise ValueError(f"unexpected character {ch!r}")
            out.append(("w", text[i:j]))
            i = j
    return out


def parse_bootconfig(text: str) -> dict[str, Any]:
    """{"entries": [{"key", "op", "values"}...], "params": {key: [values]}}; ValueError on a syntax error."""
    toks = _tokens(text)
    entries: list[dict[str, Any]] = []
    params: dict[str, list[str]] = {}
    prefix: list[str] = []
    i, n = 0, len(toks)

    def skip_sep(k: int) -> int:
        while k < n and toks[k][0] == "s":
            k += 1
        return k

    i = skip_sep(0)
    while i < n:
        kind, val = toks[i]
        if kind == "e":
            if not prefix:
                raise ValueError("unbalanced }")
            prefix.pop()
            i = skip_sep(i + 1)
            continue
        if kind != "w":
            raise ValueError(f"unexpected {val!r}")
        key = val.replace(" ", "")
        if not KEY_RE.match(key) or len(key) > KEY_MAX:
            raise ValueError(f"bad key {key[:40]!r}")
        i += 1
        op, values = "", []
        if i < n and toks[i][0] == "o":
            op = toks[i][1]
            i += 1
            if i >= n or toks[i][0] in ("s", "e"):
                values.append("")  # `key =` with nothing after it is an empty value
            else:
                while True:
                    if i >= n or toks[i][0] not in ("w", "q"):
                        raise ValueError("missing value")
                    values.append(toks[i][1])
                    i += 1
                    if i < n and toks[i][0] == "c":
                        i = skip_sep(i + 1)  # a value list may continue on the next line
                        continue
                    break
        full = ".".join(prefix + [key])
        if i < n and toks[i][0] == "b":
            prefix.append(key)
            if sum(len(p.split(".")) for p in prefix) > DEPTH_MAX:
                raise ValueError("nesting too deep")
            i += 1
            if op:
                _apply(entries, params, full, op, values)
            i = skip_sep(i)
            continue
        _apply(entries, params, full, op or "", values)
        if len(entries) > NODE_MAX:
            raise ValueError("too many entries")
        if i < n and toks[i][0] not in ("s", "e"):
            raise ValueError(f"unexpected {toks[i][1]!r}")
        i = skip_sep(i)
    if prefix:
        raise ValueError("unbalanced {")
    return {"entries": entries, "params": params}


def _apply(entries, params, key, op, values) -> None:
    entries.append({"key": key, "op": op or "flag", "values": values})
    if op == "+=":
        params.setdefault(key, []).extend(values)
    else:
        params[key] = list(values) or [""]  # a bare key reads as an empty value, as `bootconfig -l` shows it


def summarize(text: str) -> dict[str, Any]:
    try:
        return parse_bootconfig(text)
    except ValueError as exc:
        return {"error": str(exc)}


# ----------------------------------------------------------------------------------------------- initrd footer

def read_footer(f, offset: int, size: int) -> tuple[int, int] | None:
    """(data size incl. padding, start of the data) when the footer at the end of ``[offset, offset+size)`` is valid."""
    if size < FOOTER or read_at(f, offset + size - len(MAGIC), len(MAGIC)) != MAGIC:
        return None
    dsize, csum = struct.unpack("<II", read_at(f, offset + size - FOOTER, 8))
    if dsize == 0 or dsize > DATA_MAX_PADDED or dsize > size - FOOTER:
        return None
    start = offset + size - FOOTER - dsize
    data = read_at(f, start, dsize)
    if len(data) != dsize or sum(data) & 0xFFFFFFFF != csum:
        return None
    return dsize, start


class BootconfigInitrd(Handler):
    name = "bootconfig-initrd"
    fmt = "bootconfig-initrd"
    tail_magics = [(len(MAGIC), MAGIC)]
    carvable = False
    priority = 70

    def probe(self, f, offset, size):
        ft = read_footer(f, offset, size - offset)
        if ft is None:
            return None
        return self.match(offset, size - offset, size=ft[0])

    def extract(self, src, offset, length, ctx: ExtractContext, m):
        with open(src, "rb") as f:
            total = length if length is not None else src.stat().st_size - offset
            ft = read_footer(f, offset, total)
            if ft is None:
                raise NotThisFormat("no valid bootconfig footer")
            dsize, start = ft
            text = read_at(f, start, dsize).rstrip(b"\x00").decode("utf-8", "replace")
            if start > offset:
                copy_region(ctx, f, offset, start - offset, "initrd", offset + total)
            ctx.add_file("bootconfig.txt", text.encode("utf-8"))
            info = summarize(text)
            info["size"] = dsize
            info["checksum_verified"] = True
            ctx.meta["bootconfig"] = info
            if "error" in info:
                ctx.warn(f"bootconfig text does not parse: {info['error']}")
            ctx.consumed = total


# ----------------------------------------------------------------------------------------------- vendor_boot

class VendorBootDetails(VendorBoot):
    name = "vendor-boot-details"
    fmt = "vendor-boot"
    priority = 70

    def extract(self, src, offset, length, ctx, m):
        super().extract(src, offset, length, ctx, m)
        with open(src, "rb") as f:
            info = _parse_vendor_boot(read_at(f, offset, 2128))
            if info is None:
                return
            parts = {n: (o, s) for n, o, s in info["parts"]}
            bc = parts.get("bootconfig")
            if bc and 0 < bc[1] <= DATA_MAX_PADDED:
                text = read_at(f, offset + bc[0], bc[1]).rstrip(b"\x00").decode("utf-8", "replace")
                meta = summarize(text)
                meta["size"] = bc[1]
                ctx.meta["bootconfig"] = meta
                if "error" in meta:
                    ctx.warn(f"bootconfig text does not parse: {meta['error']}")
            tbl_off, _size, n, esz = info["table"]
            table = ctx.meta.get("ramdisk_table")
            if table and esz >= 108 and n == len(table):
                raw = read_at(f, offset + tbl_off, n * esz)
                for i, entry in enumerate(table):
                    e = raw[i * esz:(i + 1) * esz]
                    if len(e) < 108:
                        break
                    typ = struct.unpack_from("<I", e, 8)[0]
                    entry["type"] = RAMDISK_TYPES.get(typ, f"{typ:#x}")
                    ids = struct.unpack_from("<16I", e, 44)
                    entry["board_id"] = [f"{x:#x}" for x in ids if x]


HANDLERS = [BootconfigInitrd, VendorBootDetails]
