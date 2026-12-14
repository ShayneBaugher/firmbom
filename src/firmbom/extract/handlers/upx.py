"""UPX-packed executables, unpacked.

An ELF or PE carrying the UPX pack header is rebuilt (``extract.upxlib`` for Linux ELF, ``extract.upxpe`` for
PE32/PE32+) and the original program is stored as the one child of the packed file, so the analyzers see its code,
strings, symbols and version banners. The executable itself stays a leaf (the engine's appended-archive hook).

Whatever cannot be rebuilt is still reported, as before (packer, method, sizes, and why it was not unpacked): an
unknown compression method or filter, a packed shared object, damaged data, or a result whose Adler-32 does not match
the pack header. A file is only reported unpacked when both checksums of the pack header agree.
"""

from __future__ import annotations

from ..base import ExtractContext, Handler, LimitExceeded, Match, read_at
from ..upxlib import (HARD_OUT_CAP, METHOD_NAMES, UpxError, UpxUnsupported, find_packheader, parse_packheader,
                      unpack_elf)

MAX_PACKED = 128 << 20  # packed executables larger than this are reported, not unpacked


class UpxPacked(Handler):
    """An executable packed with UPX. Used through the engine's appended-archive hook for executables no other
    handler claims."""

    name = "upx"
    fmt = "upx"
    magics: list = []
    carvable = False
    appended = True  # tried by the engine's appended-archive pass (lowest priority: it only reports or unpacks)
    priority = 5

    def probe(self, f, offset, size):
        if offset != 0 or size < 512:
            return None
        head = read_at(f, 0, 4)
        if head[:4] != b"\x7fELF" and head[:2] != b"MZ":
            return None
        window = read_at(f, 0, 8192)
        tail = read_at(f, max(0, size - 4096), 4096) if size > 4096 else b""
        if head[:2] == b"MZ" and b"UPX0" not in window and b"UPX1" not in window and b"UPX!" not in window + tail:
            return None
        if head[:4] == b"\x7fELF" and b"UPX!" not in window + tail:
            return None
        info = None
        # ELF: the PackHeader is near the end; PE: just before the first compressed section's data
        for blob in (tail, window):
            ph = find_packheader(blob, len(blob), 0, False) if blob else None
            if ph is not None and ph.method in METHOD_NAMES and 0 < ph.c_len <= size and ph.u_len >= ph.c_len // 2 \
                    and ph.u_len < (1 << 31):
                info = {"upx_version": ph.version, "format": ph.format, "method": METHOD_NAMES[ph.method],
                        "level": ph.level, "packed_len": ph.c_len, "unpacked_len": ph.u_len}
                break
        if info is None:
            if b"UPX0" in window and b"UPX1" in window:
                info = {"method": "unknown"}
            else:
                return None
        return self.match(0, size, **info)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        info = dict(m.info)
        why = (f"method {info.get('method')}, {info.get('packed_len', '?')} packed bytes -> "
               f"{info.get('unpacked_len', '?')} unpacked")
        size = m.length or 0
        reason = None
        out = None
        try:
            if size > MAX_PACKED:
                raise UpxUnsupported(f"packed file larger than {MAX_PACKED >> 20} MiB")
            with open(src, "rb") as fh:
                data = fh.read(size)
            limit = min(ctx.budget.file_room()[0], HARD_OUT_CAP)
            out = self._unpack(data, limit, info)
        except LimitExceeded:
            raise
        except UpxError as e:
            reason = str(e)
        except (ValueError, IndexError, OverflowError, MemoryError) as e:  # hostile input must end as a report
            reason = f"damaged UPX data ({type(e).__name__}: {e})"
        ctx.meta["upx"] = info
        if out is None:
            info["unpacked"] = False
            info["not_unpacked_because"] = reason
            ctx.add_other("upx-packed", "upx-packed")
            ctx.warn(f"UPX-packed executable ({why}): the program code is compressed and was not unpacked ({reason})")
            return
        data, details = out
        info.update(details)
        info["unpacked"] = True
        info["unpacked_size"] = len(data)
        name = (m.info.get("src_name") or "unpacked").rsplit("/", 1)[-1] or "unpacked"
        ctx.add_file(name, data, mode=0o755)

    @staticmethod
    def _unpack(data: bytes, limit: int, info: dict):
        if data[:4] == b"\x7fELF":
            ph = find_packheader(data, len(data), max(0, len(data) - 4200))
            if ph is None:
                raise UpxError("no PackHeader at the end of the file")
            res = unpack_elf(data, ph, limit)
            if not res.checksum_ok:
                raise UpxError("the unpacked data does not match the Adler-32 sums of the PackHeader"
                               + (f" (filters {sorted(hex(x) for x in res.filters)})" if res.filters else ""))
            return res.data, {"arch": res.arch, "filters": sorted(res.filters), "blocks": res.blocks,
                              "checksums_verified": True}
        from ..upxpe import unpack_pe
        res = unpack_pe(data, limit)
        if not res.checksum_ok:
            raise UpxError("the unpacked data does not match the Adler-32 sum of the PackHeader")
        d = {"arch": res.arch, "filters": sorted(res.filters), "checksums_verified": True}
        if res.notes:
            d["not_rebuilt"] = list(res.notes)
        return res.data, d


HANDLERS = [UpxPacked]
