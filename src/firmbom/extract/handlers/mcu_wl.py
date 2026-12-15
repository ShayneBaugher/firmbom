"""ESP-IDF wear-levelling layer under a FAT partition (``wl`` component, https://github.com/espressif/esp-idf, files
``components/wear_levelling/WL_Flash.cpp``, ``private_include/WL_State.h`` and ``WL_Config.h``; the generator
``components/fatfs/wl_fatfsgen.py`` writes the same layout).

A WL partition of ``S`` bytes holds, in this order: the user pages and one *dummy* page (``flash_size / 4096 + 1`` pages),
then two copies of the state (``state_size`` bytes each) and the configuration (``cfg_size`` bytes, one sector):

- config (u32 each): start address, full memory size, page size, sector size, update rate, position-record size, version,
  temp buffer size, crc32 (CRC-32 of the first 32 bytes);
- state: u32 dummy position, max position, move count, access count, max count, block size, version, device id, 7 reserved
  words, crc32 (CRC-32 of the first 60 bytes); 16-byte records follow, record ``n`` being four words
  ``crc32(device_id + 4n + i)``: the dummy sector has moved past position ``n`` when record ``n`` is valid.
  ``state_size = ceil((64 + 16 * S / 4096) / 4096) * 4096``;
- a logical address ``a`` lives at physical ``r = (flash_size - move_count * page + a) mod flash_size``, plus one page when
  ``r`` is at or after ``dummy_position * page``.

The handler unwraps the logical image (the FAT volume the FAT reader then opens). The config and state CRCs must agree,
or nothing is emitted. Unwrapping with a moved dummy sector (non-zero position or move count) follows the source above
and was checked against a model of ``updateWL`` written from it, not against a device dump.
"""

from __future__ import annotations

import struct
import zlib

from ..base import ExtractContext, NotThisFormat, read_at

SECTOR = 4096
RECORD = 16
STATE_HDR = 64
CFG_STRUCT = struct.Struct("<8I")
MAX_PARTITION = 64 << 20


def _crc(data: bytes) -> int:
    """``crc32_le(UINT32_MAX, data)`` of the ESP ROM: the reflected CRC-32 with a zero start value and a final inversion."""
    return zlib.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF


def _record_ok(device_id: int, n: int, rec: bytes) -> bool:
    want = b"".join(struct.pack("<I", _crc(struct.pack("<I", (device_id + n * 4 + i) & 0xFFFFFFFF))) for i in range(4))
    return rec == want


def unwrap(data: bytes) -> tuple[bytes, dict] | None:
    """(logical image, details) of a wear-levelling partition, or None when it is not one."""
    size = len(data)
    if size < 8 * SECTOR or size % SECTOR or size > MAX_PARTITION:
        return None
    cfg_size = SECTOR
    cfg = data[size - cfg_size:size - cfg_size + 36]
    start, full, page, sector, rate, rec_size, version, tmp, ccrc = struct.unpack("<9I", cfg)
    if _crc(cfg[:32]) != ccrc or full != size or page != SECTOR or sector != SECTOR or rec_size != RECORD:
        return None
    state_size = max(SECTOR, -(-(STATE_HDR + (size // SECTOR) * RECORD) // SECTOR) * SECTOR)
    a1 = size - 2 * state_size - cfg_size
    a2 = size - state_size - cfg_size
    state = None
    for addr in (a1, a2):
        st = data[addr:addr + STATE_HDR]
        if len(st) == STATE_HDR and _crc(st[:60]) == struct.unpack_from("<I", st, 60)[0]:
            state = (addr, st)
            break
    if state is None:
        return None
    addr, st = state
    pos0, max_pos, move_count, _acc, _maxc, block, ver, device_id = struct.unpack_from("<8I", st)
    flash_size = ((size - 2 * state_size - cfg_size) // page - 1) * page
    if block != page or flash_size <= 0 or max_pos != flash_size // page + 1 or move_count >= max_pos - 1 + 1:
        return None
    # the dummy sector's position: the first position whose record does not validate
    pos = 0
    base = addr + STATE_HDR
    while pos < max_pos and _record_ok(device_id, pos, data[base + pos * RECORD:base + (pos + 1) * RECORD]):
        pos += 1
    if pos >= max_pos:
        pos = max_pos - 1
    out = bytearray(flash_size)
    dummy = pos * page
    for off in range(0, flash_size, page):
        r = (flash_size - move_count * page + off) % flash_size
        if r >= dummy:
            r += page
        out[off:off + page] = data[r:r + page]
    return bytes(out), {"wl_state_version": ver, "wl_dummy_position": pos, "wl_move_count": move_count,
                        "wl_page_size": page, "wl_logical_size": flash_size}


def extract_region(f, start: int, length: int, ctx: ExtractContext, rel: str, tree_prefix: str = "") -> bool:
    """Write the unwrapped image of the partition at ``start`` as ``rel`` and, when it is a FAT volume, its files under
    ``tree_prefix``; False when the partition is not a wear-levelling one.

    The FAT files are read here because FatFs (ESP-IDF's FAT) writes only ``FAT`` in the boot sector's type field, which
    the engine's magic-number search for FAT volumes does not match."""
    if length > MAX_PARTITION:
        return False
    got = unwrap(read_at(f, start, length))
    if got is None:
        return False
    image, info = got
    ctx.add_file(rel, image, meta=info)
    ctx.meta.setdefault("wear_levelling", {})[rel] = info
    if tree_prefix:
        _open_fat(ctx, image, tree_prefix)
    return True


def _open_fat(ctx: ExtractContext, image: bytes, prefix: str) -> None:
    from ..base import ExtractContext as Ctx
    from .fs_b import Fat

    tmp = ctx.tempdir() / "wl-volume.img"
    tmp.write_bytes(image)
    sub = Ctx(ctx.store, ctx.limits, ctx.workdir, deadline=ctx.deadline, budget_bytes=ctx.budget.room("output"))
    h = Fat()
    try:
        with open(tmp, "rb") as fh:
            m = h.probe(fh, 0, len(image))
        if m is None:
            return
        h.extract(tmp, 0, len(image), sub, m)
    except NotThisFormat as ex:
        ctx.warn(f"wear-levelled partition holds no readable FAT volume: {ex}")
        return
    for rel in sub.order:
        e = sub.entries[rel]
        if e.kind == "dir":
            ctx.add_dir(prefix + rel, mode=e.mode)
        elif e.kind == "file":
            ctx.add_file(prefix + rel, ctx.store.path(e.sha256), mode=e.mode, meta=e.meta)
        elif e.kind == "symlink":
            ctx.add_symlink(prefix + rel, e.target or "", mode=e.mode)
        else:
            ctx.add_other(prefix + rel, str(e.meta.get("type", "other")), mode=e.mode)
    for w in sub.warnings:
        ctx.warn(w)
    ctx.meta.setdefault("fat", {})[prefix] = dict(sub.meta)


def require(data: bytes) -> tuple[bytes, dict]:
    got = unwrap(data)
    if got is None:
        raise NotThisFormat("not an ESP-IDF wear-levelling partition")
    return got


HANDLERS: list = []
