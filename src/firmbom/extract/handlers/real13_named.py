"""Named leaves of round 13: RP2350 images, ESP-IDF NVS and otadata partitions, blank fill (``Handler.named_leaf``:
tried at offset 0 of a file nothing else identified, never opened; the engine records the name and the facts in
``meta["named_leaf"]`` and the file stays a ``data`` leaf).

* ``rp2350-image`` - a Raspberry Pi RP2350 image with a "picobin" block loop (RP2350 datasheet, "Boot Sequence",
  "Metadata Blocks", https://datasheets.raspberrypi.com/rp2350/rp2350-datasheet.pdf; the constants also appear in
  ``pico_binary_info``/``picobin.h`` of https://github.com/raspberrypi/pico-sdk, read for the layout). A block is the start
  marker ``0xFFFFDED3``, items, a "last" item, a signed link (relative to the start marker, to the next block) and the end
  marker ``0xAB123579``. An item is one word header plus data: a 1-byte-size item is ``type, size`` (size in words,
  header included), a 2-byte-size item has the top bit of its type byte set and a 16-bit size; the last item (type 0x7F,
  2-byte-size form) states the total size in words of the items before it. The first block lies in the first 4 KiB; the
  links must lead along blocks that all check, and back to the first one (the loop is closed).
* ``esp-nvs`` - an ESP-IDF non-volatile storage partition (``nvs_flash``,
  https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/storage/nvs_flash.html, "Structure of a Page"
  and ``components/nvs_flash/src/nvs_page.hpp``, read for the layout): 4096-byte pages, each blank or with a 32-byte
  header (state, sequence number, version, CRC-32 of bytes 4 to 28), a 32-byte entry state bitmap and 126 entries of
  32 bytes. Every page header is checked, and every written entry's CRC-32 (and the CRC of the data a string or blob
  entry holds).
* ``esp-otadata`` - the ESP-IDF OTA data partition (``esp_ota_select_entry_t`` in
  ``components/bootloader_support/include/bootloader_common.h``): two 4096-byte sectors, each blank or an entry (sequence
  number, 20 label bytes, state, CRC-32 of the sequence number) followed by erased flash. Checked on a real image of a
  Meshtastic ESP32-C3 build.
* ``esp-ptable-file`` - a bare ESP-IDF partition table file (``partition-table.bin``, 3,072 bytes, or padded to 4,096):
  the entries of ``mcu_images.esp_partitions`` (32 bytes each, ``0x50AA``) followed by an MD5 entry (``0xEBEB``, 14 bytes
  ``0xFF``, the MD5 of the entries before it; checked) or by erased flash, and nothing but ``0xFF`` after that. Checked on
  a real table (Meshtastic ESP32-C3 factory image).
* ``tzif`` - a time zone file (RFC 9636 / ``tzfile(5)``): the 44-byte header (version, six counts) and the data block
  it sizes, then for version 2 and later a second header and 64-bit block and the ``\n<TZ string>\n`` footer; the sizes
  must add up to the file. 1,197 of 1,197 files of Alpine ``tzdata`` and ``tzdata-right`` (leap seconds) agree.
* ``kbd-bkeymap`` - a ``loadkeys -b`` binary keymap: ``bkeymap``, 256 flag bytes, one 256-byte table per flag set, exactly.
  581 of 581 files of Alpine ``kbd-bkeymaps`` agree.
* ``blank-fill`` - a file of at least 256 bytes in which every byte is the same value, 0xFF (erased flash) or 0x00.
"""

from __future__ import annotations

import hashlib
import struct
import zlib

from ..base import read_at
from .mcu_images import ESP_PT_ENTRY, esp_partitions
from .real12_named import _Named

# --- RP2350 picobin ---------------------------------------------------------------------------------------------------

BLOCK_START, BLOCK_END = 0xFFFFDED3, 0xAB123579
ITEM_LAST = 0x7F
SEARCH = 4096  # the first block lies in the first 4 KiB of the image
MAX_BLOCKS = 16
ITEM_TYPES = {0x42: "image_type", 0x03: "vector_table", 0x44: "entry_point", 0x06: "load_map", 0x05: "rolling_window_delta",
              0x48: "version", 0x47: "hash_def", 0x09: "signature", 0x0A: "partition_table", 0x0B: "hash_value",
              0x7E: "ignored"}
CHIPS = {0: "RP2040", 1: "RP2350"}
CPUS = {0: "ARM", 1: "RISC-V"}
SECURITY = {0: "unspecified", 1: "non-secure", 2: "secure"}
IMAGE_KINDS = {1: "exe", 2: "data"}


def _block(data: bytes, pos: int):
    """Parse the block whose start marker is at ``pos``: (items, link, end position) or None."""
    if pos < 0 or pos + 20 > len(data) or pos & 3 or struct.unpack_from("<I", data, pos)[0] != BLOCK_START:
        return None
    p, total, items = pos + 4, 0, []
    for _ in range(256):
        if p + 4 > len(data):
            return None
        b = data[p]
        if b & 0x80:
            kind, words = b & 0x7F, struct.unpack_from("<H", data, p + 1)[0]
        else:
            kind, words = b, data[p + 1]
        if words < 1 or p + 4 * words > len(data):
            return None
        if b == (ITEM_LAST | 0x80):
            if words != total or p + 12 > len(data):
                return None
            link, end = struct.unpack_from("<iI", data, p + 4)
            if end != BLOCK_END:
                return None
            return items, link, p + 12
        items.append((kind, bytes(data[p:p + 4 * words])))
        total += words
        p += 4 * words
    return None


def rp2350_header(f, size: int) -> dict | None:
    """The facts of an RP2350 image whose block loop is intact, or None."""
    if size < 32:
        return None
    data = read_at(f, 0, min(size, 1 << 20))
    start = -1
    for at in range(0, min(len(data), SEARCH + 4), 4):
        if data[at:at + 4] == b"\xd3\xde\xff\xff":
            start = at
            break
    if start < 0:
        return None
    pos, seen, facts, blocks = start, set(), {}, 0
    while True:
        if pos in seen or blocks >= MAX_BLOCKS:
            return None
        seen.add(pos)
        parsed = _block(data, pos)
        if parsed is None:
            return None
        items, link, _end = parsed
        blocks += 1
        for kind, raw in items:
            name = ITEM_TYPES.get(kind)
            if kind == 0x42 and len(raw) >= 4 and "image_type" not in facts:
                value = struct.unpack_from("<H", raw, 2)[0]
                facts.update(image_type=f"{value:#06x}", image_kind=IMAGE_KINDS.get(value & 0xF, "unknown"),
                             chip=CHIPS.get((value >> 12) & 7, "unknown"), cpu=CPUS.get((value >> 8) & 7, "unknown"),
                             security=SECURITY.get((value >> 4) & 3, "unknown"))
            elif kind == 0x44 and len(raw) >= 12 and "entry_point" not in facts:
                facts.update(entry_point=f"{struct.unpack_from('<I', raw, 4)[0]:#x}",
                             stack_pointer=f"{struct.unpack_from('<I', raw, 8)[0]:#x}")
            elif name == "signature":
                facts["signed"] = True
        nxt = pos + link
        if nxt == start:
            break  # the loop is closed
        pos = nxt
    facts["blocks"] = blocks
    facts["first_block"] = f"{start:#x}"
    return facts


# --- ESP-IDF NVS ------------------------------------------------------------------------------------------------------

PAGE = 4096
MAX_NVS = 16 << 20
PAGE_STATES = {0xFFFFFFFE: "active", 0xFFFFFFFC: "full", 0xFFFFFFFA: "freeing"}
ENTRIES = 126
TYPE_STRING, TYPE_BLOB_DATA, TYPE_BLOB_OLD = 0x21, 0x42, 0x41


def _crc(data: bytes) -> int:
    return zlib.crc32(data, 0xFFFFFFFF)


def _entry_ok(page: bytes, index: int, span_left: list) -> bool:
    """Check the header entry at ``index`` of a page; ``span_left`` receives how many entries it holds data in."""
    e = page[64 + 32 * index:96 + 32 * index]
    ns, kind, span, _chunk, crc = struct.unpack_from("<BBBBI", e)
    if crc != _crc(e[:4] + e[8:]) or span < 1 or index + span > ENTRIES or e[8] == 0:
        return False
    if kind in (TYPE_STRING, TYPE_BLOB_DATA, TYPE_BLOB_OLD):
        length, _, dcrc = struct.unpack_from("<HHI", e, 24)
        if length > 32 * (span - 1) or span < 2 and length:
            return False
        data = page[96 + 32 * index:96 + 32 * index + length]
        if len(data) != length or dcrc != _crc(data):
            return False
    span_left.append(span)
    return True


def nvs_header(f, size: int) -> dict | None:
    """The facts of an ESP-IDF NVS partition, or None: every page and every written entry is checked."""
    if not 2 * PAGE <= size <= MAX_NVS or size % PAGE:
        return None
    data = read_at(f, 0, size)
    pages, entries, seqs = 0, 0, set()
    for off in range(0, size, PAGE):
        page = data[off:off + PAGE]
        if page.count(255) == PAGE:
            continue
        state, seq, version = struct.unpack_from("<IIB", page)
        if state not in PAGE_STATES or version not in (0xFE, 0xFF) or seq in seqs \
                or struct.unpack_from("<I", page, 28)[0] != _crc(page[4:28]) or page[9:28] != b"\xff" * 19:
            return None
        seqs.add(seq)
        pages += 1
        bitmap = int.from_bytes(page[32:64], "little")
        i = 0
        while i < ENTRIES:
            st = (bitmap >> (2 * i)) & 3
            if st == 2:  # written
                span: list = []
                if not _entry_ok(page, i, span):
                    return None
                entries += 1
                i += span[0]
                continue
            if st == 3 and page[64 + 32 * i:96 + 32 * i] != b"\xff" * 32:
                return None  # an entry flagged empty holds data
            i += 1
    if not pages:
        return None
    return {"pages": pages, "blank_pages": size // PAGE - pages, "entries": entries}


# --- ESP-IDF otadata --------------------------------------------------------------------------------------------------

OTA_STATES = {0: "new", 1: "pending-verify", 2: "valid", 3: "invalid", 4: "aborted", 0xFFFFFFFF: "undefined"}


def otadata_header(f, size: int) -> dict | None:
    """The facts of an ESP-IDF otadata partition (two sectors), or None."""
    if size != 2 * PAGE:
        return None
    data = read_at(f, 0, size)
    valid, info = 0, {}
    for n in range(2):
        sector = data[n * PAGE:(n + 1) * PAGE]
        if sector.count(255) == PAGE:
            continue
        seq, state, crc = struct.unpack_from("<I20xII", sector)
        if state not in OTA_STATES or crc != _crc(sector[:4]) or sector[32:].count(255) != PAGE - 32 or seq == 0xFFFFFFFF:
            return None
        valid += 1
        info[f"sector{n}"] = {"sequence": seq, "state": OTA_STATES[state]}
    return info if valid else None


# --- ESP-IDF partition table (a file of its own) ----------------------------------------------------------------------

def ptable_header(f, size: int) -> dict | None:
    """The facts of a bare ESP-IDF partition table file, or None."""
    if size not in (0xC00, 0x1000):
        return None
    data = read_at(f, 0, size)
    parts = esp_partitions(data)
    if parts is None:
        return None
    end = len(parts) * ESP_PT_ENTRY
    tail = data[end:end + ESP_PT_ENTRY]
    if tail[:2] == b"\xeb\xeb":
        if tail[2:16] != b"\xff" * 14 or tail[16:] != hashlib.md5(data[:end]).digest():
            return None
        rest, md5 = data[end + ESP_PT_ENTRY:], "verified"
    else:
        rest, md5 = data[end:], "absent"
    if rest.count(255) != len(rest):
        return None
    return {"partitions": len(parts), "labels": [p[4] for p in parts[:8]], "md5": md5}

# --- TZif zone files --------------------------------------------------------------------------------------------------

MAX_TZIF = 1 << 20


def _tz_block(data: bytes, pos: int, wide: bool):
    """(counts, end of the data block) of the header at ``pos``, or None."""
    if data[pos:pos + 4] != b"TZif" or data[pos + 4:pos + 5] not in (b"\0", b"2", b"3", b"4") \
            or data[pos + 5:pos + 20] != bytes(15) or pos + 44 > len(data):
        return None
    isut, isstd, leap, times, types, chars = struct.unpack_from(">6I", data, pos + 20)
    if types < 1 or chars < 1 or isstd not in (0, types) or isut not in (0, types) or times > 1 << 20 or leap > 1 << 12:
        return None
    step = 8 if wide else 4
    end = pos + 44 + times * step + times + types * 6 + chars + leap * (step + 4) + isstd + isut
    return (isut, isstd, leap, times, types, chars), end


def tzif_header(f, size: int) -> dict | None:
    """The facts of a TZif time zone file (RFC 9636, ``tzfile(5)``), or None: the sizes the headers state must add up to
    the file, version 2 and later with their 64-bit block and the ``\\n<TZ string>\\n`` footer."""
    if not 44 <= size <= MAX_TZIF:
        return None
    data = read_at(f, 0, size)
    first = _tz_block(data, 0, False)
    if first is None:
        return None
    counts, end = first
    version = data[4:5]
    info = {"version": version.decode("ascii") if version != b"\0" else "1", "transitions": counts[3], "types": counts[4],
            "leap_seconds": counts[2]}
    if version == b"\0":
        return info if end == size else None
    second = _tz_block(data, end, True)
    if second is None:
        return None
    counts2, end2 = second
    if data[end + 4:end + 5] != version or end2 >= size or data[end2:end2 + 1] != b"\n":
        return None
    close = data.find(b"\n", end2 + 1)
    if close != size - 1 or any(not 0x20 <= c < 0x7F for c in data[end2 + 1:close]):
        return None
    info.update(transitions=counts2[3], types=counts2[4], leap_seconds=counts2[2], tz_string=data[end2 + 1:close].decode("ascii"))
    return info


# --- kbd binary keymaps (loadkeys -b) ---------------------------------------------------------------------------------

def bkeymap_header(f, size: int) -> dict | None:
    """A binary keymap of ``loadkeys -b`` / busybox ``loadkmap``: the magic ``bkeymap``, 256 flag bytes (0 or 1: which
    keymaps follow) and one 256-byte table (128 key codes of 16 bits) per flag set, exactly (``loadkeys`` of
    https://git.kernel.org/pub/scm/linux/kernel/git/legion/kbd.git, ``loadkmap.c`` of busybox, read for the layout)."""
    if not 263 <= size <= 263 + 256 * 256:
        return None
    data = read_at(f, 0, size)
    if data[:7] != b"bkeymap":
        return None
    flags = data[7:263]
    if any(x > 1 for x in flags) or size != 263 + 256 * sum(flags):
        return None
    return {"keymaps": sum(flags)}

# --- blank fill -------------------------------------------------------------------------------------------------------

MAX_BLANK = 1 << 30


def blank_header(f, size: int) -> dict | None:
    """A file of one repeated byte value, 0xFF or 0x00 (erased or zeroed flash), at least 256 bytes."""
    if not 256 <= size <= MAX_BLANK:
        return None
    first = read_at(f, 0, 1)
    if first not in (b"\xff", b"\x00"):
        return None
    block = first * (1 << 20)
    pos = 0
    f.seek(0)
    while pos < size:
        chunk = f.read(min(1 << 20, size - pos))
        if not chunk or chunk != block[:len(chunk)]:
            return None
        pos += len(chunk)
    return {"fill": f"{first[0]:#04x}"}


class Rp2350Image(_Named):
    name = fmt = "rp2350-image"
    header = staticmethod(rp2350_header)


class EspNvs(_Named):
    name = fmt = "esp-nvs"
    header = staticmethod(nvs_header)


class EspOtadata(_Named):
    name = fmt = "esp-otadata"
    header = staticmethod(otadata_header)


class EspPartitionTable(_Named):
    name = fmt = "esp-ptable-file"
    header = staticmethod(ptable_header)


class Tzif(_Named):
    name = fmt = "tzif"
    header = staticmethod(tzif_header)


class Bkeymap(_Named):
    name = fmt = "kbd-bkeymap"
    header = staticmethod(bkeymap_header)


class BlankFill(_Named):
    name = fmt = "blank-fill"
    priority = 11
    header = staticmethod(blank_header)


HANDLERS = [Rp2350Image, EspNvs, EspOtadata, EspPartitionTable, Tzif, Bkeymap, BlankFill]
