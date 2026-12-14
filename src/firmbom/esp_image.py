"""ESP8266 firmware image layouts, from the public esptool sources (``esptool/bin_image.py``, ``esptool/loader.py``)
and the ESP8266 NONOS SDK's own image tool (``tools/gen_appbin.py``).

Layout facts and where each is stated:

* Common header, 8 bytes ``<BBBBI`` = magic, segment count, flash mode, flash size/frequency, entry point
  (``BaseFirmwareImage.load_common_header``). A segment is ``<II`` load address and size, then that many bytes
  (``BaseFirmwareImage.load_segment``); sizes are a multiple of 4 (``save_segment``); at most 16 segments
  (``BaseFirmwareImage.verify``).
* Version 1 image (magic 0xE9, ``ESPLoader.ESP_IMAGE_MAGIC``): the common header, the segments, padding, then one
  checksum byte so that the image ends on a 16-byte boundary (``read_checksum``: ``align_file_position(f, 16)``, one
  byte). The checksum is the XOR of every segment's data, seeded with 0xEF (``ESPLoader.ESP_CHECKSUM_MAGIC``,
  ``ESPLoader.checksum``, ``calculate_checksum``). ``ESP8266ROMFirmwareImage`` is this layout; the segments are loaded by
  the ROM, so a flash-mapped (irom0) segment is not in it: ``ESP8266ROMFirmwareImage.save`` writes it to a file of its
  own (``<name><offset>.bin``), and the NONOS SDK ships it as ``eagle.irom0text.bin`` flashed at 0x10000 (the SDK's
  ``bin/at/README.md``, "NON-BOOT MODE").
* Version 2 image ("OTA", magic 0xEA, ``ESP8266V2FirmwareImage.IMAGE_V2_MAGIC``), for the software bootloader (boot_v1.x):
  a first common header with magic 0xEA and the constant "segment count" 4 (``IMAGE_V2_SEGMENT``), then ONE segment, the
  irom0 segment, stored with load address 0 and padded to 16 bytes (``save``: ``copy_with_new_addr(0)``,
  ``pad_to_alignment(16)``; ``__init__``: "irom segment comes before the second header"), then a second common header
  with magic 0xE9 and the loadable segments, the checksum byte (the irom0 segment is not in the checksum:
  ``include_in_checksum = False``), and a trailing little-endian CRC-32 of everything before it (``save``,
  ``esp8266_crc32``: the zlib CRC, with 1 added when its top bit is clear and inverted when it is set; the NONOS
  ``gen_appbin.py`` writes the same value). The irom0 data is mapped by the software bootloader at
  0x40200000 + flash address of the image + 8 (``__init__``: "for actual mapped addr, add IROM_MAP_START + flashing_addr + 8").
* The flash-mapped window is ``ESP8266ROM.IROM_MAP_START`` 0x40200000 up to ``IROM_MAP_END`` 0x40300000
  (``esptool/loader.py``, ``BaseFirmwareImage.is_irom_addr``); a V1 segment is "unusual" outside 0x3FFE0000-0x40200000
  (``BaseFirmwareImage.warn_if_unusual_segment``).
* Version 3 image (``ESP8266V3FirmwareImage``, the ESP8266 RTOS SDK v3): the ESP32 layout, a 24-byte header (the common
  header and a 16-byte extended header) and flash-mapped segments inside the image; ``ext_segments`` reads its chain.
* The SDK's flashing guide (``bin/at/README.md``) places boot_v1.x at 0x0 and user1 at 0x1000 ("BOOT MODE"), so a flash
  image is these images at 4 KiB sector boundaries, padded with 0xFF; ``scan_flash`` follows that.

Every function is pure over a ``read(offset, length) -> bytes`` callable (or bytes) and never trusts a length it has not
checked against the data it has.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import Callable

MAGIC_V1 = 0xE9
MAGIC_V2 = 0xEA
CHECKSUM_SEED = 0xEF
V2_SEGMENT_COUNT = 4
IROM_WINDOW = (0x40200000, 0x40300000)
MAX_SEGMENTS = 16
MAX_SEGMENT = 0x1000000  # save_segment: a segment is under 16 MB
SECTOR = 0x1000  # esptool FLASH_SECTOR_SIZE
# where an ESP8266 image's segments load: the ROM's data RAM, the instruction RAM and the flash window; the RTC memory
# is the only other region a segment is placed in. A header that is not an ESP8266 image (an ESP32 image's extended
# header read as a segment) names none of them.
_LOADABLE = ((0x3FF00000, 0x40300000), (0x60000000, 0x60002000))
MAX_IMAGES = 64

Reader = Callable[[int, int], bytes]


@dataclass
class Segment:
    header_offset: int  # file offset of the 8-byte segment header
    offset: int         # file offset of the segment's data
    load: int           # load address as stored (0 for the irom0 segment of a V2 image)
    size: int
    kind: str           # irom0, iram, dram, rtc, other

    def to_dict(self) -> dict:
        return {"file_offset": self.offset, "load": f"{self.load:#x}", "size": self.size, "kind": self.kind}


@dataclass
class Image:
    version: int                     # 1 or 2
    offset: int                      # file offset of the image
    end: int                         # file offset past the image, its CRC included
    entry: int
    flash_mode: int
    flash_size_freq: int
    segments: list[Segment] = field(default_factory=list)
    checksum_ok: bool = True
    crc_ok: bool | None = None       # V2: the trailing CRC-32 matches; None when absent or not a V2 image

    @property
    def irom0(self) -> Segment | None:
        return next((s for s in self.segments if s.kind == "irom0"), None)

    def to_dict(self) -> dict:
        d = {"version": self.version, "offset": f"{self.offset:#x}", "length": self.end - self.offset,
             "entry": f"{self.entry:#x}", "flash_mode": self.flash_mode, "flash_size_freq": self.flash_size_freq,
             "checksum_ok": self.checksum_ok, "segments": [s.to_dict() for s in self.segments]}
        if self.crc_ok is not None:
            d["crc_ok"] = self.crc_ok
        return d


def segment_kind(load: int, v2_irom: bool = False) -> str:
    if v2_irom or IROM_WINDOW[0] <= load < IROM_WINDOW[1]:
        return "irom0"
    if 0x40100000 <= load < 0x40200000:
        return "iram"
    if 0x3FF00000 <= load < 0x40000000:
        return "dram"
    if 0x60000000 <= load < 0x60002000:
        return "rtc"
    return "other"


def xor_bytes(data: bytes) -> int:
    """The XOR of all bytes (``ESPLoader.checksum`` without the seed), by folding the data as one big integer."""
    if not data:
        return 0
    x = int.from_bytes(data, "little")
    nbytes = len(data)
    while nbytes > 1:
        half = (nbytes + 1) // 2
        x = (x & ((1 << (half * 8)) - 1)) ^ (x >> (half * 8))
        nbytes = half
    return x & 0xFF


def esp8266_crc32(data: bytes) -> int:
    """``esptool.bin_image.esp8266_crc32``: the CRC-32 the SDK bootloader and gen_appbin.py use."""
    crc = zlib.crc32(data) & 0xFFFFFFFF
    return crc ^ 0xFFFFFFFF if crc & 0x80000000 else crc + 1


def _reader(data: bytes | Reader) -> Reader:
    if isinstance(data, (bytes, bytearray, memoryview)):
        buf = bytes(data)
        return lambda off, n: buf[off:off + n] if off >= 0 else b""
    return data


def _size_of(data, size: int | None) -> int:
    if size is not None:
        return size
    return len(data) if isinstance(data, (bytes, bytearray, memoryview)) else 0


def _segments(rd: Reader, size: int, pos: int, count: int, *, first_irom: bool = False,
              strict: bool = True) -> tuple[list[Segment], int] | None:
    """The ``count`` segments from ``pos``: (segments, offset past the last one's data) or None when one does not fit,
    is not a multiple of 4 (16 for a V2 irom0 segment), or (``strict``) loads outside ESP8266 memory."""
    out: list[Segment] = []
    for i in range(count):
        hdr = rd(pos, 8)
        if len(hdr) < 8:
            return None
        load, n = struct.unpack("<II", hdr)
        irom = first_irom and i == 0
        if n == 0 or n >= MAX_SEGMENT or n % (16 if irom else 4) or pos + 8 + n > size:
            return None
        if irom:
            if load != 0:
                return None
        elif strict and not any(lo <= load < hi for lo, hi in _LOADABLE):
            return None
        out.append(Segment(pos, pos + 8, load, n, segment_kind(load, irom)))
        pos += 8 + n
    return out, pos


def _checksum(rd: Reader, segs: list[Segment]) -> int | None:
    """The checksum of the segments the ROM checksums (every one but a V2 irom0 segment), or None when unreadable."""
    acc = CHECKSUM_SEED
    for s in segs:
        if s.kind == "irom0" and s.load == 0:
            continue  # the V2 irom0 segment is outside the checksum
        left, p = s.size, s.offset
        while left > 0:
            chunk = rd(p, min(left, 1 << 20))
            if not chunk:
                return None
            acc ^= xor_bytes(chunk)
            p += len(chunk)
            left -= len(chunk)
    return acc


def parse_image(data: bytes | Reader, size: int | None = None, off: int = 0) -> Image | None:
    """The ESP8266 V1 or V2 image at ``off``, or None. ``size`` is the length of the data when ``data`` is a reader.

    A V1 image needs a valid chain of segments in ESP8266 memory and the checksum byte ``esptool`` computes; a V2 image
    needs its irom0 segment, the second header and the same checksum. The V2 CRC-32 is recorded (``crc_ok``), not
    required, and an image without room for it ends at its checksum byte."""
    rd = _reader(data)
    size = _size_of(data, size)
    head = rd(off, 8)
    if len(head) < 8 or head[0] not in (MAGIC_V1, MAGIC_V2):
        return None
    magic, count, mode, freq, entry = struct.unpack("<BBBBI", head)
    segs: list[Segment] = []
    pos = off + 8
    version = 1
    if magic == MAGIC_V2:
        if count != V2_SEGMENT_COUNT:
            return None
        got = _segments(rd, size, pos, 1, first_irom=True)
        if got is None:
            return None
        segs, pos = got
        head2 = rd(pos, 8)
        if len(head2) < 8 or head2[0] != MAGIC_V1:
            return None
        _m, count, mode, freq, entry = struct.unpack("<BBBBI", head2)  # esptool: "Using second value"
        pos += 8
        version = 2
    if not 1 <= count <= MAX_SEGMENTS:
        return None
    got = _segments(rd, size, pos, count)
    if got is None:
        return None
    more, pos = got
    segs += more
    acc = _checksum(rd, segs)
    if acc is None:
        return None
    check = pos + (15 - (pos - off) % 16)  # read_checksum: align to 16, skip to the last byte of that block
    byte = rd(check, 1)
    if len(byte) != 1 or byte[0] != acc:
        return None
    end, crc_ok = check + 1, None
    if version == 2:
        tail = rd(end, 4)
        if len(tail) == 4:
            end += 4
            crc_ok = struct.unpack("<I", tail)[0] == esp8266_crc32(rd(off, end - 4 - off))
    return Image(version, off, end, entry, mode, freq, segs, True, crc_ok)


def scan_flash(data: bytes | Reader, size: int | None = None) -> list[Image]:
    """The images of a NONOS flash image: the one at 0 and every one that starts at a 4 KiB sector after it."""
    rd = _reader(data)
    size = _size_of(data, size)
    first = parse_image(rd, size, 0)
    if first is None:
        return []
    out = [first]
    pos = (first.end + SECTOR - 1) // SECTOR * SECTOR
    while pos < size and len(out) < MAX_IMAGES:
        if rd(pos, 1) in (b"\xe9", b"\xea"):
            img = parse_image(rd, size, pos)
            if img is not None:
                out.append(img)
                pos = (img.end + SECTOR - 1) // SECTOR * SECTOR
                continue
        pos += SECTOR
    return out


def ext_segments(data: bytes) -> list[Segment] | None:
    """The segments of an image with the 24-byte header (the ESP8266 RTOS SDK v3's ``ESP8266V3FirmwareImage``, the ESP32
    family's ``ESP32FirmwareImage``) that starts ``data``, or None when the chain of segment headers does not fit the
    data. Only the chain is read; no checksum or load address is judged."""
    if len(data) < 32 or data[0] != MAGIC_V1 or not 1 <= data[1] <= MAX_SEGMENTS:
        return None
    out: list[Segment] = []
    pos = 24
    for _ in range(data[1]):
        if pos + 8 > len(data):
            return None
        load, n = struct.unpack_from("<II", data, pos)
        if n == 0 or n >= MAX_SEGMENT or n % 4 or pos + 8 + n > len(data):
            return None
        out.append(Segment(pos, pos + 8, load, n, segment_kind(load)))
        pos += 8 + n
    return out
