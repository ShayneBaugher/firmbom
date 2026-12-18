"""Named leaves of round 13: Qualcomm Atheros wireless and AMD GPU firmware containers (``Handler.named_leaf``: tried at offset 0 of a
file nothing else identified, never opened; the file stays a ``data`` leaf and ``meta["named_leaf"]`` carries the name and
facts).

Layouts from the Linux drivers (``drivers/net/wireless/ath/ath10k/core.c`` ``ath10k_core_fetch_firmware_api_n`` and
``ath10k_core_fetch_board_data_api_n``, ``ath11k/core.c`` ``ath11k_core_fetch_board_data_api_n``, ``ath12k/core.c``;
https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git, read for the layout only). All words are little endian.

* ``ath10k-firmware`` - ``firmware-N.bin``: the magic ``QCA-ATH10K`` and a NUL, padded to 4 bytes, then information
  elements ``id (u32), length (u32), data`` each padded to 4 bytes (the last one may lack its padding). The chain must end
  at the end of the file. Ids 0 firmware version, 1 timestamp, 2 features, 3 firmware image, 4 OTP image, 5 WMI op version,
  6 HTT op version, 7 code swap image.
* ``ath-board`` - ``board-2.bin`` of ath10k, ath11k and ath12k: the magic ``QCA-ATH10K-BOARD``, ``QCA-ATH11K-BOARD`` or
  ``QCA-ATH12K-BOARD`` and a NUL, padded to 4 bytes, then top level elements (id 0 board, id 1 board extension / regulatory
  database) whose data is a chain of elements of the same shape (id 0 name, id 1 data) that fills it exactly. Each board
  element must hold a name.
* `amdgpu-ucode` - AMD GPU microcode of linux-firmware `amdgpu/*.bin`: the 32-byte `common_firmware_header` of
  `drivers/gpu/drm/amd/amdgpu/amdgpu_ucode.h` (`size_bytes`, `header_size_bytes`, header version and IP version
  words, `ucode_version`, `ucode_size_bytes`, `ucode_array_offset_bytes`, `crc32`); `size_bytes` must equal the file
  size, the header must fit before the array and the array must end exactly at the end of the file (the same checks
  `amdgpu_ucode_validate` makes). The CRC-32 field is recorded, not checked: its coverage differs between firmware types.
  Verified on 11 real files (SMC, MC, RLC, UVD, VCE, SOS, TA, ASD, GPU info).
"""

from __future__ import annotations

import struct

from ..base import read_at
from .real12_named import _Named

MAX_ATH = 64 << 20
FW_IDS = frozenset(range(0, 8))
BOARD_MAGICS = {b"QCA-ATH10K-BOARD\0": "ath10k", b"QCA-ATH11K-BOARD\0": "ath11k", b"QCA-ATH12K-BOARD\0": "ath12k"}


def _chain(data: bytes, pos: int, end: int, ids):
    """The (id, start, length) elements of ``data[pos:end]``, or None when the chain does not close at ``end``."""
    out = []
    while pos < end:
        if pos + 8 > end:
            return None
        ident, ln = struct.unpack_from("<II", data, pos)
        pos += 8
        if ident not in ids or pos + ln > end:
            return None
        out.append((ident, pos, ln))
        pos += ln
        if pos < end:
            pos += -ln & 3  # padding to 4 bytes; the last element may lack it
            if pos > end:
                return None
    return out


def _load(f, size: int):
    if not 32 <= size <= MAX_ATH:
        return None
    data = read_at(f, 0, size)
    return data if len(data) == size else None


def ath10k_fw_header(f, size: int) -> dict | None:
    """The facts of an ath10k ``firmware-N.bin``, or None."""
    data = _load(f, size)
    if data is None or data[:11] != b"QCA-ATH10K\0":
        return None
    elems = _chain(data, 12, size, FW_IDS)
    if not elems or elems[0][0] != 0:
        return None
    version = data[elems[0][1]:elems[0][1] + elems[0][2]].split(b"\0", 1)[0]
    if not version or any(not 0x20 <= c < 0x7F for c in version):
        return None
    return {"version": version.decode("ascii"), "elements": len(elems),
            "images": sum(1 for e in elems if e[0] in (3, 4, 7))}


def ath_board_header(f, size: int) -> dict | None:
    """The facts of an ath10k / ath11k / ath12k ``board-2.bin``, or None."""
    data = _load(f, size)
    if data is None:
        return None
    family = next((v for k, v in BOARD_MAGICS.items() if data.startswith(k)), None)
    if family is None:
        return None
    top = _chain(data, 20, size, frozenset((0, 1)))
    if not top:
        return None
    boards, names = 0, []
    for ident, start, ln in top:
        sub = _chain(data, start, start + ln, frozenset((0, 1)))
        if not sub or sub[0][0] != 0 or sum(1 for s in sub if s[0] == 0) != 1:
            return None
        boards += 1
        if len(names) < 2:
            names.append(data[sub[0][1]:sub[0][1] + sub[0][2]].decode("ascii", "replace"))
    return {"family": family, "boards": boards, "first_names": names}


def amdgpu_header(f, size: int) -> dict | None:
    """The facts of an ``amdgpu`` microcode file (common firmware header), or None."""
    if not 64 <= size <= MAX_ATH:
        return None
    head = read_at(f, 0, 32)
    if len(head) < 32:
        return None
    total, hsize, hmaj, hmin, imaj, imin, version, usize, uoff, crc = struct.unpack("<IIHHHHIIII", head)
    if total != size or not 32 <= hsize <= uoff or uoff + usize != size or not 1 <= hmaj <= 4 or imaj > 24 or usize == 0:
        return None
    return {"header_version": f"{hmaj}.{hmin}", "ip_version": f"{imaj}.{imin}", "ucode_version": f"{version:#x}",
            "ucode_size": usize, "crc32": f"{crc:#010x}"}

class Ath10kFirmware(_Named):
    name = fmt = "ath10k-firmware"
    header = staticmethod(ath10k_fw_header)


class AmdgpuUcode(_Named):
    name = fmt = "amdgpu-ucode"
    header = staticmethod(amdgpu_header)


class AthBoard(_Named):
    name = fmt = "ath-board"
    header = staticmethod(ath_board_header)


HANDLERS = [Ath10kFirmware, AthBoard, AmdgpuUcode]
