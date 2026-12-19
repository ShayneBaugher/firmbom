"""Leaf (non-container) format identification from the first bytes of a file."""

from __future__ import annotations

HEAD = 4096


_DER_INNER_TAGS = frozenset({0x02, 0x06, 0x30, 0x31, 0xA0})  # INTEGER, OID, SEQUENCE, SET, [0]: first element of a certificate, PKCS#7, key


def _android_binary_xml(head: bytes, size: int) -> str | None:
    """Android binary XML (``RES_XML_TYPE`` 0x0003, header 8 bytes) and compiled resource tables (``RES_TABLE_TYPE``
    0x0002, header 12 bytes), as AOSP ``frameworks/base/include/androidfw/ResourceTypes.h`` lays them out: the chunk
    size field is the file size, and a string pool chunk (type 1) follows the header."""
    if len(head) < 16 or int.from_bytes(head[4:8], "little") != size:
        return None
    if head[:4] == b"\x03\x00\x08\x00" and head[8:10] == b"\x01\x00":
        return "android-axml"
    if head[:4] == b"\x02\x00\x0c\x00" and head[12:14] == b"\x01\x00":
        return "android-arsc"
    return None


def _der_whole_file(head: bytes, size: int) -> bool:
    """A DER SEQUENCE whose definite length is the file (certificate, PKCS#7 signature, key): length and first tag agree."""
    if size < 16 or len(head) < 8 or head[0] != 0x30:
        return False
    b = head[1]
    if b < 0x80:
        return False  # a short form is under 128 bytes: too small to tell from noise
    n = b & 0x7F
    if not 1 <= n <= 4 or 2 + n + int.from_bytes(head[2:2 + n], "big") != size:
        return False
    return head[2 + n] in _DER_INNER_TAGS


def leaf_format(head: bytes, size: int | None = None) -> str | None:
    """Format of a leaf file from its first bytes. ``size`` (the file's length) lets the formats that state their own
    length name themselves; without it only the formats a head identifies by itself are named."""
    if size is not None:
        kind = _android_binary_xml(head, size)
        if kind:
            return kind
        if _der_whole_file(head, size):
            return "asn1-der"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        if len(head) >= 0x40:
            pe = int.from_bytes(head[0x3C:0x40], "little")
            if pe + 4 <= len(head) and head[pe:pe + 4] == b"PE\x00\x00":
                return "pe"
        return "mz"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if head[:4] == b"\xca\xfe\xba\xbe":
        # Java class files and Mach-O fat binaries share the magic.
        major = int.from_bytes(head[6:8], "big") if len(head) >= 8 else 0
        nfat = int.from_bytes(head[4:8], "big") if len(head) >= 8 else 0
        if 45 <= major <= 80:
            return "java-class"
        if 0 < nfat < 32:
            return "macho-fat"
        return "java-class"
    if head[:4] == b"\xca\xfe\xba\xbf" and len(head) >= 8 and 0 < int.from_bytes(head[4:8], "big") < 32:
        return "macho-fat"  # the 64-bit fat table (``lipo -fat64``); no other format shares this magic
    if head.startswith(b"dex\n") or head.startswith(b"cdex"):
        return "dex"
    if head.startswith(b"oat\n"):
        return "oat"
    if head.startswith(b"vdex"):
        return "vdex"
    if head.startswith(b"#!"):
        return "script"
    if head.startswith(b"\xd0\x0d\xfe\xed"):
        return "dtb"
    if head.startswith(b"!<arch>\n"):
        return "ar"
    if head.startswith(b"\x00asm"):
        return "wasm"
    if head.startswith(b"%PDF-"):
        return "document"
    if head.startswith(b"\x89PNG") or head.startswith(b"\xff\xd8\xff") or head.startswith(b"GIF8"):
        return "image"
    if head[:4] == b"RIFF" or head[:3] == b"ID3" or head[:4] == b"OggS" or head[:4] == b"fLaC":
        return "media"
    if head[:4] in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"wOFF", b"wOF2"):
        return "font"
    if (head[:4] == b"ttcf" and len(head) >= 12 and head[4:6] in (b"\x00\x01", b"\x00\x02") and head[6:8] == b"\0\0"
            and 0 < int.from_bytes(head[8:12], "big") <= 256):
        return "font"  # TrueType Collection (OpenType spec, "ttcf" header: version 1.0 or 2.0, number of fonts)
    if head[:4] == b"\xac\xed\x00\x05" and 0x70 <= (head[4] if len(head) > 4 else 0) <= 0x7E:
        return "java-serialized"  # Java Object Serialization Stream (STREAM_MAGIC, version 5, first TC_ code)
    if (head[:4] == b"\xde\x12\x04\x95" and head[4:8] in (b"\0\0\0\0", b"\0\0\1\0", b"\1\0\0\0")
            or head[:4] == b"\x95\x04\x12\xde" and head[4:8] in (b"\0\0\0\0", b"\0\1\0\0", b"\0\0\0\1")):
        return "gettext"  # message catalog (.mo): translations; its "Project-Id-Version" is the catalog's
    if head[:4] in (b"\x1c\x04\x1e\xf1", b"\xf1\x1e\x04\x1c") and len(head) >= 8 and 0 < max(head[4:8]) < 64:
        return "magic-db"  # libmagic's compiled database (magic.mgc): it describes every format it knows
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if head[4:8] == b"TFL3":
        return "tflite"  # TensorFlow Lite model (FlatBuffer with file identifier "TFL3")
    if is_coff(head):
        return "coff"
    if is_text(head):
        return "text"
    return None


# TI COFF v1/v2 target ids (TMS470, C5400, C6000, C5500, C2800, MSP430, C5500+, ARP32/PRU)
TI_COFF_TARGETS = {0x0097, 0x0098, 0x0099, 0x009C, 0x009D, 0x00A0, 0x00A1, 0x00A2, 0x009A}
# Microsoft COFF object machines (i386, x64, ARM, ARMNT, ARM64, Thumb, IA64)
MS_COFF_MACHINES = {0x014C, 0x8664, 0x01C0, 0x01C4, 0xAA64, 0x01C2, 0x0200}
_SEC_NAME = set(range(0x20, 0x7F)) | {0}


def _sections_ok(head: bytes, at: int, count: int, size: int) -> bool:
    """Every section name in the table (when it is within the head) is printable and NUL-padded."""
    for i in range(count):
        name = head[at + i * size:at + i * size + 8]
        if len(name) < 8:
            return True  # the rest of the table is past the head; what was seen is consistent
        if not all(c in _SEC_NAME for c in name) or name[0] == 0 and name[4:8] == b"\0\0\0\0":
            return False
        if 0 in name and any(name[name.index(0):]):
            return False
    return True


def is_coff(head: bytes) -> bool:
    """TI COFF (header version 0xC1/0xC2 + target id) or a Microsoft COFF object file."""
    if len(head) < 22:
        return False
    first = int.from_bytes(head[:2], "little")
    nsec = int.from_bytes(head[2:4], "little")
    if first in (0x00C1, 0x00C2):
        opt = int.from_bytes(head[16:18], "little")
        target = int.from_bytes(head[20:22], "little")
        return target in TI_COFF_TARGETS and 0 < nsec <= 200 and opt in (0, 28) and _sections_ok(
            head, 22 + opt, nsec, 48 if first == 0x00C2 else 40)
    if first in MS_COFF_MACHINES:
        opt = int.from_bytes(head[16:18], "little")
        nsyms = int.from_bytes(head[12:16], "little")
        symptr = int.from_bytes(head[8:12], "little")
        return (opt == 0 and 0 < nsec <= 1000 and 0 < nsyms < 1 << 24 and symptr >= 20 + 40 * nsec
                and _sections_ok(head, 20, nsec, 40) and head[20:21] in (b".", b"/"))
    return False


_TEXT_BYTES = bytes(range(0x20, 0x7F)) + b"\t\n\r\f\b\x1b"


def is_text(head: bytes) -> bool:
    if not head:
        return True
    if b"\x00" in head[:1024]:
        return False
    sample = head[:1024]
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        if e.start >= len(sample) - 4:  # truncated multibyte at the end
            return True
    printable = sum(1 for b in sample if b in _TEXT_BYTES)
    return printable / len(sample) > 0.95


EXECUTABLE_FORMATS = {"elf", "pe", "mz", "macho", "macho-fat", "dex", "oat", "java-class", "wasm", "coff"}
