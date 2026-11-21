"""Leaf (non-container) format identification from the first bytes of a file."""

from __future__ import annotations

HEAD = 4096


def leaf_format(head: bytes) -> str | None:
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
    if head.startswith(b"\x89PNG") or head.startswith(b"\xff\xd8\xff") or head.startswith(b"GIF8"):
        return "image"
    if head[:4] == b"RIFF" or head[:3] == b"ID3" or head[:4] == b"OggS" or head[:4] == b"fLaC":
        return "media"
    if head[:4] in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"wOFF", b"wOF2"):
        return "font"
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if is_text(head):
        return "text"
    return None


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


EXECUTABLE_FORMATS = {"elf", "pe", "mz", "macho", "macho-fat", "dex", "oat", "java-class", "wasm"}
