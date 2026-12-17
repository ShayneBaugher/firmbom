"""Text that came out of an image, made safe to put in a document.

File names, package fields and binary strings can hold control characters, lone surrogates (a file name that is
not UTF-8 is decoded with surrogateescape; a JSON string may spell ``\\ud800``) or megabytes. A lone surrogate
cannot be encoded as UTF-8, so one of them used to end a whole scan in the writer.
"""

from __future__ import annotations

import re

MAX_NAME = 512  # a component name or supplier; npm caps package names at 214
MAX_VERSION = 256  # real versions are under 100 characters (CycloneDX allows 1024): longer is no version
MAX_TEXT = 4000  # descriptions, quotes, property values

_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f]")
_BLOCK_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")  # keeps tab and newline
_SURROGATE = re.compile("[\ud800-\udfff]")
# in a JSON document written with ensure_ascii: an escaped backslash, a surrogate pair, or a lone surrogate
_ESCAPES = re.compile(r"(\\\\|\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2})|\\u[dD][89a-fA-F][0-9a-fA-F]{2}")


def one_line(s: str) -> str:
    """No control characters (each becomes a space) and no lone surrogates (U+FFFD)."""
    if _CONTROL.search(s):
        s = _CONTROL.sub(" ", s)
    return no_surrogates(s)


def block(s: str) -> str:
    """:func:`one_line` for text that may keep its lines."""
    if _BLOCK_CONTROL.search(s):
        s = _BLOCK_CONTROL.sub(" ", s)
    return no_surrogates(s)


def _spelled(code: int) -> str:
    """A lone surrogate as text: the byte it stands for ("\\x80", how surrogateescape carries a file name that is
    not UTF-8, so that two such names stay two names), else U+FFFD."""
    return f"\\x{code - 0xDC00:02x}" if 0xDC80 <= code <= 0xDCFF else "�"


def no_surrogates(s: str) -> str:
    return _SURROGATE.sub(lambda m: _spelled(ord(m.group(0))), s) if _SURROGATE.search(s) else s


def utf8(s: str) -> bytes:
    """``s.encode()`` that cannot fail; a surrogate-escaped file name gives its original bytes back."""
    try:
        return s.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return no_surrogates(s).encode("utf-8")


def json_text(dumped: str) -> str:
    """A ``json.dumps`` result (ensure_ascii) without lone surrogate escapes, which strict JSON readers refuse."""
    if "\\ud" not in dumped and "\\uD" not in dumped:
        return dumped
    return _ESCAPES.sub(lambda m: m.group(1) or _spelled(int(m.group(0)[2:], 16)).replace("\\", "\\\\")
                        .replace("�", "\\ufffd"), dumped)
