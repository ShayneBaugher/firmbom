"""Fonts shipped in the image: TrueType/OpenType files (and the first face of a collection) name themselves in their
``name`` table (family, version, manufacturer, licence). Each family at one version is a component; a font a
package database already lists stays that package's file."""

from __future__ import annotations

import re
import struct

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence
from ._util import item

MAX_FONT = 64 << 20
_SFNT = (b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1")
_VERSION = re.compile(r"(?i)^\s*(?:version|release|v)?\s*(\d+(?:\.\d+)+)")
# licence text (name ID 13) or URL (14) -> SPDX
_LICENSES = (
    (re.compile(r"(?i)SIL Open Font License|scripts\.sil\.org/OFL|openfontlicense\.org"), "OFL-1.1"),
    (re.compile(r"(?i)Apache License,? Version 2\.0|apache\.org/licenses/LICENSE-2\.0"), "Apache-2.0"),
    (re.compile(r"(?i)Bitstream Vera|Fonts are \(c\) Bitstream"), "Bitstream-Vera"),
    (re.compile(r"(?i)Ubuntu Font Licen[cs]e"), "LicenseRef-Ubuntu-Font-1.0"),
    (re.compile(r"(?i)GNU General Public License"), "GPL-2.0-or-later"),
)
_IDS = {0: "copyright", 1: "family", 5: "version", 8: "manufacturer", 13: "license", 14: "license_url",
        16: "typographic_family"}


def font_names(buf: bytes) -> dict[str, str]:
    """Names from the first face's ``name`` table ({} when the bytes are not a font): Windows Unicode English
    records first, then Macintosh Roman."""
    if buf[:4] == b"ttcf" and len(buf) >= 16:
        (first,) = struct.unpack_from(">I", buf, 12)
        if first + 12 > len(buf):
            return {}
        base = first
    else:
        base = 0
    if buf[base:base + 4] not in _SFNT or len(buf) < base + 12:
        return {}
    (num,) = struct.unpack_from(">H", buf, base + 4)
    name_off = name_len = None
    for i in range(min(num, 512)):
        o = base + 12 + 16 * i
        if o + 16 > len(buf):
            return {}
        tag, _ck, off, length = struct.unpack_from(">4sIII", buf, o)
        if tag == b"name":
            name_off, name_len = off, length
            break
    if name_off is None or name_off + 6 > len(buf):
        return {}
    end = min(len(buf), name_off + name_len)
    _fmt, count, str_off = struct.unpack_from(">HHH", buf, name_off)
    found: dict[str, tuple[int, str]] = {}
    for i in range(min(count, 4096)):
        o = name_off + 6 + 12 * i
        if o + 12 > end:
            break
        plat, enc, lang, nid, length, off = struct.unpack_from(">HHHHHH", buf, o)
        key = _IDS.get(nid)
        if key is None:
            continue
        s0 = name_off + str_off + off
        raw = buf[s0:s0 + length]
        if len(raw) != length:
            continue
        if plat == 3 and enc in (0, 1, 10):
            rank = 0 if lang == 0x409 else 1
            text = raw.decode("utf-16-be", "replace")
        elif plat == 0:
            rank, text = 2, raw.decode("utf-16-be", "replace")
        elif plat == 1 and enc == 0 and lang == 0:
            rank, text = 3, raw.decode("mac_roman", "replace")
        else:
            continue
        text = " ".join(text.split())
        if text and (key not in found or rank < found[key][0]):
            found[key] = (rank, text[:500])
    return {k: v for k, (_r, v) in found.items()}


def _slug(family: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", family.lower()).strip("-")


# weight/width/style words (and their usual abbreviations) that some fonts leave in the legacy family name
_STYLE_WORDS = frozenset(
    "regular reg rg normal book roman bold bd bld italic it ital oblique obl light lt medium md med semibold sb "
    "demibold demi db extrabold xbd heavy hv black blk thin th ultralight extralight xlt condensed cond cn "
    "narrow nar extended ext wide rm rom cd semi extra ultra".split())
_CAMEL = re.compile(r"[A-Z][a-z]*|[a-z]+|\d+")


def _is_style(word: str) -> bool:
    """A style word, also glued in CamelCase ("MediumCondensed", "RgCd")."""
    parts = _CAMEL.findall(word)
    return bool(parts) and "".join(parts) == word.strip(".") and all(p.lower() in _STYLE_WORDS for p in parts)


def _family_base(family: str) -> str:
    """The family without trailing style words, which some fonts join to the family with "_" or "-"
    ("United Sans Reg Bold" -> "United Sans", "Acme_S-MediumCondensed" -> "Acme S")."""
    words = [w for w in re.split(r"[\s_-]+", family) if w]
    while len(words) > 1 and _is_style(words[-1]):
        words.pop()
    return " ".join(words)


def detect_fonts(view, facts) -> list[Candidate]:
    groups: dict[tuple[str, str], dict] = {}
    for n in view.leaf_files():
        with item(facts, n.path):
            if n.fmt != "font" or not n.sha256 or not (12 <= (n.size or 0) <= MAX_FONT):
                continue
            try:
                buf = view.read(n, MAX_FONT)
            except OSError:
                continue
            names = font_names(buf)
            family = _family_base(names.get("typographic_family") or names.get("family") or "")
            if not family or not _slug(family):
                continue
            m = _VERSION.match(names.get("version", ""))
            version = m.group(1) if m else ""
            g = groups.setdefault((_slug(family), version), {"family": family, "names": names, "files": [], "first": n.path})
            g["files"].append(n.path)
    out: list[Candidate] = []
    for (slug, version), g in sorted(groups.items()):
        names = g["names"]
        lic_text = f"{names.get('license', '')} {names.get('license_url', '')} {names.get('copyright', '')}"
        lic = next((spdx for rx, spdx in _LICENSES if rx.search(lic_text)), None)
        props = {"firmbom:font_family": g["family"], "firmbom:only_if_unowned": "true"}
        if names.get("copyright"):
            props["firmbom:font_copyright"] = names["copyright"][:300]
        out.append(Candidate(
            name=slug, version=version or None, type="file", supplier=names.get("manufacturer") or None,
            origin=ORIGIN_OSS if lic and not lic.startswith("LicenseRef-") else ORIGIN_UNKNOWN,
            licenses=[lic] if lic else [], purl_type="generic", files=sorted(g["files"]),
            group_key=f"font:{slug}", owns_files=True, properties=props,
            description=f"{g['family']} font family",
            evidence=[Evidence("font:name-table", "family and version in the font's name table", g["first"],
                               f"{g['family']} {names.get('version', '')}".strip()[:200], 0.7)]))
    return out


DETECTORS = [detect_fonts]
