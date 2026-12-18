"""Named leaves of round 12: six closed data files found in every Linux image (``Handler.named_leaf``: tried at offset 0
of a file nothing else identified, never opened; the engine records the name and the header facts in
``meta["named_leaf"]`` and the file stays a ``data`` leaf).

* ``terminfo-compiled`` - a compiled terminfo entry (``term(5)``, ncurses): six little-endian shorts (magic ``0x011A``
  with 16-bit numbers or ``0x021E`` with 32-bit numbers; sizes of the names, booleans, numbers, string offsets and string
  table), the names text, booleans, a pad byte to an even offset, numbers, string offsets, string table. The file must
  be exactly that long, or be followed by a well-formed extended-capability block (five more shorts and the parts they
  size, checked to the last byte). The names text must be printable and end in NUL.
* ``kmod-index`` - the module index of ``kmod`` (``modules.dep.bin``, ``modules.alias.bin``, ``modules.symbols.bin``,
  ``modules.builtin.bin``; layout in ``libkmod/libkmod-index.c`` of https://git.kernel.org/pub/scm/utils/kernel/kmod/kmod.git,
  read for the layout): big-endian magic ``0xB007F457``, version ``0x00020001``, the offset of the root node; nodes with
  a prefix string, a child table and values, flagged in the top bits of the offset word that points at the node. The whole trie is walked: every
  offset lies inside the file and no node is visited twice.
* ``ld-so-cache`` - the glibc dynamic linker cache ``ld.so.cache`` (``sysdeps/generic/dl-cache.h``,
  https://sourceware.org/git/glibc.git, read for the layout): the 20-byte magic ``glibc-ld.so.cache1.1``, the number of
  entries and the string table length, a 48-byte header, 24-byte entries, the string table (and an optional extension
  block). The string table length must match the file, every entry's name and path offsets must point at a NUL-terminated
  string inside the table. The pre-2.2 format (``ld.so-1.7.0``) with the new block behind it is read the same way.
* ``openpgp-keyring`` - a binary OpenPGP key file (RFC 4880 and RFC 9580 section 4): a chain of packets (old or new
  format headers, definite lengths) that ends exactly at the end of the file, begins with a public or secret key packet
  with a known version and holds only key, subkey, user id, user attribute, signature and trust packets.
* ``cirrus-wmfw`` and ``cirrus-wmdr`` - Cirrus Logic DSP firmware and coefficient files of ``linux-firmware``
  (``cirrus/*.wmfw``, ``cirrus/*.bin``); layouts in ``wmfw_header``, ``wmdr_header`` below.
"""

from __future__ import annotations

import struct

from ..base import Handler, Match, NotThisFormat, read_at

# --- terminfo ---------------------------------------------------------------------------------------------------------

MAX_TERMINFO = 1 << 16



def terminfo_header(f, size: int) -> dict | None:
    """The facts of a compiled terminfo entry, or None."""
    if not 12 <= size <= MAX_TERMINFO:
        return None
    data = read_at(f, 0, size)
    magic, names, bools, nums, strs, table = struct.unpack_from("<6h", data)
    if magic not in (0o432, 0o1036) or min(names, bools, nums, strs, table) < 0 or names < 2:
        return None
    width = 2 if magic == 0o432 else 4
    pos = 12
    text = data[pos:pos + names]
    if len(text) != names or text[-1] != 0 or any(not 0x20 <= c < 0x7F for c in text[:-1]):
        return None
    pos += names + bools
    pos += pos & 1
    pos += nums * width + strs * 2 + table
    if pos > size:
        return None
    if pos < size:
        pos += pos & 1
        if pos + 10 > size:
            return None
        e_bool, e_num, e_str, e_off, e_tab = struct.unpack_from("<5h", data, pos)
        offsets = e_bool + e_num + 2 * e_str  # one offset per extended string and one per extended name
        if min(e_bool, e_num, e_str, e_off, e_tab) < 0 or e_off > offsets:  # e_off counts the strings that are set
            return None
        end = pos + 10 + e_bool + (e_bool & 1) + e_num * width + offsets * 2 + e_tab
        if end != size and end + (end & 1) != size:
            return None
    name = text[:-1].split(b"|", 1)[0].decode("ascii")
    return {"term": name, "number_width": width * 8, "booleans": bools, "numbers": nums, "strings": strs,
            "extended": pos < size}


# --- kmod index -------------------------------------------------------------------------------------------------------

KMOD_MAGIC = 0xB007F457
KMOD_VERSION = 0x00020001
MAX_KMOD = 64 << 20
NODE_PREFIX, NODE_VALUES, NODE_CHILDS, NODE_MASK = 0x80000000, 0x40000000, 0x20000000, 0x0FFFFFFF


def kmod_header(f, size: int) -> dict | None:
    """The facts of a kmod module index, or None; the trie is walked completely."""
    if not 16 <= size <= MAX_KMOD:
        return None
    data = read_at(f, 0, size)
    magic, version, root = struct.unpack_from(">III", data)
    if magic != KMOD_MAGIC or version != KMOD_VERSION:
        return None
    seen: set[int] = set()
    furthest = 12
    stack = [root]  # an entry is an offset word: the flags of the node in the top bits, its position below
    values = 0
    while stack:
        word = stack.pop()
        pos = word & NODE_MASK
        if pos == 0:
            continue  # no child
        if pos in seen or pos < 12 or pos >= size:
            return None
        seen.add(pos)
        if word & NODE_PREFIX:
            end = data.find(b"\0", pos)
            if end < 0:
                return None
            pos = end + 1
        if word & NODE_CHILDS:
            if pos + 2 > size:
                return None
            first, last = data[pos], data[pos + 1]
            if last < first:
                return None
            n = last - first + 1
            if pos + 2 + 4 * n > size:
                return None
            stack.extend(struct.unpack_from(f">{n}I", data, pos + 2))
            pos += 2 + 4 * n
        if word & NODE_VALUES:
            if pos + 4 > size:
                return None
            count = struct.unpack_from(">I", data, pos)[0]
            pos += 4
            for _ in range(count):
                if pos + 5 > size:
                    return None
                end = data.find(b"\0", pos + 4)
                if end < 0:
                    return None
                pos = end + 1
                values += 1
        furthest = max(furthest, pos)
        if len(seen) > size:
            return None
    if furthest != size:
        return None  # the writer emits nodes back to back: the last one ends at the end of the file
    return {"nodes": len(seen), "values": values}


# --- ld.so.cache ------------------------------------------------------------------------------------------------------

NEW_MAGIC = b"glibc-ld.so.cache1.1"
OLD_MAGIC = b"ld.so-1.7.0"
EXT_MAGIC = 0xEAA42174
MAX_CACHE = 16 << 20


def _cache_strings(data: bytes, entries: int, start: int, ends: int, table_lo: int, table_hi: int) -> bool:
    for i in range(entries):
        _flags, key, value = struct.unpack_from("<iII", data, start + i * ends)
        for off in (key, value):
            if not table_lo <= off < table_hi or data.find(b"\0", off, table_hi) < 0:
                return False
    return True


def ldcache_header(f, size: int) -> dict | None:
    """The facts of an ``ld.so.cache`` (new format, optionally behind the old one), or None."""
    if not 48 <= size <= MAX_CACHE:
        return None
    data = read_at(f, 0, size)
    base = 0
    old = 0
    if data.startswith(OLD_MAGIC):
        if size < 16:
            return None
        old = struct.unpack_from("<I", data, 12)[0]  # the field is aligned to 4: the magic is 11 bytes
        base = 16 + old * 12
        base += -base & 7
        if base + 48 > size or not data.startswith(NEW_MAGIC, base):
            return None
    elif not data.startswith(NEW_MAGIC):
        return None
    nlibs, strings, flags, ext = struct.unpack_from("<IIII", data, base + 20)
    table_lo = 48 + 24 * nlibs  # offsets in the new block are relative to its own start
    table_hi = table_lo + strings
    if base + table_hi > size or nlibs == 0:
        return None
    block = data[base:]
    if not _cache_strings(block, nlibs, 48, 24, table_lo, table_hi):
        return None
    if ext:
        if ext != table_hi or base + ext + 8 > size or struct.unpack_from("<I", block, ext)[0] != EXT_MAGIC:
            return None
        sections = struct.unpack_from("<I", block, ext + 4)[0]
        if sections > 64 or base + ext + 8 + 16 * sections > size:
            return None
        end = ext + 8 + 16 * sections
        for i in range(sections):
            _tag, _fl, off, ln = struct.unpack_from("<IIII", block, ext + 8 + 16 * i)
            if off < end or off + ln > len(block):
                return None
            end = max(end, off + ln)
        if base + end != size:
            return None  # the sections run to the end of the file
    elif base + table_hi != size:
        return None
    return {"entries": nlibs, "string_table": strings, "old_format_entries": old, "extension": bool(ext)}


# --- OpenPGP key file -------------------------------------------------------------------------------------------------

MAX_PGP = 16 << 20
PGP_TAGS = {2: "signature", 5: "secret key", 6: "public key", 7: "secret subkey", 12: "trust", 13: "user id",
            14: "public subkey", 17: "user attribute"}
KEY_VERSIONS = (2, 3, 4, 5, 6)


def pgp_header(f, size: int) -> dict | None:
    """The facts of a binary OpenPGP key file, or None."""
    if not 8 <= size <= MAX_PGP:
        return None
    data = read_at(f, 0, size)
    pos, counts, first = 0, {}, None
    while pos < size:
        b = data[pos]
        if not b & 0x80:
            return None
        if b & 0x40:
            tag = b & 0x3F
            if pos + 2 > size:
                return None
            l0 = data[pos + 1]
            if l0 < 192:
                hdr, ln = 2, l0
            elif l0 < 224:
                if pos + 3 > size:
                    return None
                hdr, ln = 3, ((l0 - 192) << 8) + data[pos + 2] + 192
            elif l0 == 255:
                if pos + 6 > size:
                    return None
                hdr, ln = 6, struct.unpack_from(">I", data, pos + 2)[0]
            else:
                return None  # partial body lengths do not occur in key files
        else:
            tag = (b >> 2) & 15
            kind = b & 3
            hdr = (2, 3, 5)[kind] if kind < 3 else 0
            if not hdr or pos + hdr > size:
                return None
            ln = int.from_bytes(data[pos + 1:pos + hdr], "big")
        if tag not in PGP_TAGS or ln == 0 or pos + hdr + ln > size:
            return None
        if first is None:
            if tag not in (5, 6) or data[pos + hdr] not in KEY_VERSIONS:
                return None
            first = PGP_TAGS[tag]
        counts[PGP_TAGS[tag]] = counts.get(PGP_TAGS[tag], 0) + 1
        pos += hdr + ln
    return {"first_packet": first, "packets": sum(counts.values()), **{k.replace(" ", "_"): v for k, v in sorted(counts.items())}}


# --- Cirrus Logic DSP firmware and tuning files -----------------------------------------------------------------------

MAX_WM = 64 << 20


def wmfw_header(f, size: int) -> dict | None:
    """The facts of a Cirrus Logic (ex Wolfson) DSP firmware ``.wmfw``, or None.

    ``struct wmfw_header`` and ``struct wmfw_region`` of Linux ``include/linux/firmware/cirrus/wmfw.h``: the magic
    ``WMFW``, the length of the header (also the position of the first region), a revision, the core type (1, 2 or 4)
    and a version; then regions of an 8-byte header (a little-endian word with the region type in the top byte and the
    offset below, then the data length) and the data, which run exactly to the end of the file.
    """
    if not 16 <= size <= MAX_WM:
        return None
    data = read_at(f, 0, size)
    magic, hlen, rev, core, ver = struct.unpack_from("<4sIHBB", data)
    if magic != b"WMFW" or not 12 <= hlen <= 256 or core not in (1, 2, 4) or ver > 3:
        return None
    pos, regions, types = hlen, 0, set()
    while pos < size:
        if pos + 8 > size:
            return None
        word, ln = struct.unpack_from("<II", data, pos)
        pos += 8 + ln
        regions += 1
        types.add(word >> 24)
    if pos != size or not regions:
        return None
    return {"core": core, "version": ver, "revision": rev, "regions": regions,
            "region_types": [f"{t:#x}" for t in sorted(types)]}


def wmdr_header(f, size: int) -> dict | None:
    """The facts of a Cirrus Logic coefficient/tuning file ``.bin`` (magic ``WMDR``), or None.

    ``struct wmfw_coeff_hdr`` and ``struct wmfw_coeff_item`` of the same header: the magic, the header length, a revision
    and a core word; then items of 20 bytes (a word with the item type in the top byte, an id, a version, a sample-rate
    or offset word and the data length) followed by the data padded to four bytes, ending exactly at the end of the file.
    """
    if not 24 <= size <= MAX_WM:
        return None
    data = read_at(f, 0, size)
    magic, hlen = struct.unpack_from("<4sI", data)
    if magic != b"WMDR" or not 16 <= hlen <= 64 or hlen % 4:
        return None
    pos, items, types = hlen, 0, set()
    while pos < size:
        if pos + 20 > size:
            return None
        word, _id, _ver, _sr, ln = struct.unpack_from("<IIIII", data, pos)
        pos += 20 + ((ln + 3) & ~3)
        items += 1
        types.add(word >> 24)
    if pos != size or not items:
        return None
    return {"items": items, "item_types": [f"{t:#x}" for t in sorted(types)]}


class _Named(Handler):
    """A named leaf: tried at offset 0 of a file nothing else identified; never opened."""

    magics: list = []
    named_leaf = True
    carvable = False
    isolate = False
    priority = 12
    header = staticmethod(lambda f, size: None)

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        info = self.header(f, size)
        if info is None:
            return None
        return Match(self.name, 0, size, self.fmt, info)

    def extract(self, src, offset, length, ctx, match):
        raise NotThisFormat("a named leaf is never opened")


class TerminfoCompiled(_Named):
    name = fmt = "terminfo-compiled"
    header = staticmethod(terminfo_header)


class KmodIndex(_Named):
    name = fmt = "kmod-index"
    header = staticmethod(kmod_header)


class LdSoCache(_Named):
    name = fmt = "ld-so-cache"
    header = staticmethod(ldcache_header)


class OpenpgpKeyring(_Named):
    name = fmt = "openpgp-keyring"
    header = staticmethod(pgp_header)


class CirrusWmfw(_Named):
    name = fmt = "cirrus-wmfw"
    header = staticmethod(wmfw_header)


class CirrusWmdr(_Named):
    name = fmt = "cirrus-wmdr"
    header = staticmethod(wmdr_header)


HANDLERS = [TerminfoCompiled, KmodIndex, LdSoCache, OpenpgpKeyring, CirrusWmfw, CirrusWmdr]
