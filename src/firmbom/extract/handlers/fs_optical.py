"""Optical-disc image formats recognised and named, not opened: Nero NRG and Alcohol 120% MDS descriptors.

Same pattern as fs_named.py (one "other" entry, a warning, the header's own facts in ``ctx.meta``).

NRG (Nero Burning ROM): the signature is at the end of the file, "NER5" + u64 big-endian chunk offset (Nero 5.5 and
later) or "NERO" + u32 (older); the chunk list at that offset (id, u32 big-endian size, data; "END!" last) holds the
track entries (ETN2 / ETNF: offset, size, mode) and disc info. Opening the data track needs the pre-gap and sector
mode rules, which were not verified against a Nero-written file here (no Nero image or writer was available), so the
image is named with its track table and not expanded: a wrong sector offset would hand out a plausible but shifted
file system. Layout from the public format notes of the nrg2iso / libmirage projects.

MDS (Alcohol 120%): "MEDIA DESCRIPTOR" + version, medium type, session count. The sector data lives in the companion
``.mdf`` file, which is a raw sector dump (no signature), so the descriptor alone cannot be expanded.
"""

from __future__ import annotations

import struct

from ..base import ExtractContext, Handler, Match, read_at

NRG_MODES = {0: "mode1/2048", 2: "mode2/2336", 3: "mode1/2352 raw", 5: "mode1/2352", 6: "mode2/2352",
             7: "audio/2352", 0xF: "mode2/2352+16", 0x10: "mode1/2048+96", 0x11: "mode2/2352+96"}
MDS_MEDIA = {0x00: "CD", 0x01: "CD-R", 0x02: "CD-RW", 0x10: "DVD", 0x12: "DVD-R"}


class _Named(Handler):
    is_filesystem = False
    priority = 38
    kind = ""
    reason = ""

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match) -> None:
        ctx.add_other(f"{self.kind}-image", self.name)
        ctx.warn(f"{self.kind}: {self.reason.format(**m.info)}")
        ctx.meta[self.kind] = dict(m.info)


class Nrg(_Named):
    name = "nrg-unread"
    fmt = "nrg"
    kind = "nrg"
    tail_magics = [(12, b"NER5"), (8, b"NERO")]
    carvable = False
    reason = ("Nero disc image with {tracks} track(s), first {first_mode}, not expanded (pre-gap and sector mode "
              "rules are not verified against a Nero-written file)")

    def probe(self, f, offset, size):
        if size < 64:
            return None
        f.seek(offset + size - 12)
        tail = f.read(12)
        if tail[:4] == b"NER5":
            ver, off, foot = 5, struct.unpack(">Q", tail[4:])[0], 12
        elif tail[4:8] == b"NERO":
            ver, off, foot = 1, struct.unpack(">I", tail[8:])[0], 8
        else:
            return None
        if off >= size - foot:
            return None
        pos, tracks, first, ids = off, 0, None, []
        while pos + 8 <= size - foot and len(ids) < 64:
            head = read_at(f, offset + pos, 8)
            cid, csize = head[:4], struct.unpack(">I", head[4:])[0]
            if not cid.isascii() or not cid.strip().isalnum() and cid != b"END!":
                return None
            ids.append(cid.decode("ascii"))
            if cid == b"END!":
                break
            if pos + 8 + csize > size - foot:
                return None
            if cid in (b"ETN2", b"ETNF"):
                esz = 32 if cid == b"ETN2" else 20
                if csize % esz:
                    return None
                body = read_at(f, offset + pos + 8, csize)
                tracks += csize // esz
                if first is None and body:
                    if esz == 32:
                        o, s, mode = struct.unpack_from(">QQI", body, 0)
                    else:
                        o, s, mode = struct.unpack_from(">III", body, 0)
                    first = (o, s, mode)
            pos += 8 + csize
        if "END!" not in ids or first is None:
            return None
        o, s, mode = first
        return self.match(offset, None, version=ver, tracks=tracks, first_offset=o, first_size=s,
                          first_mode=NRG_MODES.get(mode, f"mode {mode:#x}"), chunks=ids)


class Mds(_Named):
    name = "mds-unread"
    fmt = "mds"
    kind = "mds"
    magics = [(0, b"MEDIA DESCRIPTOR")]
    reason = ("Alcohol 120% descriptor ({media}, {sessions} session(s)): the sectors are in the companion .mdf "
              "file, which has no signature of its own")

    def probe(self, f, offset, size):
        h = read_at(f, offset, 0x58)
        if len(h) < 0x58 or h[:16] != b"MEDIA DESCRIPTOR":
            return None
        major, minor, medium, sessions = struct.unpack_from("<BBHH", h, 16)
        if major != 1 or medium not in MDS_MEDIA or not 1 <= sessions <= 99:
            return None
        return self.match(offset, None, version=f"{major}.{minor}", media=MDS_MEDIA[medium], sessions=sessions)


HANDLERS = [Nrg, Mds]
