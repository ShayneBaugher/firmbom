"""bcachefs journal replay for a volume that was not shut down cleanly (read side only).

Layout from the Linux 6.8 sources of the file system (``fs/bcachefs/bcachefs_format.h``: ``struct jset``,
``struct jset_entry``, the ``journal`` and ``journal_v2`` superblock sections; ``journal_io.c``: how a journal is read
and which entries are dropped): read to learn the layout, nothing is copied.

After a clean shutdown the superblock's ``clean`` section lists each B-tree's root. After a crash it does not; the
roots, and the updates that never reached a B-tree node, are in the journal:

* The superblock names the journal's buckets (``journal``: bucket numbers, ``journal_v2``: (start, count) runs); a
  bucket is ``bucket_size`` sectors (the first member's). A ``jset`` starts at a block boundary: checksum, magic
  (superblock uuid ^ constant), seq, version, flags (checksum type, big-endian, no-flush), size, ``last_seq``, then
  ``jset_entry`` records. Each jset is checked against its checksum; a block that does not start a valid jset is skipped.
* Replay starts from the newest *flush* jset: newer non-flush ones are dropped, as are those below that jset's
  ``last_seq``. Every jset write also carries the root of every B-tree not already in it, so the newest jset names
  every root; the latest ``btree_root`` entry per B-tree wins.
* ``btree_keys`` entries at level 0 hold keys (full, unpacked form) that are inserted in journal order: they are newer
  than anything read from the nodes, so they get later sequence numbers than every node key.
* B-tree nodes carry the journal sequence of their newest key in each bset; a bset newer than the newest flushed
  jset holds updates the journal does not have and is ignored, as is a torn bset after the last good one.

* ``btree_keys`` entries at a level above 0 are updates to interior nodes (a node split or a new root after the node
  was written). While the tree is walked, an interior node's pointers are its own keys plus the journal keys of its
  level that lie in its position range; a later key at a position replaces an earlier one and a deletion removes it.

Named closed (reason in a warning): a sequence blacklist (a recovery has already happened), encrypted journals.
"""

from __future__ import annotations

import struct
from typing import Iterator

from .fs7_bcachefs_btree import Bad, Closed, Key, Tree, _full_key, checksum, CSUM_CHACHA80, CSUM_CHACHA128, CSUM_XXHASH

JSET_MAGIC = 0x245235C1A3625032
JSET_HDR = 56
MAX_JSET = 16 << 20
E_KEYS, E_ROOT, E_BLACKLIST, E_BLACKLIST2 = 0, 1, 3, 4


def journal_buckets(sb: dict) -> list[int]:
    v2 = sb["fields"].get(9)
    if v2 is not None:
        out: list[int] = []
        for i in range(0, len(v2) - 15, 16):
            start, nr = struct.unpack_from("<QQ", v2, i)
            if nr > 1 << 20:
                raise Bad("journal run too long")
            out.extend(range(start, start + nr))
        return out
    v1 = sb["fields"].get(0)
    if v1 is None:
        raise Bad("no journal in the superblock")
    return [struct.unpack_from("<Q", v1, i)[0] for i in range(0, len(v1) - 7, 8)]


def bucket_sectors(sb: dict) -> int:
    f2, f1 = sb["fields"].get(11), sb["fields"].get(1)
    if f2 is not None and len(f2) >= 8 + 28:
        return struct.unpack_from("<H", f2, 8 + 26)[0]
    if f1 is not None and len(f1) >= 28:
        return struct.unpack_from("<H", f1, 26)[0]
    raise Bad("no member table in the superblock")


def read_jsets(tree: Tree, sb: dict) -> dict[int, tuple[bool, int, bytes]]:
    """seq -> (is a flush write, last_seq, entries bytes) for every valid jset of the journal buckets."""
    magic = struct.unpack_from("<Q", sb["uuid"], 0)[0] ^ JSET_MAGIC
    bsec = bucket_sectors(sb)
    block = tree.block_bytes
    if bsec == 0 or block == 0:
        raise Bad("journal bucket size is zero")
    out: dict[int, tuple[bool, int, bytes]] = {}
    for b in journal_buckets(sb):
        try:
            data = tree.read(b * bsec, bsec * 512)
        except Bad:
            continue
        off = 0
        while off + JSET_HDR <= len(data):
            if struct.unpack_from("<Q", data, off + 16)[0] != magic:
                off += block
                continue
            seq, _ver, flags, u64s = struct.unpack_from("<QIII", data, off + 24)
            total = JSET_HDR + u64s * 8
            ctype = flags & 0xF
            if total > MAX_JSET or off + total > len(data) or flags & 0x10:
                off += block
                continue
            if ctype in (CSUM_CHACHA80, CSUM_CHACHA128):
                raise Closed("encrypted journal")
            if ctype > CSUM_XXHASH or struct.unpack_from("<Q", data, off)[0] != checksum(ctype, data[off + 16:off + total]):
                off += block
                continue
            last_seq = struct.unpack_from("<Q", data, off + 48)[0]
            out.setdefault(seq, (not flags & 0x20, last_seq, bytes(data[off + JSET_HDR:off + total])))
            off += -(-total // block) * block
    return out


def _entries(blob: bytes) -> Iterator[tuple[int, int, int, bytes]]:
    p = 0
    while p + 8 <= len(blob):
        u64s, bid, level, typ = struct.unpack_from("<HBBB", blob, p)
        end = p + 8 + u64s * 8
        if end > len(blob):
            raise Bad("journal entry out of range")
        yield bid, level, typ, blob[p + 8:end]
        p = end


def replay(tree: Tree, sb: dict, warn, wanted: frozenset[int]) -> tuple[dict[int, tuple[Key, int]], dict[int, list[Key]]]:
    """(roots, level-0 keys per B-tree id in journal order, sequence 0) of an unclean volume, for the B-trees in
    ``wanted``; also sets ``tree.max_jseq``."""
    if sb["fields"].get(8):
        raise Closed("journal sequence blacklist present: an earlier recovery has already happened")
    jsets = read_jsets(tree, sb)
    flushed = [s for s, (flush, _l, _e) in jsets.items() if flush]
    if not flushed:
        raise Closed("not shut down cleanly and no flushed journal entry was found")
    top = max(flushed)
    last = jsets[top][1]
    if last > top:
        last = top
    seqs = sorted(s for s in jsets if last <= s <= top)
    missing = (top - last + 1) - len(seqs)
    if missing > 0:
        warn(f"bcachefs: {missing} journal entries between {last} and {top} are missing; updates in them are lost")
    roots: dict[int, tuple[Key, int]] = {}
    keys: dict[int, list[Key]] = {}
    for s in seqs:
        for bid, level, typ, payload in _entries(jsets[s][2]):
            if typ in (E_BLACKLIST, E_BLACKLIST2):  # (any B-tree)
                raise Closed("journal sequence blacklist entries present: an earlier recovery has already happened")
            if typ not in (E_BLACKLIST, E_BLACKLIST2) and bid not in wanted:
                continue
            if typ == E_ROOT:
                if payload:
                    roots[bid] = (_full_key(payload, 0, payload[2], 0) if payload[1] & 0x7F == 1 else _bad(), level)
                else:
                    roots.pop(bid, None)
            elif typ == E_KEYS:
                p = 0
                while p + 40 <= len(payload):
                    ku = payload[p]
                    if ku < 5 or p + ku * 8 > len(payload) or payload[p + 1] & 0x7F != 1:
                        raise Bad("journal key out of range or not in the full format")
                    k = _full_key(payload, p, payload[p + 2], 0)
                    if level:  # an update to an interior node: applied while the tree is walked
                        tree.jint.setdefault((bid, level), []).append(k)
                    else:
                        keys.setdefault(bid, []).append(k)
                    p += ku * 8
    tree.max_jseq = top
    return roots, keys


def _bad():
    raise Bad("journal root key is not in the full format")
