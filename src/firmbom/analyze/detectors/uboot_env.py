"""U-Boot environment blocks: the boot loader's stored configuration.

Layout: u32 CRC-32 (little endian) of the data area, an optional flags byte (redundant environment), then
"name=value\\0" pairs ending with an empty string, padded to the environment size (CONFIG_ENV_SIZE). The block
is found at the start of a file (an env partition dump) or, inside a flash image, a little before a
``bootcmd=`` / ``bootdelay=`` text; the CRC over a standard size decides.

Reported as a ``data`` component per block with its security-relevant settings: ``bootdelay`` (-2: autoboot
without checking for a key; 0..: interruptible), autoboot key protection (``bootstopkey``,
``bootstopkeysha256``), ``silent``, image verification (``verify``), and the variable names.
"""

from __future__ import annotations

import re
import zlib

from ...model import Candidate, Evidence
from ._util import item

SIZES = (0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000)
HEAD = 0x200000
SCAN_FMTS = {None, "data", "firmware", "mbr", "gpt"}  # the CRC header keeps a block from reading as text
_ANCHORS = (b"bootcmd=", b"bootdelay=", b"bootargs=")
_PAIR = re.compile(rb"^[A-Za-z0-9_.:+-]{1,64}=[\x09\x20-\x7e\x80-\xff]*$")
SECURITY_VARS = ("bootdelay", "bootstopkey", "bootstopkeysha256", "bootdelaykey", "silent", "verify",
                 "secureboot", "console", "stdin", "fdt_high")


def _pairs(data: bytes) -> list[tuple[str, str]] | None:
    """Pairs of an environment data area, or None when it is not one."""
    end = data.find(b"\0\0")
    if end < 0:
        return None
    out = []
    for raw in data[:end].split(b"\0"):
        if not _PAIR.match(raw):
            return None
        k, _, v = raw.partition(b"=")
        out.append((k.decode("ascii"), v.decode("latin-1")))
    return out if len(out) >= 2 else None


def env_at(buf: bytes, off: int) -> tuple[int, bool, list[tuple[str, str]]] | None:
    """(size, redundant, pairs) of an environment block starting at ``off``."""
    if off + 8 > len(buf):
        return None
    want = int.from_bytes(buf[off:off + 4], "little")
    for size in SIZES:
        if off + size > len(buf):
            break
        for skip, redundant in ((4, False), (5, True)):
            if zlib.crc32(buf[off + skip:off + size]) == want:
                pairs = _pairs(buf[off + skip:off + size])
                if pairs:
                    return size, redundant, pairs
    return None


def _seg_start(buf: bytes, end: int) -> int:
    """Start of the NUL-delimited string that ends at ``end`` (at most 4 KiB back)."""
    lo = max(0, end - 4096)
    p = buf.rfind(b"\0", lo, end)
    return p + 1 if p >= 0 else lo


def _first_pair_starts(buf: bytes, pos: int) -> list[int]:
    """Where the first pair of the run of pairs containing ``pos`` may begin. Walking back over whole pairs
    ends at a string that holds the block header (the CRC rarely contains a NUL) glued to the first pair, so
    every suffix of that string that is a pair is a candidate."""
    end = buf.find(b"\0", pos)
    if end < 0:
        return []
    st = _seg_start(buf, end)
    cands = []
    while _PAIR.match(buf[st:end]):
        cands.append(st)
        if st < 2 or buf[st - 1] != 0:
            return cands
        end, st = st - 1, _seg_start(buf, st - 1)
    glued = buf[st:end]
    cands.extend(st + i for i in range(len(glued)) if _PAIR.match(glued[i:]))
    return cands[-12:]


def find_envs(buf: bytes) -> list[tuple[int, int, bool, list[tuple[str, str]]]]:
    starts = {0}
    for a in _ANCHORS:
        pos = buf.find(a)
        hits = 0
        while pos >= 0 and hits < 16:
            hits += 1
            for q in _first_pair_starts(buf, pos):
                for skip in (4, 5):
                    if q - skip >= 0:
                        starts.add(q - skip)
            pos = buf.find(a, pos + 1)
    out = []
    taken_until = -1
    for off in sorted(starts):
        if off < taken_until:
            continue
        e = env_at(buf, off)
        if e:
            out.append((off, *e))
            taken_until = off + e[0]
    return out


def detect_uboot_env(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt not in SCAN_FMTS or not 0x1000 <= (node.size or 0):
                continue
            try:
                buf = view.read(node, HEAD)
            except OSError:
                continue
            if not any(a in buf for a in _ANCHORS):
                continue
            for off, size, redundant, pairs in find_envs(buf):
                env = dict(pairs)
                props = {"firmbom:uboot_env_size": f"{size:#x}", "firmbom:uboot_env_redundant": str(redundant).lower(),
                         "firmbom:uboot_env_variables": ", ".join(sorted(env)[:80])}
                for k in SECURITY_VARS:
                    if k in env:
                        props[f"firmbom:uboot_env_{k}"] = env[k][:200]
                notes = []
                delay = env.get("bootdelay")
                if delay is not None and re.fullmatch(r"\s*\d+\s*", delay) and not any(
                        k in env for k in ("bootstopkey", "bootstopkeysha256", "bootdelaykey")):
                    notes.append("autoboot can be interrupted without a key (bootdelay >= 0)")
                if env.get("verify", "").lower() in ("n", "no", "0"):
                    notes.append("image checksum verification disabled (verify=n)")
                if notes:
                    props["firmbom:uboot_env_findings"] = "; ".join(notes)
                whole = off == 0 and size >= (node.size or 0)
                out.append(Candidate(
                    name="u-boot-env", version=None, type="data", origin="unknown", purl_type="generic",
                    files=[n.path for n in nodes], owns_files=whole, group_key=f"uboot-env:{node.path}:{off}",
                    evidence=[Evidence("uboot-env", "U-Boot environment block (CRC-32 verified)",
                                       f"{node.path}#0x{off:x}", f"{len(env)} variables", 0.9)],
                    properties=props))
    return out


DETECTORS = [detect_uboot_env]
