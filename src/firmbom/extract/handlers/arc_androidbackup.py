"""Android backup files (``adb backup``, ``bmgr`` full backups, ``.ab``).

Layout (AOSP ``BackupManagerService`` / ``PerformAdbBackupTask``, public source; android-backup-extractor documents
the same): text lines ``ANDROID BACKUP\\n``, version (1..5), compressed flag (``0``/``1``), encryption name
(``none`` or ``AES-256``). An encrypted file then has five more lines (user password salt, checksum salt, PBKDF2
rounds, IV, hex master-key blob) and an encrypted body. The body of an unencrypted file is the tar stream of the
backup (``apps/<package>/_manifest``, ``.../a/`` APK, ``.../db/``, ``.../sp/``, ``shared/``), zlib-compressed when the
flag is 1.

Unencrypted: the tar is emitted as one member; the zlib stream is read to its end, so its Adler-32 is verified, and
the tar inside is then opened by the ordinary tar handler (every member header is checksummed). A stream that stops
early is emitted as far as it decoded, with a warning. Encrypted (AES-256 with a password-derived key): named and
closed; firmbom does not hold the password.
"""

from __future__ import annotations

import re
import zlib

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .compression import _out_name

MAGIC = b"ANDROID BACKUP\n"
MAX_HEADER = 4096
_HEX = re.compile(rb"^[0-9A-Fa-f]{1,512}$")


def parse_header(data: bytes) -> dict | None:
    """Header fields, or None when ``data`` is not an Android backup header. ``body`` is the body's offset."""
    if not data.startswith(MAGIC):
        return None
    lines = data[len(MAGIC):].split(b"\n", 10)
    if len(lines) < 4:
        return None
    ver, comp, enc = lines[0], lines[1], lines[2]
    if not re.fullmatch(rb"[1-9]", ver) or comp not in (b"0", b"1") or not re.fullmatch(rb"[A-Za-z0-9-]{2,16}", enc):
        return None
    info = {"version": int(ver), "compressed": comp == b"1", "encryption": enc.decode(),
            "body": len(MAGIC) + len(ver) + len(comp) + len(enc) + 3}
    if enc != b"none":
        if len(lines) < 9:
            return None
        salt, csalt, rounds, iv, blob = lines[3:8]
        if not (_HEX.match(salt) and _HEX.match(csalt) and re.fullmatch(rb"\d{1,9}", rounds) and _HEX.match(iv)
                and _HEX.match(blob)):
            return None
        info["pbkdf2_rounds"] = int(rounds)
        info["body"] += sum(len(x) + 1 for x in lines[3:8])
    return info


class AndroidBackup(Handler):
    name = "android_backup"
    fmt = "android-backup"
    uses_source_name = True
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        info = parse_header(read_at(f, offset, MAX_HEADER))
        if info is None or info["body"] >= size - offset:
            return None
        return self.match(offset, None, **info)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        info = m.info
        meta = {k: info[k] for k in ("version", "compressed", "encryption") if k in info}
        ctx.meta.update({f"android_backup_{k}": v for k, v in meta.items()})
        if info["encryption"] != "none":
            ctx.add_other(_out_name(m, (".ab", ".adb", ".backup")) + ".enc", f"encrypted-{info['encryption']}")
            ctx.warn(f"Android backup v{info['version']} encrypted with {info['encryption']} "
                     f"(PBKDF2 {info.get('pbkdf2_rounds', '?')} rounds): password needed, not extracted")
            ctx.consumed = length
            return
        base = _out_name(m, (".ab", ".adb", ".backup"))
        base = base[:-4] if base.endswith(".out") else base
        name = base if base.endswith(".tar") else base + ".tar"
        room, budget_name, ceiling = ctx.budget.file_room()
        out = ctx.tempdir() / "body.tar"
        with open(src, "rb") as f, open(out, "wb") as o:
            f.seek(offset + info["body"])
            end = offset + length if length is not None else None
            if not info["compressed"]:
                n = 0
                while True:
                    ctx.check()
                    want = (1 << 20) if end is None else min(1 << 20, end - f.tell())
                    buf = f.read(max(0, want))
                    if not buf:
                        break
                    n += len(buf)
                    if n > room:
                        raise ctx.budget.overrun(budget_name, ceiling)
                    o.write(buf)
                complete = True
            else:
                d = zlib.decompressobj()
                n = 0
                complete = False
                try:
                    while not d.eof:
                        ctx.check()
                        buf = f.read(1 << 18)
                        if not buf:
                            break
                        data = d.decompress(buf, 1 << 24)
                        while True:
                            n += len(data)
                            if n > room:
                                raise ctx.budget.overrun(budget_name, ceiling)
                            o.write(data)
                            if not d.unconsumed_tail:
                                break
                            data = d.decompress(d.unconsumed_tail, 1 << 24)
                    complete = d.eof
                except zlib.error as e:
                    ctx.warn(f"Android backup: zlib stream damaged after {n} bytes: {e}")
                if complete and d.unused_data.strip(b"\x00"):
                    ctx.warn("Android backup: data after the end of the zlib stream")
        if not n:
            raise NotThisFormat("Android backup with an empty or undecodable body")
        if not complete and info["compressed"]:
            ctx.warn("Android backup: the compressed stream is truncated; the tar is partial")
        with open(out, "rb") as chk:
            blk = chk.read(512)
        if len(blk) < 512 or (blk[257:262] != b"ustar" and sum(blk) - sum(blk[148:156]) + 256 != _octal(blk[148:156])):
            ctx.warn("Android backup body does not start with a tar header")
        ctx.add_file(name, out)


def _octal(b: bytes) -> int:
    try:
        return int(b.split(b"\x00")[0].strip() or b"-1", 8)
    except ValueError:
        return -1


HANDLERS = [AndroidBackup]
