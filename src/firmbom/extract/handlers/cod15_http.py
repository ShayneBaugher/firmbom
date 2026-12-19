"""A saved HTTP/1.x response (status line, headers, body), opened to its decoded body.

Layout: RFC 9112 (message format, chunked transfer coding, Content-Length) and RFC 9110 (Content-Encoding: ``gzip``, ``deflate``
as the zlib format, ``br`` RFC 7932, ``zstd`` RFC 8878). Web-server captures, proxy caches and ``curl -i --raw`` output store
a response this way. The head must be a status line followed by header fields and the empty line within 64 KiB, and the
response must say something about its body (``Content-Length``, ``Transfer-Encoding``, ``Content-Encoding`` or
``Content-Type``), so a log line that starts with ``HTTP/1.1 200`` is not taken. The body is de-chunked, cut to
``Content-Length`` and decoded through the listed content codings (last-applied first); a coding that is not decoded (``compress``,
an unknown one) leaves the body as it is and says so. One member is added: the decoded body. The status, the
content type and the codings go to the node's metadata. No credentials or cookies are copied: only the names listed above.
"""

from __future__ import annotations

import re
import zlib
from pathlib import Path

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at
from .cod_stream import OUT_STEP
from .compression import _out_name
from .eng3_blind import brotli_decode

HANDLERS: list = []

MAX_HEAD = 64 << 10
STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?\r\n")
FIELD = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\r\n]*?)[ \t]*\r\n")
CODINGS = {"gzip", "x-gzip", "deflate", "br", "zstd", "identity"}


def parse_head(data: bytes) -> tuple[int, dict[str, str], int] | None:
    """(status, lower-cased header map, length of the head) or None. A repeated field is joined with a comma."""
    m = STATUS.match(data)
    if m is None:
        return None
    pos = m.end()
    headers: dict[str, str] = {}
    while True:
        if data[pos:pos + 2] == b"\r\n":
            return int(m.group(1)), headers, pos + 2
        f = FIELD.match(data, pos)
        if f is None:
            return None
        name = f.group(1).decode("ascii").lower()
        val = f.group(2).decode("latin-1")
        headers[name] = f"{headers[name]}, {val}" if name in headers else val
        pos = f.end()


def _codings(headers: dict[str, str]) -> list[str]:
    return [c.strip().lower() for c in headers.get("content-encoding", "").split(",") if c.strip()]


class HttpResponse(Handler):
    name = "http-response"
    fmt = "http"
    uses_source_name = True
    magics = [(0, b"HTTP/1.1 "), (0, b"HTTP/1.0 ")]
    priority = 40

    def probe(self, f, offset, size):
        head = read_at(f, offset, MAX_HEAD)
        if b"\r\n\r\n" not in head:
            return None
        got = parse_head(head)
        if got is None:
            return None
        status, headers, hlen = got
        if not ({"content-length", "transfer-encoding", "content-encoding", "content-type"} & headers.keys()):
            return None
        if status < 200 or status in (204, 304) or hlen >= size:
            return None
        return self.match(offset, None, status=status, head_len=hlen)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        end_all = Path(src).stat().st_size if length is None else offset + length
        with open(src, "rb") as f:
            got = parse_head(read_at(f, offset, MAX_HEAD))
            if got is None:
                raise NotThisFormat("not an HTTP response")
            status, headers, hlen = got
            body_at = offset + hlen
            cap = ctx.budget.file_room()[0]
            work = ctx.tempdir()
            chunked = "chunked" in headers.get("transfer-encoding", "").lower()
            if chunked:
                path, used, ok = _dechunk(f, body_at, end_all, work / "dechunked", cap, ctx)
                if not ok:
                    ctx.warn("chunked body is cut short or damaged: what was read is decoded")
                consumed = body_at - offset + used
            else:
                n = end_all - body_at
                cl = headers.get("content-length", "")
                if cl.isdigit():
                    if int(cl) > n:
                        ctx.warn(f"the body is cut short: {n} of {cl} bytes")
                    else:
                        n = int(cl)
                path = work / "body"
                with open(path, "wb") as o:
                    _copy(f, body_at, n, o, ctx)
                consumed = body_at - offset + n
            ctx.consumed = consumed
        meta = {"http_status": status}
        if "content-type" in headers:
            meta["http_content_type"] = headers["content-type"][:200]
        codings = _codings(headers)
        if codings:
            meta["http_content_encoding"] = ", ".join(codings)[:200]
        for coding in reversed(codings):
            if coding not in CODINGS:
                ctx.warn(f"content coding {coding!r} is not decoded: the body is kept as it came")
                break
            if coding == "identity":
                continue
            nxt = work / ("dec-" + coding)
            why = _decode(path, coding, nxt, cap, ctx)
            if why:
                ctx.warn(f"{coding} body: {why}")
                if not nxt.exists() or nxt.stat().st_size == 0:
                    break
            path = nxt
        ctx.meta.update(meta)
        ctx.add_file(_out_name(m, (".http", ".response", ".txt")), path)


def _copy(f, pos: int, n: int, out, ctx) -> None:
    f.seek(pos)
    while n > 0:
        ctx.check()
        b = f.read(min(n, OUT_STEP))
        if not b:
            return
        out.write(b)
        n -= len(b)


def _dechunk(f, pos: int, end: int, out_path: Path, cap: int, ctx) -> tuple[Path, int, bool]:
    """Join the chunks of a chunked body into ``out_path``; (path, bytes of input used, finished cleanly)."""
    total = 0
    ok = False
    start = pos
    with open(out_path, "wb") as out:
        while pos < end:
            ctx.check()
            line = read_at(f, pos, 80)
            eol = line.find(b"\r\n")
            if eol < 1:
                break
            size_text = line[:eol].split(b";")[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                break
            pos += eol + 2
            if size == 0:
                # optional trailer fields, then the empty line
                while pos < end:
                    ln = read_at(f, pos, 8192)
                    e = ln.find(b"\r\n")
                    if e < 0:
                        break
                    pos += e + 2
                    if e == 0:
                        ok = True
                        break
                break
            if total + size > cap or pos + size + 2 > end:
                take = max(0, min(size, end - pos, cap - total))
                _copy(f, pos, take, out, ctx)
                pos += take
                break
            _copy(f, pos, size, out, ctx)
            total += size
            pos += size
            if read_at(f, pos, 2) != b"\r\n":
                break
            pos += 2
    return out_path, pos - start, ok


def _decode(src: Path, coding: str, out: Path, cap: int, ctx) -> str:
    """Decode ``src`` with the content coding into ``out``; "" when it ended cleanly, else why not."""
    with open(src, "rb") as f, open(out, "wb") as o:
        if coding in ("gzip", "x-gzip", "deflate"):
            modes = (31,) if coding != "deflate" else (15, -15)
            for wbits in modes:
                d = zlib.decompressobj(wbits)
                total = 0
                try:
                    while True:
                        ctx.check()
                        chunk = f.read(1 << 16)
                        if not chunk:
                            break
                        data = chunk
                        while data:
                            piece = d.decompress(data, OUT_STEP)
                            total += len(piece)
                            if total > cap:
                                return "decoded size over the limit"
                            o.write(piece)
                            data = d.unconsumed_tail
                        if d.eof:
                            break
                except zlib.error as e:
                    if wbits == modes[-1] or total:
                        return f"damaged ({e})"
                    f.seek(0)
                    o.seek(0)
                    o.truncate()
                    continue
                return "" if d.eof else "the stream ends before its end"
            return "not a zlib stream"
        if coding == "br":
            size = src.stat().st_size
            n = brotli_decode(f, 0, size, o.write, cap)
            return "" if n is not None else "not a complete Brotli stream (or the module is missing)"
        if coding == "zstd":
            try:
                import zstandard
            except ImportError:
                return "the zstandard module is missing"
            try:
                r = zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(f)
                total = 0
                while True:
                    ctx.check()
                    b = r.read(OUT_STEP)
                    if not b:
                        return ""
                    total += len(b)
                    if total > cap:
                        return "decoded size over the limit"
                    o.write(b)
            except zstandard.ZstdError as e:
                return f"damaged ({e})"
    return "not decoded"


HANDLERS = [HttpResponse]
