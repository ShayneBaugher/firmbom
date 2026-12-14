"""The 7-Zip BCJ2 decoder (x86 branch converter with four input streams), pure Python.

BCJ2 splits x86 code into a main stream (the code with the 32-bit operands of CALL/JMP/Jcc cut out), a call stream
and a jump stream (the converted operands as absolute big-endian addresses) and a range-coded stream of one flag
per E8/E9/0F 8x opcode (converted or left alone). The decoder re-inserts the operands as relative displacements.

Same stream layout for 7-Zip 9.20 and for the 15.xx and later "version 2" decoder; the bit model is the LZMA one
(11 probability bits, shift 5, 2 + 256 contexts: the byte before an E8, one for E9, one for 0F 8x).
"""

from __future__ import annotations

import re

_CAND = re.compile(rb"[\xe8\xe9]|(?<=\x0f)[\x80-\x8f]")
TOP = 1 << 24


class Bcj2Error(ValueError):
    pass


def bcj2_decode(main: bytes, call: bytes, jump: bytes, rc: bytes, out_size: int) -> bytes:
    """Rebuild ``out_size`` bytes of x86 code from the four streams; raises Bcj2Error on a damaged stream."""
    if len(rc) < 5:
        raise Bcj2Error("range coder stream too short")
    out = bytearray()
    probs = [1024] * 258
    code = int.from_bytes(rc[1:5], "big")  # the first byte is always 0
    rng = 0xFFFFFFFF
    rcpos = 5
    rclen = len(rc)
    cpos = jpos = 0
    ip = 0  # read position in the main stream
    prev = 0
    mlen = len(main)
    search = _CAND.search
    while len(out) < out_size:
        if ip >= mlen:
            break
        # next opcode that may carry an operand; the byte right after a converted operand has no main-stream
        # predecessor, so its context byte is the last byte written
        b = main[ip]
        if b in (0xE8, 0xE9) or (b & 0xF0 == 0x80 and prev == 0x0F):
            found = ip
        else:
            m = search(main, ip + 1)
            if m is None:
                out += main[ip:ip + (out_size - len(out))]
                break
            found = m.start()
        if found > ip:
            ctx_prev = main[found - 1]
        else:
            ctx_prev = prev
        out += main[ip:found + 1]
        ip = found + 1
        if len(out) >= out_size:
            break
        b = main[found]
        idx = ctx_prev if b == 0xE8 else (256 if b == 0xE9 else 257)
        p = probs[idx]
        bound = (rng >> 11) * p
        if code < bound:
            rng = bound
            probs[idx] = p + ((2048 - p) >> 5)
            bit = 0
        else:
            rng -= bound
            code -= bound
            probs[idx] = p - (p >> 5)
            bit = 1
        if rng < TOP:
            rng = (rng << 8) & 0xFFFFFFFF
            if rcpos < rclen:
                code = ((code << 8) | rc[rcpos]) & 0xFFFFFFFF
            elif rcpos <= rclen + 4:  # the encoder's flush bytes may end exactly here; a little slack, no more
                code = (code << 8) & 0xFFFFFFFF
            else:
                raise Bcj2Error("range coder stream ended early")
            rcpos += 1
        if not bit:
            prev = b
            continue
        if b == 0xE8:
            if cpos + 4 > len(call):
                raise Bcj2Error("call stream ended early")
            src = int.from_bytes(call[cpos:cpos + 4], "big")
            cpos += 4
        else:
            if jpos + 4 > len(jump):
                raise Bcj2Error("jump stream ended early")
            src = int.from_bytes(jump[jpos:jpos + 4], "big")
            jpos += 4
        dest = (src - (len(out) + 4)) & 0xFFFFFFFF
        out += dest.to_bytes(4, "little")
        prev = dest >> 24
    if len(out) > out_size:
        del out[out_size:]
    if len(out) < out_size:
        raise Bcj2Error(f"main stream ended after {len(out)} of {out_size} bytes")
    return bytes(out)
