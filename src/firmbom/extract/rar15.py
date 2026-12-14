"""RAR 1.5 decompression (``unp_ver`` 15, also written by RAR 1.3/1.4 archives in the 1.5 container) in pure Python.

The method is an adaptive-Huffman coder over three position tables (literals, flags, long-match distances) plus
two short-match modes, with a sliding window of at most 64 KiB distance. It is slow and old; archives that use it
are small. Bounded like the other RAR decoders: the output never exceeds the caller's ``limit`` and malformed input
raises ``RarError``.
"""

from __future__ import annotations

from .rarlz import RarError, RarTruncated

DEC_L1 = (0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff)
POS_L1 = (0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32)
DEC_L2 = (0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff)
POS_L2 = (0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36)
DEC_HF0 = (0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff)
POS_HF0 = (0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33)
DEC_HF1 = (0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff)
POS_HF1 = (0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127)
DEC_HF2 = (0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff)
POS_HF2 = (0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0)
DEC_HF3 = (0x800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff)
POS_HF3 = (0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0)
DEC_HF4 = (0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff)
POS_HF4 = (0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0)
L1, L2, HF0, HF1, HF2, HF3, HF4 = (2, DEC_L1, POS_L1), (3, DEC_L2, POS_L2), (4, DEC_HF0, POS_HF0), \
    (5, DEC_HF1, POS_HF1), (5, DEC_HF2, POS_HF2), (6, DEC_HF3, POS_HF3), (8, DEC_HF4, POS_HF4)

SHORT_LEN1 = (1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0)
SHORT_XOR1 = (0, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0)
SHORT_LEN2 = (2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0)
SHORT_XOR2 = (0, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0)


class Rar15:
    """One instance per solid chain (``unpack`` with ``solid=True`` continues the previous file's state)."""

    def __init__(self) -> None:
        self.win = bytearray()
        self._init_all()

    # -- state
    def _init_all(self) -> None:
        self.win = bytearray()
        self.avr_plc_b = self.avr_ln1 = self.avr_ln2 = self.avr_ln3 = self.num_huf = self.buf60 = 0
        self.avr_plc = 0x3500
        self.max_dist3 = 0x2001
        self.nhfb = self.nlzb = 0x80
        self.old_dist = [0, 0, 0, 0]
        self.old_dist_ptr = 0
        self.last_dist = self.last_length = 0
        self.ch_set = [i << 8 for i in range(256)]
        self.ch_set_b = [i << 8 for i in range(256)]
        self.ch_set_a = list(range(256))
        self.ch_set_c = [((~i + 1) & 0xFF) << 8 for i in range(256)]
        self.n_to_pl = [0] * 256
        self.n_to_pl_b = [0] * 256
        self.n_to_pl_c = [0] * 256
        self._corr_huff(self.ch_set_b, self.n_to_pl_b)

    @staticmethod
    def _corr_huff(cs: list, ntp: list) -> None:
        for k in range(256):
            cs[k] = (cs[k] & ~0xFF) | (7 - (k >> 5))
        for k in range(256):
            ntp[k] = 0
        for i in range(7):
            ntp[i] = (7 - i) * 32

    # -- bit input
    def _peek(self) -> int:
        bp = self.bp
        i = bp >> 3
        d = self.d
        if i + 2 >= len(d):
            if i > len(d) + 4:
                raise RarTruncated("RAR 1.5 data ends early")
            v = int.from_bytes((d[i:i + 3] + b"\0\0\0")[:3], "big")
        else:
            v = (d[i] << 16) | (d[i + 1] << 8) | d[i + 2]
        return (v >> (8 - (bp & 7))) & 0xFFFF

    def _add(self, n: int) -> None:
        self.bp += n

    def _decode_num(self, num: int, tab) -> int:
        start, dec, pos = tab
        num &= 0xFFF0
        i = 0
        while dec[i] <= num:
            start += 1
            i += 1
        self.bp += start
        return ((num - (dec[i - 1] if i else 0)) >> (16 - start)) + pos[start]

    # -- output
    def _copy(self, dist: int, length: int) -> None:
        self.rem -= length
        out = self.win
        n = len(out)
        if dist == 0 or dist > 0x40000:
            out += bytes(length)
            return
        if dist > n:  # reaches before the start of the data: the window starts out as zeros
            z = min(length, dist - n)
            out += bytes(z)
            length -= z
            n += z
        if length:
            s = n - dist
            if dist >= length:
                out += out[s:s + length]
            else:
                out += (out[s:n] * (length // dist + 1))[:length]

    # -- the three decoders
    def _get_flags(self) -> None:
        place = self._decode_num(self._peek(), HF2)
        if place >= 256:
            return
        cs, ntp = self.ch_set_c, self.n_to_pl_c
        while True:
            flags = cs[place]
            self.flag_buf = flags >> 8
            new_place = ntp[flags & 0xFF]
            ntp[flags & 0xFF] = (new_place + 1) & 0xFF
            flags += 1
            if flags & 0xFF:
                break
            self._corr_huff(cs, ntp)
        cs[place] = cs[new_place]
        cs[new_place] = flags & 0xFFFF

    def _huff_decode(self) -> None:
        bits = self._peek()
        p = self.avr_plc
        if p > 0x75ff:
            tab = HF4
        elif p > 0x5dff:
            tab = HF3
        elif p > 0x35ff:
            tab = HF2
        elif p > 0x0dff:
            tab = HF1
        else:
            tab = HF0
        bp = self._decode_num(bits, tab) & 0xFF
        if self.st_mode:
            if bp == 0 and bits > 0xFFF:
                bp = 0x100
            bp -= 1
            if bp == -1:
                bits = self._peek()
                self._add(1)
                if bits & 0x8000:
                    self.num_huf = self.st_mode = 0
                    return
                length = 4 if bits & 0x4000 else 3
                self._add(1)
                dist = self._decode_num(self._peek(), HF2)
                dist = (dist << 5) | (self._peek() >> 11)
                self._add(5)
                self._copy(dist, length)
                return
        else:
            self.num_huf += 1
            if self.num_huf - 1 >= 16 and self.flags_cnt == 0:
                self.st_mode = 1
        self.avr_plc += bp
        self.avr_plc -= self.avr_plc >> 8
        self.nhfb += 16
        if self.nhfb > 0xFF:
            self.nhfb = 0x90
            self.nlzb >>= 1
        cs, ntp = self.ch_set, self.n_to_pl
        self.win.append(cs[bp] >> 8)
        self.rem -= 1
        while True:
            cur = cs[bp]
            new_place = ntp[cur & 0xFF]
            ntp[cur & 0xFF] = (new_place + 1) & 0xFF
            cur += 1
            if (cur & 0xFF) > 0xA1:
                self._corr_huff(cs, ntp)
            else:
                break
        cs[bp] = cs[new_place]
        cs[new_place] = cur & 0xFFFF

    def _long_lz(self) -> None:
        self.num_huf = 0
        self.nlzb += 16
        if self.nlzb > 0xFF:
            self.nlzb = 0x90
            self.nhfb >>= 1
        old_avr2 = self.avr_ln2
        bits = self._peek()
        if self.avr_ln2 >= 122:
            length = self._decode_num(bits, L2)
        elif self.avr_ln2 >= 64:
            length = self._decode_num(bits, L1)
        elif bits < 0x100:
            length = bits
            self._add(16)
        else:
            length = 0
            while not (bits << length) & 0x8000:
                length += 1
            self._add(length + 1)
        self.avr_ln2 += length
        self.avr_ln2 -= self.avr_ln2 >> 5
        bits = self._peek()
        if self.avr_plc_b > 0x28FF:
            place = self._decode_num(bits, HF2)
        elif self.avr_plc_b > 0x6FF:
            place = self._decode_num(bits, HF1)
        else:
            place = self._decode_num(bits, HF0)
        self.avr_plc_b += place
        self.avr_plc_b -= self.avr_plc_b >> 8
        cs, ntp = self.ch_set_b, self.n_to_pl_b
        while True:
            dist = cs[place & 0xFF]
            new_place = ntp[dist & 0xFF]
            ntp[dist & 0xFF] = (new_place + 1) & 0xFF
            dist += 1
            if not dist & 0xFF:
                self._corr_huff(cs, ntp)
            else:
                break
        cs[place & 0xFF] = cs[new_place]
        cs[new_place] = dist & 0xFFFF
        dist = ((dist & 0xFF00) | (self._peek() >> 8)) >> 1
        self._add(7)
        old_avr3 = self.avr_ln3
        if length != 1 and length != 4:
            if length == 0 and dist <= self.max_dist3:
                self.avr_ln3 += 1
                self.avr_ln3 -= self.avr_ln3 >> 8
            elif self.avr_ln3 > 0:
                self.avr_ln3 -= 1
        length += 3
        if dist >= self.max_dist3:
            length += 1
        if dist <= 256:
            length += 8
        if old_avr3 > 0xB0 or (self.avr_plc >= 0x2A00 and old_avr2 < 0x40):
            self.max_dist3 = 0x7F00
        else:
            self.max_dist3 = 0x2001
        self.old_dist[self.old_dist_ptr] = dist
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3
        self.last_length = length
        self.last_dist = dist
        self._copy(dist, length)

    def _short_lz(self) -> None:
        self.num_huf = 0
        bits = self._peek()
        if self.lcount == 2:
            self._add(1)
            if bits >= 0x8000:
                self._copy(self.last_dist, self.last_length)
                return
            bits <<= 1
            self.lcount = 0
        bits >>= 8
        if self.avr_ln1 < 37:
            lens, xors, special = SHORT_LEN1, SHORT_XOR1, 1
        else:
            lens, xors, special = SHORT_LEN2, SHORT_XOR2, 3
        for length in range(15):
            ln = self.buf60 + 3 if length == special else lens[length]
            if ((bits ^ xors[length]) & ~(0xFF >> ln)) == 0:
                break
        else:
            raise RarError("bad RAR 1.5 short-match code")
        self._add(ln)
        if length >= 9:
            if length == 9:
                self.lcount += 1
                self._copy(self.last_dist, self.last_length)
                return
            if length == 14:
                self.lcount = 0
                length = self._decode_num(self._peek(), L2) + 5
                dist = (self._peek() >> 1) | 0x8000
                self._add(15)
                self.last_length = length
                self.last_dist = dist
                self._copy(dist, length)
                return
            self.lcount = 0
            save = length
            dist = self.old_dist[(self.old_dist_ptr - (length - 9)) & 3]
            length = self._decode_num(self._peek(), L1) + 2
            if length == 0x101 and save == 10:
                self.buf60 ^= 1
                return
            if dist > 256:
                length += 1
            if dist >= self.max_dist3:
                length += 1
            self.old_dist[self.old_dist_ptr] = dist
            self.old_dist_ptr = (self.old_dist_ptr + 1) & 3
            self.last_length = length
            self.last_dist = dist
            self._copy(dist, length)
            return
        self.lcount = 0
        self.avr_ln1 += length
        self.avr_ln1 -= self.avr_ln1 >> 4
        place = self._decode_num(self._peek(), HF2) & 0xFF
        csa = self.ch_set_a
        dist = csa[place]
        place -= 1
        if place != -1:
            last = csa[place]
            csa[place + 1] = last
            csa[place] = dist
        length += 2
        dist += 1
        self.old_dist[self.old_dist_ptr] = dist
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3
        self.last_length = length
        self.last_dist = dist
        self._copy(dist, length)

    # -- driver
    def unpack(self, data, unp_size: int, solid: bool, limit: int, tick=lambda: None, keep: int = 1 << 20) -> bytes:
        if unp_size > limit:
            raise RarError("declared size exceeds the output budget")
        if not solid:
            self._init_all()
        elif len(self.win) > keep * 4:
            del self.win[:len(self.win) - keep]
        self.d = bytes(data)
        self.bp = 0
        self.flags_cnt = 0
        self.flag_buf = 0
        self.st_mode = 0
        self.lcount = 0
        out = self.win
        start = len(out)
        self.rem = unp_size - 1
        if self.rem >= 0:
            self._get_flags()
            self.flags_cnt = 8
        total_bits = len(self.d) * 8
        next_tick = start + (1 << 16)
        while self.rem >= 0:
            if self.bp > total_bits + 64:
                raise RarTruncated("RAR 1.5 data ends early")
            if len(out) >= next_tick:
                tick()
                next_tick = len(out) + (1 << 16)
            if self.st_mode:
                self._huff_decode()
                continue
            self.flags_cnt -= 1
            if self.flags_cnt < 0:
                self._get_flags()
                self.flags_cnt = 7
            if self.flag_buf & 0x80:
                self.flag_buf = (self.flag_buf << 1) & 0xFF
                if self.nlzb > self.nhfb:
                    self._long_lz()
                else:
                    self._huff_decode()
            else:
                self.flag_buf = (self.flag_buf << 1) & 0xFF
                self.flags_cnt -= 1
                if self.flags_cnt < 0:
                    self._get_flags()
                    self.flags_cnt = 7
                if self.flag_buf & 0x80:
                    self.flag_buf = (self.flag_buf << 1) & 0xFF
                    if self.nlzb > self.nhfb:
                        self._huff_decode()
                    else:
                        self._long_lz()
                else:
                    self.flag_buf = (self.flag_buf << 1) & 0xFF
                    self._short_lz()
        if len(out) - start < unp_size:
            raise RarError("RAR data ended before the declared size")
        res = bytes(out[start:start + unp_size])
        del out[start + unp_size:]
        return res
