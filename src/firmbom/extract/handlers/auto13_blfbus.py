"""Vector BLF objects for LIN, Ethernet, FlexRay and the CAN error / overload / FD error frames: summarised per channel.

Used by the ``blf`` handler (``auto12_canlog``) for every object it walks that is not a plain CAN message. Nothing is
replayed; the listing says which LIN frame ids, Ethernet conversations and FlexRay slots a trace holds and how many
error events of which kind it carries.

Layout: no vendor specification is public. The object layouts are those of the open C++ library ``vector_blf``
(T. Lorenz, https://github.com/Technica-Engineering/vector_blf; ``src/Vector/BLF/*.cpp`` read for the layout only,
written again here): after the 16-byte object base (``LOBJ``, header size, header version, object size, type) comes the
object header (version 1: flags, client index, object version, time stamp, 16 bytes; version 2 adds a status byte and an
original time stamp, 24 bytes), then the fields of the object. python-can reads only CAN objects, so the independent
reader for these types is ``vector_blf`` itself (``tests/fixtures/auto13/blf``: README says how the files were made).

* LIN: 11/57 message (v1 / v2), error objects 12/60 CRC, 14/61 receive, 15/58 send, 16 slave timeout, 18/59 sync, plus
  wake-up, sleep, baud rate, scheduler, spike and statistic events (counted per channel).
* Ethernet: 71 frame, 120 frame, 121 forwarded frame (MAC addresses, EtherType, VLAN id, bytes), 102 receive error,
  103 status, 114 statistic, 122/123 error objects (counted).
* FlexRay: 29 data, 30 sync, 41 V6 message, 50 and 66 received messages (slot, cycle, length), 47 error, 48 status,
  49 start-cycle, 40 and 45 V6 events (counted).
* CAN: 2 error frame, 3 overload frame, 104 CAN FD error frame (counted per channel).

Fields that were not checked against ``vector_blf`` output are not read: the event types only contribute their channel.
"""

from __future__ import annotations

import struct

MAX_KEYS = 50_000  # rows per table
_LIN_MSG = {11, 57}
_LIN_ERR = {12: "crc_error", 60: "crc_error", 14: "receive_error", 61: "receive_error", 15: "send_error", 58: "send_error"}
# events whose layout starts with the LIN bus event (start of frame, baud rate, channel at byte 12) and the older ones
_LIN_EVT_V2 = {59: "sync_error", 62: "wakeup", 63: "spike", 64: "long_dominant_signal", 75: "long_dominant_signal",
               87: "unexpected_wakeup", 88: "short_or_slow_response", 105: "short_or_slow_response"}
_LIN_EVT_V1 = {16: "slave_timeout", 17: "scheduler_mode_change", 18: "sync_error", 19: "baud_rate", 20: "sleep",
               21: "wakeup", 13: "dlc_info", 42: "checksum_info", 43: "spike", 54: "statistic", 89: "disturbance"}
_ETH_FRAME = {71, 120, 121}
_ETH_EVT = {102: "receive_error", 103: "status", 114: "statistic", 122: "error", 123: "error_forwarded"}
_FR_FRAME = {29, 30, 41, 50, 66}
_FR_EVT = {40: "v6_start_cycle", 45: "v6_status", 47: "error", 48: "status", 49: "start_cycle"}
_CAN_EVT = {2, 3, 104}
HANDLED = (_LIN_MSG | set(_LIN_ERR) | set(_LIN_EVT_V1) | set(_LIN_EVT_V2) | _ETH_FRAME | set(_ETH_EVT) | _FR_FRAME
           | set(_FR_EVT) | _CAN_EVT)


def _mac(b) -> str:
    return bytes(b).hex(":")


class BusAcc:
    """Counters for the non-CAN bus objects of one BLF; ``acc`` is the CAN accumulator (error frames and time span)."""

    def __init__(self, acc) -> None:
        self.acc = acc
        self.lin: dict[tuple[int, int], list[int]] = {}  # (chan, id) -> [frames, dlc lo, dlc hi, tx, errors]
        self.eth: dict[tuple, list[int]] = {}  # (chan, src, dst, ethertype, vlan) -> [frames, bytes, tx]
        self.fr: dict[tuple[int, int], list[int]] = {}  # (chan, slot) -> [frames, len lo, len hi, tx, cycle lo, cycle hi]
        self.events: dict[tuple[str, int, str], int] = {}  # (bus, channel, kind) -> count
        self.short = 0
        self.overflow = False

    def add(self, otype: int, buf: bytes, pos: int, osize: int, hver: int) -> bool:
        """Account for one object; False when its type is not one of the families here."""
        if otype not in HANDLED:
            return False
        base = pos + 16
        try:
            if hver == 1:
                flags, _c, _v, stamp = struct.unpack_from("<LHHQ", buf, base)
                base += 16
            elif hver == 2:
                flags, _s, _v, stamp = struct.unpack_from("<LBxHQ8x", buf, base)
                base += 24
            else:
                return False
            ts = stamp * (1e-5 if flags == 1 else 1e-9)
            body = memoryview(buf)[base:pos + osize]  # offsets below are relative to the end of the object header
            self.acc._time(ts)
            if otype in _CAN_EVT:
                self._can(otype, body, ts)
            elif otype in _LIN_MSG or otype in _LIN_ERR or otype in _LIN_EVT_V1 or otype in _LIN_EVT_V2:
                self._lin(otype, body)
            elif otype in _ETH_FRAME or otype in _ETH_EVT:
                self._eth(otype, body)
            else:
                self._flexray(otype, body)
        except struct.error:
            self.short += 1
        return True

    def _event(self, bus: str, chan: int, kind: str) -> None:
        key = (bus, chan, kind)
        if key not in self.events and len(self.events) >= MAX_KEYS:
            self.overflow = True
            return
        self.events[key] = self.events.get(key, 0) + 1

    # ------------------------------------------------------------------------------------------- CAN
    def _can(self, otype, b, ts) -> None:
        if otype == 104:
            chan = struct.unpack_from("<B", b, 0)[0]
            struct.unpack_from("<L", b, 12)  # the object must hold its fixed part
        else:
            chan = struct.unpack_from("<H", b, 0)[0]
        if otype == 3:
            self.acc.channels.add(str(chan))
            self._event("can", chan, "overload_frame")
        else:
            self.acc.error(ts, str(chan))
            if otype == 104:
                self._event("can", chan, "fd_error_frame")

    # ------------------------------------------------------------------------------------------- LIN
    def _lin(self, otype, b) -> None:
        if otype in (57, 58, 60, 61):  # LinBusEvent, synch field, message descriptor, then the object's own fields
            chan = struct.unpack_from("<H", b, 12)[0]
            fid, dlc = struct.unpack_from("<BB", b, 37)
            tx = otype == 57 and struct.unpack_from("<B", b, 122)[0] == 1
            self._lin_row(otype, chan, fid, dlc, tx)
        elif otype in (11, 12, 14, 15):
            chan, fid, dlc = struct.unpack_from("<HBB", b, 0)
            tx = otype in (11, 12) and struct.unpack_from("<B", b, 18)[0] == 1
            self._lin_row(otype, chan, fid, dlc, tx)
        elif otype in _LIN_EVT_V2:
            self._event("lin", struct.unpack_from("<H", b, 12)[0], _LIN_EVT_V2[otype])
        else:
            self._event("lin", struct.unpack_from("<H", b, 0)[0], _LIN_EVT_V1[otype])

    def _lin_row(self, otype, chan, fid, dlc, tx) -> None:
        key = (chan, fid)
        row = self.lin.get(key)
        if row is None:
            if len(self.lin) >= MAX_KEYS:
                self.overflow = True
                return
            row = self.lin[key] = [0, dlc, dlc, 0, 0]
        if otype in _LIN_MSG:
            if row[0] == 0:  # the length range comes from frames; an error row only stands in until the first frame
                row[1] = row[2] = dlc
            row[0] += 1
            row[3] += tx
            row[1] = min(row[1], dlc)
            row[2] = max(row[2], dlc)
        else:
            row[4] += 1
            self._event("lin", chan, _LIN_ERR[otype])
            if row[0] == 0:
                row[1] = min(row[1], dlc)
                row[2] = max(row[2], dlc)
        self.acc.channels.add(f"lin{chan}")

    # ------------------------------------------------------------------------------------------- Ethernet
    def _eth(self, otype, b) -> None:
        if otype == 71:
            src, chan, dst, d, etype, tpid, tci, plen = struct.unpack_from("<6sH6sHHHHH", b, 0)
            vlan = tci & 0x0FFF if tpid in (0x8100, 0x88A8) else None
            self._eth_row(chan, src, dst, etype, vlan, plen + 14 + (4 if vlan is not None else 0), d == 1)
        elif otype in (120, 121):
            _sl, _fl, chan, _hw, _dur, _crc, d, flen = struct.unpack_from("<HHHHQLHH", b, 0)
            data = bytes(b[32:32 + flen])
            if len(data) < 14:
                self._event("ethernet", chan, "short_frame")
                return
            dst, src, etype = data[0:6], data[6:12], struct.unpack_from(">H", data, 12)[0]
            vlan = None
            if etype in (0x8100, 0x88A8) and len(data) >= 18:
                vlan = struct.unpack_from(">H", data, 14)[0] & 0x0FFF
                etype = struct.unpack_from(">H", data, 16)[0]
            self._eth_row(chan, src, dst, etype, vlan, flen, d == 1)
            if otype == 121:
                self._event("ethernet", chan, "forwarded_frame")
        else:
            chan = struct.unpack_from("<H", b, {102: 2, 122: 4, 123: 4}.get(otype, 0))[0]
            self._event("ethernet", chan, _ETH_EVT[otype])

    def _eth_row(self, chan, src, dst, etype, vlan, nbytes, tx) -> None:
        key = (chan, _mac(src), _mac(dst), etype, -1 if vlan is None else vlan)
        row = self.eth.get(key)
        if row is None:
            if len(self.eth) >= MAX_KEYS:
                self.overflow = True
                return
            row = self.eth[key] = [0, 0, 0]
        row[0] += 1
        row[1] += nbytes
        row[2] += tx
        self.acc.channels.add(f"eth{chan}")

    # ------------------------------------------------------------------------------------------- FlexRay
    def _flexray(self, otype, b) -> None:
        if otype in (29, 30):
            chan, _mux, ln, slot, _crc, d = struct.unpack_from("<HBBHHB", b, 0)
            cyc = struct.unpack_from("<B", b, 23)[0] if otype == 30 else None
            self._fr_row(chan, slot, ln, d == 1, cyc)
        elif otype == 41:
            chan, d = struct.unpack_from("<HB", b, 0)
            slot, _hc, _st, ln, cyc = struct.unpack_from("<HHHBB", b, 20)
            self._fr_row(chan, slot, ln, d == 1, cyc)
        elif otype == 50:
            chan = struct.unpack_from("<H", b, 0)[0]
            d = struct.unpack_from("<B", b, 6)[0]
            slot = struct.unpack_from("<H", b, 16)[0]
            cnt = struct.unpack_from("<H", b, 24)[0]
            cyc = struct.unpack_from("<B", b, 26)[0]
            self._fr_row(chan, slot, cnt, d == 1, cyc)
        elif otype == 66:
            chan, _v, _m, d = struct.unpack_from("<HHHH", b, 0)
            slot = struct.unpack_from("<H", b, 16)[0]
            cnt, cyc = struct.unpack_from("<HH", b, 24)
            self._fr_row(chan, slot, cnt, d == 1, cyc)
        else:
            self._event("flexray", struct.unpack_from("<H", b, 0)[0], _FR_EVT[otype])

    def _fr_row(self, chan, slot, ln, tx, cyc) -> None:
        key = (chan, slot)
        row = self.fr.get(key)
        if row is None:
            if len(self.fr) >= MAX_KEYS:
                self.overflow = True
                return
            row = self.fr[key] = [0, ln, ln, 0, -1, -1]
        row[0] += 1
        row[1] = min(row[1], ln)
        row[2] = max(row[2], ln)
        row[3] += tx
        if cyc is not None:
            row[4] = cyc if row[4] < 0 else min(row[4], cyc)
            row[5] = max(row[5], cyc)
        self.acc.channels.add(f"fr{chan}")

    # ------------------------------------------------------------------------------------------- output
    def publish(self, ctx) -> None:
        if self.lin:
            lines = ["channel\tid\tframes\tdlc\ttx\terrors"]
            for (chan, fid), (n, lo, hi, tx, err) in sorted(self.lin.items()):
                lines.append(f"{chan}\t{fid:#04x}\t{n}\t{lo}" + (f"-{hi}" if hi != lo else "") + f"\t{tx}\t{err}")
            ctx.add_file("lin.txt", ("\n".join(lines) + "\n").encode())
            ctx.meta["blf_lin_frames"] = sum(r[0] for r in self.lin.values())
            ctx.meta["blf_lin_ids"] = len(self.lin)
        if self.eth:
            lines = ["channel\tsource\tdestination\tethertype\tvlan\tframes\tbytes\ttx"]
            for (chan, src, dst, etype, vlan), (n, nb, tx) in sorted(self.eth.items()):
                lines.append(f"{chan}\t{src}\t{dst}\t{etype:#06x}\t{'' if vlan < 0 else vlan}\t{n}\t{nb}\t{tx}")
            ctx.add_file("ethernet.txt", ("\n".join(lines) + "\n").encode())
            ctx.meta["blf_ethernet_frames"] = sum(r[0] for r in self.eth.values())
            ctx.meta["blf_ethernet_flows"] = len(self.eth)
        if self.fr:
            lines = ["channel\tslot\tframes\tlength\ttx\tcycles"]
            for (chan, slot), (n, lo, hi, tx, c0, c1) in sorted(self.fr.items()):
                cyc = "" if c0 < 0 else (str(c0) if c0 == c1 else f"{c0}-{c1}")
                lines.append(f"{chan}\t{slot}\t{n}\t{lo}" + (f"-{hi}" if hi != lo else "") + f"\t{tx}\t{cyc}")
            ctx.add_file("flexray.txt", ("\n".join(lines) + "\n").encode())
            ctx.meta["blf_flexray_frames"] = sum(r[0] for r in self.fr.values())
            ctx.meta["blf_flexray_slots"] = len(self.fr)
        if self.events:
            lines = ["bus\tchannel\tevent\tcount"]
            for (bus, chan, kind), n in sorted(self.events.items()):
                lines.append(f"{bus}\t{chan}\t{kind}\t{n}")
            ctx.add_file("events.txt", ("\n".join(lines) + "\n").encode())
            ctx.meta["blf_bus_events"] = sum(self.events.values())
        if self.short:
            ctx.warn(f"blf: {self.short} bus objects are shorter than their layout; not counted")
        if self.overflow:
            ctx.warn(f"blf: a bus table holds more than {MAX_KEYS} rows; the listing keeps the first {MAX_KEYS}")
