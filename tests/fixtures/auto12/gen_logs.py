"""Written for the u12 automotive survey: writes CAN logs with python-can (BLF, ASC, TRC, candump) from one invented
message list and dumps what python-can's own reader sees (per channel/id counts) as JSON for comparison."""
import json, sys, os
import can
from can.io import BLFWriter, ASCWriter, TRCWriter, CanutilsLogWriter, BLFReader, ASCReader, TRCReader, CanutilsLogReader

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
msgs = []
t = 1700000000.0
for i in range(40):
    msgs.append(can.Message(timestamp=t + i * 0.01, arbitration_id=0x100 + (i % 3), is_extended_id=False, channel=0 if i % 2 else 1,
                            data=bytes([i, 1, 2, 3, 4, 5, 6, 7][: 4 + (i % 5)]), is_rx=bool(i % 4)))
for i in range(6):
    msgs.append(can.Message(timestamp=t + 1 + i * 0.01, arbitration_id=0x18EBFF00 + i, is_extended_id=True, channel=0,
                            data=bytes(range(8))))
msgs.append(can.Message(timestamp=t + 2, arbitration_id=0x7DF, is_extended_id=False, channel=0, is_remote_frame=True, dlc=3, data=b""))
msgs.append(can.Message(timestamp=t + 2.1, arbitration_id=0x1A5, is_extended_id=False, channel=1, is_fd=True, bitrate_switch=True,
                        data=bytes(range(20))))
msgs.append(can.Message(timestamp=t + 2.2, arbitration_id=0x1A5, is_extended_id=False, channel=1, is_fd=True, data=bytes(range(12))))
msgs.append(can.Message(timestamp=t + 3, arbitration_id=0, is_error_frame=True, channel=0))

def dump(kind, path, reader):
    got = {}
    errs = 0
    for m in reader(path):
        if m.is_error_frame:
            errs += 1
            continue
        k = f"{m.channel}|{m.arbitration_id:#x}|{'ext' if m.is_extended_id else 'std'}"
        row = got.setdefault(k, [0, 99, 0, 0])
        row[0] += 1
        row[1] = min(row[1], len(m.data))
        row[2] = max(row[2], len(m.data))
        row[3] += bool(m.is_fd)
    return {"errors": errs, "ids": got}

res = {}
for kind, Writer, Reader, ext in (("blf", BLFWriter, BLFReader, "blf"), ("asc", ASCWriter, ASCReader, "asc"),
                                  ("trc", TRCWriter, TRCReader, "trc"), ("candump", CanutilsLogWriter, CanutilsLogReader, "log")):
    path = os.path.join(out, f"acme.{ext}")
    try:
        w = Writer(path)
        for m in msgs:
            w.on_message_received(m)
        w.stop()
        res[kind] = dump(kind, path, Reader)
    except Exception as ex:  # a writer may not support FD or remote frames
        res[kind] = {"error": repr(ex)}
json.dump(res, open(os.path.join(out, "readback.json"), "w"), indent=1, sort_keys=True)
# public samples
sd = sys.argv[2]
pub = {}
for fn in sorted(os.listdir(sd)):
    ext = fn.rsplit(".", 1)[-1]
    R = {"blf": BLFReader, "asc": ASCReader, "trc": TRCReader}.get(ext)
    if R:
        try:
            pub[fn] = dump(ext, os.path.join(sd, fn), R)
        except Exception as ex:
            pub[fn] = {"error": repr(ex)}
json.dump(pub, open(os.path.join(out, "public_readback.json"), "w"), indent=1, sort_keys=True)
