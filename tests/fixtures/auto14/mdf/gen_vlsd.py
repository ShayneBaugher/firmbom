import numpy as np
from asammdf import MDF, Signal
import sys
out = "/mnt/d/firmbom-work/u14/dl/auto/mdf/"
ts = np.arange(7, dtype=np.float64)*0.1
strs = np.array([b"a", b"hello world", b"", b"x"*300, b"zz", b"seven", b"last"], dtype="S300")
sig_s = Signal(strs, ts, name="TextCh", encoding="utf-8")
sig_b = Signal(np.array([b"\x01\x02", b"\x03", b"", b"\xff"*40, b"\x00", b"ab", b"c"], dtype="S300"), ts, name="Blob", encoding="latin-1")
sig_i = Signal(np.arange(7, dtype=np.int32), ts, name="Cnt")
for ver in ("4.10", "4.20"):
    m = MDF(version=ver)
    m.append([sig_s, sig_b, sig_i], comment="vlsd test")
    m.save(out + f"vlsd_{ver}.mf4", overwrite=True)
    m.close()
    r = MDF(out + f"vlsd_{ver}.mf4")
    for n in ("TextCh", "Blob", "Cnt"):
        s = r.get(n)
        print(ver, n, len(s.samples), [bytes(x) if isinstance(x,(bytes,bytearray)) else x for x in list(s.samples)[:3]])
    r.close()


