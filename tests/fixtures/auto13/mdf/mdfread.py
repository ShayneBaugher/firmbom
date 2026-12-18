"""Read the fixture MDF files with asammdf (WSL) and print counts as JSON. usage: mdfread.py dir"""
import json, sys, glob, os
import numpy as np
from asammdf import MDF

out = {}
for p in sorted(glob.glob(sys.argv[1] + "/*.mf4")):
    name = os.path.basename(p)
    try:
        m = MDF(p)
        gs = []
        for i, g in enumerate(m.groups):
            chans = [c.name for c in g.channels]
            vals = [c for c in chans if c.startswith("Value")]
            rows = {"cycles": int(g.channel_group.cycles_nr), "channels": chans, "name": g.channel_group.acq_name}
            if vals:
                s = m.get(vals[0], group=i)
                rows["samples"] = int(len(s.samples))
                rows["sum"] = int(np.sum(s.samples.astype(np.int64)))
                rows["last_time"] = float(s.timestamps[-1]) if len(s.timestamps) else None
            gs.append(rows)
        out[name] = {"version": m.version, "groups": gs, "start": str(m.header.start_time), "comment": m.header.comment,
                     "history": [str(h.comment)[:200] for h in m.file_history]}
        m.close()
    except Exception as ex:
        out[name] = {"error": f"{type(ex).__name__}: {ex}"}
json.dump(out, open(sys.argv[1] + "/asammdf_readback.json", "w"), indent=1, sort_keys=True)
for k, v in out.items():
    print(k, v.get("error") or [(g["cycles"], g.get("samples"), g.get("sum")) for g in v["groups"]])
