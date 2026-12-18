import sys, json, os, cantools
d = sys.argv[1]
out = {}
for fn in sorted(os.listdir(d)):
    if not fn.endswith(".sym"): continue
    try:
        db = cantools.database.load_file(os.path.join(d, fn))
    except Exception as ex:
        out[fn] = {"error": str(ex)[:80]}; continue
    out[fn] = {"messages": sorted([[m.name, m.frame_id, m.length, bool(m.is_extended_frame), sorted(s.name for s in m.signals)] for m in db.messages], key=lambda r: (r[1], r[0]))}
json.dump(out, open(sys.argv[2], "w"), indent=1)
