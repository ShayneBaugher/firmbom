import json, sys
import odxtools
out = {}
for p in sys.argv[2:]:
    db = odxtools.load_pdx_file(p)
    rows = []
    for dl in db.diag_layers:
        for s in dl.services:
            try:
                req = s.request.coded_const_prefix().hex() if s.request is not None else ""
            except Exception as ex:
                req = f"ERR {ex}"
            pos = [r.coded_const_prefix().hex() if hasattr(r, "coded_const_prefix") else "" for r in (s.positive_responses or [])]
            rows.append({"layer": dl.short_name, "service": s.short_name, "request": req, "semantic": s.semantic or "",
                         "positive": pos, "negative": len(s.negative_responses or [])})
    out[p.split("/")[-1]] = rows
json.dump(out, open(sys.argv[1], "w"), indent=1, sort_keys=True)
print({k: len(v) for k, v in out.items()})
print(json.dumps(out[next(iter(out))][:3], indent=1))
