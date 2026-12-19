"""Generate hex/srec/ti-txt files with srec_cat and bincopy, expected segments via bincopy read-back."""
import json, os, random, subprocess, sys
import bincopy

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
rnd = random.Random(15)
cases = []


def segs_of(bf):
    return [[s.minimum_address, s.data.hex()] for s in bf.segments]


def add(name, path, kind):
    bf = bincopy.BinFile()
    if kind == "ihex":
        bf.add_ihex_file(path)
    elif kind == "srec":
        bf.add_srec_file(path)
    else:
        bf.add_ti_txt_file(path)
    cases.append({"name": name, "kind": kind, "segments": segs_of(bf)})


def rbytes(n):
    return bytes(rnd.randrange(256) for _ in range(n))


# regions chosen for edge cases
regions = {
    "lo": [(0x0000, 100), (0xFFF0, 40), (0x1FFF8, 24)],            # crosses 64K boundaries
    "hi": [(0x00FFFFF0, 40), (0x01000000, 20)],                      # crosses 24-bit boundary
    "top": [(0xFFFFFFC0, 64), (0x80000000, 33)],                     # up to 4 GiB end
    "far": [(0x10, 8), (0x12345678, 70)],                             # sparse
    "odd": [(0x1001, 3), (0x1004, 1), (0x2000, 255), (0x3000, 1)],   # odd sizes, adjacency
}
for rn, regs in regions.items():
    raw = {a: rbytes(n) for a, n in regs}
    bf = bincopy.BinFile()
    for a, d in raw.items():
        try:
            bf.add_binary(d, address=a)
        except Exception as e:
            print('bincopy', rn, hex(a), e)
    maxa = max(a + len(d) for a, d in raw.items())
    for kind, fn_ext, writer in (
        ("ihex", "hex", lambda b, ll: b.as_ihex(ll, 32 if maxa > 0x10000 else 16)),
        ("srec", "s3", lambda b, ll: b.as_srec(ll, 32 if maxa > 0x1000000 else (24 if maxa > 0x10000 else 16))),
    ):
        for ll in (16, 32, 7):
            p = os.path.join(out, f"bc_{rn}_{ll}.{fn_ext}")
            open(p, "w", newline="").write(writer(bf, ll))
            add(os.path.basename(p), p, kind)
    # srec_cat variants
    binp = os.path.join(out, "tmp.bin")
    for a, d in raw.items():
        open(f"{binp}.{a:x}", "wb").write(d)
    args = []
    for a in raw:
        args += [f"{binp}.{a:x}", "-binary", "-offset", str(a)]
    outs = []
    if maxa <= 0x10000:
        outs += [("ihex16", ["-Intel", "-address-length=2"], "ihex"), ("srec16", ["-Motorola", "-address-length=2"], "srec")]
    if maxa <= 0x1000000:
        outs += [("srec24", ["-Motorola", "-address-length=3"], "srec")]
    outs += [("ihex", ["-Intel", "-address-length=2"], "ihex") if maxa <= 0x10000 else ("ihexx", ["-Intel"], "ihex"),
             ("srec32", ["-Motorola", "-address-length=4"], "srec"),
             ("tit", ["-Texas_Instruments_TeXT"], "ti"),
             ("srec_ll", ["-Motorola", "-address-length=4", "-line-length", "30"], "srec"),
             ("ihex_ll", ["-Intel", "-line-length", "21"], "ihex")]
    for tag, extra, kind in outs:
        if tag == "ihex" and maxa > 0x10000:
            continue
        p = os.path.join(out, f"sc_{rn}_{tag}.{ 'txt' if kind=='ti' else 'x'}")
        try:
            subprocess.run(["srec_cat", *args, "-o", p, *extra], check=True, capture_output=True)
            add(os.path.basename(p), p, kind)
        except subprocess.CalledProcessError as e:
            print("skip", p, e.stderr[:100])
    for a in raw:
        os.remove(f"{binp}.{a:x}")

json.dump(cases, open(os.path.join(out, "expected.json"), "w"))
print(len(cases), "cases")
