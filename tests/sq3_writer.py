"""Writer of squashfs 3 little-endian images, for tests. Its layout is the one an independent reader (sasquatch\nunsquashfs) lists and extracts byte for byte; see firmbom.extract.handlers.squashfs3."""
import struct, zlib

MTIME = 1700000000
BS = 4096


def meta(data):
    out = b""
    for i in range(0, len(data), 8192):
        c = data[i:i + 8192]
        z = zlib.compress(c)
        out += struct.pack("<H", len(z)) + z
    return out


def base(t, mode, ino):
    return struct.pack("<I", (t & 0xf) | ((mode & 0xfff) << 4)) + struct.pack("<II", MTIME, ino)


def build(path, tree):
    SB = 119
    data = bytearray()
    frag_blocks = [bytearray()]
    inode_no = [0]

    def nxt():
        inode_no[0] += 1
        return inode_no[0]

    def node(name, v):
        if isinstance(v, dict):
            kids = {k: node(k, x) for k, x in sorted(v.items())}
            return {"t": 1, "name": name, "ino": nxt(), "kids": kids}
        if isinstance(v, tuple):
            return {"t": 3, "name": name, "ino": nxt(), "target": v[1].encode()}
        ino = nxt()
        blocks = []
        start = SB + len(data)
        nfull = len(v) // BS
        for i in range(nfull):
            chunk = v[i * BS:(i + 1) * BS]
            if chunk == bytes(BS):
                blocks.append(0)
                continue
            z = zlib.compress(chunk)
            if len(z) >= len(chunk):
                data.extend(chunk)
                blocks.append(len(chunk) | (1 << 24))
            else:
                data.extend(z)
                blocks.append(len(z))
        tail = v[nfull * BS:]
        frag, foff = 0xFFFFFFFF, 0
        if tail:
            if len(frag_blocks[-1]) + len(tail) > BS:
                frag_blocks.append(bytearray())
            frag, foff = len(frag_blocks) - 1, len(frag_blocks[-1])
            frag_blocks[-1].extend(tail)
        return {"t": 2, "name": name, "ino": ino, "start": start, "frag": frag, "foff": foff, "size": len(v),
                "blocks": blocks}

    root = {"t": 1, "name": "", "ino": 0, "kids": {k: node(k, x) for k, x in sorted(tree.items())}}
    root["ino"] = nxt()
    frag_entries = []
    for fb in frag_blocks:
        if not fb:
            continue
        z = zlib.compress(bytes(fb))
        if len(z) >= len(fb):
            frag_entries.append((SB + len(data), len(fb) | (1 << 24)))
            data.extend(fb)
        else:
            frag_entries.append((SB + len(data), len(z)))
            data.extend(z)

    def isize(n):
        if n["t"] == 1:
            return 24
        if n["t"] == 2:
            return 12 + 20 + 4 * len(n["blocks"])
        return 12 + 6 + len(n["target"])

    order = []

    def collect(n):
        for k in n["kids"].values():
            order.append(k)
        for k in n["kids"].values():
            if k["t"] == 1:
                collect(k)
    collect(root)
    order.append(root)
    off = 0
    for n in order:
        n["ioff"] = off
        off += isize(n)
    dtab = bytearray()

    def listing(n):
        kids = list(n["kids"].values())
        n["doff"] = len(dtab)
        body = bytearray()
        first = kids[0]["ino"] if kids else 0
        body += struct.pack("<BII", len(kids) - 1, 0, first)
        for k in kids:
            body += struct.pack("<HBh", k["ioff"] | (k["t"] << 13), len(k["name"].encode()) - 1, k["ino"] - first)
            body += k["name"].encode()
        n["dsize"] = len(body) + 3
        dtab.extend(body)
        for k in kids:
            if k["t"] == 1:
                listing(k)
    listing(root)
    itab = bytearray()
    for n in order:
        if n["t"] == 1:
            itab += base(1, 0o755, n["ino"]) + struct.pack("<III", 2, n["dsize"] | (n["doff"] << 19), 0)
        elif n["t"] == 2:
            itab += base(2, 0o644, n["ino"]) + struct.pack("<QIII", n["start"], n["frag"], n["foff"], n["size"])
            itab += b"".join(struct.pack("<I", b) for b in n["blocks"])
        else:
            itab += base(3, 0o777, n["ino"]) + struct.pack("<IH", 1, len(n["target"])) + n["target"]
    itm = meta(bytes(itab))
    dtm = meta(bytes(dtab))
    it = SB + len(data)
    dt = it + len(itm)
    fm_off = dt + len(dtm)
    fmeta = b""
    fidx = b""
    raw = b"".join(struct.pack("<QII", s, z, 0) for s, z in frag_entries)
    for i in range(0, max(len(raw), 1), 8192):
        fidx += struct.pack("<Q", fm_off + len(fmeta))
        fmeta += meta(raw[i:i + 8192] if raw else struct.pack("<QII", 0, 0, 0))
    fidx_off = fm_off + len(fmeta)
    us = fidx_off + len(fidx)
    gs = us + 4
    used = gs + 4
    sb = bytearray(SB)
    sb[0:4] = b"hsqs"
    struct.pack_into("<IIIII", sb, 4, inode_no[0], used, us, gs, it)
    struct.pack_into("<I", sb, 24, dt)
    struct.pack_into("<HHHH", sb, 28, 3, 0, BS, BS.bit_length() - 1)
    sb[36] = 0
    sb[37] = 1
    sb[38] = 1
    struct.pack_into("<I", sb, 39, MTIME)
    struct.pack_into("<Q", sb, 43, root["ioff"])
    struct.pack_into("<II", sb, 51, BS, max(len(frag_entries), 1) if frag_entries else 1)
    struct.pack_into("<I", sb, 59, fidx_off)
    struct.pack_into("<QQQQQQQ", sb, 63, used, us, gs, it, dt, fidx_off, 0xFFFFFFFFFFFFFFFF)
    open(path, "wb").write(bytes(sb) + bytes(data) + itm + dtm + fmeta + fidx + struct.pack("<I", 0) * 2)
    return frag_entries


def sample_tree():
    rnd = bytes((i * 7919 + 13) % 251 for i in range(8192))
    return {
        "b": b"small file in a fragment\n" * 4,
        "ln": ("lnk", "sub/a.txt"),
        "sub": {
            "a.txt": (b"0123456789abcdef" * 625),
            "big.bin": bytes((i * 2654435761 >> 7) & 0xFF for i in range(8192)),
            "sparse": bytes(4096) + b"after the hole\n" * 10,
            "deep": {"x.txt": rnd[:3000]},
        },
    }



