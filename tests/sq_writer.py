"""Writer of squashfs 1.x, 2.x and 3.x images (little- and big-endian), for tests.

The layouts are the ones an independent reader (sasquatch unsquashfs) lists and extracts byte for byte; see
firmbom.extract.handlers.squashfs_legacy. Bit fields are counted from the low bit in little-endian images and from the
high bit in big-endian ones. Metadata is stored uncompressed, so that tables of several blocks have predictable block
offsets. ``large=True`` writes every file and directory with the "large" inode types real images use for big
directories and hard-linked files."""
import struct
import zlib

MTIME = 1700000000


def _bytes(value: int, n: int, E: str) -> bytes:
    return value.to_bytes(n, "little" if E == "<" else "big")


def _fields(E: str, *pairs) -> bytes:
    total = sum(w for _, w in pairs)
    word, used = 0, 0
    for value, width in pairs:
        word |= (value & ((1 << width) - 1)) << (used if E == "<" else total - used - width)
        used += width
    return _bytes(word, total // 8, E)


def _meta(data: bytes, E: str) -> bytes:
    return b"".join(struct.pack(E + "H", len(data[i:i + 8192]) | 0x8000) + data[i:i + 8192]
                    for i in range(0, len(data), 8192))


def _ref(pos: int) -> tuple[int, int]:
    """(offset of the metadata block in its table, offset inside it) of a decoded position."""
    return pos // 8192 * 8194, pos % 8192


def build(path, tree, version=3, E="<", large=False):
    bs = 32768 if version == 1 else 4096
    sb_size = {1: 51, 2: 63, 3: 119}[version]
    data = bytearray()
    frag_blocks = [bytearray()]
    count = [0]

    def node(name, v):
        count[0] += 1
        n = {"name": name, "ino": count[0]}
        if isinstance(v, dict):
            n.update(t=1, kids=[node(k, x) for k, x in sorted(v.items())])
            return n
        if isinstance(v, tuple):
            n.update(t=3, target=v[1].encode())
            return n
        blocks = []
        start = sb_size + len(data)
        full = (len(v) + bs - 1) // bs if version == 1 else len(v) // bs
        for i in range(full):
            chunk = v[i * bs:(i + 1) * bs]
            if version > 1 and chunk == bytes(len(chunk)):  # sparse blocks arrived with 2.x
                blocks.append(0)
                continue
            z = zlib.compress(chunk)
            stored = len(z) >= len(chunk)
            data.extend(chunk if stored else z)
            if version == 1:
                blocks.append(0x8000 | (len(chunk) & 0x7FFF) if stored else len(z))
            else:
                blocks.append(len(chunk) | (1 << 24) if stored else len(z))
        frag, foff = 0xFFFFFFFF, 0
        tail = v[full * bs:]
        if version > 1 and tail:
            if len(frag_blocks[-1]) + len(tail) > bs:
                frag_blocks.append(bytearray())
            frag, foff = len(frag_blocks) - 1, len(frag_blocks[-1])
            frag_blocks[-1].extend(tail)
        n.update(t=2, start=start, blocks=blocks, size=len(v), frag=frag, foff=foff)
        return n

    root = node("", tree)
    frags = []
    for fb in frag_blocks:
        if fb:
            z = zlib.compress(bytes(fb))
            stored = len(z) >= len(fb)
            frags.append((sb_size + len(data), len(fb) | (1 << 24) if stored else len(z)))
            data.extend(fb if stored else z)

    base_len = {1: 3, 2: 4, 3: 12}[version]
    big = large and version > 1

    def inode_len(n):
        if n["t"] == 1:
            if version == 3:
                return base_len + (19 if big else 16)
            return base_len + (14 if big else 11)
        if n["t"] == 3:
            return base_len + (6 if version == 3 else 2) + len(n["target"])
        if version == 1:
            return base_len + 12 + 2 * len(n["blocks"])
        if version == 2:
            return base_len + 20 + 4 * len(n["blocks"])
        return base_len + (28 if big else 20) + 4 * len(n["blocks"])

    order = []

    def collect(n):
        for k in n.get("kids", []):
            collect(k)
        order.append(n)
    collect(root)
    off = 0
    for n in order:
        n["ipos"] = off
        off += inode_len(n)

    dtab = bytearray()

    def listing(n):
        start = len(dtab)
        body = bytearray()
        kids = n["kids"]
        i = 0
        while i < len(kids):
            blk = _ref(kids[i]["ipos"])[0]
            group = [kids[i]]
            while i + len(group) < len(kids) and len(group) < 256 and _ref(kids[i + len(group)]["ipos"])[0] == blk:
                group.append(kids[i + len(group)])
            i += len(group)
            if version == 3:
                body += struct.pack(E + "BII", len(group) - 1, blk, group[0]["ino"])
            else:
                body += _fields(E, (len(group) - 1, 8), (blk, 24))
            for k in group:
                name = k["name"].encode()
                off13 = _ref(k["ipos"])[1]
                if version == 3:
                    body += _fields(E, (off13, 13), (k["t"], 3)) + struct.pack(
                        E + "Bh", len(name) - 1, k["ino"] - group[0]["ino"]) + name
                else:
                    body += _fields(E, (off13, 13), (k["t"], 3), (len(name) - 1, 8)) + name
        n["dpos"] = start
        n["dsize"] = len(body) + (3 if version == 3 else 0)
        dtab.extend(body)
        for k in kids:
            if k["t"] == 1:
                listing(k)
    listing(root)

    def base(n, t, mode):
        if version == 1:
            return _fields(E, (t, 4), (mode, 12), (0, 4), (0, 4))
        word = _fields(E, (t, 4), (mode, 12), (0, 8), (0, 8))
        return word if version == 2 else word + struct.pack(E + "II", MTIME, n["ino"])

    itab = bytearray()
    for n in order:
        before = len(itab)
        if n["t"] == 1:
            dblk, doff = _ref(n["dpos"])
            if version == 3 and big:
                itab += base(n, 8, 0o755) + struct.pack(E + "I", 2) + _fields(E, (n["dsize"], 27), (doff, 13))
                itab += struct.pack(E + "IHI", dblk, 0, 0)
            elif version == 3:
                itab += base(n, 1, 0o755) + struct.pack(E + "I", 2) + _fields(E, (n["dsize"], 19), (doff, 13))
                itab += struct.pack(E + "II", dblk, 0)
            elif big:
                itab += base(n, 8, 0o755) + _fields(E, (n["dsize"], 27), (doff, 13)) + struct.pack(E + "I", MTIME)
                itab += _bytes(dblk, 3, E) + struct.pack(E + "H", 0)
            else:
                itab += base(n, 1, 0o755) + _fields(E, (n["dsize"], 19), (doff, 13)) + struct.pack(E + "I", MTIME)
                itab += _bytes(dblk, 3, E)
        elif n["t"] == 3:
            head = base(n, 3, 0o777)
            if version == 3:
                head += struct.pack(E + "I", 1)
            itab += head + struct.pack(E + "H", len(n["target"])) + n["target"]
        elif version == 1:
            itab += base(n, 2, 0o644) + struct.pack(E + "III", MTIME, n["start"], n["size"])
            itab += b"".join(struct.pack(E + "H", b) for b in n["blocks"])
        elif version == 2:
            itab += base(n, 2, 0o644) + struct.pack(E + "IIIII", MTIME, n["start"], n["frag"], n["foff"], n["size"])
            itab += b"".join(struct.pack(E + "I", b) for b in n["blocks"])
        elif big:
            itab += base(n, 9, 0o644) + struct.pack(E + "IQIIQ", 2, n["start"], n["frag"], n["foff"], n["size"])
            itab += b"".join(struct.pack(E + "I", b) for b in n["blocks"])
        else:
            itab += base(n, 2, 0o644) + struct.pack(E + "QIII", n["start"], n["frag"], n["foff"], n["size"])
            itab += b"".join(struct.pack(E + "I", b) for b in n["blocks"])
        assert len(itab) - before == inode_len(n), (n["name"], len(itab) - before, inode_len(n))

    itm = _meta(bytes(itab), E)
    dtm = _meta(bytes(dtab), E)
    it = sb_size + len(data)
    dt = it + len(itm)
    tail_start = dt + len(dtm)
    fmeta, fidx, fidx_off = b"", b"", 0
    if version > 1:
        if version == 3:
            raw = b"".join(struct.pack(E + "QII", s, z, 0) for s, z in frags) or struct.pack(E + "QII", 0, 0, 0)
        else:
            raw = b"".join(struct.pack(E + "II", s, z) for s, z in frags) or struct.pack(E + "II", 0, 0)
        for i in range(0, len(raw), 8192):
            fidx += struct.pack(E + ("Q" if version == 3 else "I"), tail_start + len(fmeta))
            fmeta += _meta(raw[i:i + 8192], E)
        fidx_off = tail_start + len(fmeta)
    us = tail_start + len(fmeta) + len(fidx)
    gs = us + 4
    used = gs + 4
    rblk, roff = _ref(root["ipos"])
    sb = bytearray(sb_size)
    sb[0:4] = b"hsqs" if E == "<" else b"sqsh"
    struct.pack_into(E + "IIIII", sb, 4, count[0], used, us, gs, it)
    struct.pack_into(E + "I", sb, 24, dt)
    struct.pack_into(E + "HHHH", sb, 28, version, 1 if version == 2 else 0, bs, bs.bit_length() - 1)
    sb[36] = 0
    sb[37] = 1
    sb[38] = 1
    struct.pack_into(E + "I", sb, 39, MTIME)
    struct.pack_into(E + "Q", sb, 43, (rblk << 16) | roff)
    if version == 2:
        struct.pack_into(E + "III", sb, 51, bs, len(frags), fidx_off)
    if version == 3:
        struct.pack_into(E + "III", sb, 51, bs, max(len(frags), 1), fidx_off)
        struct.pack_into(E + "QQQQQQQ", sb, 63, used, us, gs, it, dt, fidx_off, 0xFFFFFFFFFFFFFFFF)
    open(path, "wb").write(bytes(sb) + bytes(data) + itm + dtm + fmeta + fidx + struct.pack(E + "I", 0) * 2)


def sample_tree(many=0):
    tree = {
        "b": b"small file\n" * 8,
        "ln": ("lnk", "sub/a.txt"),
        "sub": {
            "a.txt": b"0123456789abcdef" * 5000,
            "big.bin": bytes((i * 2654435761 >> 7) & 0xFF for i in range(70000)),
            "sparse": bytes(32768) + b"after the hole\n" * 10,
            "deep": {"x.txt": bytes((i * 7919 + 13) % 251 for i in range(3000))},
        },
    }
    if many:  # enough entries for the inode and directory tables to span several metadata blocks
        tree["many"] = {f"file-with-a-long-name-{i:05d}": b"%d\n" % i for i in range(many)}
    return tree
