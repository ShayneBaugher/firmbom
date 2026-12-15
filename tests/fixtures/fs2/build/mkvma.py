"""Write a VMA archive following Proxmox's vma.h / vma-writer.c (own writer; no reference tool was available):
``mkvma.py <out> <name>=<raw image> [...] [--config name=text]``. Devices get ids 1.., 64 KiB clusters, all-zero
clusters get a block info with an empty mask, other clusters carry the 4 KiB blocks that are not zero."""
import hashlib
import struct
import sys
import uuid as uuidlib

HEAD, CLUSTER, BLOCK = 12288, 65536, 4096


def build(devices, configs, uid=b"\x11" * 16, ctime=1700000000, max_blocks=59):
    blob = bytearray(1)  # byte 0 is a dummy so that no pointer is zero

    def add(data: bytes) -> int:
        pos = len(blob)
        blob.extend(struct.pack("<H", len(data)) + data)
        return pos

    names, datas = {}, {}
    for i, (n, d) in enumerate(configs):
        names[i], datas[i] = add(n.encode() + b"\0"), add(d)
    devrec = {}
    for i, (n, raw) in enumerate(devices, 1):
        devrec[i] = (add(n.encode() + b"\0"), len(raw))
    head = bytearray(HEAD + len(blob))
    head[:4] = b"VMA\0"
    struct.pack_into(">I", head, 4, 1)
    head[8:24] = uid
    struct.pack_into(">q", head, 24, ctime)
    struct.pack_into(">III", head, 48, HEAD, len(blob), HEAD + len(blob))
    for i in names:
        struct.pack_into(">I", head, 2044 + 4 * i, names[i])
        struct.pack_into(">I", head, 3068 + 4 * i, datas[i])
    for i, (p, s) in devrec.items():
        struct.pack_into(">IxxxxQ", head, 4096 + 32 * i, p, s)
    head[HEAD:] = blob
    head[32:48] = hashlib.md5(bytes(head)).digest()
    out = bytearray(head)
    infos, payload = [], bytearray()

    def flush():
        nonlocal infos, payload
        if not infos:
            return
        eh = bytearray(512)
        eh[:4] = b"VMAE"
        struct.pack_into(">H", eh, 6, len(payload) // BLOCK)
        eh[8:24] = uid
        for k, v in enumerate(infos):
            struct.pack_into(">Q", eh, 40 + 8 * k, v)
        eh[24:40] = hashlib.md5(bytes(eh)).digest()
        out.extend(eh + payload)
        infos, payload = [], bytearray()

    for dev, (n, raw) in enumerate(devices, 1):
        for cl in range(-(-len(raw) // CLUSTER)):
            chunk = raw[cl * CLUSTER:(cl + 1) * CLUSTER].ljust(CLUSTER, b"\0")
            mask, blocks = 0, bytearray()
            for j in range(16):
                b = chunk[j * BLOCK:(j + 1) * BLOCK]
                if any(b):
                    mask |= 1 << j
                    blocks += b
            if len(infos) == 59 or len(payload) // BLOCK + bin(mask).count("1") > max_blocks:
                flush()
            infos.append(mask << 48 | dev << 32 | cl)
            payload += blocks
    flush()
    return bytes(out)


if __name__ == "__main__":
    args = sys.argv[2:]
    devs = [(a.split("=", 1)[0], open(a.split("=", 1)[1], "rb").read()) for a in args if "=" in a and not a.startswith("--")]
    cfg = []
    open(sys.argv[1], "wb").write(build(devs, cfg, uuidlib.uuid4().bytes))
