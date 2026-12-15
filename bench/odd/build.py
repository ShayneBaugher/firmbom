"""Build the odd-input set: known formats behind headers, transforms, damage and altered magics.

    python bench/odd/build.py [--out D:\\firmbom-work\\ux\\dl\\salvage\\odd] [--only squashfs,tar]

Twelve formats firmbom opens today are built from invented content (Acme names, a fixed seed), then each is written
in every variant listed in VARIANTS. The base images are made by the format's own tool in the WSL distro ``binsbom``
(mksquashfs, mke2fs, mkfs.jffs2, mkfs.ubifs + ubinize, mkfs.vfat + mcopy, mkfs.cramfs) or in Python (cpio, tar, zip,
gzip, uImage, FIT). Everything after the base image is Python and deterministic: same base image, same files.

Output: <out>/base/<fmt>.bin, <out>/files/<fmt>__<variant>.bin (pairs: <fmt>__ilv.zip holding <fmt>_hi.bin and <fmt>_lo.bin) and
<out>/manifest.json, which bench/odd/measure.py reads. Control files (random data, compressed random data) have no
expected format: any container found in them is a false find.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
import random
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

DEFAULT_OUT = Path(r"D:\firmbom-work\ux\dl\salvage\odd")
SEED = 20261215
FORMATS = ["squashfs", "ext2", "cpio", "tar", "zip", "gzip", "uimage", "fit", "ubi", "jffs2", "fat", "cramfs"]
# start-only formats (their handlers are carvable = False): found only at the start of a file today
START_ONLY = ["erofs", "udf", "gpt"]
ALL_FORMATS = FORMATS + START_ONLY
# the handler name a scan reports for the inner format ("named" when only this is found)
EXPECT_FMT = {"squashfs": "squashfs", "ext2": "ext", "cpio": "cpio", "tar": "tar", "zip": "zip", "gzip": "gzip",
              "uimage": "uimage", "fit": "fdt-fit", "ubi": "ubi", "jffs2": "jffs2", "fat": "fat", "cramfs": "cramfs",
              "erofs": "erofs", "udf": "udf", "gpt": "gpt"}
# (offset of the first magic byte, magic bytes) used by the "magic altered" variant
MAGIC_AT = {"squashfs": 0, "ext2": 0x438, "cpio": 0, "tar": 257, "zip": 0, "gzip": 0, "uimage": 0, "fit": 0,
            "ubi": 0, "jffs2": 0, "fat": 0x36, "cramfs": 0, "erofs": 1024, "udf": -1, "gpt": -1}
MAGIC_FIND = {"udf": b"BEA01", "gpt": b"EFI PART"}  # located in the base image
VARIANTS = ["plain", "hdr64", "hdr512", "hdr4096", "hdr_random", "swap16", "swap32", "bitrev", "ilv_cat", "ilv_pair",
            "xor4", "xor16", "magic", "trunc10", "lzma_alone", "lzma_raw5", "deflate_raw", "zlib_bad"]


# ------------------------------------------------------------------------------------------------ content
def content() -> dict[str, bytes]:
    """The invented file tree every base image carries (about 110 KiB)."""
    rng = random.Random(SEED)
    words = ["acme", "rocket", "anvil", "magnet", "spring", "gadget", "widget", "coyote", "canyon", "desert"]

    def text(n: int) -> bytes:
        out = []
        while sum(len(w) + 1 for w in out) < n:
            out.append(rng.choice(words))
        return (" ".join(out) + "\n").encode()[:n]

    return {
        "etc/acme.conf": b"# Acme Rocket Skates controller\nmode=desert\nspeed=%d\n" % rng.randrange(1000) + text(1800),
        "etc/init.d/acme-start": b"#!/bin/sh\nexec /usr/bin/acme-skate --canyon\n" + text(700),
        "usr/bin/acme-skate": b"\x7fELFacme" + rng.randbytes(36000),
        "usr/lib/libgadget.so.2": rng.randbytes(30000),
        "usr/share/acme/README": text(3500),
        "www/index.html": b"<html><body>" + text(5200) + b"</body></html>\n",
        "var/db/anvil.db": rng.randbytes(9000) + text(3000),
    }


def write_tree(root: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


# ------------------------------------------------------------------------------------------- base images
def _tar_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for rel in sorted(files):
            ti = tarfile.TarInfo(rel)
            ti.size, ti.mtime, ti.mode, ti.uname, ti.gname = len(files[rel]), 1_700_000_000, 0o644, "root", "root"
            t.addfile(ti, io.BytesIO(files[rel]))
    return buf.getvalue()


def _cpio_bytes(files: dict[str, bytes]) -> bytes:
    out = bytearray()
    for i, rel in enumerate(sorted(files)):
        name = rel.encode() + b"\x00"
        data = files[rel]
        hdr = "070701" + "".join(f"{v:08X}" for v in (i + 1, 0o100644, 0, 0, 1, 1_700_000_000, len(data), 0, 0, 0, 0,
                                                       len(name), 0))
        out += hdr.encode() + name
        out += b"\x00" * (-len(out) % 4) + data
        out += b"\x00" * (-len(out) % 4)
    name = b"TRAILER!!!\x00"
    out += ("070701" + "".join(f"{v:08X}" for v in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0))).encode() + name
    out += b"\x00" * (-len(out) % 4)
    return bytes(out)


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in sorted(files):
            zi = zipfile.ZipInfo(rel, (2023, 11, 14, 22, 13, 20))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, files[rel])
    return buf.getvalue()


def _uimage_bytes(payload: bytes) -> bytes:
    hdr = bytearray(struct.pack(">IIIIIII", 0x27051956, 0, 1_700_000_000, len(payload), 0x80008000, 0x80008000,
                                zlib.crc32(payload)))
    hdr += bytes([5, 2, 2, 0]) + b"Acme Skate Kernel".ljust(32, b"\x00")
    struct.pack_into(">I", hdr, 4, zlib.crc32(bytes(hdr)))
    return bytes(hdr) + payload


def _fdt_bytes(images: dict[str, bytes]) -> bytes:
    strings = bytearray()
    offs: dict[str, int] = {}

    def sname(n: str) -> int:
        if n not in offs:
            offs[n] = len(strings)
            strings.extend(n.encode() + b"\x00")
        return offs[n]

    st = bytearray()

    def pad(b: bytearray) -> None:
        b.extend(b"\x00" * (-len(b) % 4))

    def prop(n: str, v: bytes) -> None:
        st.extend(struct.pack(">III", 3, len(v), sname(n)) + v)
        pad(st)

    def begin(n: str) -> None:
        st.extend(struct.pack(">I", 1) + n.encode() + b"\x00")
        pad(st)

    begin("")
    prop("description", b"Acme skate FIT\x00")
    begin("images")
    for name, data in images.items():
        begin(name)
        prop("description", name.encode() + b"\x00")
        prop("type", b"kernel\x00" if name.startswith("kernel") else b"ramdisk\x00")
        prop("arch", b"arm\x00")
        prop("compression", b"none\x00")
        prop("data", data)
        st.extend(struct.pack(">I", 2))
    st.extend(struct.pack(">I", 2))
    begin("configurations")
    prop("default", b"conf-1\x00")
    st.extend(struct.pack(">I", 2))
    st.extend(struct.pack(">I", 2) + struct.pack(">I", 9))
    off_struct = 40 + 16
    off_str = off_struct + len(st)
    total = off_str + len(strings)
    hdr = struct.pack(">IIIIIIIIII", 0xD00DFEED, total, off_struct, off_str, 40, 17, 16, 0, len(strings), len(st))
    return hdr + b"\x00" * 16 + bytes(st) + bytes(strings)


BASE_SH = """set -e
cd "{base}"
rm -rf work && mkdir work && cd work
cp -r ../tree tree
find tree -exec touch -h -d @1700000000 {{}} +
export E2FSPROGS_FAKE_TIME=1700000000
mksquashfs tree ../squashfs.bin -comp gzip -noappend -all-root -all-time 1700000000 -mkfs-time 1700000000 -no-xattrs -quiet
truncate -s 320K ext2.img
mke2fs -q -F -t ext2 -b 1024 -L acme -U 3a8f0a64-2f61-4f60-9d5c-0d6a0c1e0001 \
  -E hash_seed=3a8f0a64-2f61-4f60-9d5c-0d6a0c1e0002 -O ^resize_inode -d tree ext2.img
mv ext2.img ../ext2.bin
mkfs.jffs2 -r tree -o ../jffs2.bin -e 16KiB -l -p 0x40000
mkfs.cramfs tree ../cramfs.bin
mkfs.vfat -F 12 -C fat.img 512 >/dev/null
mcopy -i fat.img -s tree/* ::
mv fat.img ../fat.bin
mkfs.ubifs -r tree -m 512 -e 15360 -c 40 -o ubifs.img
cat > ubinize.cfg <<EOF
[acme]
mode=ubi
image=ubifs.img
vol_id=0
vol_size=400KiB
vol_type=dynamic
vol_name=rootfs
vol_flags=autoresize
EOF
ubinize -o ../ubi.bin -m 512 -p 16KiB -s 512 ubinize.cfg
mkfs.erofs ../erofs.bin tree >/dev/null
genisoimage -quiet -udf -r -input-charset utf-8 -o ../udf.bin tree
truncate -s 1M gpt.img
sgdisk -a 1 -n 1:64:+$(( $(stat -c %s ../squashfs.bin) / 512 )) -t 1:8300 -U 3a8f0a64-2f61-4f60-9d5c-0d6a0c1e0003 gpt.img >/dev/null
dd if=../squashfs.bin of=gpt.img bs=512 seek=64 conv=notrunc status=none
mv gpt.img ../gpt.bin
cd .. && rm -rf work
"""


def build_base(base: Path, files: dict[str, bytes], only: list[str]) -> dict[str, list[str]]:
    """Write base/<fmt>.bin for each format; return {fmt: [sha256 of every expected file]}."""
    base.mkdir(parents=True, exist_ok=True)
    tree = base / "tree"
    if tree.exists():
        for p in sorted(tree.rglob("*"), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
    write_tree(tree, files)
    wsl_formats = {"squashfs", "ext2", "jffs2", "cramfs", "fat", "ubi", "erofs", "udf", "gpt"}
    if wsl_formats & set(only):
        (base / "build_base.sh").write_text(BASE_SH.format(base=_wsl_path(base)), newline="\n")
        r = subprocess.run(["wsl", "-d", "binsbom", "-u", "root", "--", "bash", _wsl_path(base) + "/build_base.sh"],
                           capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"WSL base build failed:\n{r.stdout}\n{r.stderr}")
    tarb = _tar_bytes(files)
    payload = bytes(random.Random(SEED + 1).randbytes(70_000)) + b"Acme skate kernel 1.4\n" * 40
    py = {"tar": tarb, "cpio": _cpio_bytes(files), "zip": _zip_bytes(files), "gzip": gzip.compress(tarb, 9, mtime=0),
          "uimage": _uimage_bytes(payload)}
    fit_images = {"kernel-1": payload[:45_000], "ramdisk-1": random.Random(SEED + 2).randbytes(30_000)}
    py["fit"] = _fdt_bytes(fit_images)
    for k, v in py.items():
        (base / f"{k}.bin").write_bytes(v)
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    expect = {k: [sha(v) for v in files.values()] for k in ALL_FORMATS}
    expect["uimage"] = [sha(payload)]
    expect["fit"] = [sha(v) for v in fit_images.values()]
    return expect


def _wsl_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    return "/mnt/" + s[0].lower() + s[2:]


# ---------------------------------------------------------------------------------------------- variants
def vendor_header(payload: bytes, size: int, rng: random.Random) -> bytes:
    """An invented vendor header: magic, version, header size, payload length (u32 LE at 8), CRC-32 of the payload
    (u32 LE at 12), a name, zero padding to ``size``."""
    h = struct.pack("<4sHHII", b"ACMF", 3, size, len(payload), zlib.crc32(payload))
    h += b"ACME-SKATE-FW".ljust(16, b"\x00") + struct.pack("<I", 0x20261215)
    return h.ljust(size, b"\x00")


def byteswap(data: bytes, width: int) -> bytes:
    data = data + b"\x00" * (-len(data) % width)
    b = bytearray(data)
    for i in range(width):
        b[i::width] = data[width - 1 - i::width]
    return bytes(b)


_REV = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


def bitrev(data: bytes) -> bytes:
    return data.translate(_REV)


def xor_key(data: bytes, key: bytes) -> bytes:
    reps = (key * (len(data) // len(key) + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(reps, "big")).to_bytes(len(data), "big")


def lzma_raw5(data: bytes) -> bytes:
    """Properties byte (lc3 lp0 pb2) + 4-byte dict size, then the raw LZMA1 stream (end marker): no size field."""
    dict_size = 1 << 20
    flt = [{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": 3, "lp": 0, "pb": 2}]
    comp = lzma.compress(data, format=lzma.FORMAT_RAW, filters=flt)
    return bytes([(2 * 5 + 0) * 9 + 3]) + struct.pack("<I", dict_size) + comp


def make_variants(fmt: str, base: bytes, rng: random.Random) -> dict[str, bytes | tuple[bytes, bytes]]:
    out: dict[str, bytes | tuple[bytes, bytes]] = {"plain": base}
    for name, size in (("hdr64", 64), ("hdr512", 512), ("hdr4096", 4096)):
        out[name] = vendor_header(base, size, rng) + base
    out["hdr_random"] = rng.randbytes(256) + base
    out["swap16"] = byteswap(base, 2)
    out["swap32"] = byteswap(base, 4)
    out["bitrev"] = bitrev(base)
    ev, od = base[0::2], base[1::2]
    out["ilv_cat"] = ev + od
    out["ilv_pair"] = (od, ev)  # (hi, lo): the chip on the odd (high) byte lane, the chip on the even lane
    out["xor4"] = xor_key(base, bytes([0x5A, 0xC3, 0x17, 0xE9]))
    out["xor16"] = xor_key(base, rng.randbytes(16))
    pos = MAGIC_AT[fmt] if MAGIC_AT[fmt] >= 0 else base.find(MAGIC_FIND[fmt])
    altered = bytearray(base)
    altered[pos] ^= 0x20 if altered[pos] not in (0x20, 0x00) else 0x55
    out["magic"] = bytes(altered)
    out["trunc10"] = base[:len(base) * 9 // 10]
    out["lzma_alone"] = lzma.compress(base, format=lzma.FORMAT_ALONE,
                                      filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20, "lc": 3, "lp": 0,
                                                "pb": 2}])
    out["lzma_raw5"] = lzma_raw5(base)
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    out["deflate_raw"] = co.compress(base) + co.flush()
    z = bytearray(zlib.compress(base, 9))
    z[0:2] = b"\x78\x00"  # FCHECK wrong: a decoder that checks the header refuses it
    out["zlib_bad"] = bytes(z)
    return out


def controls(rng: random.Random) -> dict[str, bytes]:
    rnd = rng.randbytes(131072)
    import bz2
    return {
        "random_128k": rnd,
        "random_1m": rng.randbytes(1 << 20),
        "xz_random": lzma.compress(rng.randbytes(120_000), preset=1),
        "gz_random": gzip.compress(rng.randbytes(120_000), 6, mtime=0),
        "bz2_random": bz2.compress(rng.randbytes(100_000)),
        "lzma_alone_random": lzma.compress(rng.randbytes(100_000), format=lzma.FORMAT_ALONE),
        "deflate_raw_random": zlib.compress(rng.randbytes(100_000))[2:-4],
        "random_blocks_16k": b"".join(rng.randbytes(1024) if i % 2 else b"\xff" * 1024 for i in range(16)) * 4,
    }


def zstd_random(rng: random.Random) -> bytes | None:
    try:
        r = subprocess.run(["wsl", "-d", "binsbom", "-u", "root", "--", "zstd", "-q", "-c"], input=rng.randbytes(120_000),
                           capture_output=True)
        return r.stdout if r.returncode == 0 and r.stdout else None
    except OSError:
        return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--only", default=",".join(ALL_FORMATS))
    ap.add_argument("--skip-base", action="store_true", help="reuse base/*.bin already built")
    a = ap.parse_args()
    out = a.out
    only = [f for f in a.only.split(",") if f]
    files = content()
    base_dir = out / "base"
    if a.skip_base:
        expect = json.loads((out / "manifest.json").read_text())["expect"]
    else:
        expect = build_base(base_dir, files, only)
    fdir = out / "files"
    fdir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, dict] = {}
    for fmt in only:
        rng = random.Random(f"{SEED}-{fmt}")
        base = (base_dir / f"{fmt}.bin").read_bytes()
        for var, data in make_variants(fmt, base, rng).items():
            if var == "ilv_pair":
                key = f"{fmt}__ilv"
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:  # a vendor zip of two ROM dumps
                    for nm, part in ((f"{fmt}_hi.bin", data[0]), (f"{fmt}_lo.bin", data[1])):
                        zi = zipfile.ZipInfo(nm, (2023, 11, 14, 22, 13, 20))
                        z.writestr(zi, part)
                (fdir / f"{key}.zip").write_bytes(buf.getvalue())
                manifest[key] = {"fmt": fmt, "variant": var, "path": f"files/{key}.zip", "kind": "file"}
            else:
                key = f"{fmt}__{var}"
                (fdir / f"{key}.bin").write_bytes(data)
                manifest[key] = {"fmt": fmt, "variant": var, "path": f"files/{key}.bin", "kind": "file"}
            manifest[key].update(expect_fmt=EXPECT_FMT[fmt], expect=expect[fmt], size=len(base))
    rng = random.Random(SEED + 99)
    ctl = controls(rng)
    z = zstd_random(rng)
    if z:
        ctl["zstd_random"] = z
    for name, data in ctl.items():
        key = f"control__{name}"
        (fdir / f"{key}.bin").write_bytes(data)
        manifest[key] = {"fmt": "control", "variant": name, "path": f"files/{key}.bin", "kind": "file",
                         "expect_fmt": None, "expect": [], "size": len(data)}
    (out / "manifest.json").write_text(json.dumps({"expect": expect, "files": manifest}, indent=1, sort_keys=True))
    print(f"{len(manifest)} entries in {out}")


if __name__ == "__main__":
    main()
