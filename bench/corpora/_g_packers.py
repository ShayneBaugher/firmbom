"""Packers for corpus G, run inside the builder container. Imported by _g_build.py.

Every builder has the signature ``fn(tree: Path, out: Path, scratch: Path) -> None``. ``scratch`` is a private
directory for intermediate files (nested items). Nothing here mounts a filesystem: images are written with the
tools' own populate options (mke2fs -d, mksquashfs, mkfs.jffs2 -r, mkfs.ubifs -r, genromfs -d, mkfs.erofs,
sload.f2fs, mtools for FAT, sfdisk plus raw copies for partition tables).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

FIXED_MTIME = 1700000000
FIXED_UUID = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
HASH_SEED = "8c2b1f7e-3d4a-4b5c-9d6e-1f2a3b4c5d6e"
SECTOR = 512
PART_ALIGN = 2048  # sectors


class Unsupported(RuntimeError):
    """A builder that the installed tool cannot produce; reported, not fatal."""


def run(cmd: list[str], cwd: Path | None = None, stdin: bytes | None = None) -> bytes:
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(FIXED_MTIME))
    p = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, input=stdin, capture_output=True)
    if p.returncode != 0:
        tail = p.stderr[-800:].decode("utf-8", "replace")
        raise RuntimeError(f"{cmd[0]} exit {p.returncode}: {tail}")
    return p.stdout


def tree_bytes(tree: Path) -> int:
    total = 0
    for dp, _, fns in os.walk(tree):
        for n in fns:
            p = os.path.join(dp, n)
            if not os.path.islink(p):
                total += os.path.getsize(p)
    return total


def entries(tree: Path) -> tuple[list[str], list[str], list[str]]:
    """Relative paths of directories, regular files and symlinks, sorted."""
    dirs, files, links = [], [], []
    for dp, dns, fns in os.walk(tree):
        for n in dns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, tree)
            (links if os.path.islink(p) else dirs).append(rel)
        for n in fns:
            p = os.path.join(dp, n)
            rel = os.path.relpath(p, tree)
            (links if os.path.islink(p) else files).append(rel)
    return sorted(dirs), sorted(files), sorted(links)


def _write_zeros(path: Path, size: int) -> None:
    with open(path, "wb") as f:
        f.truncate(size)


def _ext_size_k(tree: Path) -> int:
    return tree_bytes(tree) // 1024 * 2 + 65536


# ---- SquashFS -----------------------------------------------------------------------------------------------------

def sqsh(comp: str, extra: tuple[str, ...] = ()):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        cmd = ["mksquashfs", tree, out, "-comp", comp, "-b", "131072", "-all-root", "-noappend",
               "-no-progress", "-quiet", *extra]
        run(cmd)
    return f


def sqsh_lzma(tree: Path, out: Path, scratch: Path) -> None:
    # squashfs-tools-ng: LZMA-compressed squashfs 4.0 (compression id 2, legacy, as produced by some vendors)
    run(["gensquashfs", "-D", tree, "-c", "lzma", "-b", "131072", "-q", out])


# ---- ext2/3/4 -----------------------------------------------------------------------------------------------------

def ext(fstype: str, block: int, feats: str | None = None):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        size_k = _ext_size_k(tree)
        _write_zeros(out, size_k * 1024)
        cmd = ["mke2fs", "-q", "-F", "-t", fstype, "-b", str(block)]
        if feats:
            cmd += ["-O", feats]
        cmd += ["-U", FIXED_UUID, "-E", f"root_owner=0:0,hash_seed={HASH_SEED}", "-d", tree, out, f"{size_k}K"]
        run(cmd)
    return f


# ---- JFFS2 --------------------------------------------------------------------------------------------------------

def jffs2(endian: str):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        run(["mkfs.jffs2", "-r", tree, "-o", out, "-e", "0x20000", f"-{endian}"])
    return f


# ---- UBI / UBIFS --------------------------------------------------------------------------------------------------

def ubi_ubifs(tree: Path, out: Path, scratch: Path) -> None:
    leb = 126976  # 128 KiB PEB, 2048-byte min I/O, 4096-byte... minus UBI headers
    count = tree_bytes(tree) * 2 // leb + 64
    img = scratch / "ubifs.img"
    run(["mkfs.ubifs", "-r", tree, "-m", "2048", "-e", str(leb), "-c", str(count), "-o", img])
    cfg = scratch / "ubinize.cfg"
    cfg.write_text(f"[rootfs]\nmode=ubi\nimage={img}\nvol_id=0\nvol_type=dynamic\nvol_name=rootfs\n"
                   f"vol_flags=autoresize\n", encoding="utf-8")
    run(["ubinize", "-o", out, "-m", "2048", "-p", "128KiB", "-s", "512", "-O", "2048", cfg])


# ---- romfs --------------------------------------------------------------------------------------------------------

def romfs(tree: Path, out: Path, scratch: Path) -> None:
    run(["genromfs", "-d", tree, "-f", out, "-V", "FIRMBOMG"])


# ---- FAT via mtools, no mount -------------------------------------------------------------------------------------

def populate_mtools(src: Path, img: Path) -> None:
    dirs, files, _ = entries(src)  # symlinks are not representable in FAT and are skipped
    for d in dirs:
        run(["mmd", "-i", img, f"::/{d}"])
    for f in files:
        run(["mcopy", "-i", img, src / f, f"::/{f}"])


def vfat(bits: int, size_k: int):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        _write_zeros(out, size_k * 1024)
        run(["mkfs.vfat", f"-F{bits}", "-n", "FIRMBOMG", out])
        populate_mtools(tree, out)
    return f


# ---- ISO 9660 with Rock Ridge and Joliet -------------------------------------------------------------------------

def iso_rr_joliet(tree: Path, out: Path, scratch: Path) -> None:
    run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-J", "-iso-level", "3", "-o", out, tree])


# ---- EROFS --------------------------------------------------------------------------------------------------------

def erofs(z: str | None):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        cmd = ["mkfs.erofs", "-T", str(FIXED_MTIME)]
        if z:
            cmd.append(f"-z{z}")
        run([*cmd, out, tree])
    return f


# ---- F2FS: populated by sload.f2fs, no mount ---------------------------------------------------------------------

def f2fs(tree: Path, out: Path, scratch: Path) -> None:
    _write_zeros(out, 160 * 1024 * 1024)
    run(["mkfs.f2fs", "-f", "-q", out])
    run(["sload.f2fs", "-f", tree, out])


# ---- cpio, zip, 7z, ar --------------------------------------------------------------------------------------------

def cpio(fmt: str):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        dirs, files, links = entries(tree)
        names = sorted(dirs + files + links)
        data = run(["cpio", "-o", "-H", fmt, "--quiet"], cwd=tree, stdin=("\n".join(names) + "\n").encode())
        out.write_bytes(data)
    return f


def zip_(level: str):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        run(["zip", "-q", "-r", "-X", "-y", level, out, "."], cwd=tree)
    return f


def sevenz(method: tuple[str, ...]):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        run(["7z", "a", "-snl", "-bd", "-y", *method, out, "*"], cwd=tree)
    return f


def ar_flat(tree: Path, out: Path, scratch: Path) -> None:
    """ar has no directories: every regular file goes in under its basename (truth is flat, see FORMATS)."""
    flat = scratch / "flat"
    flat.mkdir()
    _, files, _ = entries(tree)
    seen = set()
    for rel in files:
        name = os.path.basename(rel)
        if name in seen:
            raise RuntimeError(f"ar: duplicate basename {name}")
        seen.add(name)
        shutil.copyfile(tree / rel, flat / name)
    run(["ar", "rcsD", out, *sorted(seen)], cwd=flat)


# ---- uImage, FIT, Android sparse ----------------------------------------------------------------------------------

def _tar_gnu(tree: Path, out: Path) -> None:
    dirs, files, links = entries(tree)
    with tarfile.open(out, "w", format=tarfile.GNU_FORMAT) as tf:
        for rel in sorted(dirs + files + links):
            tf.add(tree / rel, arcname=rel, recursive=False)


def uimage_sqsh(tree: Path, out: Path, scratch: Path) -> None:
    sq = scratch / "rootfs.sqsh"
    sqsh("gzip")(tree, sq, scratch)
    run(["mkimage", "-A", "arm", "-O", "linux", "-T", "filesystem", "-C", "none", "-a", "0", "-e", "0",
         "-n", "firmbom-G", "-d", sq, out])


FIT_ITS = """/dts-v1/;
/ {
  description = "firmbom corpus G FIT";
  #address-cells = <1>;
  images {
    rootfs {
      description = "rootfs";
      data = /incbin/("rootfs.sqsh");
      type = "filesystem";
      arch = "arm";
      os = "linux";
      compression = "none";
      load = <0>;
      entry = <0>;
      hash-1 { algo = "sha256"; };
    };
    blob {
      description = "opaque second sub-image";
      data = /incbin/("blob.bin");
      type = "firmware";
      arch = "arm";
      os = "linux";
      compression = "none";
      load = <0>;
      entry = <0>;
      hash-1 { algo = "sha256"; };
    };
  };
  configurations {
    default = "conf-1";
    conf-1 {
      description = "rootfs with blob";
      ramdisk = "rootfs";
      firmware = "blob";
    };
  };
};
"""


def fit_sqsh(tree: Path, out: Path, scratch: Path) -> None:
    sqsh("gzip")(tree, scratch / "rootfs.sqsh", scratch)
    blob = bytearray()
    seed = b"firmbom-G-blob"
    while len(blob) < 65536:
        seed = hashlib.sha512(seed).digest()
        blob += seed
    (scratch / "blob.bin").write_bytes(bytes(blob[:65536]))
    (scratch / "fit.its").write_text(FIT_ITS, encoding="utf-8")
    run(["mkimage", "-f", scratch / "fit.its", out], cwd=scratch)


def simg_ext4(tree: Path, out: Path, scratch: Path) -> None:
    raw = scratch / "ext4.img"
    ext("ext4", 4096, "extent,has_journal")(tree, raw, scratch)
    run(["img2simg", raw, out])


# ---- stream compressors around a GNU tar ----------------------------------------------------------------------------

def stream(cmd: list[str]):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        tar = scratch / "payload.tar"
        _tar_gnu(tree, tar)
        out.write_bytes(run([*cmd, tar]))
    return f


# ---- partition tables (sfdisk writes the table into the file; partitions are copied in at their offsets) ----------

def build_disk(out: Path, scheme: str, parts: list[tuple[str, Path, int]]) -> None:
    """parts: (kind, image path, size bytes); kind is 'ext' (type 83), 'fat16' (0e) or 'fat32' (0c)."""
    layout = []
    start = PART_ALIGN
    for kind, img, size in parts:
        n = size // SECTOR
        layout.append((start, n, kind, img))
        start = ((start + n + PART_ALIGN - 1) // PART_ALIGN) * PART_ALIGN
    total = start * SECTOR + 1024 * 1024
    types = {"ext": "83", "fat16": "0e", "fat32": "0c"}
    lines = [f"label: {scheme}"]
    for s, n, kind, _ in layout:
        extra = f", type={types[kind]}" if scheme == "dos" else ""
        lines.append(f"start={s}, size={n}{extra}")
    _write_zeros(out, total)
    run(["sfdisk", "--no-reread", out], stdin=("\n".join(lines) + "\n").encode())
    with open(out, "r+b") as disk:
        for s, _, _, img in layout:
            disk.seek(s * SECTOR)
            with open(img, "rb") as src:
                shutil.copyfileobj(src, disk, 1 << 20)


def _boot_fat(scratch: Path) -> tuple[Path, int]:
    root = scratch / "bootroot"
    root.mkdir()
    (root / "cmdline.txt").write_text("console=ttyS0 root=/dev/mmcblk0p1\n", encoding="utf-8")
    (root / "kernel.bin").write_bytes(hashlib.sha512(b"boot").digest() * 8192)
    img = scratch / "boot.fat"
    size_k = 32 * 1024
    vfat(16, size_k)(root, img, scratch)
    return img, size_k * 1024


def _disk_with_tree(scheme: str):
    def f(tree: Path, out: Path, scratch: Path) -> None:
        p1 = scratch / "p1.ext4"
        ext("ext4", 4096, "extent,has_journal")(tree, p1, scratch)
        boot, boot_size = _boot_fat(scratch)
        build_disk(out, scheme, [("ext", p1, p1.stat().st_size), ("fat16", boot, boot_size)])
    return f


def qcow2_gpt(tree: Path, out: Path, scratch: Path) -> None:
    raw = scratch / "disk.raw"
    _disk_with_tree("gpt")(tree, raw, scratch)
    run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", raw, out])


def vmdk_gpt(tree: Path, out: Path, scratch: Path) -> None:
    raw = scratch / "disk.raw"
    _disk_with_tree("gpt")(tree, raw, scratch)
    run(["qemu-img", "convert", "-f", "raw", "-O", "vmdk", raw, out])


# ---- nested chains --------------------------------------------------------------------------------------------------

def nest_txz_sqsh_uimage_gpt(tree: Path, out: Path, scratch: Path) -> None:
    """Depth 4: tar.xz inside squashfs inside uImage inside a GPT disk (FAT partition)."""
    pdir = scratch / "pdir"
    pdir.mkdir()
    tar = scratch / "payload.tar"
    _tar_gnu(tree, tar)
    (pdir / "payload.tar.xz").write_bytes(run(["xz", "-c", tar]))
    sq = scratch / "rootfs.sqsh"
    sqsh("gzip")(pdir, sq, scratch)
    uimg = scratch / "kernel.uimage"
    run(["mkimage", "-A", "arm", "-O", "linux", "-T", "filesystem", "-C", "none", "-a", "0", "-e", "0",
         "-n", "firmbom-G", "-d", sq, uimg])
    kroot = scratch / "kroot"
    kroot.mkdir()
    shutil.copyfile(uimg, kroot / "kernel.uimage")
    mib = (uimg.stat().st_size + (16 << 20)) // (1 << 20) + 1  # uImage plus headroom, rounded up to MiB
    size = mib * (1 << 20)
    part = scratch / "p1.fat"
    _write_zeros(part, size)
    run(["mkfs.vfat", "-F32", "-n", "FIRMBOMG", part])
    populate_mtools(kroot, part)
    build_disk(out, "gpt", [("fat32", part, size)])


def nest_targz_uimage_sqsh(tree: Path, out: Path, scratch: Path) -> None:
    """Depth 3: squashfs inside uImage inside a tar.gz."""
    uimage_sqsh(tree, scratch / "image.uimage", scratch)
    with tarfile.open(out, "w:gz", format=tarfile.GNU_FORMAT, compresslevel=6) as tf:
        tf.add(scratch / "image.uimage", arcname="image.uimage")


# ---- registry -------------------------------------------------------------------------------------------------------

class Spec:
    def __init__(self, ext_: str, fn, desc: str, drop_symlinks: bool = False, flat: bool = False):
        self.ext = ext_
        self.fn = fn
        self.desc = desc
        self.drop_symlinks = drop_symlinks
        self.flat = flat


REGISTRY: dict[str, Spec] = {
    "sqsh4-gzip": Spec("sqsh", sqsh("gzip"), "squashfs 4.x gzip, 128 KiB blocks, little endian"),
    "sqsh4-xz": Spec("sqsh", sqsh("xz"), "squashfs 4.x xz, 128 KiB blocks, little endian"),
    "sqsh4-lzo": Spec("sqsh", sqsh("lzo"), "squashfs 4.x lzo, 128 KiB blocks, little endian"),
    "sqsh4-zstd": Spec("sqsh", sqsh("zstd"), "squashfs 4.x zstd, 128 KiB blocks, little endian"),
    "sqsh4-lz4": Spec("sqsh", sqsh("lz4"), "squashfs 4.x lz4, 128 KiB blocks, little endian"),
    "sqsh4-lzma": Spec("sqsh", sqsh_lzma, "squashfs 4.0 lzma (squashfs-tools-ng gensquashfs)"),
    "ext2-1k": Spec("ext2", ext("ext2", 1024), "ext2, 1 KiB blocks, no journal"),
    "ext3-4k": Spec("ext3", ext("ext3", 4096), "ext3, 4 KiB blocks, journal, indirect blocks"),
    "ext4-4k": Spec("ext4", ext("ext4", 4096, "extent,has_journal"), "ext4, 4 KiB blocks, extents, journal"),
    "ext4-1k-noj": Spec("ext4", ext("ext4", 1024, "extent,^has_journal"), "ext4, 1 KiB blocks, extents, no journal"),
    "jffs2-le": Spec("jffs2", jffs2("l"), "JFFS2, little endian, 128 KiB erase blocks"),
    "jffs2-be": Spec("jffs2", jffs2("b"), "JFFS2, big endian, 128 KiB erase blocks"),
    "ubi-ubifs": Spec("ubi", ubi_ubifs, "UBI volume with UBIFS (mkfs.ubifs + ubinize), 2 KiB pages, 128 KiB PEB"),
    "romfs": Spec("romfs", romfs, "romfs (genromfs); symlinks cannot be stored", drop_symlinks=True),
    "fat16": Spec("img", vfat(16, 65536), "FAT16 (mkfs.vfat + mtools), VFAT long names; no symlinks",
                  drop_symlinks=True),
    "fat32": Spec("img", vfat(32, 131072), "FAT32 (mkfs.vfat + mtools), VFAT long names; no symlinks",
                  drop_symlinks=True),
    "iso-rr-joliet": Spec("iso", iso_rr_joliet, "ISO 9660 level 3 with Rock Ridge and Joliet (xorriso)"),
    "erofs-plain": Spec("erofs", erofs(None), "EROFS uncompressed (mkfs.erofs)"),
    "erofs-lz4": Spec("erofs", erofs("lz4hc"), "EROFS lz4hc (mkfs.erofs)"),
    "erofs-lzma": Spec("erofs", erofs("lzma"), "EROFS lzma (mkfs.erofs)"),
    "f2fs": Spec("f2fs", f2fs, "F2FS populated by sload.f2fs (no mount)"),
    "cpio-newc": Spec("cpio", cpio("newc"), "cpio newc"),
    "cpio-odc": Spec("cpio", cpio("odc"), "cpio odc"),
    "cpio-crc": Spec("cpio", cpio("crc"), "cpio crc"),
    "zip-stored": Spec("zip", zip_("-0"), "zip, stored (no compression), symlinks kept"),
    "zip-deflate": Spec("zip", zip_("-9"), "zip, deflate, symlinks kept"),
    "7z-lzma": Spec("7z", sevenz(("-m0=LZMA",)), "7z, LZMA"),
    "7z-lzma2": Spec("7z", sevenz(("-m0=LZMA2",)), "7z, LZMA2"),
    "7z-bcj": Spec("7z", sevenz(("-m0=BCJ", "-m1=LZMA2")), "7z, BCJ filter + LZMA2"),
    "ar-flat": Spec("a", ar_flat, "ar archive; flat: regular files by basename only", flat=True),
    "stream-gzip": Spec("tar.gz", stream(["gzip", "-n", "-c"]), "gzip stream wrapping a GNU tar"),
    "stream-xz": Spec("tar.xz", stream(["xz", "-c"]), "xz stream wrapping a GNU tar"),
    "stream-lzma": Spec("tar.lzma", stream(["xz", "--format=lzma", "-c"]), "lzma (legacy) stream wrapping a GNU tar"),
    "stream-bzip2": Spec("tar.bz2", stream(["bzip2", "-c"]), "bzip2 stream wrapping a GNU tar"),
    "stream-zstd": Spec("tar.zst", stream(["zstd", "-q", "-c"]), "zstd stream wrapping a GNU tar"),
    "stream-lz4": Spec("tar.lz4", stream(["lz4", "-q", "-c"]), "lz4 stream wrapping a GNU tar"),
    "stream-lzop": Spec("tar.lzo", stream(["lzop", "-q", "-c"]), "lzop stream wrapping a GNU tar"),
    "uimage-sqsh": Spec("uimage", uimage_sqsh, "U-Boot legacy uImage (mkimage) wrapping a squashfs 4 gzip"),
    "fit-sqsh": Spec("itb", fit_sqsh, "U-Boot FIT (mkimage -f): squashfs sub-image plus an opaque blob"),
    "simg-ext4": Spec("simg", simg_ext4, "Android sparse image (img2simg) of an ext4 image"),
    "disk-mbr-ext4-fat": Spec("img", _disk_with_tree("dos"), "MBR disk: ext4 (tree) + FAT16 partition"),
    "disk-gpt-ext4-fat": Spec("img", _disk_with_tree("gpt"), "GPT disk: ext4 (tree) + FAT16 partition"),
    "qcow2-gpt-ext4-fat": Spec("qcow2", qcow2_gpt, "QCOW2 of the GPT disk (qemu-img)"),
    "vmdk-gpt-ext4-fat": Spec("vmdk", vmdk_gpt, "VMDK of the GPT disk (qemu-img)"),
    "nest-txz-sqsh-uimage-gpt": Spec("img", nest_txz_sqsh_uimage_gpt,
                                    "depth 4: tar.xz in squashfs in uImage in GPT (FAT32 partition)"),
    "nest-targz-uimage-sqsh": Spec("tar.gz", nest_targz_uimage_sqsh,
                                  "depth 3: squashfs in uImage in tar.gz"),
}
