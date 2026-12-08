#!/usr/bin/env python3
"""Build the squashfs_legacy fixtures with the real mksquashfs tools.

Runs inside the image built from ``Dockerfile`` (see the commands below). Each architecture builds
its own group of images, and the group is merged into one ``MANIFEST.json``:

  linux/amd64 (little-endian): squashfs-tools 3.4 (v3.1), 2.2-r2 (v2.1) and 4.6.1 from apt (v4.0 gzip, control).
                               Also the big-endian v4 images: 4.6.1 cannot write big-endian v4, so its output is
                               converted by swap_v4.py (metadata byte-swapped in place). Those are marked
                               "converted, not tool-built" in MANIFEST.json.
  linux/s390x (big-endian):    squashfs-tools 3.4 (v3.1) and 2.2-r2 (v2.1), compiled on a big-endian host, so the
                               byte order of the output is whatever the tool writes natively (no conversion)

Truth: the input tree is created here and hashed here, before mksquashfs runs. The per-file
SHA-256, size, mode and symlink targets in MANIFEST.json come from that tree, not from firmbom.

Commands (from tests/fixtures/squashfs_legacy/build):
  docker build --platform linux/amd64 -t sqlegacy:amd64 .
  docker build --platform linux/s390x -t sqlegacy:s390x .
  docker run --rm --platform linux/amd64 -v <abs>/tests/fixtures/squashfs_legacy:/out sqlegacy:amd64
  docker run --rm --platform linux/s390x -v <abs>/tests/fixtures/squashfs_legacy:/out sqlegacy:s390x
The -v target is the fixtures directory itself; images land in /out, MANIFEST.json is merged there.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import random
import shutil
import stat
import subprocess
import sys
from pathlib import Path

MTIME = 1700000000
TOOL_3_4 = "/opt/tools/mksquashfs-3.4"
TOOL_2_2 = "/opt/tools/mksquashfs-2.2"
TOOL_4 = "/usr/bin/mksquashfs"


def make_tree(root: Path) -> None:
    """The shared input tree: every entry kind the reader has to recognise, plus several block sizes."""
    if root.exists():
        shutil.rmtree(root)
    for d in ("top", "top/nested", "top/nested/deep", "top/emptydir"):
        (root / d).mkdir(parents=True)
    (root / "top/empty.txt").write_bytes(b"")
    (root / "top/small.txt").write_bytes(b"hello from acme, a small file\n")
    # 300000 bytes: two full 128 KiB blocks, one 37856-byte tail that goes into a fragment (64 KiB blocks: same)
    (root / "top/multi.bin").write_bytes(random.Random(42).randbytes(300000))
    # 256 KiB of zeros: sparse blocks in every tool that detects all-zero blocks
    (root / "top/zeros.bin").write_bytes(b"\0" * 262144)
    (root / "top/nested/deep/leaf.txt").write_bytes(b"leaf\n")
    (root / "top/nested/text with spaces.txt").write_bytes(b"spaces in the name\n")
    (root / "top/nested/ünïcödé-名前.txt").write_bytes(b"utf-8 name\n")
    (root / ("top/" + "x" * 120 + ".txt")).write_bytes(b"long name\n")
    (root / "top/emptydir/.keep").write_bytes(b"")
    (root / "top/exec.sh").write_bytes(b"#!/bin/sh\necho acme\n")
    os.chmod(root / "top/exec.sh", 0o755)
    os.chmod(root / "top/nested/deep/leaf.txt", 0o600)
    os.chmod(root / "top/nested", 0o750)
    os.chmod(root / "top/emptydir", 0o711)
    os.link(root / "top/small.txt", root / "top/nested/dup_of_small.txt")  # hard link
    os.symlink("small.txt", root / "top/link_small")
    os.symlink("/acme/root/target", root / "top/link_abs")
    os.symlink("nested", root / "top/dirlink")  # a directory symlink: must not be followed
    os.mkfifo(root / "top/fifo")
    try:
        os.mknod(root / "top/devnull", 0o666 | stat.S_IFCHR, os.makedev(1, 3))
    except OSError as ex:  # no CAP_MKNOD in this container: the fixture simply has no device node
        print(f"note: mknod failed ({ex}); no device node in this build", file=sys.stderr)
    for p in sorted(root.rglob("*"), key=lambda q: len(q.parts), reverse=True):
        os.utime(p, (MTIME, MTIME), follow_symlinks=False)
    os.utime(root / "top", (MTIME, MTIME))
    os.utime(root, (MTIME, MTIME))


def truth(root: Path) -> list[dict]:
    """Per-path truth from the tree on disk (lstat, no following of symlinks)."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in sorted(dirnames + filenames):
            p = Path(dirpath, name)
            rel = p.relative_to(root).as_posix()
            st = os.lstat(p)
            rec = {"path": rel, "mode": oct(stat.S_IMODE(st.st_mode))}
            if stat.S_ISDIR(st.st_mode):
                rec["kind"] = "dir"
            elif stat.S_ISLNK(st.st_mode):
                rec["kind"] = "symlink"
                rec["target"] = os.readlink(p)
            elif stat.S_ISREG(st.st_mode):
                rec["kind"] = "file"
                rec["size"] = st.st_size
                rec["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
            elif stat.S_ISFIFO(st.st_mode):
                rec["kind"] = "other"
                rec["type"] = "fifo"
            elif stat.S_ISCHR(st.st_mode):
                rec["kind"] = "other"
                rec["type"] = "device"
            else:
                rec["kind"] = "other"
                rec["type"] = "unknown"
            out.append(rec)
    out.sort(key=lambda r: r["path"])
    return out


def superblock(path: Path) -> dict:
    """What the tool actually wrote: magic (byte order), version and compression id, read back from the image."""
    import struct
    sb = path.read_bytes()[:96]
    magic = sb[:4]
    e = "<" if magic == b"hsqs" else ">"
    major, minor = struct.unpack_from(e + "HH", sb, 28)
    info = {"endian": "little" if e == "<" else "big", "major": major, "minor": minor}
    if major >= 4:
        info["compression_id"] = struct.unpack_from(e + "H", sb, 20)[0]
    return info


def run(cmd: list[str], cwd: Path) -> None:
    proc = subprocess.run(cmd, cwd=str(cwd), stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"{' '.join(cmd)} failed ({proc.returncode}):\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")


def tool_version(tool: str) -> str:
    if tool == TOOL_4:
        return subprocess.run(["dpkg-query", "-W", "-f=${Version}", "squashfs-tools"], capture_output=True,
                              text=True).stdout.strip()
    return {TOOL_3_4: "3.4 (squashfs3.4.tar.gz, sha256 9ea1a9b3...)",
            TOOL_2_2: "2.2-r2 (squashfs2.2-r2.tar.gz, sha256 750a7a48...)"}[tool]


def specs_for(machine: str) -> list[dict]:
    if machine == "x86_64":
        out = [
            {"name": "sq31-le-zlib", "tool": TOOL_3_4, "block": 131072, "comp": None},
            {"name": "sq21-le-zlib", "tool": TOOL_2_2, "block": 65536, "comp": None},
            {"name": "sq40-le-gzip", "tool": TOOL_4, "block": 131072, "comp": "gzip"},
        ]
        # squashfs-tools 4.x cannot write big-endian v4: these are tool-written little-endian images whose
        # metadata is converted in place by swap_v4.py (see its docstring). Data blocks are the tool's.
        # lzo: mksquashfs writes the fragment table compressed under lzo, which swap_v4.py refuses; no lzo fixture
        for comp in ("gzip", "xz", "zstd", "lz4"):
            out.append({"name": f"sq40-be-{comp}", "tool": TOOL_4, "block": 131072, "comp": comp, "convert": True})
        return out
    if machine == "s390x":
        return [
            {"name": "sq31-be-zlib", "tool": TOOL_3_4, "block": 131072, "comp": None},
            {"name": "sq21-be-zlib", "tool": TOOL_2_2, "block": 65536, "comp": None},
        ]
    raise SystemExit(f"no fixture set for machine {machine}")


def build(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    machine = platform.machine()
    work = Path("/tmp/sqlegacy-work")
    if work.exists():
        shutil.rmtree(work)
    tree = work / "tree"
    make_tree(tree)
    entries = truth(tree)
    manifest_path = out / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {"fixtures": {}}
    for spec in specs_for(machine):
        img = out / f"{spec['name']}.sqsh"
        if img.exists():
            img.unlink()
        converted = bool(spec.get("convert"))
        if spec["tool"] == TOOL_4:
            cmd = [TOOL_4, str(tree), str(img), "-b", str(spec["block"]), "-noappend", "-no-xattrs",
                   "-all-root", "-quiet"]
            if converted:
                cmd += ["-noI", "-no-exports"]  # uncompressed metadata: the converter can swap it in place
            if spec["comp"]:
                cmd += ["-comp", spec["comp"]]
        else:
            cmd = [spec["tool"], str(tree), str(img), "-b", str(spec["block"])]
        if converted:
            le = work / f"{img.name}.le"
            run(cmd[:1] + [str(tree), str(le)] + cmd[3:], work)
            run([sys.executable, str(Path(__file__).with_name("swap_v4.py")), str(le), str(img)], work)
        else:
            run(cmd, work)
        data = img.read_bytes()
        manifest["fixtures"][img.name] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "built_by": "mksquashfs 4.6.1 + swap_v4.py (converted, not tool-built)" if converted
                        else Path(spec["tool"]).name,
            "tool_version": tool_version(spec["tool"]),
            "built_on_machine": machine,
            "block_size": spec["block"],
            "command": " ".join(cmd[3:]),
            "superblock": superblock(img),
            "entries": entries,
        }
        print(f"built {img.name} ({len(data)} bytes)")
    manifest["tree_note"] = ("entries are the truth for every fixture built from the same input tree "
                             "(see build_fixtures.py make_tree)")
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    build(Path(sys.argv[1] if len(sys.argv) > 1 else "/out"))
