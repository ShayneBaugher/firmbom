"""Corpus J, static unpacking of a deliberately vulnerable firmware image (runs in firmbom-bench-j:1).

Reads the MBR of a disk image, carves each partition into its own file, unpacks SquashFS partitions with
unsquashfs and FAT partitions with 7z. Nothing from the image is executed. Used only to inspect the documented
flaws of IoTGoat and DVRF when writing their truth; the benchmark items themselves are the original images.

Usage: python3 _j_unpack.py IMAGE OUTDIR
"""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path


def mbr_partitions(f) -> list[dict]:
    f.seek(0)
    sector = f.read(512)
    if sector[510:512] != b"\x55\xaa":
        raise SystemExit("no MBR signature")
    parts = []
    for i in range(4):
        e = sector[446 + 16 * i: 446 + 16 * (i + 1)]
        ptype = e[4]
        start, count = struct.unpack("<II", e[8:16])
        if ptype and count:
            parts.append({"index": i + 1, "type": ptype, "start_lba": start, "sectors": count})
    return parts


def carve(img: Path, part: dict, dest: Path) -> None:
    with open(img, "rb") as f:
        f.seek(part["start_lba"] * 512)
        remaining = part["sectors"] * 512
        with open(dest, "wb") as o:
            while remaining > 0:
                chunk = f.read(min(1 << 20, remaining))
                if not chunk:
                    break
                o.write(chunk)
                remaining -= len(chunk)


def main() -> int:
    img, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    with open(img, "rb") as f:
        parts = mbr_partitions(f)
    report = {"image": img.name, "partitions": []}
    for p in parts:
        raw = out / f"part{p['index']}.bin"
        carve(img, p, raw)
        entry = {**p, "file": raw.name}
        if p["type"] == 0x83:
            tree = out / f"rootfs{p['index']}"
            r = subprocess.run(["unsquashfs", "-no-progress", "-f", "-d", str(tree), str(raw)],
                               capture_output=True, text=True)
            entry["unpacker"] = "unsquashfs"
            entry["ok"] = r.returncode == 0
            entry["tree"] = tree.name if r.returncode == 0 else None
            if r.returncode != 0:
                entry["error"] = (r.stderr or r.stdout)[-400:]
        elif p["type"] in (0x0B, 0x0C, 0x0E, 0x06, 0x04):
            tree = out / f"fat{p['index']}"
            tree.mkdir(exist_ok=True)
            r = subprocess.run(["7z", "x", "-y", f"-o{tree}", str(raw)], capture_output=True, text=True)
            entry["unpacker"] = "7z"
            entry["ok"] = r.returncode in (0, 1)
            entry["tree"] = tree.name
        report["partitions"].append(entry)
        os.chmod(raw, 0o644)
    (out / "unpack_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
