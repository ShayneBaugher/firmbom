"""Build ``src/firmbom/data/license_index.json.xz``: the full-text index of the SPDX License List.

Input is the official license-list-data release archive (github.com/spdx/license-list-data, tag v3.29.0; pass
``--zip`` for a local copy, or let the script download it). The archive's SHA-256 is checked against the value
pinned below. For every non-deprecated licence the script takes its licence text (``text/<id>.txt``) and stores
the CRC-32 hashes of its word 8-grams, after the SPDX matching-guideline normalisation implemented in
``firmbom.analyze.license_match.tokens`` (the script imports it, so both sides normalise text identically).

Template variables (copyright holder, year, alternative wordings) are not indexed separately: a text that
replaces them still shares the other 8-grams, and the matcher requires only a large share of a licence's
8-grams to occur in the scanned text.

Usage:
    python tools/build_license_index.py [--zip PATH] [--download-dir DIR] [--out PATH]

The output is deterministic: sorted ids, delta-coded sorted hashes, canonical JSON, fixed xz preset.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from firmbom.analyze.license_match import K, shingle_hashes, tokens  # noqa: E402

SPDX_TAG = "v3.29.0"
SPDX_URL = f"https://github.com/spdx/license-list-data/archive/refs/tags/{SPDX_TAG}.zip"
SPDX_ZIP_SHA256 = "416093e450125fcd2cda83404d5d24ecf0e01ad839f4907009e1bdab8faceb60"
DEFAULT_OUT = REPO / "src" / "firmbom" / "data" / "license_index.json.xz"


def fetch_zip(download_dir: Path) -> Path:
    download_dir.mkdir(parents=True, exist_ok=True)
    path = download_dir / f"spdx-license-list-data-{SPDX_TAG}.zip"
    if not path.exists() or _sha256(path) != SPDX_ZIP_SHA256:
        with urllib.request.urlopen(SPDX_URL, timeout=600) as r:  # noqa: S310 - pinned official release
            path.write_bytes(r.read())
    return path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(zip_path: Path, out: Path) -> dict[str, int]:
    got = _sha256(zip_path)
    if got != SPDX_ZIP_SHA256:
        raise SystemExit(f"SPDX archive digest {got} differs from the pinned {SPDX_ZIP_SHA256}")
    with zipfile.ZipFile(zip_path) as z:
        root = next(n.split("/")[0] for n in z.namelist() if n.endswith("json/licenses.json"))
        licences = json.loads(z.read(f"{root}/json/licenses.json").decode("utf-8"))["licenses"]
        index: dict[str, list[int]] = {}
        for lic in sorted(licences, key=lambda x: x["licenseId"]):
            if lic.get("isDeprecatedLicenseId"):
                continue
            lid = lic["licenseId"]
            text = z.read(f"{root}/text/{lid}.txt").decode("utf-8")
            index[lid] = sorted(shingle_hashes([tokens(text)]))
    deltas = {lid: [h - p for h, p in zip(hs, [0] + hs[:-1])] for lid, hs in index.items()}
    doc = {"spdx": SPDX_TAG, "k": K, "licences": deltas}
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(lzma.compress(raw, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME))
    return {"licences": len(index), "hashes": sum(len(v) for v in index.values()),
            "bytes": out.stat().st_size}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--zip", type=Path, help="local copy of the license-list-data archive")
    ap.add_argument("--download-dir", type=Path, default=Path(tempfile.gettempdir()) / "firmbom-spdx")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()
    zip_path = args.zip or fetch_zip(args.download_dir)
    stats = build(zip_path, args.out)
    print(json.dumps(stats, sort_keys=True))


if __name__ == "__main__":
    main()
