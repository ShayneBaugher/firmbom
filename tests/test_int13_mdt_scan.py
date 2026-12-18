"""The Qualcomm split-image join is reached by a scan (round 13 integration: wired into Engine._sibling_entries)."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

from firmbom.extract.engine import Extractor

import test_real13_mdtset as m13


def test_scan_of_a_tar_joins_mdt_parts(tmp_path):
    files = m13._split((m13.FIX / "v3_zap.mbn").read_bytes())
    if len(files) < 2:
        return
    tar = tmp_path / "fw.tar"
    with tarfile.open(tar, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(f"lib/firmware/{name}")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    tree = Extractor(tmp_path / "w").scan(tar)
    joined = [n for n in tree.nodes if n.rel and n.rel.endswith("fw.mbn")]
    assert joined, [n.rel for n in tree.nodes]
    assert joined[0].meta.get("split_kind") == "qcom-mdt"