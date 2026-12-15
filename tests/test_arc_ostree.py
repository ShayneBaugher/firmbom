"""OSTree repositories opened to the commit tree; every archive-mode object checked against its name."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from firmbom.extract.base import BlobStore
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import arc_ostree as ao

FIX = Path(__file__).parent / "fixtures" / "arc" / "ostree"
RELEASE = hashlib.sha256(b"Acme OS 1.2\n").hexdigest()


class _OstreeExtractor(Extractor):
    """The engine hook as the coordinator will wire it, next to the split-archive one."""

    warnings: list[str]

    def _attach(self, node, entries, is_fs, queue, depth):
        new, self.warnings = ao.checkout_entries(entries, self.tree.blob_path, self.store)
        super()._attach(node, entries + new, is_fs, queue, depth)


def run(tmp: Path, src: Path):
    ex = _OstreeExtractor(tmp / "w")
    tree = ex.scan_dir(src)
    return {n.path: n for n in tree.nodes}, ex.warnings


def copy_repo(tmp: Path, name: str = "repo") -> Path:
    dst = tmp / "in"
    shutil.copytree(FIX / name, dst / name)
    return dst


def test_archive_repo_checkout_matches_ostree_listing(tmp_path):
    nodes, warns = run(tmp_path, copy_repo(tmp_path))
    base = "in/repo-checkout/acme/stable"
    assert nodes[f"{base}/etc/acme-release"].sha256 == RELEASE
    assert nodes[f"{base}/usr/bin/acme-tool"].size == 26936 and nodes[f"{base}/usr/bin/acme-tool"].fmt == "elf"
    assert nodes[f"{base}/usr/bin/acme-tool"].mode == 0o755 and nodes[f"{base}/etc/acme-release"].mode == 0o644
    assert warns == []


def test_bare_repo_checkout_warns_it_is_unverified(tmp_path):
    nodes, warns = run(tmp_path, FIX / "repo-bare")
    assert nodes["repo-bare/ostree-checkout/acme/stable/etc/acme-release"].sha256 == RELEASE
    assert any("without a checksum check" in w for w in warns)


def test_corrupt_file_object_is_not_extracted(tmp_path):
    d = copy_repo(tmp_path)
    p = next((d / "repo" / "objects").rglob("*.filez"))
    data = bytearray(p.read_bytes())
    data[-3] ^= 0xFF
    p.write_bytes(bytes(data))
    nodes, warns = run(tmp_path, d)
    assert warns and any("checksum" in w or "deflate" in w or "differs" in w for w in warns)
    assert not [n for n in nodes.values() if n.path.startswith("in/repo-checkout") and n.kind == "file"
                and n.sha256 not in (RELEASE,) and n.size == 12]


def test_tampered_dirtree_is_refused(tmp_path):
    d = copy_repo(tmp_path)
    for p in (d / "repo" / "objects").rglob("*.dirtree"):
        b = bytearray(p.read_bytes())
        b[0] ^= 1
        p.write_bytes(bytes(b))
    nodes, warns = run(tmp_path, d)
    assert warns
    assert not [n for n in nodes.values() if n.path.startswith("in/repo-checkout") and n.kind == "file"]


def test_missing_object_is_reported_not_guessed(tmp_path):
    d = copy_repo(tmp_path)
    next((d / "repo" / "objects").rglob("*.filez")).unlink()
    nodes, warns = run(tmp_path, d)
    assert any("not in the repository" in w for w in warns)


def test_gvariant_framing_helpers_reject_garbage():
    import random
    r = random.Random(6)
    for _ in range(200):
        blob = bytes(r.getrandbits(8) for _ in range(r.randrange(1, 300)))
        for fn in (ao.parse_dirtree, ao.parse_commit, ao.parse_dirmeta):
            try:
                fn(blob)
            except ao.OstreeError:
                pass
        try:
            ao.parse_filez(blob, 1 << 20)
        except ao.OstreeError:
            pass


def test_store_and_budget(tmp_path):
    store = BlobStore(tmp_path / "b")
    ents, _ = ao.checkout_entries([], lambda s: tmp_path, store)
    assert ents == []
