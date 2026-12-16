"""ext4 fscrypt volumes are named, not read as ciphertext: handlers/fs_a.py. Fixtures: tests/fixtures/fs4/README.md."""

from __future__ import annotations

import hashlib

from firmbom.extract.engine import Extractor
from test_fs4_common import entries, load_image


def test_encrypted_directory_is_named_and_the_plain_file_is_read(tmp_path):
    p = tmp_path / "e.img"
    p.write_bytes(load_image("ext4_fscrypt.img.gz"))
    tree = Extractor(tmp_path / "w").scan(p)
    got = entries(tree)
    assert got["plain.txt"] == ("file", hashlib.sha256(b"this file is not encrypted\n").hexdigest())
    assert got["secret"] == ("dir", "-")
    assert got["secret/encrypted-directory-contents"] == ("other", "-")
    # no ciphertext names or noise files leak out of the encrypted directory
    assert sorted(got) == ["lost+found", "plain.txt", "secret", "secret/encrypted-directory-contents"]
    warns = [w for n in tree.nodes for w in n.meta.get("warnings", [])]
    assert any("fscrypt-encrypted directory (4 entries)" in w for w in warns)
    root = tree.nodes[0]
    assert root.meta["format_info"]["ext"]["encrypted_entries"] == 1
