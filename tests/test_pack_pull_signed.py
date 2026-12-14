"""One manifest (knowledge-pack plan W1.2/W1.3): a signed pack set verified by `kb pull --pubkey`, a kbdist manifest
pulled into the store, `kb pull --update`, and row counts in the pack set. Invented packages."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmbom.knowledge import kbdist
from firmbom.knowledge import kbpack
from firmbom.knowledge import known_files as kf
from firmbom.knowledge import packs
from firmbom.cli import main
from firmbom.knowledge.packs import PackError

from test_kbpack import _db
from test_pack_store import _packs_dir


def _keys(tmp_path: Path) -> tuple[Path, Path]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    pem, pub = tmp_path / "k.pem", tmp_path / "k.pub"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    return pem, pub


def test_a_signed_pack_set_verifies_and_a_changed_one_installs_nothing(tmp_path: Path):
    pem, pub = _keys(tmp_path)
    d = _packs_dir(tmp_path)
    m = tmp_path / "set.json"
    assert packs.make_packset([d], m, sign_key=pem)["signed"]
    r = packs.pull_report(str(m), tmp_path / "s", pubkey=pub)
    assert r["trust"] == "signature verified" and len(r["packs"]) == 2
    # changed after signing: refused before anything is fetched
    m.write_bytes(m.read_bytes().replace(b'"packs"', b'"packs" ', 1))
    with pytest.raises(PackError, match="does not verify"):
        packs.pull(str(m), tmp_path / "s2", pubkey=pub)
    assert not (tmp_path / "s2" / "store.json").exists()
    # no signature beside it
    packs.make_packset([d], m)
    assert not Path(str(m) + ".sig").exists()  # an unsigned rewrite drops the stale signature
    with pytest.raises(PackError, match="no manifest signature"):
        packs.pull(str(m), tmp_path / "s3", pubkey=pub)
    assert packs.pull_report(str(m), tmp_path / "s3")["trust"].startswith("unsigned")


def test_update_reads_the_same_set_again_and_fetches_only_what_changed(tmp_path: Path):
    d = _packs_dir(tmp_path)
    m = tmp_path / "set.json"
    packs.make_packset([d], m)
    store = tmp_path / "s"
    with pytest.raises(PackError, match="never filled"):
        packs.pull_report(None, store)
    packs.pull(str(m), store)
    r = packs.pull_report(None, store)
    assert r["packs"] == [] and len(r["current"]) == 2
    from test_pack_store import _kf_pack
    _kf_pack(d / "acmeos-8.0-arm64.json", "8.0", "5.0-2")
    packs.make_packset([d], m)
    r = packs.pull_report(None, store)
    assert [e["name"] for e in r["packs"]] == ["acmeos-8.0-arm64.json"] and r["current"] == ["acmeos-7.1-arm64.json"]
    assert packs.verify(store)["ok"]


def test_a_kbdist_manifest_pulls_into_the_store_with_counts_in_the_pack_set(tmp_path: Path):
    kf.save(tmp_path / "db.json", _db())
    pub = tmp_path / "pub"
    pub.mkdir()
    kbpack.convert([tmp_path / "db.json"], pub / "acme-one.kb")
    kbpack.convert([tmp_path / "db.json"], pub / "zen-two.kb")
    kbdist.build_manifest(pub)
    store = tmp_path / "s"
    got = packs.pull(str(pub / "manifest.json"), store, only=["acme"])
    assert [(e["name"], e["kind"]) for e in got] == [("acme-one.kb", "known-files")]
    set_path = tmp_path / "set.json"
    packs.make_packset([pub], set_path)
    row = next(r for r in json.loads(set_path.read_text())["packs"] if r["name"] == "acme-one.kb")
    assert row["packages"] >= 1 and sum(row["rows"].values()) >= 1 and row["created"]


def test_old_spellings_still_work_and_say_so(tmp_path: Path, capsys):
    kf.save(tmp_path / "db.json", _db())
    pub = tmp_path / "pub"
    pub.mkdir()
    kbpack.convert([tmp_path / "db.json"], pub / "acme-one.kb")
    kbdist.build_manifest(pub)
    assert main(["kb", "fetch", str(pub / "manifest.json"), "-d", str(tmp_path / "local")]) == 0
    assert "deprecated" in capsys.readouterr().err
    assert main(["kb", "pull", str(pub / "manifest.json"), "--pack-dir", str(tmp_path / "s")]) == 0
    assert main(["kb", "pull", "--update", "--pack-dir", str(tmp_path / "s")]) == 0
    assert "1 already up to date" in capsys.readouterr().out
