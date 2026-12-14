"""Known-file packs (firmbom-kb/2): the same answers as the JSON database, from an indexed file."""

from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

import pytest

from firmbom.knowledge import kbdist
from firmbom.knowledge import kbpack
from firmbom.knowledge import known_files as kf

import test_known_files
import test_known_files_versions


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _db() -> dict:
    db = kf.empty()
    a = {"name": "libfoo1", "version": "1.0-1", "type": "deb", "namespace": "debian", "source": "foo"}
    b = dict(a, version="1.0-2")
    kf._add(db["files"], _sha(b"one"), a, "libfoo.so.1")
    kf._add(db["files"], _sha(b"two"), a, "libfoo.so.1")
    kf._add(db["files"], _sha(b"two"), dict(b, mtime=1700000000), "libfoo.so.1")  # alternatives
    db["files"][_sha(b"amb")] = kf.AMBIGUOUS
    db["build_ids"] = {"ab" * 20: dict(a)}
    db["links"] = {kf.link_key("usr/lib/libfoo.so", "libfoo.so.1"): dict(a)}
    return db


def _normal(db: dict) -> dict:
    return json.loads(json.dumps({k: db.get(k) or {} for k in kbpack.PARTS}, sort_keys=True))


def test_a_pack_holds_what_the_json_database_holds(tmp_path: Path):
    db = _db()
    src = tmp_path / "db.json"
    kf.save(src, db)
    info = kbpack.convert([src], tmp_path / "db.kb")
    assert info["rows"] == {"files": 3, "build_ids": 1, "links": 1}
    assert info["packages"] == 2
    pk = kbpack.Pack(tmp_path / "db.kb")
    assert _normal(pk.dump()) == _normal(kf.load(src))
    # a subset holds exactly the asked keys that exist
    sub = pk.subset([_sha(b"two"), _sha(b"absent"), "not hex"], ["ab" * 20], [])
    assert set(sub["files"]) == {_sha(b"two")}
    assert sub["files"][_sha(b"two")] == kf.load(src)["files"][_sha(b"two")]
    assert set(sub["build_ids"]) == {"ab" * 20} and "links" not in sub
    pk.close()


def test_packs_merge_like_json_databases(tmp_path: Path):
    one, two = kf.empty(), kf.empty()
    x = {"name": "x", "version": "1", "type": "deb"}
    kf._add(one["files"], _sha(b"f"), x, "f")
    kf._add(two["files"], _sha(b"f"), dict(x, version="2"), "f")
    kf._add(two["files"], _sha(b"g"), x, "g")
    kf.save(tmp_path / "1.json", one)
    kf.save(tmp_path / "2.json", two)
    kbpack.convert([tmp_path / "1.json", tmp_path / "2.json"], tmp_path / "both.kb")
    merged = kf.merge(kf.merge(kf.empty(), one), two)
    pk = kbpack.Pack(tmp_path / "both.kb")
    assert _normal(pk.dump()) == _normal(merged)
    pk.close()


def test_not_a_pack_is_refused(tmp_path: Path):
    p = tmp_path / "x.kb"
    p.write_bytes(b"SQLite format 3\x00" + bytes(100))
    with pytest.raises(ValueError):
        kbpack.Pack(p)
    j = tmp_path / "x.json"
    j.write_text("{}")
    assert not kbpack.is_pack(j)


# Every known-file test again, with the database handed to scan() as a pack instead of a mapping: the pack must
# change where the records live, never what the scan concludes.

def _through_pack(real_scan, tmp_root: Path):
    counter = iter(range(10_000))

    def scan(*args, known_files=None, **kw):
        if not known_files:
            return real_scan(*args, known_files=known_files, **kw)
        n = next(counter)
        src = tmp_root / f"db{n}.json"
        kf.save(src, known_files)
        kbpack.convert([src], tmp_root / f"db{n}.kb")
        pk = kbpack.Pack(tmp_root / f"db{n}.kb")
        try:
            return real_scan(*args, known_packs=[pk], **kw)
        finally:
            pk.close()
    return scan


_CASES = [(mod, name) for mod in (test_known_files, test_known_files_versions)
          for name, fn in inspect.getmembers(mod, inspect.isfunction)
          if name.startswith("test_") and "known_files=" in inspect.getsource(fn)]
_CASES += [(test_known_files_versions, n) for n, fn in inspect.getmembers(test_known_files_versions, inspect.isfunction)
           if n.startswith("test_") and (test_known_files_versions, n) not in _CASES]


@pytest.mark.parametrize("mod,name", _CASES, ids=[f"{m.__name__}.{n}" for m, n in _CASES])
def test_known_file_tests_pass_through_a_pack(mod, name, tmp_path: Path, monkeypatch):
    real = mod.scan
    monkeypatch.setattr(mod, "scan", _through_pack(real, tmp_path / "packs"))
    # each call builds its own pack file: the provenance label would differ between two scans a test compares
    monkeypatch.setattr(kbpack.Pack, "label", property(lambda self: "pack"))
    (tmp_path / "packs").mkdir()
    (tmp_path / "t").mkdir()
    fn = getattr(mod, name)
    params = inspect.signature(fn).parameters
    fn(**{k: v for k, v in {"tmp_path": tmp_path / "t"}.items() if k in params})


def test_scan_asks_a_pack_only_for_the_image_keys(tmp_path: Path):
    calls = []

    class Spy:
        def subset(self, shas, bids, links):
            calls.append((set(shas), set(bids), set(links)))
            return kf.empty()

    img = tmp_path / "root"
    (img / "usr" / "lib").mkdir(parents=True)
    (img / "usr" / "lib" / "libx.so.1").write_bytes(b"\x7fELF" + bytes(400))
    from firmbom.scan import scan
    scan(img, tmp_path / "w", isolate=False, known_packs=[Spy()])
    assert len(calls) == 1 and _sha(b"\x7fELF" + bytes(400)) in calls[0][0]


def test_components_name_the_pack_that_identified_them(tmp_path: Path):
    body = b"\x7fELF" + bytes(400)
    db = kf.empty()
    kf._add(db["files"], _sha(body), {"name": "libx1", "version": "1.0-1", "type": "deb", "namespace": "debian",
                                       "source": "x"}, "libx.so.1")
    kf.save(tmp_path / "db.json", db)
    kbpack.convert([tmp_path / "db.json"], tmp_path / "x.kb")
    img = tmp_path / "root"
    (img / "usr" / "lib").mkdir(parents=True)
    (img / "usr" / "lib" / "libx.so.1").write_bytes(body)
    from firmbom.scan import scan
    pk = kbpack.Pack(tmp_path / "x.kb")
    try:
        res = scan(img, tmp_path / "w", isolate=False, known_packs=[pk])
        label = pk.label
    finally:
        pk.close()
    comp = next(c for c in res.components if c.name == "libx1")
    assert comp.properties["firmbom:kb_pack"] == label and label.startswith("x.kb")
    # the same database given as JSON names no pack
    res = scan(img, tmp_path / "w2", isolate=False, known_files=kf.load(tmp_path / "db.json"))
    assert "firmbom:kb_pack" not in next(c for c in res.components if c.name == "libx1").properties


def test_manifest_fetch_and_verify(tmp_path: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    kf.save(tmp_path / "db.json", _db())
    pub_dir = tmp_path / "pub"
    pub_dir.mkdir()
    kbpack.convert([tmp_path / "db.json"], pub_dir / "debian-test.kb")
    key = Ed25519PrivateKey.generate()
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    (tmp_path / "k.pub").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                    serialization.PublicFormat.SubjectPublicKeyInfo))
    assert kbdist.build_manifest(pub_dir, sign_key=tmp_path / "k.pem")["signed"]
    got = kbdist.fetch(str(pub_dir / "manifest.json"), tmp_path / "local", pubkey=tmp_path / "k.pub")
    assert got["trust"] == "signature verified"
    assert [p["status"] for p in got["packs"]] == ["fetched"]
    again = kbdist.fetch(str(pub_dir / "manifest.json"), tmp_path / "local", pubkey=tmp_path / "k.pub")
    assert [p["status"] for p in again["packs"]] == ["up to date"]
    assert kbdist.verify(tmp_path / "local", tmp_path / "k.pub")["ok"]
    # a pack that differs from the manifest is never installed
    (pub_dir / "debian-test.kb").write_bytes((pub_dir / "debian-test.kb").read_bytes() + b"x")
    (tmp_path / "local" / "debian-test.kb").unlink()
    bad = kbdist.fetch(str(pub_dir / "manifest.json"), tmp_path / "local")
    assert bad["trust"].startswith("unsigned") and bad["packs"][0]["status"] == "failed"
    assert not (tmp_path / "local" / "debian-test.kb").exists()
    assert not (tmp_path / "local" / "debian-test.kb.part").exists()
    # a manifest changed after signing is refused
    m = pub_dir / "manifest.json"
    m.write_bytes(m.read_bytes().replace(b'"packs"', b'"packs" ', 1))
    with pytest.raises(ValueError, match="does not verify"):
        kbdist.load_manifest(str(m), tmp_path / "k.pub")


def test_update_fetches_what_changed_and_reports_what_left(tmp_path: Path):
    pub = tmp_path / "pub"
    pub.mkdir()
    kf.save(tmp_path / "db.json", _db())
    kbpack.convert([tmp_path / "db.json"], pub / "one.kb")
    kbpack.convert([tmp_path / "db.json"], pub / "two.kb")
    kbdist.build_manifest(pub)
    local = tmp_path / "local"
    with pytest.raises(ValueError, match="kb fetch"):
        kbdist.update(local)  # never filled: nothing to update from
    kbdist.fetch(str(pub / "manifest.json"), local)
    # the publisher replaces one pack and withdraws the other
    db = _db()
    kf._add(db["files"], _sha(b"three"), {"name": "libbar1", "version": "2", "type": "deb"}, "libbar.so.1")
    kf.save(tmp_path / "db2.json", db)
    (pub / "one.kb").unlink()
    (pub / "two.kb").unlink()
    kbpack.convert([tmp_path / "db2.json"], pub / "one.kb")
    kbdist.build_manifest(pub)
    r = kbdist.update(local)
    assert [(p["name"], p["status"]) for p in r["packs"]] == [("one.kb", "fetched")]
    assert r["stale"] == ["two.kb"] and (local / "two.kb").exists()  # kept: deleting is the user's call
    assert [(p["name"], p["status"]) for p in kbdist.update(local)["packs"]] == [("one.kb", "up to date")]


def test_manifest_names_cannot_escape_the_directory(tmp_path: Path):
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps({"format": kbdist.FORMAT, "packs": [
        {"name": "../evil.kb", "url": "x", "sha256": "0" * 64, "size": 1}]}))
    with pytest.raises(ValueError, match="malformed"):
        kbdist.load_manifest(str(m))
