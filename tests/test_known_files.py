"""Known-file database: identify a binary by its content when the image has no package database."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom import known_files
from firmbom.cli import main
from firmbom.scan import scan

from test_build_paths import _tar

ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\xb7\x00" + bytes(44)
ACMELIB = ELF + b"\x00acme rendering code\x00" + bytes(600)
ACMETOOL = ELF + b"\x00acme tool code\x00" + bytes(600)
STATUS = ("Package: libacmerender\nVersion: 4.7.2-1\nStatus: install user installed\nLicense: MIT\n\n"
          "Package: acme-tools\nVersion: 1.9-3\nStatus: install user installed\nLicense: MIT\n")


def _with_db(path: Path) -> None:
    _tar(path, {"/usr/lib/libacmerender.so.3": ACMELIB, "/usr/bin/acmetool": ACMETOOL,
                "/etc/acme.conf": b"mode=fast\n" * 40,
                "/usr/lib/opkg/status": STATUS.encode(),
                "/usr/lib/opkg/info/libacmerender.list": b"/usr/lib/libacmerender.so.3\n/etc/acme.conf\n",
                "/usr/lib/opkg/info/acme-tools.list": b"/usr/bin/acmetool\n"})


def test_build_records_package_owned_code_only(tmp_path: Path):
    img = tmp_path / "with-db.tar"
    _with_db(img)
    db = known_files.build(scan(img, tmp_path / "w", isolate=False))
    got = sorted((e["name"], e["version"], e["type"]) for e in db["files"].values())
    assert got == [("acme-tools", "1.9-3", "opkg"), ("libacmerender", "4.7.2-1", "opkg")], got  # not acme.conf


def test_same_bytes_are_identified_without_a_package_database(tmp_path: Path):
    learn = tmp_path / "with-db.tar"
    _with_db(learn)
    kb = tmp_path / "kb.json"
    assert main(["kb", "build", str(learn), "-o", str(kb), "--no-isolate"]) == 0
    assert json.loads(kb.read_text(encoding="utf-8"))["format"] == known_files.FORMAT
    product = tmp_path / "product.tar"
    _tar(product, {"/opt/app/lib/librender.so": ACMELIB,                 # same bytes under another name
                   "/opt/app/bin/acmetool": ACMETOOL[:-1] + b"\x01",     # rebuilt: other bytes
                   "/opt/app/bin/other": ELF + b"\x00other\x00" + bytes(600)})
    r = scan(product, tmp_path / "w2", isolate=False, known_files=known_files.load(kb))
    owner = next(c for c in r.components if any(f.endswith("/librender.so") for f in c.files))
    assert (owner.name, owner.version) == ("libacmerender", "4.7.2-1"), [(c.name, c.version) for c in r.components]
    assert owner.purl.startswith("pkg:opkg/") and any(e.method == "known-file" for e in owner.evidence)
    assert not any(c.name == "acme-tools" for c in r.components)  # the rebuilt tool is not the recorded one
    plain = scan(product, tmp_path / "w3", isolate=False)
    assert not any(c.name == "libacmerender" for c in plain.components)


def test_a_hash_two_packages_install_is_never_used(tmp_path: Path):
    img = tmp_path / "dup.tar"
    _tar(img, {"/usr/bin/acme-a": ACMETOOL, "/usr/bin/acme-b": ACMETOOL, "/etc/acme.conf": b"mode=fast\n" * 40,
               "/usr/lib/opkg/status": ("Package: acme-a\nVersion: 1.0\nStatus: install user installed\nLicense: MIT\n\n"
                                        "Package: acme-b\nVersion: 2.0\nStatus: install user installed\nLicense: MIT\n").encode(),
               "/usr/lib/opkg/info/acme-a.list": b"/usr/bin/acme-a\n",
               "/usr/lib/opkg/info/acme-b.list": b"/usr/bin/acme-b\n"})
    db = known_files.build(scan(img, tmp_path / "w", isolate=False))
    assert list(db["files"].values()) == [known_files.AMBIGUOUS]
    assert known_files.candidates(scan(img, tmp_path / "w2", isolate=False).tree.nodes, db) == []


def test_learned_from_a_directory_of_package_files(tmp_path: Path):
    """A repository of .rpm/.deb files is a source too: the payload of each package is recorded for it."""
    import gzip

    from test_package_files import TAGS, _cpio, _rpm
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "acme-tool-1.4.2-3.el9.aarch64.rpm").write_bytes(
        _rpm(TAGS, gzip.compress(_cpio({"./usr/bin/acme-tool": ACMETOOL,
                                        "./usr/share/doc/acme-tool/README": b"Acme tool\n" * 40}), mtime=0)))
    kb = tmp_path / "kb.json"
    assert main(["kb", "build", str(repo), "-o", str(kb), "--no-isolate"]) == 0
    db = known_files.load(kb)
    assert [(e["name"], e["version"], e["type"]) for e in db["files"].values()] == [("acme-tool", "1.4.2-3.el9", "rpm")]
    product = tmp_path / "product.tar"
    _tar(product, {"/opt/bin/tool": ACMETOOL})
    r = scan(product, tmp_path / "w", isolate=False, known_files=db)
    owner = next(c for c in r.components if any(f.endswith("/opt/bin/tool") for f in c.files))
    assert (owner.name, owner.version) == ("acme-tool", "1.4.2-3.el9") and owner.purl.startswith("pkg:rpm/")
