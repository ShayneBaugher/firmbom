"""Known-file database: identify a binary by its content when the image has no package database."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.knowledge import known_files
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
    assert [len(v["alternatives"]) for v in db["files"].values()] == [2]
    # under a name neither package uses, the content does not say which package it is
    other = tmp_path / "other.tar"
    _tar(other, {"/opt/bin/helper": ACMETOOL})
    assert known_files.candidates(scan(other, tmp_path / "w2", isolate=False).tree.nodes, db) == []
    # under its own name it does
    got = known_files.candidates(scan(img, tmp_path / "w3", isolate=False).tree.nodes, db)
    assert sorted((c.name, c.version, [f.rsplit("/", 1)[-1] for f in c.files]) for c in got) == [
        ("acme-a", "1.0", ["acme-a"]), ("acme-b", "2.0", ["acme-b"])]


def test_content_shared_by_releases_takes_the_release_the_image_shows(tmp_path: Path):
    """A script unchanged across releases 1.0 and 2.0 of acme-scripts is 2.0 when the image's acme library,
    from the same source, is identified exactly at 2.0; without such a sibling only the package is named."""
    import hashlib
    script = b"#!/bin/sh\n" + b"echo acme\n" * 40
    sh, lib = hashlib.sha256(script).hexdigest(), hashlib.sha256(ACMELIB).hexdigest()
    db = known_files.empty()
    for v in ("1.0", "2.0"):
        known_files._add(db["files"], sh, {"name": "acme-scripts", "version": v, "type": "deb", "source": "acme"}, "acme-run")
    known_files._add(db["files"], lib, {"name": "libacme1", "version": "2.0", "type": "deb", "source": "acme"}, "libacme.so.1")
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/bin/acme-run": script, "/usr/lib/libacme.so.1": ACMELIB})
    got = known_files.candidates(scan(img, tmp_path / "w", isolate=False).tree.nodes, db)
    assert sorted((c.name, c.version) for c in got) == [("acme-scripts", "2.0"), ("libacme1", "2.0")]
    alone = tmp_path / "alone.tar"
    _tar(alone, {"/usr/bin/acme-run": script})
    got = known_files.candidates(scan(alone, tmp_path / "w2", isolate=False).tree.nodes, db)
    assert [(c.name, c.version, c.properties["firmbom:possible_versions"]) for c in got] == [
        ("acme-scripts", None, "1.0, 2.0")]  # the package is known; which release is not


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


def test_package_files_are_read_directly(tmp_path: Path):
    """A directory of .deb files: each package's code files are recorded without unpacking to disk."""
    import gzip
    import io
    import tarfile

    def tgz(files: dict[str, bytes]) -> bytes:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return gzip.compress(raw.getvalue(), mtime=0)

    def deb(control: bytes, files: dict[str, bytes]) -> bytes:
        out = b"!<arch>\n"
        for name, data in ((b"debian-binary", b"2.0\n"), (b"control.tar.gz", tgz({"./control": control})),
                           (b"data.tar.gz", tgz(files))):
            out += (name + b"/").ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) \
                + str(len(data)).encode().ljust(10) + b"`\n" + data + (b"\n" if len(data) % 2 else b"")
        return out

    pool = tmp_path / "pool"
    pool.mkdir()
    (pool / "libacmerender3_4.7.2-1_arm64.deb").write_bytes(deb(
        b"Package: libacmerender3\nSource: acmerender (4.7.2-1)\nVersion: 4.7.2-1\nArchitecture: arm64\n",
        {"./usr/lib/libacmerender.so.3": ACMELIB, "./usr/share/doc/libacmerender3/copyright": b"MIT\n" * 200}))
    (pool / "acme-tools_1.9-3_arm64.deb").write_bytes(deb(
        b"Package: acme-tools\nVersion: 1.9-3\nArchitecture: arm64\n", {"./usr/bin/acmetool": ACMETOOL}))
    assert [p.name for p in known_files.package_files(pool)] == ["acme-tools_1.9-3_arm64.deb",
                                                                   "libacmerender3_4.7.2-1_arm64.deb"]
    kb = tmp_path / "kb.json"
    assert main(["kb", "build", str(pool), "-o", str(kb)]) == 0
    db = known_files.load(kb)
    got = sorted((e["name"], e["version"], e["type"], e.get("source")) for e in db["files"].values())
    assert got == [("acme-tools", "1.9-3", "deb", None), ("libacmerender3", "4.7.2-1", "deb", "acmerender")], got
    product = tmp_path / "product.tar"
    _tar(product, {"/opt/app/lib/librender.so": ACMELIB})
    r = scan(product, tmp_path / "w", isolate=False, known_files=db)
    owner = next(c for c in r.components if any(f.endswith("/librender.so") for f in c.files))
    assert (owner.name, owner.version) == ("libacmerender3", "4.7.2-1") and owner.purl.startswith("pkg:deb/")
    # the same hash under the same package and version in two databases stays usable; another package does not
    other = {"format": known_files.FORMAT, "files": {k: dict(v, namespace="acme") for k, v in db["files"].items()}}
    assert all(isinstance(v, dict) for v in known_files.merge(db, other)["files"].values())
    clash = {"format": known_files.FORMAT, "files": {k: dict(v, name="other") for k, v in db["files"].items()}}
    merged = known_files.merge(db, clash)["files"]
    assert all(len(v["alternatives"]) == 2 for v in merged.values())
    assert known_files.resolve(next(iter(merged.values())), "elsewhere") is None
    # the same package known with and without its distribution: one record, whatever the order
    plain = {"format": known_files.FORMAT, "files": {"aa": {"name": "x", "version": "1", "type": "deb"}}}
    rich = {"format": known_files.FORMAT, "files": {"aa": {"name": "x", "version": "1", "type": "deb", "namespace": "acme"}}}
    one = known_files.merge(known_files.merge(known_files.empty(), plain), rich)
    two = known_files.merge(known_files.merge(known_files.empty(), rich), plain)
    assert one == two and one["files"]["aa"]["namespace"] == "acme"

    # an .ipk in its gzip'd-tar form, and unreadable packages
    ipk = tmp_path / "ipk"
    ipk.mkdir()
    (ipk / "acme-tools_1.9-3_arm.ipk").write_bytes(tgz({
        "./debian-binary": b"2.0\n", "./data.tar.gz": tgz({"./usr/bin/acmetool": ACMETOOL}),
        "./control.tar.gz": tgz({"./control": b"Package: acme-tools\nVersion: 1.9-3\n"
                                              b"Source: feeds/base/package/utils/acme\n"})}))
    (ipk / "broken_1_arm.deb").write_bytes(b"!<arch>\n" + b"x/".ljust(48) + b"-60".ljust(10) + b"`\n")
    (ipk / "junk_1_arm.deb").write_bytes(b"not a package at all")
    kb2 = tmp_path / "kb2.json"
    assert main(["kb", "build", str(ipk), "-o", str(kb2)]) == 0
    got = [(e["name"], e["version"], e["type"], e.get("source")) for e in known_files.load(kb2)["files"].values()]
    assert got == [("acme-tools", "1.9-3", "opkg", "acme")], got  # opkg's Source is the source tree's path
    # a directory with anything besides packages is a tree for the scanner, not a package pool
    (pool / "notes.txt").write_text("x")
    assert known_files.package_files(pool) == []


def test_a_package_known_by_hash_does_not_take_unlisted_files_of_its_source(tmp_path: Path):
    """acme-hex (source busybox) is known by its file's hash; a busybox binary beside it is not in the
    database. Its own banner names busybox: it stays busybox, it does not become acme-hex."""
    db = {"format": known_files.FORMAT, "files": {}}
    import hashlib
    db["files"][hashlib.sha256(ACMETOOL).hexdigest()] = {"name": "acme-hex", "version": "1:1.36.1-6acme3", "type": "deb",
                                                         "source": "busybox"}
    product = tmp_path / "p.tar"
    _tar(product, {"/usr/bin/acme-hex": ACMETOOL,
                   "/bin/busybox": ELF + b"\x00BusyBox v1.36.1 (2024-01-01)\x00" + bytes(600)})
    r = scan(product, tmp_path / "w", isolate=False, known_files=db)
    hexc = next(c for c in r.components if any(f.endswith("/acme-hex") for f in c.files))
    assert hexc.name == "acme-hex" and not any(f.endswith("/busybox") for f in hexc.files), hexc.files


def test_hostile_packages_fail_fast_and_bad_databases_are_refused(tmp_path: Path):
    """A package whose data tar declares a 8 GiB long-name header is refused without reading it; a database
    entry without a name is refused at load; a scan given such a database leaves no work directory behind."""
    import gzip
    import io
    import time

    import pytest
    hdr = bytearray(512)
    hdr[0:13] = b"././@LongLink"
    hdr[100:107] = b"0000644"
    hdr[124:136] = b"%011o\x00" % (8 << 30)
    hdr[156:157] = b"L"
    hdr[257:263] = b"ustar "
    hdr[148:156] = b" " * 8
    hdr[148:156] = b"%06o\x00 " % sum(hdr)
    def tgz(files: dict[str, bytes]) -> bytes:
        import tarfile
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return gzip.compress(raw.getvalue(), mtime=0)
    out = b"!<arch>\n"
    for name, data in ((b"debian-binary", b"2.0\n"), (b"control.tar.gz", tgz({"./control": b"Package: x\nVersion: 1\n"})),
                       (b"data.tar.gz", gzip.compress(bytes(hdr) + bytes(2048), mtime=0))):
        out += name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) \
            + str(len(data)).encode().ljust(10) + b"`\n" + data + (b"\n" if len(data) % 2 else b"")
    pkg = tmp_path / "x_1_amd64.deb"
    pkg.write_bytes(out)
    t0 = time.time()
    with pytest.raises(Exception):
        known_files.learn_package(pkg, known_files.empty())
    assert time.time() - t0 < 5
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"format": known_files.FORMAT, "files": {"ab" * 32: {"version": "1"}}}), encoding="utf-8")
    with pytest.raises(ValueError):
        known_files.load(bad)
    outdir = tmp_path / "o" / "out"
    outdir.parent.mkdir()
    _tar(tmp_path / "p.tar", {"/opt/bin/tool": ACMETOOL})
    assert main(["scan", str(tmp_path / "p.tar"), "-o", str(outdir), "--known-files", str(bad), "--no-isolate"]) == 2
    assert not any(p.name.startswith("firmbom-") for p in outdir.parent.iterdir())


def test_symlinks_a_package_installs(tmp_path: Path):
    """Symlinks name a package beside content of its source identified by hash (release from there), or when
    they point at identified files; a lone symlink in an image of unknown origin names nothing."""
    import hashlib
    db = known_files.empty()
    known_files._add(db["files"], hashlib.sha256(ACMETOOL).hexdigest(),
                     {"name": "acme-tool-9", "version": "9.1-2", "type": "deb", "source": "acme-9"}, "acmetool-9")
    for v in ("9.1-1", "9.1-2"):  # unchanged across two releases: the release comes from the binary
        known_files._add(db.setdefault("links", {}), known_files.link_key("usr/bin/acmetool", "acmetool-9"),
                         {"name": "acme-tool", "version": v, "type": "deb", "source": "acme-9"})
    known_files._add(db["links"], known_files.link_key("usr/bin/acme", "acmetool"),
                     {"name": "acme-defaults", "version": "1.0", "type": "deb", "source": "acme-defaults"})
    known_files._add(db["links"], known_files.link_key("usr/bin/vi", "acmetool"),
                     {"name": "acme-vi", "version": "2.0", "type": "deb", "source": "acme-vi"})
    import io as _io
    import tarfile

    def tar_with_links(path: Path, files: dict[str, bytes], links: dict[str, str]) -> Path:
        with tarfile.open(path, "w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name.lstrip("/"))
                info.size = len(data)
                t.addfile(info, _io.BytesIO(data))
            for name, target in links.items():
                info = tarfile.TarInfo(name.lstrip("/"))
                info.type, info.linkname = tarfile.SYMTYPE, target
                t.addfile(info)
        return path

    img = tar_with_links(tmp_path / "img.tar", {"/usr/bin/acmetool-9": ACMETOOL},
                         {"/usr/bin/acmetool": "acmetool-9", "/usr/bin/acme": "acmetool"})
    r = scan(img, tmp_path / "w", isolate=False, known_files=db)
    got = sorted((c.name, c.version) for c in r.components if c.properties.get("firmbom:identity_basis") == "known-file hash")
    assert got == [("acme-defaults", "1.0"), ("acme-tool", "9.1-2"), ("acme-tool-9", "9.1-2")], got
    lone = tar_with_links(tmp_path / "lone.tar", {"/etc/acme.conf": b"x" * 300}, {"/usr/bin/vi": "acmetool"})
    r = scan(lone, tmp_path / "w2", isolate=False, known_files=db)
    assert not any(c.name == "acme-vi" for c in r.components)
    # a link more than MAX_ALTERNATIVES releases install is stored as "ambiguous": it names nothing, and the scan
    # goes on (a history database has such links)
    key = known_files.link_key("usr/bin/acme", "acmetool")
    for i in range(known_files.MAX_ALTERNATIVES + 1):
        known_files._add(db["links"], key, {"name": "acme-defaults", "version": f"1.{i}", "type": "deb",
                                            "source": "acme-defaults"})
    assert db["links"][key] == known_files.AMBIGUOUS
    r = scan(img, tmp_path / "w3", isolate=False, known_files=db)
    got = sorted((c.name, c.version) for c in r.components if c.properties.get("firmbom:identity_basis") == "known-file hash")
    assert got == [("acme-tool", "9.1-2"), ("acme-tool-9", "9.1-2")], got


def test_file_times_pick_among_releases_with_the_same_bytes(tmp_path: Path):
    """Releases 1.0 and 2.0 of acme-scripts install the same script; each build stamps its files with its own
    date. The image's file time names the release (from a tar or an extracted tree); a tree whose times were
    reset names only the package."""
    import gzip
    import io
    import os
    import tarfile

    script = b"#!/bin/sh\n" + b"echo acme\n" * 40
    stamps = {"1.0": 1_700_000_000, "2.0": 1_760_000_000}

    def tgz(files: dict[str, bytes], mtime: int) -> bytes:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size, info.mtime = len(data), mtime
                t.addfile(info, io.BytesIO(data))
        return gzip.compress(raw.getvalue(), mtime=0)

    pool = tmp_path / "pool"
    pool.mkdir()
    for v, when in stamps.items():
        out = b"!<arch>\n"
        for name, data in ((b"debian-binary", b"2.0\n"),
                           (b"control.tar.gz", tgz({"./control": f"Package: acme-scripts\nVersion: {v}\n".encode()}, when)),
                           (b"data.tar.gz", tgz({"./usr/bin/acme-run": script}, when))):
            out += (name + b"/").ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) \
                + str(len(data)).encode().ljust(10) + b"`\n" + data + (b"\n" if len(data) % 2 else b"")
        (pool / f"acme-scripts_{v}_all.deb").write_bytes(out)
    kb = tmp_path / "kb.json"
    assert main(["kb", "build", str(pool), "-o", str(kb)]) == 0
    db = known_files.load(kb)

    def owner(img: Path, work: str):
        got = [c for c in scan(img, tmp_path / work, isolate=False, known_files=db).components
               if c.name == "acme-scripts"]
        assert len(got) == 1, got
        return got[0]

    def image(name: str, mtime: int) -> Path:
        p = tmp_path / name
        with tarfile.open(p, "w") as t:
            info = tarfile.TarInfo("usr/bin/acme-run")
            info.size, info.mtime = len(script), mtime
            t.addfile(info, io.BytesIO(script))
        return p

    for v, when in stamps.items():
        c = owner(image(f"img-{v}.tar", when), f"w-{v}")
        assert c.version == v and "firmbom:release_basis" in c.properties, (v, c.version, c.properties)
    reset = owner(image("reset.tar", 1_234_567_890), "w-reset")
    assert reset.version is None and reset.properties["firmbom:possible_versions"] == "1.0, 2.0"
    assert "firmbom:release_basis" not in reset.properties
    tree = tmp_path / "rootfs"
    (tree / "usr" / "bin").mkdir(parents=True)
    (tree / "usr" / "bin" / "acme-run").write_bytes(script)
    os.utime(tree / "usr" / "bin" / "acme-run", (stamps["1.0"], stamps["1.0"]))
    assert owner(tree, "w-tree").version == "1.0"

def _stamped_tar(path: Path, files: dict[str, tuple[bytes, int]]) -> Path:
    import io
    import tarfile
    with tarfile.open(path, "w") as t:
        for name, (data, mtime) in files.items():
            info = tarfile.TarInfo(name.lstrip("/"))
            info.size, info.mtime = len(data), mtime
            t.addfile(info, io.BytesIO(data))
    return path


def test_file_times_that_contradict_the_only_recorded_release(tmp_path: Path):
    """The database knows acme-scripts 1.0 (built at A). The image has the same bytes stamped B, and its other
    files show it keeps build stamps: the bytes are acme-scripts', the release is one the database lacks, so
    none is named. A tree whose times were reset (one time everywhere) says nothing: 1.0 stands."""
    import hashlib
    script = b"#!/bin/sh\n" + b"echo acme\n" * 40
    db = known_files.empty()
    known_files._add(db["files"], hashlib.sha256(script).hexdigest(),
                     {"name": "acme-scripts", "version": "1.0", "type": "deb", "mtime": 1_700_000_000}, "acme-run")
    others = {f"/usr/share/acme/f{i}": (b"data %d\n" % i, 1_600_000_000 + i * 90_000) for i in range(10)}

    def owner(img: Path, work: str):
        got = [c for c in scan(img, tmp_path / work, isolate=False, known_files=db).components if c.name == "acme-scripts"]
        assert len(got) == 1, got
        return got[0]

    kept = owner(_stamped_tar(tmp_path / "kept.tar", {"/usr/bin/acme-run": (script, 1_760_000_000), **others}), "w1")
    assert kept.version is None and kept.properties["firmbom:recorded_versions"] == "1.0", (kept.version, kept.properties)
    same = owner(_stamped_tar(tmp_path / "same.tar", {"/usr/bin/acme-run": (script, 1_700_000_000), **others}), "w2")
    assert same.version == "1.0"
    reset = {k: (v, 1_760_000_000) for k, (v, _) in others.items()}
    flat = owner(_stamped_tar(tmp_path / "flat.tar", {"/usr/bin/acme-run": (script, 1_760_000_000), **reset}), "w3")
    assert flat.version == "1.0"


def test_a_one_stamp_image_rules_out_releases_built_after_it(tmp_path: Path):
    """An image whose files all carry its build time T (a squashfs made with a fixed time). The database knows
    acme-core 1.0 (built before T) and acme-web only at 3.0, a rebuild made after T of the same bytes: those
    bytes were installed by an earlier release the database lacks, so acme-web is named without a release.
    Where most known files are older than every build recorded for them (a fixed constant older than the
    packages), the times are not trusted and releases stand."""
    import hashlib
    t_img = 1_727_000_000
    core = {f"/usr/lib/libacme{i}.so": b"\x7fELF acme core %d " % i + bytes(200) for i in range(3)}
    web = b"#!/bin/sh\n" + b"echo acme web\n" * 40
    db = known_files.empty()
    for p, data in core.items():
        known_files._add(db["files"], hashlib.sha256(data).hexdigest(),
                         {"name": "acme-core", "version": "1.0", "type": "opkg", "mtime": t_img - 30 * 86400},
                         p.rsplit("/", 1)[-1])
    known_files._add(db["files"], hashlib.sha256(web).hexdigest(),
                     {"name": "acme-web", "version": "3.0", "type": "opkg", "mtime": t_img + 300 * 86400}, "acme-web")

    def comps(stamp: int, work: str) -> dict:
        img = _stamped_tar(tmp_path / f"{work}.tar", {**{p: (d, stamp) for p, d in core.items()},
                                                      "/usr/bin/acme-web": (web, stamp)})
        return {c.name: c for c in scan(img, tmp_path / work, isolate=False, known_files=db).components
                if c.name.startswith("acme-")}

    got = comps(t_img, "w1")
    assert got["acme-core"].version == "1.0"
    assert got["acme-web"].version is None and got["acme-web"].properties["firmbom:recorded_versions"] == "3.0"
    old = comps(1_520_598_896, "w2")  # every known file older than its builds: a constant, not a build time
    assert old["acme-core"].version == "1.0" and old["acme-web"].version == "3.0"


def test_a_package_known_by_hash_takes_no_unlisted_binary_of_its_name(tmp_path: Path):
    """busybox is known by the hash of /bin/busybox, release undecided (two recorded). An unlisted BusyBox
    binary elsewhere states 1.36.1: it is a component of its own, and the version is not given to the one
    known by hash."""
    import hashlib
    bb = ELF + b"\x00acme busybox build\x00" + bytes(600)
    db = known_files.empty()
    for v in ("1:1.30.1-1", "1:1.30.1-2"):
        known_files._add(db["files"], hashlib.sha256(bb).hexdigest(), {"name": "busybox", "version": v, "type": "deb"},
                         "busybox")
    product = tmp_path / "p.tar"
    _tar(product, {"/bin/busybox": bb, "/opt/rescue/bin/busybox": ELF + b"\x00BusyBox v1.36.1 (2024-01-01)\x00" + bytes(600)})
    r = scan(product, tmp_path / "w", isolate=False, known_files=db)
    known = next(c for c in r.components if any(f.endswith("p.tar/bin/busybox") for f in c.files))
    assert known.version is None and not any("/opt/rescue/" in f for f in known.files), (known.version, known.files)

def _deb(control: bytes, files: dict[str, bytes]) -> bytes:
    import gzip
    import io
    import tarfile

    def tgz(fs: dict[str, bytes]) -> bytes:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as t:
            for name, data in fs.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return gzip.compress(raw.getvalue(), mtime=0)

    out = b"!<arch>\n"
    for name, data in ((b"debian-binary", b"2.0\n"), (b"control.tar.gz", tgz({"./control": control})),
                       (b"data.tar.gz", tgz(files))):
        out += (name + b"/").ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) \
            + str(len(data)).encode().ljust(10) + b"`\n" + data + (b"\n" if len(data) % 2 else b"")
    return out


def test_build_ids_from_debug_packages_indexes_and_binaries(tmp_path: Path):
    """Build IDs name a package three ways: a Packages index of debug packages (Build-Ids field), the
    .build-id paths of a -dbg package, and the build-ID note of an ELF file a package installs. A scan then
    names an ELF file by its build ID even when its bytes were never seen."""
    import lzma

    from firmbom.analyze.elf import elf_facts
    fix = Path(__file__).parent / "fixtures" / "binfmt"
    bid_lib = elf_facts(fix / "libtiny.so.1")["build_id"]
    bid_exe = elf_facts(fix / "tinyexe")["build_id"]
    bid_pkg = elf_facts(fix / "mipsbe32")["build_id"]  # big-endian: its note is read too
    assert len({bid_lib, bid_exe, bid_pkg}) == 3
    index = tmp_path / "Packages.xz"
    index.write_bytes(lzma.compress(
        f"Package: libacmetiny1-dbgsym\nSource: acme-tiny\nVersion: 1:2.4-1ubuntu3\nArchitecture: amd64\n"
        f"Build-Ids: {bid_lib} {'cd' * 20}\nFilename: pool/main/a/acme-tiny/libacmetiny1-dbgsym_2.4-1ubuntu3_amd64.ddeb\n\n"
        f"Package: acme-docs\nVersion: 1.0\n\n".encode()))
    assert known_files.is_package_index(index)
    pool = tmp_path / "pool"
    pool.mkdir()
    (pool / "libacmekrb-dbg_1.20-6_amd64.deb").write_bytes(_deb(
        b"Package: libacmekrb-dbg\nSource: acmekrb\nVersion: 1.20-6\nDepends: libacmekrb5-3 (= 1.20-6)\n",
        {f"./usr/lib/debug/.build-id/{bid_exe[:2]}/{bid_exe[2:]}.debug": b"\x7fELF" + bytes(300)}))
    (pool / "acme-tool_3.0-1_amd64.deb").write_bytes(_deb(
        b"Package: acme-tool\nVersion: 3.0-1\n", {"./usr/bin/acme-tool": (fix / "mipsbe32").read_bytes()}))
    kb = tmp_path / "kb.json"
    assert main(["kb", "build", str(index), str(pool), "-o", str(kb), "--namespace", "ubuntu"]) == 0
    db = known_files.load(kb)
    got = {b: (e["name"], e["version"], e.get("namespace")) for b, e in db["build_ids"].items()}
    assert got[bid_lib] == ("libacmetiny1", "1:2.4-1ubuntu3", "ubuntu")   # -dbgsym: its binary package
    assert got[bid_exe] == ("acmekrb", "1.20-6", "ubuntu")                 # -dbg of several: the source
    assert got[bid_pkg] == ("acme-tool", "3.0-1", "ubuntu")                # the package's own ELF file
    product = tmp_path / "product.tar"
    # the bytes differ from anything recorded (a byte appended): only the build ID matches
    _tar(product, {"/usr/lib/libtiny.so.1": (fix / "libtiny.so.1").read_bytes() + b"\0",
                   "/usr/bin/tinyexe": (fix / "tinyexe").read_bytes() + b"\0"})
    r = scan(product, tmp_path / "w", isolate=False, known_files=db)
    names = {f.rsplit("/", 1)[-1]: (c.name, c.version, c.purl) for c in r.components for f in c.files
             if c.properties.get("firmbom:identity_basis") == "known-file hash"}
    assert names["libtiny.so.1"][:2] == ("libacmetiny1", "1:2.4-1ubuntu3"), names
    assert names["libtiny.so.1"][2].startswith("pkg:deb/ubuntu/libacmetiny1@"), names
    assert names["tinyexe"][:2] == ("acmekrb", "1.20-6"), names