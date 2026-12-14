"""What a known-file pack claim may add beside what the image itself states: the image's package database owns its
files and names its packages, its os-release names the distribution, and a bundled web asset is no package."""

from __future__ import annotations

import hashlib
from pathlib import Path

from firmbom.knowledge import known_files
from firmbom.model import Candidate, Evidence
from firmbom.scan import scan

from test_build_paths import _tar
from test_known_files import ELF

TOOL = ELF + b"\x00acme tool\x00" + bytes(600)
LIB = ELF + b"\x00acme library\x00" + bytes(600)
OTHER = ELF + b"\x00acme extras\x00" + bytes(600)
JQ = b"/* acme-cookie plugin 1.4.1 */\n" + b"jQuery.cookie = function () { return 1; };\n" * 8
PY_A = b"# acme tool helper\n" + b"def run():\n    return 1\n" * 8
PY_B = b"# acme tool second helper\n" + b"def stop():\n    return 2\n" * 8
STATUS = ("Package: acme-tools\nVersion: 1.9-3\nArchitecture: arm64\nStatus: install ok installed\n\n"
          "Package: libacme\nVersion: 2.0-1\nArchitecture: arm64\nStatus: install ok installed\n")


def _rec(name: str, version: str, ptype: str = "deb", ns: str = "debian", file: str = "") -> dict:
    return {"name": name, "version": version, "type": ptype, "namespace": ns, "file": file}


def _db(entries: dict[bytes, dict]) -> dict:
    db = known_files.empty()
    for data, rec in entries.items():
        db["files"][hashlib.sha256(data).hexdigest()] = rec
    return db


def _versions(res) -> dict[str, list]:
    out: dict[str, list] = {}
    for c in res.components:
        out.setdefault(c.name, []).append(c.version)
    return out


def _dpkg_image(path: Path, extra: dict[str, bytes] | None = None) -> None:
    _tar(path, {"/usr/bin/acmetool": TOOL, "/usr/lib/libacme.so.1": LIB, "/usr/bin/acme-extra": OTHER,
                "/var/lib/dpkg/status": STATUS.encode(),
                "/var/lib/dpkg/info/acme-tools.list": b"/usr/bin/acmetool\n",
                "/var/lib/dpkg/info/libacme.list": b"/usr/lib/libacme.so.1\n/usr/bin/acme-extra\n",
                **(extra or {})})


def test_a_claim_for_a_package_the_database_names_is_no_second_component(tmp_path: Path):
    img = tmp_path / "db.tar"
    _dpkg_image(img)
    # two releases install these bytes: the pack knows the package, not the release
    db = _db({TOOL: {"alternatives": [_rec("acme-tools", "1.9-3", file="acmetool"),
                                      _rec("acme-tools", "1.9-4", file="acmetool")]}})
    claims = known_files.candidates(scan(img, tmp_path / "w0", isolate=False).tree.nodes, db)
    assert [(c.name, c.version) for c in claims] == [("acme-tools", None)]  # the claim exists ...
    res = scan(img, tmp_path / "w", isolate=False, known_files=db)
    assert _versions(res)["acme-tools"] == ["1.9-3"]  # ... and is folded into the database's component
    owner = next(c for c in res.components if c.name == "acme-tools")
    assert any(e.method == "pack-claim" for e in owner.evidence)


def test_a_file_the_database_assigns_is_not_taken_by_another_package(tmp_path: Path):
    img = tmp_path / "db.tar"
    _dpkg_image(img)
    # the bytes of /usr/bin/acme-extra (libacme's in the image's database) are recorded for another package
    db = _db({OTHER: _rec("acme-extras", "5.0", file="acme-extra")})
    res = scan(img, tmp_path / "w", isolate=False, known_files=db)
    assert "acme-extras" not in _versions(res)
    assert _versions(res)["libacme"] == ["2.0-1"]


def test_a_file_no_database_lists_still_names_its_package(tmp_path: Path):
    img = tmp_path / "db.tar"
    _dpkg_image(img, {"/usr/bin/acme-unlisted": OTHER + b"1"})
    db = _db({OTHER + b"1": _rec("acme-extras", "5.0", file="acme-unlisted")})
    res = scan(img, tmp_path / "w", isolate=False, known_files=db)
    assert _versions(res)["acme-extras"] == ["5.0"]


def test_a_claim_of_another_distribution_family_is_dropped(tmp_path: Path):
    entries = {TOOL: _rec("acme-tools", "1.9-3", file="acmetool"),
               LIB: _rec("libacme-apk", "2.0-r1", "apk", "alpine", "libacme.so.1")}
    debian = tmp_path / "debian.tar"
    _tar(debian, {"/etc/os-release": b"ID=debian\nVERSION_ID=9\n", "/usr/bin/acmetool": TOOL,
                  "/usr/lib/libacme.so.1": LIB})
    got = _versions(scan(debian, tmp_path / "w1", isolate=False, known_files=_db(entries)))
    assert got.get("acme-tools") == ["1.9-3"] and "libacme-apk" not in got
    # the same files on an image that states no distribution: both packs name what they know
    bare = tmp_path / "bare.tar"
    _tar(bare, {"/usr/bin/acmetool": TOOL, "/usr/lib/libacme.so.1": LIB})
    got = _versions(scan(bare, tmp_path / "w2", isolate=False, known_files=_db(entries)))
    assert got.get("acme-tools") == ["1.9-3"] and got.get("libacme-apk") == ["2.0-r1"]
    # ... and on an Alpine one the apk pack is the right one
    alpine = tmp_path / "alpine.tar"
    _tar(alpine, {"/etc/os-release": b"ID=alpine\nVERSION_ID=3.20\n", "/usr/bin/acmetool": TOOL,
                  "/usr/lib/libacme.so.1": LIB})
    got = _versions(scan(alpine, tmp_path / "w3", isolate=False, known_files=_db(entries)))
    assert got.get("libacme-apk") == ["2.0-r1"] and "acme-tools" not in got


def test_one_bundled_web_asset_is_no_package_but_a_program_or_two_scripts_are(tmp_path: Path):
    img = tmp_path / "web.tar"
    _tar(img, {"/www/js/jquery.cookie.js": JQ, "/usr/bin/acmetool": TOOL,
               "/usr/lib/python3/acme/a.py": PY_A, "/usr/lib/python3/acme/b.py": PY_B})
    db = _db({JQ: _rec("acme-webui", "22.0", file="jquery.cookie.js"),
              TOOL: _rec("acme-tools", "1.9-3", file="acmetool"),
              PY_A: _rec("acme-py", "3.1", file="a.py"), PY_B: _rec("acme-py", "3.1", file="b.py")})
    got = _versions(scan(img, tmp_path / "w", isolate=False, known_files=db))
    assert "acme-webui" not in got
    assert got["acme-tools"] == ["1.9-3"] and got["acme-py"] == ["3.1"]


def _cand(name: str, version: str | None, ptype: str, files: list[str], method: str = "known-file") -> Candidate:
    return Candidate(name=name, version=version, purl_type=ptype, files=files, owns_files=True,
                     evidence=[Evidence(method, "", f, None, 0.9) for f in files])


def test_reconcile_folds_a_versionless_claim_into_a_versioned_name_across_namespaces():
    named = Candidate(name="Acme_Zip", version="6.0", purl_type="generic", files=["r/usr/bin/acmezip"])
    claim = _cand("acme-zip", None, "deb", ["r/usr/bin/zipgrep"])
    kept, log = known_files.reconcile_claims([claim], [named], ecosystems=set(), native=set(), symlinks=set())
    assert kept == [] and log == {"named-already": ["deb/acme-zip"]}
    assert [e.method for e in named.evidence] == ["pack-claim"]
    # a claim that carries a version is a different statement and stays (the composer weighs it)
    claim = _cand("acme-zip", "6.0-21", "deb", ["r/usr/bin/zipgrep", "r/usr/bin/zipnote"])
    kept, log = known_files.reconcile_claims([claim], [named], ecosystems=set(), native={"r/usr/bin/zipgrep"},
                                             symlinks=set())
    assert kept == [claim] and not log


def test_reconcile_keeps_the_claim_files_the_database_does_not_assign():
    db = Candidate(name="acme-base", version="1", purl_type="deb", files=["r/etc/a"], owns_files=True,
                   evidence=[Evidence("package-db:dpkg", "", None, None, 0.95)])
    claim = _cand("acme-more", "2", "deb", ["r/etc/a", "r/usr/bin/more"])
    kept, log = known_files.reconcile_claims([claim], [db], ecosystems={"deb"}, native={"r/usr/bin/more"},
                                             symlinks=set())
    assert kept == [claim] and claim.files == ["r/usr/bin/more"]
    assert [e.location for e in claim.evidence] == ["r/usr/bin/more"]


def test_reconcile_compares_distribution_types_only():
    # an npm or pypi claim says nothing about the distribution: a Debian image keeps it; an apk claim it drops
    npm = _cand("acme-widget", "4.2.0", "npm", ["r/usr/lib/node_modules/acme-widget/index.js", "r/usr/lib/a.node"])
    apk = _cand("libacme", "2.0-r1", "apk", ["r/usr/lib/libacme.so.1"])
    kept, log = known_files.reconcile_claims([npm, apk], [], ecosystems={"deb"}, native={"r/usr/lib/a.node",
                                             "r/usr/lib/libacme.so.1"}, symlinks=set())
    assert kept == [npm] and log == {"another-distribution": ["apk/libacme"]}