"""firmbom.knowledge.distro_pool: the package pipeline behind a known-file database, on synthetic .deb files (no network).

The packages are invented (acme-tools, acme-lib); the mirror is a dict of URL -> bytes.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import tarfile
from pathlib import Path

import pytest

from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import known_files as kf

BASE = "https://mirror.test/debian"
SECURITY = "https://mirror.test/security"
POPCON_URL = "https://mirror.test/popcon/by_inst.gz"
TOOL = b"\x11" * 40
LIB = b"\x22" * 40


@pytest.fixture(autouse=True)
def _test_mirrors(monkeypatch):
    monkeypatch.setitem(dp.MIRRORS["debian"], "base", BASE)
    monkeypatch.setitem(dp.MIRRORS["debian"], "security", SECURITY)
    monkeypatch.setitem(dp.POPCON, "debian", POPCON_URL)
    monkeypatch.setattr(dp, "REJECT_PAUSE_S", 0.0)


def _elf(build_id: bytes, body: bytes = b"") -> bytes:
    """A little-endian ELF header, a GNU build-ID note near the start, and padding (over 256 bytes)."""
    head = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 48
    note = (b"\x04\x00\x00\x00" + bytes([len(build_id)]) + b"\x00\x00\x00" + b"\x03\x00\x00\x00"
            + b"GNU\x00" + build_id)
    data = head + note + body
    return data + b"\x00" * max(0, 320 - len(data))


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}".encode() + b"`\n"
        out += data + (b"\n" if len(data) % 2 else b"")
    return bytes(out)


def _tar_xz(files: list[tuple[str, bytes]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1700000000
            t.addfile(info, io.BytesIO(data))
    return lzma.compress(raw.getvalue())


def make_deb(package: str, version: str, source: str, files: list[tuple[str, bytes]], arch: str = "amd64") -> bytes:
    control = (f"Package: {package}\nVersion: {version}\nArchitecture: {arch}\nSource: {source}\n"
               f"Maintainer: Nobody <nobody@example.invalid>\nDescription: synthetic\n").encode()
    return _ar([("debian-binary", b"2.0\n"),
                ("control.tar.xz", _tar_xz([("./control", control)])),
                ("data.tar.xz", _tar_xz([("./" + n.lstrip("/"), d) for n, d in files]))])


def packages_entry(package: str, version: str, source: str, filename: str, deb: bytes, priority: str = "optional",
                   arch: str = "amd64") -> str:
    return (f"Package: {package}\nVersion: {version}\nArchitecture: {arch}\nPriority: {priority}\n"
            f"Source: {source}\nFilename: {filename}\nSize: {len(deb)}\n"
            f"SHA256: {hashlib.sha256(deb).hexdigest()}\nDescription: synthetic\n\n")


def clearsigned(release: bytes) -> bytes:
    return (b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + release +
            b"-----BEGIN PGP SIGNATURE-----\nnot checked\n-----END PGP SIGNATURE-----\n")


class Mirror:
    """A fake mirror: URL -> bytes. Records the URLs asked for; a missing URL is a permanent HTTP 404."""

    def __init__(self, files: dict[str, bytes]):
        self.files = dict(files)
        self.asked: list[str] = []

    def __call__(self, url: str, dest: Path) -> tuple[str, int]:
        self.asked.append(url)
        if url not in self.files:
            raise dp.FetchError(f"{url}: HTTP 404", permanent=True)
        data = self.files[url]
        dest.write_bytes(data)
        return hashlib.sha256(data).hexdigest(), len(data)


def debian_suite(root: str, suite: str, rows: list[tuple[str, str, str, bytes]]) -> dict[str, bytes]:
    """InRelease, Release and Packages.xz (main, amd64) of a suite, and its .deb files, for (name, version, source, deb)."""
    entries = "".join(packages_entry(p, v, s, f"pool/main/x/{p}/{p}_{v}_amd64.deb", d) for p, v, s, d in rows)
    index = lzma.compress(entries.encode())
    release = (f"Origin: Test\nSuite: {suite}\nComponents: main\nSHA256:\n"
               f" {hashlib.sha256(index).hexdigest()} {len(index)} main/binary-amd64/Packages.xz\n").encode()
    out = {f"{root}/dists/{suite}/InRelease": clearsigned(release),
           f"{root}/dists/{suite}/main/binary-amd64/Packages.xz": index}
    for p, v, _s, d in rows:
        out[f"{root}/pool/main/x/{p}/{p}_{v}_amd64.deb"] = d
    return out


def _popcon(tmp_path: Path, names: list[str]) -> bytes:
    body = "#rank name inst\n" + "".join(f"{i + 1} {n} 1 1 1 1 1 (x)\n" for i, n in enumerate(names))
    return gzip.compress(body.encode())


def _cfg(tmp_path: Path, name: str, budget: int = 10, pockets=("base",)) -> dp.Config:
    return dp.Config(distro="debian", release="testrel", arch="amd64", budget=budget,
                     state_dir=tmp_path / name, output=tmp_path / f"{name}.json", pockets=tuple(pockets), workers=2)


def _one_pkg_deb(name: str, version: str, bid: bytes, body: bytes = b"") -> bytes:
    return make_deb(name, version, name, [(f"/usr/bin/{name}", _elf(bid, body))])


def _world(tmp_path: Path, rows, popcon_names) -> dict[str, bytes]:
    urls = debian_suite(BASE, "testrel", rows)
    urls[POPCON_URL] = _popcon(tmp_path, popcon_names)
    return urls


def test_release_body_is_the_clearsigned_text():
    release = b"Suite: x\nSHA256:\n aa 1 main/Packages\n"
    signed = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n- " + release + \
        b"-----BEGIN PGP SIGNATURE-----\nAAAA\n-----END PGP SIGNATURE-----\n"
    assert dp.release_body(signed) == release
    assert dp.release_sha256(b"SHA256:\n " + b"a" * 64 + b" 3 main/binary-amd64/Packages.xz\n") == \
        {"main/binary-amd64/Packages.xz": ("a" * 64, 3)}


def test_index_failing_its_release_hash_is_not_used(tmp_path):
    deb = _one_pkg_deb("acme-tools", "1.0", b"\xaa" * 20)
    urls = _world(tmp_path, [("acme-tools", "1.0", "acme-tools", deb)], ["acme-tools"])
    urls[f"{BASE}/dists/testrel/main/binary-amd64/Packages.xz"] = b"tampered"
    cfg = _cfg(tmp_path, "badidx")
    with pytest.raises(RuntimeError, match="no package indexes usable"):
        dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert not cfg.output.exists()


def test_deb_whose_bytes_differ_from_the_index_is_rejected(tmp_path):
    deb = _one_pkg_deb("acme-tools", "1.0", b"\xaa" * 20)
    urls = _world(tmp_path, [("acme-tools", "1.0", "acme-tools", deb)], ["acme-tools"])
    urls[f"{BASE}/pool/main/x/acme-tools/acme-tools_1.0_amd64.deb"] = deb + b"x"  # index unchanged
    cfg = _cfg(tmp_path, "rej")
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.rejected == 1 and rep.done_now == 0
    db = kf.load(cfg.output)
    assert db["files"] == {} and not db.get("build_ids")
    assert list((cfg.state_dir / "tmp").iterdir()) == []  # the download is deleted


def test_rerun_skips_packages_already_done(tmp_path):
    d1 = _one_pkg_deb("acme-tools", "1.0", b"\xaa" * 20)
    d2 = _one_pkg_deb("acme-lib", "2.0", b"\xbb" * 20)
    rows = [("acme-tools", "1.0", "acme-tools", d1), ("acme-lib", "2.0", "acme-lib", d2)]
    urls = _world(tmp_path, rows, ["acme-tools", "acme-lib"])
    state = tmp_path / "resume"
    first = dp.run(dp.Config("debian", "testrel", "amd64", 1, state, tmp_path / "r1.json", ("base",), 2),
                   Mirror(urls), log=lambda m: None)
    assert first.done_now == 1
    m = Mirror(urls)
    second = dp.run(dp.Config("debian", "testrel", "amd64", 2, state, tmp_path / "r2.json", ("base",), 2),
                    m, log=lambda m_: None)
    assert [u for u in m.asked if u.endswith(".deb")] == [f"{BASE}/pool/main/x/acme-lib/acme-lib_2.0_amd64.deb"]
    assert second.done_before == 1 and second.done_now == 1
    assert set(kf.load(tmp_path / "r2.json")["build_ids"]) == {(b"\xaa" * 20).hex(), (b"\xbb" * 20).hex()}


def test_repeated_download_failures_stop_the_run_cleanly(tmp_path):
    rows = [(f"acme-{i}", "1.0", f"acme-{i}", _one_pkg_deb(f"acme-{i}", "1.0", bytes([i + 1]) * 20))
            for i in range(12)]
    urls = _world(tmp_path, rows, [r[0] for r in rows])
    for p, _v, _s, _d in rows:  # every package URL is missing: a permanent HTTP 404 each time
        urls.pop(f"{BASE}/pool/main/x/{p}/{p}_1.0_amd64.deb")
    cfg = _cfg(tmp_path, "stop", budget=12)
    cfg.workers = 1
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.stopped and "consecutive" in rep.stopped
    assert rep.failed == dp.MAX_CONSECUTIVE_FAILURES
    assert dp.done_list(cfg.state_dir) == []
    assert kf.load(cfg.output)["files"] == {}


def test_same_inputs_give_identical_bytes(tmp_path):
    d1 = _one_pkg_deb("acme-tools", "1.0", b"\xaa" * 20)
    d2 = _one_pkg_deb("acme-lib", "2.0", b"\xbb" * 20)
    rows = [("acme-tools", "1.0", "acme-tools", d1), ("acme-lib", "2.0", "acme-lib", d2)]
    urls = _world(tmp_path, rows, ["acme-lib", "acme-tools"])
    outs = []
    for name in ("det-a", "det-b"):
        cfg = _cfg(tmp_path, name, budget=5)
        dp.run(cfg, Mirror(urls), log=lambda m: None)
        outs.append(cfg.output.read_bytes())
    assert outs[0] == outs[1]
    assert kf.load(tmp_path / "det-a.json")["files"]


def test_several_versions_sharing_a_file_keep_every_version(tmp_path, monkeypatch):
    blob = _elf(b"\xcc" * 20, b"\x01" * 8)
    old = make_deb("acme-tools", "1.0", "acme-tools", [("/usr/bin/acme-tool", blob)])
    new = make_deb("acme-tools", "1.1", "acme-tools", [("/usr/bin/acme-tool", blob)])
    urls = debian_suite(BASE, "testrel", [("acme-tools", "1.0", "acme-tools", old)])
    # the security pocket lists the newer version under its own suite
    sec = debian_suite(SECURITY, "testrel-security", [("acme-tools", "1.1", "acme-tools", new)])
    urls.update(sec)
    urls[POPCON_URL] = _popcon(tmp_path, ["acme-tools"])
    cfg = _cfg(tmp_path, "versions", budget=5, pockets=("base", "security"))
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.done_now == 2
    db = kf.load(cfg.output)
    rec = db["files"][hashlib.sha256(blob).hexdigest()]
    assert {a["version"] for a in rec["alternatives"]} == {"1.0", "1.1"}
    assert len(db["build_ids"][(b"\xcc" * 20).hex()]["alternatives"]) == 2


def test_selection_takes_priority_then_popcon_and_keeps_every_pocket(tmp_path):
    def item(name, prio, sha, pocket="base", version="1"):
        return dp.Item(name=name, version=version, arch="amd64", namespace="debian", pocket=pocket,
                       url="u", sha256=sha, size=1, priority=prio, source="", source_version=version, suite="s")

    items = [item("popular-extra", "extra", "1" * 64), item("libc-like", "required", "2" * 64),
             item("editor", "standard", "3" * 64), item("rare-standard", "standard", "4" * 64),
             item("important-one", "important", "5" * 64)]
    popcon = {"popular-extra": 1, "editor": 2, "rare-standard": 9}
    names, picked = dp.select(items, popcon, budget=4)
    assert names == ["libc-like", "important-one", "editor", "rare-standard"]
    assert [it.name for it in picked] == names
    upd = item("editor", "standard", "6" * 64, pocket="security", version="2")
    names, picked = dp.select(items + [upd], popcon, budget=3)
    assert {it.version for it in picked if it.name == "editor"} == {"1", "2"}


def test_popcon_ranks_and_index_paragraphs_keep_their_architecture(tmp_path):
    p = tmp_path / "by_inst.gz"
    p.write_bytes(gzip.compress(b"#rank name\n1 libc6 9\n2 zlib1g 8\n"))
    assert dp.parse_popcon(p) == {"libc6": 1, "zlib1g": 2}
    gz = tmp_path / "Packages.gz"
    gz.write_bytes(gzip.compress(packages_entry("docs", "1", "docs", "pool/docs.deb", b"d", arch="all").encode()))
    rows = list(dp.parse_packages(gz, "main/binary-amd64/Packages.gz"))
    assert len(rows) == 1 and rows[0]["Architecture"] == "all"  # load_indexes drops it: not the arch


def test_empty_200_body_is_retried_not_accepted(tmp_path, monkeypatch):
    bodies = [b"", b"payload"]

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(dp.urllib.request, "urlopen", lambda req, timeout: Resp(bodies.pop(0)))
    monkeypatch.setattr(dp.time, "sleep", lambda s: None)
    dest = tmp_path / "x.deb"
    got, n = dp.HttpFetcher(attempts=3)("https://mirror.test/x.deb", dest)
    assert n == len(b"payload") and got == hashlib.sha256(b"payload").hexdigest()
    assert dest.read_bytes() == b"payload"


def test_inflight_budget_lets_a_lone_large_package_through():
    b = dp._Budget(100)
    b.take(80)
    b.give(80)
    b.take(100)  # alone it may exceed the limit: nothing else is on disk
    b.give(100)
    assert b.used == 0
