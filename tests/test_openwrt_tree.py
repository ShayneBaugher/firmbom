"""OpenWrt pack tree builder: mirror enumeration, fetch verification and stop rules, deterministic output, loading an
extra pack, and the guards on the lookup. Invented names and bytes only; no network (the mirror is stubbed)."""

from __future__ import annotations

import http.client
import importlib.util
from pathlib import Path

import pytest

from firmbom.analyze import openwrt_index as owi
from firmbom.model import Candidate

from test_openwrt_index import (  # noqa: E402 - the synthetic world of the pack tests
    ARCH, CONT, ELF, OPENWRT_RELEASE, REL, build_stub_pack, fake_root, stub_world, write_pack,  # noqa: F401
)

_TOOL = Path(__file__).resolve().parents[1] / "tools" / "build_openwrt_index.py"
_spec = importlib.util.spec_from_file_location("build_openwrt_index", _TOOL)
bo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bo)


# --- enumeration --------------------------------------------------------------------------------------------------

LISTING = (
    '<a href="../">../</a><a href="19.07.10/">19.07.10/</a><a href="24.10.0-rc1/">24.10.0-rc1/</a>'
    '<a href="https://www.fastly.com/">fastly</a><a href="packages-24.10/">packages-24.10/</a>'
    '<a href="25.12.0/">25.12.0/</a><a href="faillogs-25.12/">faillogs/</a>'
)


def test_listing_keeps_relative_directories_only():
    assert bo.listed_dirs(LISTING) == ["19.07.10", "24.10.0-rc1", "25.12.0", "faillogs-25.12", "packages-24.10"]
    assert bo.listed_dirs(None) == []


def test_point_releases_exclude_candidates_and_other_names():
    names = [n for n in bo.listed_dirs(LISTING) if bo.is_release_dir(n)]
    assert names == ["19.07.10", "25.12.0"]


def test_latest_point_release_of_each_series():
    rels = ["17.01.0", "17.01.7", "18.06.9", "24.10.0", "24.10.8", "24.10.10", "25.12.6", "25.12.0"]
    assert bo.latest_per_series(rels) == ["17.01.7", "18.06.9", "24.10.10", "25.12.6"]  # 24.10.10 > 24.10.8


def test_releases_are_the_union_of_every_mirror_listing(monkeypatch, tmp_path: Path):
    listings = {
        "https://a.test": '<a href="19.07.10/">x</a><a href="25.12.6/">x</a>',
        "https://b.test": '<a href="17.01.7/">x</a><a href="25.12.6/">x</a><a href="25.12.6-rc1/">x</a>',
    }

    def fake(host, path, timeout):
        assert path == "/releases/"
        return 200, listings[host].encode()

    monkeypatch.setattr(bo, "_keepalive_get", fake)
    b = bo.Builder(tmp_path / "cache", fetcher=bo.Fetcher(tmp_path / "cache", hosts=("https://a.test", "https://b.test")))
    assert bo.list_releases(b) == ["17.01.7", "19.07.10", "25.12.6"]


def test_subtargets_and_arches_come_from_the_listings(tmp_path: Path):
    rel = REL
    fetch = _dir_fetch({
        f"{rel}/targets": ["x86", "ath79"],
        f"{rel}/targets/x86": ["64", "generic"],
        f"{rel}/targets/ath79": ["generic"],
        f"{rel}/packages": ["x86_64", "mips_24kc"],
    })
    b = bo.Builder(tmp_path / "cache", fetcher=fetch)
    assert b.list_subtargets(rel) == [("ath79", "generic"), ("x86", "64"), ("x86", "generic")]
    assert b.list_arches(rel) == ["mips_24kc", "x86_64"]


class _DirFetch:
    """Directory listings only: subdirs() answers from a table, everything else is absent."""

    def __init__(self, dirs):
        self.dirs = dirs
        self.errors: list[str] = []
        self.hosts = ()
        self.requests = 0
        self.bytes = 0

    def subdirs(self, rel):
        return sorted(self.dirs.get(rel.strip("/"), []))  # the mirror listing comes sorted, as Fetcher.subdirs does

    def get(self, rel, sha256=None, cache=True, optional=False):
        return None

    def get_text(self, rel, optional=False):
        return None


def _dir_fetch(dirs):
    return _DirFetch(dirs)


def test_in_tree_kmods_are_recognised_and_out_of_tree_kmods_are_not():
    assert bo.in_tree_kmod("kmod-acme-dummy", "5.15.167-1", "5.15.167")
    assert not bo.in_tree_kmod("kmod-acme-ext", "2.1-1", "5.15.167")
    assert not bo.in_tree_kmod("acme-tool", "5.15.167-1", "5.15.167")


def test_target_indexes_take_their_checksum_from_the_target_directory(tmp_path: Path):
    fetch, ipks = stub_world()
    digest = bo.sha256_hex(fetch.files[f"{REL}/targets/x86/64/kmods/5.15.167-1-abc/Packages.gz"])
    # the mirror lists the kmods index under the target directory, relative to it (not in the kmods directory)
    fetch.files[f"{REL}/targets/x86/64/sha256sums"] = f"{digest} *kmods/5.15.167-1-abc/Packages.gz\n".encode()
    b = bo.Builder(tmp_path / "cache", fetcher=fetch, ipk_loader=lambda rec, rel: ipks.get(rel))
    b.build_target(REL, "x86", "64")
    assert not any("kmods/5.15.167-1-abc/Packages.gz" in u for u in b.report["unverified"])
    assert any(i["sha256"] == digest for i in b.index_files)


def test_in_tree_kmods_are_read_and_left_out(tmp_path: Path):
    # every kmod is read (a kernel-version kmod may be OpenWrt's own module: button-hotplug); one whose modules
    # all say intree=Y is the kernel's and is not carried
    fetch, ipks = stub_world()
    asked = []
    inner = ipks.copy()

    def loader(rec, rel):
        asked.append(rel)
        return inner.get(rel)
    b = bo.Builder(tmp_path / "cache", fetcher=fetch, ipk_loader=loader)
    b.build_target(REL, "x86", "64")
    assert any("kmod-acme-dummy" in r for r in asked)
    assert b.report["in_tree_kmods_skipped"] == 1


# --- fetch verification and stop rules -------------------------------------------------------------------------


def _fetcher(tmp_path: Path, monkeypatch, fake, **kw) -> bo.Fetcher:
    monkeypatch.setattr(bo, "_keepalive_get", fake)
    monkeypatch.setattr(bo.time, "sleep", lambda s: None)
    return bo.Fetcher(tmp_path / "cache", hosts=("https://a.test", "https://b.test"), retries=1, **kw)


def test_absent_on_one_mirror_is_asked_on_the_next(tmp_path: Path, monkeypatch):
    def fake(host, path, timeout):
        return (404, b"") if host == "https://a.test" else (200, b"payload")
    f = _fetcher(tmp_path, monkeypatch, fake)
    assert f.get("17.01.7/packages/x") == b"payload"
    assert f.errors == [] and f.requests == 1


def test_absent_everywhere_is_absent_not_an_error(tmp_path: Path, monkeypatch):
    f = _fetcher(tmp_path, monkeypatch, lambda host, path, timeout: (404, b""))
    assert f.get("18.06.9/gone") is None
    assert f.errors == []


def test_absent_on_two_mirrors_while_another_refuses_is_absent(tmp_path: Path, monkeypatch):
    # downloads.openwrt.org answers 503 for a release it dropped; mirror-03 and the archive say 404
    def fake(host, path, timeout):
        return (503, b"") if host == "https://c.test" else (404, b"")
    monkeypatch.setattr(bo, "_keepalive_get", fake)
    monkeypatch.setattr(bo.time, "sleep", lambda s: None)
    f = bo.Fetcher(tmp_path / "cache", hosts=("https://a.test", "https://b.test", "https://c.test"), retries=2)
    assert f.get("19.07.10/packages/arm_cortex-a15_neon-vfpv4/management/Packages.gz") is None
    assert f.errors == []
    # one 404 beside a refusal is not enough to call it absent
    f = _fetcher(tmp_path, monkeypatch, lambda host, path, timeout: (404, b"") if host == "https://a.test"
                 else (503, b""))
    assert f.get("19.07.10/x/Packages.gz") is None
    assert f.errors


def test_an_optional_checksum_failure_is_not_a_build_error(tmp_path: Path, monkeypatch):
    f = _fetcher(tmp_path, monkeypatch, lambda host, path, timeout: (503, b""))
    assert f.get("x/sha256sums", optional=True) is None
    assert f.errors == [] and f.optional_failures  # reported: the index it would verify is unverified
    assert f.get("y/Packages.gz") is None
    assert f.errors  # an index that cannot be had is a build error


def test_digest_mismatch_is_refused_and_recorded(tmp_path: Path, monkeypatch):
    f = _fetcher(tmp_path, monkeypatch, lambda host, path, timeout: (200, b"tampered"))
    assert f.get("x/Packages.gz", bo.sha256_hex(b"expected")) is None
    assert f.errors and "digest mismatch" in f.errors[0]


def test_connection_failures_stop_the_build(tmp_path: Path, monkeypatch):
    def down(host, path, timeout):
        raise http.client.HTTPException("refused")
    f = _fetcher(tmp_path, monkeypatch, down, max_consecutive=3)
    for i in range(2):
        assert f.get(f"r{i}") is None
    with pytest.raises(bo.FetchStopped):
        f.get("r2")


def test_a_success_resets_the_failure_run(tmp_path: Path, monkeypatch):
    state = {"n": 0}

    def flaky(host, path, timeout):
        state["n"] += 1
        if state["n"] % 2:
            raise http.client.HTTPException("reset")
        return 200, b"ok"
    f = _fetcher(tmp_path, monkeypatch, flaky, max_consecutive=2)
    for i in range(4):
        assert f.get(f"r{i}") == b"ok"  # each success clears the run; two in a row never accumulate


def test_index_without_a_checksum_is_reported_unverified(tmp_path: Path):
    fetch, ipks = stub_world()  # the stub publishes no sha256sums files
    b = bo.Builder(tmp_path / "cache", fetcher=fetch, ipk_loader=lambda rec, rel: ipks.get(rel))
    b.build_arch(REL, ARCH)
    assert any("no sha256sums entry" in u for u in b.report["unverified"])
    assert any("sha256sums: not available" in u for u in b.report["unverified"])


def test_packages_are_read_without_keeping_the_ipk(tmp_path: Path):
    fetch, _ = stub_world()
    ipk_calls = []
    stubbed_get = fetch.get

    def recording_get(rel, sha256=None, cache=True):
        if rel.endswith(".ipk"):
            ipk_calls.append(cache)
        return stubbed_get(rel, sha256, cache)

    fetch.get = recording_get
    b = bo.Builder(tmp_path / "cache", fetcher=fetch)  # the default .ipk loader
    b.build_target(REL, "x86", "64")
    assert ipk_calls and not any(ipk_calls)  # every .ipk is read with cache=False: nothing lands under dl/


# --- tree build: deterministic, scoped, and reported --------------------------------------------------------------


def _tree_fetch():
    fetch, ipks = stub_world()
    fetch.subdirs = lambda rel: {
        f"{REL}/targets": ["x86"], f"{REL}/targets/x86": ["64"], f"{REL}/packages": [ARCH],
        f"{REL}/targets/x86/64": [],
        f"{REL}/targets/x86/64/kmods": ["5.15.167-1-abc"],
    }.get(rel.strip("/"), [])
    return fetch, ipks


def _tree_pack(tmp: Path, feeds: str) -> dict:
    fetch, ipks = _tree_fetch()
    b = bo.Builder(tmp / "cache", fetcher=fetch, ipk_loader=lambda rec, rel: ipks.get(rel))
    b.build_release(REL, feeds)
    return b.document()


def test_tree_build_is_deterministic_and_records_feeds(tmp_path: Path):
    a = _tree_pack(tmp_path / "a", "full")
    b = _tree_pack(tmp_path / "b", "full")
    assert a["pack_sha256"] == b["pack_sha256"]
    assert a["packs"][f"{REL}|{ARCH}"]["feeds"] == ["base", "packages", "luci", "routing", "telephony", "management"]
    assert a["packs"][f"{REL}|x86/64"]["feeds"] == ["kmods", "target"]


def test_base_feed_only_builds_the_base_feed(tmp_path: Path):
    doc = _tree_pack(tmp_path, "base")
    assert doc["packs"][f"{REL}|{ARCH}"]["feeds"] == ["base"]
    assert all(p[3] == "base" for p in doc["packs"][f"{REL}|{ARCH}"]["packages"])


def test_feeds_none_builds_target_data_only(tmp_path: Path):
    doc = _tree_pack(tmp_path, "none")
    assert f"{REL}|{ARCH}" not in doc["packs"]
    assert f"{REL}|x86/64" in doc["packs"]


def test_merged_packs_are_deterministic_and_a_shared_key_is_refused(tmp_path: Path):
    import copy
    import lzma
    a = _tree_pack(tmp_path / "a", "none")
    b = copy.deepcopy(a)
    b["packs"] = {"99.99.9|x86/64": b["packs"][f"{REL}|x86/64"]}  # another release's key, same content
    b["index_files"] = []
    pa, pb = tmp_path / "a.json.xz", tmp_path / "b.json.xz"
    pa.write_bytes(lzma.compress(bo.canonical_json(a), format=lzma.FORMAT_XZ))
    pb.write_bytes(lzma.compress(bo.canonical_json(b), format=lzma.FORMAT_XZ))
    one = bo.merge_packs([pa, pb], tmp_path / "ab.json.xz")
    two = bo.merge_packs([pb, pa], tmp_path / "ba.json.xz")
    assert one["pack_sha256"] == two["pack_sha256"]
    assert set(one["packs"]) == {f"{REL}|x86/64", "99.99.9|x86/64"}
    assert one["merged_from"] == [a["pack_sha256"], b["pack_sha256"]]
    with pytest.raises(ValueError):
        bo.merge_packs([pa, pa], tmp_path / "dup.json.xz")


# --- loading packs: an extra pack, the environment, and the guards -------------------------------------------------


def _pack_from_stub(tmp: Path) -> dict:
    return build_stub_pack(tmp)


def test_extra_pack_is_merged_and_its_hash_recorded(monkeypatch, tmp_path: Path):
    monkeypatch.setenv(owi.PACK_ENV, "")  # no bundled default: only the packs named here
    doc = _pack_from_stub(tmp_path / "s")
    path = write_pack(doc, tmp_path / "extra.json.xz")
    owi._load.cache_clear()
    try:
        merged = owi.load(extra=[path])
        assert merged is not None and f"{REL}|{ARCH}" in merged["packs"]
        assert owi.source_hash(merged, f"{REL}|{ARCH}") == doc["pack_sha256"]
    finally:
        owi._load.cache_clear()


def test_extra_pack_wins_a_key_it_shares_with_a_later_pack(monkeypatch, tmp_path: Path):
    monkeypatch.setenv(owi.PACK_ENV, "")
    first = _pack_from_stub(tmp_path / "s1")
    second = _pack_from_stub(tmp_path / "s2")
    second["pack_sha256"] = "f" * 64
    p1 = write_pack(first, tmp_path / "one.json.xz")
    p2 = write_pack(second, tmp_path / "two.json.xz")
    owi._load.cache_clear()
    try:
        merged = owi.load(extra=[p1, p2])
        assert owi.source_hash(merged, f"{REL}|{ARCH}") == "f" * 64
    finally:
        owi._load.cache_clear()


def test_an_external_pack_never_replaces_a_stated_version(monkeypatch, tmp_path: Path, fake_root):
    monkeypatch.setenv(owi.PACK_ENV, "")
    doc = _pack_from_stub(tmp_path)
    doc["packs"][f"{REL}|{ARCH}"]["packages"][1][1] = "9.9-9"  # the external pack lists libacme (index 1) at 9.9-9
    path = write_pack(doc, tmp_path / "ext.json.xz")
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, "/usr/lib/libacme.so.1": ELF})
    owi._load.cache_clear()
    try:
        stated = Candidate(name="libacme", version="7.0", purl_type="generic",
                           files=[CONT + "/usr/lib/libacme.so.1"], owns_files=False)
        assert owi.candidates(None, [stated], owi.load(extra=[path])) == []
        assert stated.version == "7.0"
        assert stated.properties.get("firmbom:openwrt_index_version") == "9.9-9"
    finally:
        owi._load.cache_clear()


def test_a_release_no_pack_covers_leaves_behaviour_unchanged(monkeypatch, tmp_path: Path, fake_root):
    monkeypatch.setenv(owi.PACK_ENV, "")
    path = write_pack(_pack_from_stub(tmp_path), tmp_path / "ext.json.xz")
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE.replace(REL.encode(), b"99.99.9"),
               "/usr/lib/libacme.so.1": ELF})
    owi._load.cache_clear()
    try:
        assert owi.candidates(None, [], owi.load(extra=[path])) == []
    finally:
        owi._load.cache_clear()
