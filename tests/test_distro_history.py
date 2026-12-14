"""History mode of the distribution known-file pack, with a fake Launchpad (no network).

Names are invented: the release is "acme1" (Acme Linux 1.0), the binary is "acme-libc".
"""

from __future__ import annotations

import hashlib
import json
import urllib.parse
from pathlib import Path

from firmbom.knowledge import distro_history as dh
from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import known_files as kf

NAME = "acme-libc"


def _entry(version: str, pocket: str, status: str, name: str = NAME, link: str | None = None) -> dict:
    return {"binary_package_name": name, "binary_package_version": version, "pocket": pocket, "status": status,
            "source_package_name": "acme-glibc", "source_package_version": version,
            "self_link": link or f"https://api.launchpad.net/1.0/ubuntu/+archive/primary/+binarypub/{version}-{pocket}"}


def test_list_url_names_the_binary_series_and_exact_match():
    url = dh.list_url(NAME, "acme1", "armhf")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    assert q["ws.op"] == "getPublishedBinaries"
    assert q["binary_name"] == NAME and q["exact_match"] == "true"
    assert q["distro_arch_series"] == "https://api.launchpad.net/1.0/ubuntu/acme1/armhf"


def test_parse_entries_keeps_the_name_and_the_three_pockets():
    doc = {"entries": [
        _entry("2.1-1", "Release", "Published"),
        _entry("2.1-2", "Updates", "Superseded"),
        _entry("2.1-3", "Security", "Superseded"),
        _entry("2.1-4", "Proposed", "Published"),        # not a pocket of the release
        _entry("9.9-9", "Release", "Published", name="other-libc"),  # another binary
    ]}
    got = dh.parse_entries(doc, NAME)
    assert [(e.version, e.pocket, e.status) for e in got] == [
        ("2.1-1", "base", "Published"), ("2.1-2", "updates", "Superseded"), ("2.1-3", "security", "Superseded")]


def test_missing_entries_skips_known_versions_and_duplicates():
    entries = dh.parse_entries({"entries": [
        _entry("2.1-1", "Release", "Published"), _entry("2.1-1", "Updates", "Superseded"),
        _entry("2.1-2", "Updates", "Superseded"), _entry("2.1-3", "Security", "Superseded")]}, NAME)
    miss = dh.missing_entries(entries, {(NAME, "2.1-1")})
    assert [e.version for e in miss] == ["2.1-2", "2.1-3"]


def test_deb_file_url_names_the_archive_file_without_epoch():
    e = dh.HistoryEntry(name=NAME, version="1:2.1-2ubuntu1", source="acme-glibc", source_version="1:2.1-2ubuntu1",
                        pocket="base", status="Superseded", self_link="")
    assert dh.deb_file_name(NAME, e.version, "armhf") == "acme-libc_2.1-2ubuntu1_armhf.deb"
    assert dh.deb_file_url(e, "armhf") == \
        "https://launchpad.net/ubuntu/+archive/primary/+files/acme-libc_2.1-2ubuntu1_armhf.deb"
    everywhere = dh.HistoryEntry(name="acme-data", version="3.0", source="", source_version="3.0", pocket="base",
                                 status="Published", self_link="", arch_specific=False)
    assert dh.deb_file_name("acme-data", "3.0", "armhf", everywhere.arch_specific) == "acme-data_3.0_all.deb"


def test_parse_entries_reads_architecture_independence():
    doc = {"entries": [{**_entry("3.0", "Release", "Published"), "architecture_specific": False}]}
    assert dh.parse_entries(doc, NAME)[0].arch_specific is False


class FakeClient:
    """Answers the Launchpad URLs of one listing; counts requests."""

    def __init__(self, pages: dict[str, dict], files: dict[str, str]):
        self.pages, self.files = pages, files
        self.api_calls = 0
        self.urls: list[str] = []

    def _wait(self) -> None:
        pass

    def get_json(self, url: str):
        self.api_calls += 1
        self.urls.append(url)
        return self.pages[url]


def test_published_entries_follows_the_collection_pages():
    first = dh.list_url(NAME, "acme1", "armhf")
    second = first + "&ws.start=1"
    pages = {
        first: {"entries": [_entry("2.1-1", "Release", "Published")], "next_collection_link": second},
        second: {"entries": [_entry("2.0-1", "Updates", "Superseded")]},
    }
    client = FakeClient(pages, {})
    got = dh.published_entries(client, NAME, "acme1", "armhf")
    assert [e.version for e in got] == ["2.1-1", "2.0-1"]
    assert client.api_calls == 2


def _cfg(tmp: Path) -> dp.Config:
    return dp.Config(distro="ubuntu", release="acme1", arch="armhf", budget=1, state_dir=tmp / "state",
                     output=tmp / "out.json", history_names=1)


def test_fetch_history_indexes_only_the_missing_builds_and_caches_the_download(tmp_path, monkeypatch):
    payload = {"2.0-1": b"acme build two", "2.1-2": b"acme build three"}
    link = {v: f"https://api.launchpad.net/1.0/ubuntu/+archive/primary/+binarypub/{v}" for v in payload}
    files = {link[v]: f"https://launchpadlibrarian.net/x/{NAME}_{v}_armhf.deb" for v in payload}
    listing = dh.list_url(NAME, "acme1", "armhf")
    pages = {listing: {"entries": [
        _entry("2.1-1", "Release", "Published", link="https://api.launchpad.net/1.0/ubuntu/+archive/primary/+binarypub/2.1-1"),
        _entry("2.0-1", "Updates", "Superseded", link=link["2.0-1"]),
        _entry("2.1-2", "Updates", "Superseded", link=link["2.1-2"])]}}
    client = FakeClient(pages, files)

    downloads: list[str] = []

    def fake_fetch(url: str, dest: Path) -> tuple[str, int]:
        downloads.append(url)
        body = payload[[v for v in payload if v in url][0]]
        dest.write_bytes(body)
        return hashlib.sha256(body).hexdigest(), len(body)

    learned: list[str] = []

    def fake_learn(path: Path, db: dict) -> None:
        learned.append(path.name)
        db["files"][hashlib.sha256(path.read_bytes()).hexdigest()] = {"name": NAME}

    monkeypatch.setattr(kf, "learn_package", fake_learn)
    cfg = _cfg(tmp_path)
    cfg.state_dir.mkdir(parents=True)
    known = {(NAME, "2.1-1")}
    report = dp.Report()
    logs: list[str] = []
    parts = dh.fetch_history(cfg, [NAME], known, logs.append, report, client=client, fetch=fake_fetch)
    assert len(parts) == 2 and len(downloads) == 2
    for sha in parts:
        assert dp._part_path(cfg.state_dir, sha).exists()
    assert report.done_now == 2
    # a rerun: the parts exist, the cached files are not downloaded again
    downloads.clear()
    parts2 = dh.fetch_history(cfg, [NAME], known, logs.append, dp.Report(), client=client, fetch=fake_fetch)
    assert sorted(parts2) == sorted(parts) and downloads == []


def test_history_builds_go_into_an_indexed_pack_too(tmp_path):
    from firmbom.knowledge import kbpack
    cfg = dp.Config(distro="ubuntu", release="acme1", arch="armhf", budget=0, state_dir=tmp_path / "state",
                    output=tmp_path / "acme.kb", history_names=1)
    (cfg.state_dir / "parts").mkdir(parents=True)
    shas = {}
    for ver in ("2.1-1", "2.1-2"):
        db = kf.empty()
        kf._add(db["files"], hashlib.sha256(ver.encode()).hexdigest(),
                {"name": NAME, "version": ver, "type": "deb", "namespace": "ubuntu"}, "libacme.so.2")
        shas[ver] = hashlib.sha256(f"deb {ver}".encode()).hexdigest()
        kf.save(dp._part_path(cfg.state_dir, shas[ver]), db)
    pool = [dp.Item(name=NAME, version="2.1-1", arch="armhf", namespace="ubuntu", pocket="base", url="u",
                    sha256=shas["2.1-1"], size=1, priority="", source="", source_version="2.1-1", suite="acme1")]
    dp.write_pack(cfg, pool, lambda m: None, dp.Report(), history=[shas["2.1-2"], shas["2.1-1"]])
    pk = kbpack.Pack(cfg.output)
    try:
        info = pk.info()
    finally:
        pk.close()
    assert info["packages"] == 2 and info["notes"]["history_files"] == "1"
    assert "Launchpad" in info["notes"]["history_trust"]


def test_fetch_history_records_a_failed_download_and_goes_on(tmp_path, monkeypatch):
    listing = dh.list_url(NAME, "acme1", "armhf")
    link = "https://api.launchpad.net/1.0/ubuntu/+archive/primary/+binarypub/2.0-1"
    client = FakeClient({listing: {"entries": [_entry("2.0-1", "Updates", "Superseded", link=link)]}},
                        {link: f"https://launchpadlibrarian.net/x/{NAME}_2.0-1_armhf.deb"})

    def refused(url: str, dest: Path) -> tuple[str, int]:
        raise dp.FetchError(f"{url}: HTTP 404", permanent=True)

    monkeypatch.setattr(kf, "learn_package", lambda p, db: None)
    cfg = _cfg(tmp_path)
    cfg.state_dir.mkdir(parents=True)
    parts = dh.fetch_history(cfg, [NAME], set(), lambda m: None, dp.Report(), client=client, fetch=refused)
    assert parts == []
    state = json.loads((cfg.state_dir / "history" / "state.json").read_text(encoding="utf-8"))
    assert state["counts"]["failed"] == 1
    assert "2.0-1" in next(iter(state["failed"]))


def test_fetch_history_drops_a_short_download_and_goes_on(tmp_path, monkeypatch):
    import tarfile
    listing = dh.list_url(NAME, "acme1", "armhf")
    links = {v: f"https://api.launchpad.net/1.0/ubuntu/+archive/primary/+binarypub/{v}" for v in ("2.0-1", "2.1-2")}
    client = FakeClient({listing: {"entries": [_entry(v, "Updates", "Superseded", link=links[v]) for v in links]}},
                        {links[v]: f"https://launchpadlibrarian.net/x/{NAME}_{v}_armhf.deb" for v in links})

    def fetch(url: str, dest: Path) -> tuple[str, int]:
        dest.write_bytes(url.encode())
        return hashlib.sha256(url.encode()).hexdigest(), len(url)

    def learn(path: Path, db: dict) -> None:
        if "2.0-1" in path.name:
            raise tarfile.ReadError("unexpected end of data")
        db["files"][hashlib.sha256(path.read_bytes()).hexdigest()] = {"name": NAME}

    monkeypatch.setattr(kf, "learn_package", learn)
    cfg = _cfg(tmp_path)
    cfg.state_dir.mkdir(parents=True)
    parts = dh.fetch_history(cfg, [NAME], set(), lambda m: None, dp.Report(), client=client, fetch=fetch)
    assert len(parts) == 1  # the readable build is indexed
    state = json.loads((cfg.state_dir / "history" / "state.json").read_text(encoding="utf-8"))
    assert state["counts"]["failed"] == 1 and "unreadable package" in next(iter(state["failed"].values()))
    assert not list((cfg.state_dir).rglob(f"{NAME}_2.0-1_*.deb"))  # removed, so the next run fetches it again
