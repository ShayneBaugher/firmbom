"""Phase 4 tools: clustering unidentified executables across images, and the vendor download manifest."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import kb_vendor_clusters as vc  # noqa: E402
import vendor_crawl as crawl  # noqa: E402


def test_crawler_lists_matching_links_with_their_fields():
    page = ('<a href="RT-AX88U_v3.0.0.4.bin">a</a> <a href="/fw/RT-AX86U_v3.0.0.6.bin?x=1">b</a> '
            '<a href="manual.pdf">c</a>')
    got = crawl.links(page, "https://dl.example.org/fw/", r"(?P<model>[A-Z0-9-]+)_v(?P<version>[0-9.]+)\.bin")
    assert [(g["model"], g["version"], g["url"]) for g in got] == [
        ("RT-AX86U", "3.0.0.6", "https://dl.example.org/fw/RT-AX86U_v3.0.0.6.bin?x=1"),
        ("RT-AX88U", "3.0.0.4", "https://dl.example.org/fw/RT-AX88U_v3.0.0.4.bin")]


def test_crawler_reads_feeds_index_lists_and_url_lists(monkeypatch):
    feed = ('{"fw":[{"url":"https:\\/\\/fw.example.com\\/ER-X\\/ER-X_v2.0.9.tar"},'
            '{"path":"/files/UAP-AC_v6.5.62.bin"},{"notes":"https://fw.example.com/notes.html"}]}')
    pages = {"https://api.example.com/feed.json": feed.encode(),
             "https://dl.example.org/a/": b'<a href="M1_v1.0.bin">', "https://dl.example.org/b/": b'<a href="M2_v2.0.bin">'}
    monkeypatch.setattr(crawl, "_get", lambda url, timeout=0: pages[url])
    monkeypatch.setattr(crawl, "allowed", lambda url: True)
    pat = r"(?P<model>[A-Z0-9-]+)_v(?P<version>[0-9.]+)\.(?:bin|tar)"
    sites = [{"vendor": "ubnt", "index": "https://api.example.com/feed.json", "kind": "text", "pattern": pat},
             {"vendor": "acme", "index": ["https://dl.example.org/a/", "https://dl.example.org/b/"], "pattern": pat},
             {"vendor": "mt", "urls": ["https://dl.example.net/7.1/X1_v7.1.bin", "https://dl.example.net/readme.txt"],
              "pattern": pat}]
    manifest = {"images": []}
    assert crawl.cmd_list(sites, manifest, delay=0) == 5
    got = {(e["vendor"], e["model"], e["url"]) for e in manifest["images"]}
    assert got == {("ubnt", "ER-X", "https://fw.example.com/ER-X/ER-X_v2.0.9.tar"),
                   ("ubnt", "UAP-AC", "https://api.example.com/files/UAP-AC_v6.5.62.bin"),
                   ("acme", "M1", "https://dl.example.org/a/M1_v1.0.bin"),
                   ("acme", "M2", "https://dl.example.org/b/M2_v2.0.bin"),
                   ("mt", "X1", "https://dl.example.net/7.1/X1_v7.1.bin")}


def test_crawler_can_match_the_whole_url():
    page = '<a href="/dl/file.html?cate=firmware&amp;id=12">x</a> <a href="/dl/file.html?cate=manual&amp;id=13">y</a>'
    got = crawl.links(page, "https://www.example.com/", r".*/file\.html\?cate=firmware&id=(?P<id>[0-9]+)",
                      whole_url=True)
    assert [(g["id"], g["url"]) for g in got] == [("12", "https://www.example.com/dl/file.html?cate=firmware&id=12")]
    # by file name alone the manual and the firmware look the same
    assert len(crawl.links(page, "https://www.example.com/", r"file\.html")) == 2


def test_crawler_skips_malformed_links():
    page = '<a href="http://[broken/fw/A1_v1.0.bin">x</a> <a href="A2_v2.0.bin">y</a>'
    got = crawl.links(page, "https://dl.example.org/", r"(?P<model>[A-Z0-9]+)_v(?P<version>[0-9.]+)\.bin")
    assert [g["model"] for g in got] == ["A2"]


def test_crawler_waits_the_crawl_delay_robots_asks_for(monkeypatch):
    import urllib.robotparser
    rp = urllib.robotparser.RobotFileParser()
    rp.parse(["User-agent: *", "Crawl-delay: 100"])
    monkeypatch.setitem(crawl._robots, "https://slow.example.com", rp)
    waits = []
    monkeypatch.setattr(crawl.time, "sleep", waits.append)
    crawl.pause("https://slow.example.com/fw/list?page=2", 1.0)
    crawl.pause("https://slow.example.com/fw/list?page=3", 200.0)
    assert waits == [100.0, 200.0]


def test_crawler_fetch_records_hash_and_honours_robots(tmp_path, monkeypatch):
    blobs = {"https://dl.example.org/fw/a.bin": b"firmware one", "https://dl.example.org/private/b.bin": b"two"}
    monkeypatch.setattr(crawl, "_get", lambda url, timeout=0: blobs[url])
    monkeypatch.setattr(crawl, "allowed", lambda url: "/private/" not in url)
    manifest = {"images": [{"vendor": "acme", "url": u, "file": u.rsplit("/", 1)[-1], "sha256": None}
                           for u in sorted(blobs)]}
    assert crawl.cmd_fetch(manifest, tmp_path, delay=0, limit=None) == 1
    a, b = manifest["images"]
    import hashlib
    assert a["sha256"] == hashlib.sha256(b"firmware one").hexdigest() and a["size"] == 12
    assert b["sha256"] is None and b["skipped"] == "robots.txt"
    assert (tmp_path / "acme" / "a.bin").read_bytes() == b"firmware one"


def test_names_drop_versions_and_generic_names():
    assert vc.norm_name("img/usr/lib/libwlcsm.so.1.2") == "libwlcsm.so"
    assert vc.norm_name("img/usr/lib/libwlcsm.so") == "libwlcsm.so"
    assert vc.norm_name("img/bin/wl_server_1.0") == "wl_server"
    assert vc.norm_name("img/lib/libuClibc-0.9.33.2.so") == "libuclibc.so"
    assert vc.norm_name("img/sbin/init") is None


def _write(tmp_path: Path, images: list[tuple[str, str, list[dict]]]) -> Path:
    listing = []
    for i, (vendor, chipset, recs) in enumerate(images):
        f = tmp_path / f"u{i}.json"
        f.write_text(json.dumps({"total": len(recs), "unidentified": recs}))
        listing.append({"image": f"img{i}", "vendor": vendor, "chipset": chipset, "unidentified": f.name})
    p = tmp_path / "images.json"
    p.write_text(json.dumps(listing))
    return p


def test_clusters_across_vendors_rank_by_vendor_count(tmp_path):
    sdk = {"path": "r/usr/lib/libwlcsm.so", "size": 1000, "tier": "unclaimed", "sha256": "a" * 64}
    sdk2 = {"path": "r/usr/lib/libwlcsm.so.1", "size": 1100, "tier": "unclaimed", "sha256": "b" * 64}
    own = {"path": "r/usr/bin/acme_only", "size": 5000, "tier": "unclaimed", "sha256": "c" * 64}
    httpd = {"path": "r/usr/sbin/acmehttpd", "size": 300, "tier": "lead", "lead": "unattributed",
             "listens": ["tcp/80"], "sha256": "d" * 64}
    p = _write(tmp_path, [("acme", "bcm4908", [sdk, own, httpd]), ("bravo", "bcm4908", [sdk, httpd]),
                          ("charlie", "bcm6750", [sdk2]), ("acme", "bcm4908", [own])])
    clusters = vc.cluster(vc.load_images(p))
    top = clusters[0]
    assert (top["kind"], top["key"]) == ("name", "libwlcsm.so")
    assert top["vendors"] == ["acme", "bravo", "charlie"] and top["images"] == 3 and top["distinct_files"] == 2
    assert top["chipsets"] == ["bcm4908", "bcm6750"]
    keys = {(c["kind"], c["key"]) for c in clusters}
    # the same-hash cluster of libwlcsm covers fewer images than its name cluster: kept, it names one build
    assert ("hash", "a" * 64) in keys
    # the httpd hash and name clusters cover the same two images: only the name cluster is kept
    assert ("name", "acmehttpd") in keys and ("hash", "d" * 64) not in keys
    httpd_c = next(c for c in clusters if c["key"] == "acmehttpd")
    assert httpd_c["exposed"] and httpd_c["leads"] == ["unattributed"]
    # one vendor's own program, in two of its images: not shared across vendors
    assert ("name", "acme_only") not in keys
