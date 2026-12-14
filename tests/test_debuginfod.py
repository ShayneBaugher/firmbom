"""debuginfod: identify ELF files by build ID (served here by a local fake server; no network)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from firmbom.knowledge import debuginfod
from firmbom.analyze.elf import elf_facts
from firmbom.scan import scan

from test_build_paths import _tar

FIX = Path(__file__).parent / "fixtures" / "binfmt"


def test_archive_names():
    p = debuginfod.parse_archive
    assert p("/srv/debug-mirror/ddebs/main/libx/libxau/libxau6-dbgsym_1.0.9-1build6_amd64.ddeb") == {
        "name": "libxau6", "version": "1.0.9-1build6", "type": "deb", "source": "libxau", "namespace": "ubuntu"}
    assert p("/srv/debug-mirror/ddebs/universe/g/gdb/gdb-multiarch-dbgsym_15.1-1ubuntu1~24.04.1_amd64.ddeb")[
        "source"] == "gdb"
    assert p("/x/main/a/acme/acme_2.0-1_arm64.ddeb") == {"name": "acme", "version": "2.0-1", "type": "deb",
                                                        "namespace": "ubuntu"}
    d = p("/pool/main/a/acme/libacme1-dbg_2.0-1_amd64.deb", "https://debuginfod.debian.net")
    assert d["name"] == "libacme1" and d["namespace"] == "debian" and d["source"] == "acme"
    assert p("/srv/random/file.debug") is None and p("") is None


class _Fake(BaseHTTPRequestHandler):
    answers: dict[str, str] = {}
    asked: list[str] = []

    def do_GET(self):  # noqa: N802
        bid = self.path.split("/")[2] if self.path.startswith("/buildid/") else ""
        self.asked.append(bid)
        archive = self.answers.get(bid)
        if archive is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-DEBUGINFOD-ARCHIVE", archive)
        self.send_header("Content-Length", str(1 << 20))
        self.end_headers()
        try:
            self.wfile.write(b"\0" * (1 << 20))  # a debug file the client must not need to read
        except OSError:
            pass

    def log_message(self, *a):
        pass


def test_scan_names_the_release_the_build_id_belongs_to(tmp_path: Path):
    lib = (FIX / "libtiny.so.1").read_bytes()
    bid = elf_facts(FIX / "libtiny.so.1")["build_id"]
    _Fake.answers = {bid: "/srv/debug-mirror/ddebs/main/a/acme/libacme-tiny1-dbgsym_3.1.4-2ubuntu1_amd64.ddeb"}
    _Fake.asked = []
    srv = HTTPServer(("127.0.0.1", 0), _Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        img = tmp_path / "img.tar"
        _tar(img, {"/usr/lib/libtiny.so.1": lib, "/usr/bin/tinyexe": (FIX / "tinyexe").read_bytes()})
        cache = tmp_path / "cache.json"
        r = scan(img, tmp_path / "w", isolate=False, debuginfod=[url], debuginfod_cache=cache)
        own = next(c for c in r.components if any(f.endswith("/libtiny.so.1") for f in c.files))
        assert (own.name, own.version) == ("libacme-tiny1", "3.1.4-2ubuntu1"), (own.name, own.version)
        assert own.purl == "pkg:deb/ubuntu/libacme-tiny1@3.1.4-2ubuntu1?distro=ubuntu" or own.purl.startswith(
            "pkg:deb/ubuntu/libacme-tiny1@3.1.4-2ubuntu1"), own.purl
        assert own.properties["firmbom:identity_basis"] == "build-id (debuginfod)"
        # the file the server does not know stays with the other detectors
        assert not any(c.name == "libacme-tiny1" and any(f.endswith("/tinyexe") for f in c.files) for c in r.components)
        cached = json.loads(cache.read_text(encoding="utf-8"))
        assert cached[bid]["archive"].endswith(".ddeb") and any(v is None for v in cached.values())
        # a rescan asks nothing: the cache answers
        n = len(_Fake.asked)
        scan(img, tmp_path / "w2", isolate=False, debuginfod=[url], debuginfod_cache=cache)
        assert len(_Fake.asked) == n
    finally:
        srv.shutdown()


def test_unreachable_server_is_reported_not_cached(tmp_path: Path):
    debuginfod.RETRIES, saved = 1, debuginfod.RETRIES
    try:
        c = debuginfod.Client(["http://127.0.0.1:9"], tmp_path / "c.json")
        assert c.lookup(["ab" * 20]) == {"ab" * 20: None}
        assert c.errors and json.loads((tmp_path / "c.json").read_text(encoding="utf-8")) == {}
    finally:
        debuginfod.RETRIES = saved
