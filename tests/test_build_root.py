"""Unowned binaries built in the same project tree form one proprietary component."""

from __future__ import annotations

from pathlib import Path

from firmbom.compose.compose import build_root
from firmbom.scan import scan

from test_build_paths import _tar


def test_build_root_rules():
    assert build_root(["/home/ci/acme-hmi/src/ui/main.cpp", "/home/ci/acme-hmi/src/nav/route.cpp",
                       "/home/ci/acme-hmi/include/x.h"]) == "/home/ci/acme-hmi"
    assert build_root([r"C:\jenkins\ws\AcmeGateway\Source\core\io.c"]) == "/jenkins/ws/AcmeGateway"
    # foreign trees, generic or versioned names, and paths without a sources directory name no project
    assert build_root(["/home/ci/acme/third_party/zlib/src/inflate.c"]) is None
    assert build_root(["/build/tmp/work/cortexa7-poky-linux/acme/1.0-r0/git/src/a.c"]) is None
    assert build_root(["/home/ci/workspace/src/a.c"]) is None
    assert build_root(["/home/someone/Development/src/a.c"]) is None
    assert build_root(["/home/ci/zlib-1.2.13/src/inflate.c"]) is None
    assert build_root(["/home/ci/acme-hmi/main.cpp"]) is None
    assert build_root(["/home/ci/curl/lib/url.c"], frozenset({"curl"})) is None
    assert build_root(["/src/a.c", "/x/src/a.c"]) is None
    assert build_root(["/home/ci/acme/svn/src/a.c"]) is None  # a checkout directory, not a project
    assert build_root(["/home/me/eclipse-workspace/src/a.c", "/home/me/ide-4.7-workspace/src/b.c"]) is None
    # headers of a library the program includes do not outvote the program's own sources
    assert build_root(["/ws/AcmeBoost/include/boost/asio.hpp"] * 5 + ["/ws/AcmeNav/src/nav.cpp"]) == "/ws/AcmeNav"


def _elf(*paths: bytes) -> bytes:
    body = b"\x00".join(paths) + b"\x00"
    return b"\x7fELF\x01\x01\x01" + bytes(9) + b"\x03\x00\x28\x00" + bytes(32) + body + bytes(600)


def test_unowned_binaries_grouped_by_build_tree(tmp_path: Path):
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/bin/hmi-ui": _elf(b"/home/ci/acme-hmi/src/ui/main.cpp", b"/home/ci/acme-hmi/src/ui/view.cpp"),
               "/usr/bin/navd": _elf(b"/home/ci/acme-hmi/src/nav/route.cpp"),
               "/usr/bin/other-tool": _elf(b"/home/ci/acme-tools/src/tool.c")})
    r = scan(img, tmp_path / "w", isolate=False)
    hmi = [c for c in r.components if c.properties.get("firmbom:build_root") == "/home/ci/acme-hmi"]
    assert len(hmi) == 1 and hmi[0].name == "acme-hmi", [(c.name, c.properties) for c in r.components]
    assert sorted(f.rsplit("/", 1)[-1] for f in hmi[0].files) == ["hmi-ui", "navd"]
    other = next(c for c in r.components if any(f.endswith("/other-tool") for f in c.files))
    assert other.properties.get("firmbom:build_root") == "/home/ci/acme-tools" and other.name == "other-tool"


def test_rust_standard_library_path_is_no_build_root():
    assert build_root(["/rustc/05f9846f893b09a1be1fc8560e33fc3c815cfecb/library/core/src/fmt/mod.rs",
                       "/rustc/05f9846f893b09a1be1fc8560e33fc3c815cfecb/library/core/src/str/pattern.rs"]) is None