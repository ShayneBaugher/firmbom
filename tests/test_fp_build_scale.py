"""Phase 3 build tools: the generated project list, the source extractor and the pack assembly.

All inputs are synthetic (invented "acme" packages and sources); no network.
"""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_fingerprints as bf  # noqa: E402
import fp_source_features as sf  # noqa: E402
import gen_fp_projects as gen  # noqa: E402

from firmbom.analyze.detectors import fingerprints as fp  # noqa: E402


SOURCES = """Package: acmecodec
Binary: libacmecodec3, libacmecodec-dev, acmecodec-tools, libacmecodec-doc
Version: 1.2-1

Package: acmeprog
Binary: acmeprog
Version: 2.0-1

Package: libacmenet
Binary: libacmenet7t64, libacmenet-dev
Version: 0.9-2
"""

PACKAGES = """Package: libacmecodec3
Source: acmecodec
Section: libs

Package: libacmecodec-dev
Source: acmecodec (1.2-1)
Section: libdevel

Package: acmecodec-tools
Source: acmecodec
Section: utils

Package: libacmecodec-doc
Source: acmecodec
Section: doc

Package: acmeprog
Section: net

Package: libacmenet7t64
Source: libacmenet
Section: libs

Package: libacmenet-dev
Source: libacmenet
Section: libdevel
"""


def test_generated_projects_come_from_the_source_to_binary_mapping():
    seeds = {"acmecodec": {"signatures", "openwrt"}, "acmeprog": {"openwrt"}, "acmenet": {"yocto"},
             "zlib": {"signatures"}}
    sigs = {"acmecodec": {"name": "acmecodec", "cpe": "acme:codec", "license": "MIT", "supplier": "Acme"}}
    out = gen.generate(SOURCES, PACKAGES, seeds, hand={"zlib"}, sigs=sigs, cpes={"acmenet": "acme:net"})
    by = {p["name"]: p for p in out}
    assert set(by) == {"acmecodec", "acmenet"}  # a program-only source and a hand-written project are left out
    c = by["acmecodec"]
    assert c["src"] == ["acmecodec"] and c["cpe"] == ["acme", "codec"] and c["license"] == "MIT"
    assert re.fullmatch(c["so"], "libacmecodec3") and re.fullmatch(c["so"], "libacmecodec4t64")
    assert not re.fullmatch(c["so"], "libacmecodec-doc")
    assert re.fullmatch(c["dev"], "libacmecodec-dev")
    n = by["acmenet"]
    assert n["src"] == ["libacmenet"] and n["cpe"] == ["acme", "net"]  # "acmenet" found as "lib" + name
    assert re.fullmatch(n["so"], "libacmenet6")
    assert out[0]["name"] == "acmecodec"  # named by more seed lists: first under a --limit cut


def test_c_scanner_joins_literals_and_finds_exported_definitions():
    src = r'''
#include "acme_private.h"
#define BANNER "acme codec " "version banner"
static const char *x = "first part of a long message " /* a comment */ "and its second part\n";
static int helper(int a) { return a; }
int acme_codec_open(const char *path, int flags)
{
    if (flags) { puts("cannot open the codec device"); }
    char c = '"';
    return helper(1);
}
struct acme_ops ops = { .open = acme_codec_open };
int acme_codec_close(void) { return 0; }
int ACME_API(acme_codec_reset) (int handle, int how)
{
    return handle;
}
int acme_knr(a)
int a;
{ return a; }
'''
    strings, funcs = sf.scan_c(src)
    assert "acme codec version banner" in strings
    assert "first part of a long message and its second part\n" in strings
    assert "cannot open the codec device" in strings
    assert "acme_private.h" not in strings
    # helper is static; a macro-wrapped name is the inner one; an old-style (K&R) definition is not recognised
    assert funcs == ["acme_codec_open", "acme_codec_close", "acme_codec_reset"]


def test_releases_in_an_index_page():
    page = ('<a href="acmecodec-1.0.tar.gz">x</a> <a href="acmecodec-1.0.tar.xz">y</a> '
            '<a href="/dl/acmecodec-1.1.tar.bz2">z</a> <a href="acmecodec-1.1.tar.bz2.sig">s</a> '
            '<a href="other-2.0.tar.gz">o</a>')
    got = sf.releases_in_index(page, "https://example.org/pub/acme/", r"acmecodec-(?P<v>[0-9.]+)\.tar\.(?:gz|xz|bz2)")
    assert got == {"1.0": "https://example.org/pub/acme/acmecodec-1.0.tar.xz",
                   "1.1": "https://example.org/dl/acmecodec-1.1.tar.bz2"}


def _tarball(path: Path, files: dict[str, str]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, text in files.items():
            data = text.encode()
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


def test_tarball_keys_skip_tests_and_use_the_scanner_hash(tmp_path):
    _tarball(tmp_path / "a.tar.gz", {
        "acme-1.0/src/codec.c": 'int acme_codec_open(void) { return puts("acmecodec cannot open the device"); }',
        "acme-1.0/tests/t.c": 'int main(void) { puts("acmecodec test only string here"); return 0; }',
        "acme-1.0/README": '"not a source file at all here"'})
    keys = sf.tarball_keys(tmp_path / "a.tar.gz")
    assert fp.feature_hash("s", "acmecodec cannot open the device") in keys
    assert fp.feature_hash("y", "acme_codec_open") in keys
    assert fp.feature_hash("s", "acmecodec test only string here") not in keys
    assert len(keys) == 2


def _per_proj():
    s = {k: fp.feature_hash("s", f"acme literal {k}") for k in "abcdefgh"}
    per = {
        "openssl": {"proj": {"name": "openssl", "cpe": ("openssl", "openssl")},
                    "rows": [{"version": "3.0.0", "feats": {s["a"], s["b"], s["c"]}}]},
        "libressl": {"proj": {"name": "libressl", "cpe": None},
                     "rows": [{"version": "3.8.0", "feats": {s["a"], s["b"], s["d"]}}]},
        "acmecodec": {"proj": {"name": "acmecodec", "cpe": ["acme", "codec"]},
                      "rows": [{"version": "1.0", "feats": {s["e"], s["f"]}},
                               {"version": "1.2", "feats": {s["e"], s["f"], s["g"]}}]},
    }
    return per, s


def test_families_count_once_for_the_feature_cap(monkeypatch):
    per, s = _per_proj()
    monkeypatch.setattr(bf, "MAX_PROJECTS_PER_FEATURE", 1)
    doc = bf.assemble(per, {"openssl": "openssl", "libressl": "openssl"}, {})
    by = {p["name"]: p for p in doc["projects"]}
    # "a" is in two projects of one family: kept, and owned by both (not a feature of its own)
    assert s["a"] in by["openssl"]["core"] and s["a"] in by["libressl"]["core"]
    assert by["openssl"]["family"] == "openssl" and "family" not in by["acmecodec"]
    assert by["libressl"]["cpe"] == ""
    per, s = _per_proj()
    doc = bf.assemble(per, {}, {})  # without the family the shared string is generic at a cap of one
    assert s["a"] not in {f for p in doc["projects"] for f in p["core"]}


def test_source_features_fill_releases_and_form_the_source_set():
    per, s = _per_proj()
    only_src = fp.feature_hash("s", "acme source only literal")
    src = {"acmecodec": {"complete": True, "releases": {
        "1.0": [s["e"], s["f"]], "1.1": [s["e"], s["f"], s["g"], only_src], "1.2": [s["e"], s["f"], s["g"]]}}}
    doc = bf.assemble(per, {}, src)
    p = next(x for x in doc["projects"] if x["name"] == "acmecodec")
    assert [r["version"] for r in p["releases"]] == ["1.0", "1.1", "1.2"]  # 1.1 from source only
    r11 = p["releases"][1]
    assert s["g"] in r11["dist"] and only_src not in r11["dist"]  # binary-seen features of its source
    assert p["src"] == [only_src] and p["complete"] is True
    pack = fp.Pack(*_load(doc))
    assert pack.project(0).src == frozenset({only_src}) and pack.project(0).complete
    # an index that lacks a release a distribution packaged is not complete
    per, s = _per_proj()
    doc = bf.assemble(per, {}, {"acmecodec": {"complete": True, "releases": {"1.2": [s["e"]]}}})
    assert "complete" not in next(x for x in doc["projects"] if x["name"] == "acmecodec")


def _load(doc):
    import lzma
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "p.json.xz"
        path.write_bytes(lzma.compress(json.dumps(doc).encode(), format=lzma.FORMAT_XZ))
        pack = fp.load_pack(path)
    names = [p.name for p in pack.projects]
    i = names.index("acmecodec")
    return [pack.projects[i]], {}


def test_gnu_downloads_fall_back_to_the_mirror_network():
    assert sf.mirror_urls("https://ftp.gnu.org/gnu/bc/bc-1.07.tar.gz") == [
        "https://ftp.gnu.org/gnu/bc/bc-1.07.tar.gz", "https://ftpmirror.gnu.org/gnu/bc/bc-1.07.tar.gz"]
    assert sf.mirror_urls("https://zlib.net/zlib-1.3.tar.gz") == ["https://zlib.net/zlib-1.3.tar.gz"]


def test_null_preprocessor_directives_do_not_recurse():
    strs, _ = sf.scan_c('#\n# 12 "file.c"\n#  \nconst char *m = "null directives around this literal";\n')
    assert "null directives around this literal" in strs
