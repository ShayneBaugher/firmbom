"""CPE vendor:product accuracy: the data must name what NVD files a project's CVEs under (checked against the NVD CVE
configurations by tools/check_cpes.py), not the vendor name a distribution tracker or the project itself uses."""

from __future__ import annotations

import json
import lzma
import re

import pytest

from firmbom.analyze.detectors.fingerprints import _pack
from firmbom.analyze.rules.index import get_database
from firmbom.compose.compose import DATA, _Comp, _cpe_by_name, make_cpe
from firmbom.cpe_rewrites import rewrite

_VP = re.compile(r"^[a-z0-9_.\-]+(?:\\[^a-z0-9][a-z0-9_.\-]*)*:[a-z0-9_.\-]+(?:\\[^a-z0-9][a-z0-9_.\-]*)*$")


def _by_name(name: str, **props) -> str | None:
    c = _Comp.__new__(_Comp)
    c.name = name
    c.properties = dict(props)
    return _cpe_by_name(c)


# project (signature id) -> the vendor:product NVD's CVE data uses, where the signature used another vendor name
@pytest.mark.parametrize("sid, cpe", [
    ("libressl", "openbsd:libressl"),
    ("nettle", "nettle_project:nettle"),
    ("jansson", "jansson_project:jansson"),
    ("json_c", "json-c:json-c"),
    ("jq", "jqlang:jq"),
    ("zstd", "facebook:zstandard"),
    ("ncurses", "invisible-island:ncurses"),
    ("radvd", "radvd.litech:radvd"),
    ("iperf", "es:iperf3"),
    ("libvorbis", "xiph.org:libvorbis"),
    ("freertos", "amazon:freertos"),
    ("newlib", "newlib_project:newlib"),
    ("lldpd", "lldpd_project:lldpd"),
    ("libwebp", "webmproject:libwebp"),
    ("cryptopp", "cryptopp:crypto\\+\\+"),
])
def test_signature_cpe_is_the_vendor_nvd_uses(sid, cpe):
    assert get_database().signatures[sid].cpe == cpe


def test_cpe_with_escaped_punctuation_is_bound_as_nvd_writes_it():
    c = _Comp.__new__(_Comp)
    c.cpe, c.version, c.type, c.cpe_part, c.properties = "cryptopp:crypto\\+\\+", "8.9.0", "library", None, {}
    assert make_cpe(c) == "cpe:2.3:a:cryptopp:crypto\\+\\+:8.9.0:*:*:*:*:*:*:*"


def test_erlang_detector_cpe_is_bound_as_nvd_writes_it():
    # NVD: cpe:2.3:a:erlang:erlang\/otp -- an unescaped "/" would be bound as erlang_otp, which NVD does not list
    import firmbom.analyze.detectors.erlang as erlang
    src = open(erlang.__file__, encoding="utf-8").read()
    assert 'erlang:erlang/otp"' not in src and src.count('erlang:erlang\\\\/otp"') == 2
    c = _Comp.__new__(_Comp)
    c.cpe, c.version, c.type, c.cpe_part, c.properties = "erlang:erlang\\/otp", "25.3", "framework", None, {}
    assert make_cpe(c) == "cpe:2.3:a:erlang:erlang\\/otp:25.3:*:*:*:*:*:*:*"


def test_old_vendor_names_stay_reachable_as_aliases():
    # the matcher follows aliases from the CPE a component carries: the names NVD also uses for the project
    from firmbom.vulns.match import _vendor_aliases
    al = _vendor_aliases()
    assert ("json-c_project", "json-c") in al[("json-c", "json-c")]
    assert ("jq_project", "jq") in al[("jqlang", "jq")]
    assert ("ncurses_project", "ncurses") in al[("invisible-island", "ncurses")]
    assert ("gentoo", "logrotate") in al[("logrotate_project", "logrotate")]


@pytest.mark.parametrize("name, cpe", [
    ("fetchmail", "fetchmail:fetchmail"),          # generated map said eric_raymond:fetchmail
    ("redis", "redis:redis"),                      # pivotal_software:redis
    ("libvpx", "webmproject:libvpx"),              # john_koleszar:libvpx
    ("unbound", "nlnetlabs:unbound"),              # nlnet_labs:unbound
    ("cabextract", "cabextract_project:cabextract"),
    ("xerces-c", "apache:xerces-c\\+\\+"),
])
def test_generated_name_map_is_rewritten_to_nvd_names(name, cpe):
    # a package-database component takes the map's CPE; the map's own vendor names are the trackers' old ones
    assert _by_name(name, **{"firmbom:source_package": name}) == cpe


def test_curated_products_added_for_missing_cpes():
    assert _by_name("mgetty") == "mgetty_project:mgetty"
    assert _by_name("squidguard") == "squidguard:squidguard"
    assert _by_name("tinyxml2") == "tinyxml2_project:tinyxml2"


def test_fingerprint_pack_cpes_are_rewritten():
    cpes = {p.name: p.cpe for p in _pack().projects}
    assert cpes["json-c"] == "json-c:json-c"
    assert cpes["jansson"] == "jansson_project:jansson"
    assert cpes["zstd"] == "facebook:zstandard"


def test_rewrite_table_is_consistent():
    raw = {k: v for k, v in json.loads((DATA / "cpe_map_rewrites.json").read_text(encoding="utf-8")).items()
           if not k.startswith("_")}
    assert raw
    for old, new in raw.items():
        assert _VP.match(old) and _VP.match(new), (old, new)
        assert old != new
        assert new not in raw, f"{old} -> {new} -> {raw[new]}: a rewrite must reach its target in one step"
    # every rewritten name comes from the generated map or the fingerprint pack (a stale entry rewrites nothing)
    with lzma.open(DATA / "cpe_map.json.xz", "rt", encoding="utf-8") as f:
        generated = {e["cpe"].lower() for e in json.load(f)["products"].values()}
    generated |= {p["cpe"].lower() for p in json.loads(
        lzma.open(DATA / "fingerprints.json.xz", "rt", encoding="utf-8").read())["projects"]}
    stale = [k for k in raw if k not in generated]
    assert not stale, stale
    assert rewrite("OpenSSH:OpenSSH") == "openbsd:openssh"
    assert rewrite("openssl:openssl") == "openssl:openssl"
    # same product name, different project: python's Beaker cache is not the Beaker lab-automation system
    assert rewrite("python:beaker") == "python:beaker"


def test_every_shipped_cpe_is_a_wellformed_vendor_product():
    for sid, s in get_database().signatures.items():
        if s.cpe:
            assert _VP.match(s.cpe), (sid, s.cpe)
    for k, v in json.loads((DATA / "cpe_products.json").read_text(encoding="utf-8")).items():
        if v and not k.startswith("_"):
            assert _VP.match(v), (k, v)


def test_rewrite_keeps_a_missing_cpe_missing():
    from firmbom.cpe_rewrites import rewrite
    assert rewrite(None) is None and rewrite('') is None

