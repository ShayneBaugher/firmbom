"""The reviewed public CPE map (data/cpe_map.json.xz, built by tools/build_cpe_map.py) and the unmapped list."""

import importlib.util
import json
import lzma
import re
from pathlib import Path
from types import SimpleNamespace

from firmbom.compose import purl_cpe as C  # the module that holds the CPE index and product maps
from firmbom.compose.compose import DATA, _Comp, _cpe_by_name, _cpe_map_products, _norm, cpe_unmapped
from firmbom.model import ORIGIN_OSS, ORIGIN_PROPRIETARY

ROOT = Path(__file__).resolve().parents[1]


def _doc() -> dict:
    return json.loads(lzma.open(DATA / "cpe_map.json.xz", "rt", encoding="utf-8").read())


def _builder():
    spec = importlib.util.spec_from_file_location("build_cpe_map", ROOT / "tools" / "build_cpe_map.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cpe(name: str, **props) -> str | None:
    c = _Comp.__new__(_Comp)
    c.name = name
    c.properties = dict(props)
    return _cpe_by_name(c)


def test_map_is_canonical_json_and_loads_the_same_twice():
    doc = _doc()
    text = json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    assert lzma.decompress((DATA / "cpe_map.json.xz").read_bytes()).decode("ascii") == text
    assert _builder().encode(doc) == _builder().encode(_doc())
    assert list(doc["products"]) == sorted(doc["products"])
    C._cpe_map_products.cache_clear()
    assert _cpe_map_products() == _cpe_map_products()


def test_sources_are_pinned():
    doc = _doc()
    assert set(doc["sources"]) == {"debian-security-tracker", "yocto-openembedded-core", "yocto-meta-openembedded"}
    for name, src in doc["sources"].items():
        assert re.fullmatch(r"[0-9a-f]{40}", src["commit"]), name
        assert re.fullmatch(r"[0-9a-f]{64}", src["sha256"]), name


def test_each_source_contributes_known_mappings():
    p = _doc()["products"]
    assert p["a2ps"] == {"cpe": "gnu:a2ps", "sources": ["debian-security-tracker"]}
    assert p["bc"] == {"cpe": "gnu:bc", "sources": ["yocto-openembedded-core"]}
    assert p["mariadb"] == {"cpe": "mariadb:mariadb", "sources": ["yocto-meta-openembedded"]}
    assert p["openssl"]["cpe"] == "openssl:openssl"
    assert p["openssl"]["sources"] == ["debian-security-tracker", "yocto-openembedded-core"]
    assert _cpe_map_products()["openssl"] == "openssl:openssl"


def test_conflicting_names_are_recorded_and_not_used():
    doc = _doc()
    assert "curl" in doc["conflicts"] and "sudo" in doc["conflicts"]
    assert len(doc["conflicts"]["curl"]) > 1
    for name in doc["conflicts"]:
        assert name not in doc["products"]
    assert "curl" not in _cpe_map_products() and "sudo" not in _cpe_map_products()
    # the map does not change what the signature data already says for a conflicting name
    assert _cpe("sudo") == "sudo_project:sudo"


def test_map_fills_an_unnamed_package_only(monkeypatch):
    monkeypatch.setattr(C, "_cpe_map_products", lambda: {"fooqux": "vend:fooqux", "libpng": "wrong:wrong"})
    monkeypatch.setattr(C, "_CPE_INDEX", None)
    # an exact name the signatures do not know, of a package a package database declares
    assert _cpe("fooqux", **{"firmbom:source_package": "fooqux"}) == "vend:fooqux"
    assert _cpe("fooqux") is None  # a component named from a file never takes a CPE from the map
    assert _cpe("libpng", **{"firmbom:source_package": "libpng"}) == "libpng:libpng"  # the signatures win


def test_curated_null_still_wins_over_the_map(monkeypatch):
    monkeypatch.setattr(C, "_cpe_map_products", lambda: {"ubox": "openwrt:ubox"})
    monkeypatch.setattr(C, "_CPE_INDEX", None)
    assert _cpe("ubox") is None


def _comp(name, origin=ORIGIN_OSS, cpe=None, purl=None, type_="library"):
    return SimpleNamespace(name=name, origin=origin, cpe=cpe, purl=purl, type=type_)


def test_unmapped_open_source_components_are_listed():
    comps = [_comp("libfoo"), _comp("bar", cpe="a:b"), _comp("left-pad", purl="pkg:npm/left-pad@1.3.0"),
             _comp("prop", origin=ORIGIN_PROPRIETARY), _comp("keyc", type_="cryptographic-asset")]
    assert cpe_unmapped(comps) == {"open_source": 3, "with_cpe": 1, "count": 1, "names": ["libfoo"]}


def test_unmapped_list_is_bounded():
    comps = [_comp(f"pkg{i:03d}") for i in range(250)]
    out = cpe_unmapped(comps)
    assert out["count"] == 250 and len(out["names"]) == 200 and out["names"] == sorted(out["names"])
