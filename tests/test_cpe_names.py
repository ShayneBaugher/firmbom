"""CPE vendor:product from a package or module name: signature data, aliases and the curated product list."""

import json

from firmbom.compose.compose import DATA, _Comp, _cpe_by_name


def _cpe(name: str, **props) -> str | None:
    c = _Comp.__new__(_Comp)
    c.name = name
    c.properties = dict(props)
    return _cpe_by_name(c)


def test_signature_and_alias_names():
    assert _cpe("libpng") == "libpng:libpng"
    assert _cpe("harfbuzz_ng") == "harfbuzz_project:harfbuzz"  # AOSP module name
    assert _cpe("iptables") == "netfilter:iptables"


def test_curated_products():
    assert _cpe("libbpf") == "libbpf_project:libbpf"
    assert _cpe("libspeex") == "xiph:speex"
    assert _cpe("acme-widget") is None
    assert _cpe("libubox") == "openwrt:libubox"
    assert _cpe("logd", **{"firmbom:source_package": "ubox"}) is None and _cpe("ubox") is None


def test_curated_list_is_well_formed():
    data = json.loads((DATA / "cpe_products.json").read_text(encoding="utf-8"))
    for k, v in data.items():
        if k.startswith("_"):
            continue
        assert k == k.lower() and (v is None or (v.count(":") == 1 and v == v.lower())), (k, v)
