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
    assert _cpe("libuci20130104", **{"firmbom:source_package": "uci"}) == "openwrt:libuci"
    assert _cpe("ppp-mod-pppoe", **{"firmbom:source_package": "ppp"}) == "point-to-point_protocol_project:point-to-point_protocol"
    assert _cpe("luci-app-acme", **{"firmbom:source_package": "luci-app-acme"}) is None
    assert _cpe("logd", **{"firmbom:source_package": "ubox"}) is None and _cpe("ubox") is None


def test_curated_list_is_well_formed():
    data = json.loads((DATA / "cpe_products.json").read_text(encoding="utf-8"))
    for k, v in data.items():
        if k.startswith("_"):
            continue
        assert k == k.lower() and (v is None or (v.count(":") == 1 and v == v.lower())), (k, v)


def test_snapshot_versions_drop_the_package_release():
    from firmbom.compose.compose import upstream_version
    assert upstream_version("2023-05-23-75a3b870-1") == "2023-05-23-75a3b870"
    assert upstream_version("2023-05-23-75a3b870") == "2023-05-23-75a3b870"
    assert upstream_version("2021-03-04") == "2021-03-04"
    assert upstream_version("1:1.28.4-2") == "1.28.4"
    assert upstream_version("2.4.9.git-2021-01-04-4") == "2.4.9"
    assert upstream_version("1.2.3+git20210104.ab12cd3-1") == "1.2.3"
    assert upstream_version("1.2.3+gitab12cd34") == "1.2.3"

def test_owned_loader_names_the_c_library():
    from firmbom.compose.compose import _enrich_cpes

    def comp(name, files, **props):
        c = _Comp.__new__(_Comp)
        c.name, c.files, c.owner, c.cpe, c.cpe_part = name, set(files), True, None, None
        c.type, c.origin, c.purl_type, c.properties = "library", "open-source", "opkg", dict(props)
        c.licenses = ["GPL-3.0-or-later WITH GCC-exception-3.1"]
        return c
    libc = comp("libc", ["/lib/ld-musl-armhf.so.1", "/lib/libc.so"], **{"firmbom:source_package": "toolchain"})
    acme = comp("acme-runtime", ["/opt/acme/lib/ld-linux-aarch64.so.1", "/opt/acme/lib/ld-musl-aarch64.so.1"])
    other = comp("acme-tools", ["/usr/bin/acme", "/usr/lib/libc.so"])
    _enrich_cpes([libc, acme, other])
    assert libc.cpe == "musl-libc:musl" and libc.properties["firmbom:cpe_basis"] == "owned-file"
    assert libc.properties["firmbom:upstream_license"] == "MIT"
    assert acme.cpe is None  # two different C libraries: no single identity
    assert other.cpe is None  # libc.so alone is every C library's name