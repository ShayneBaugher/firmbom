"""Header-only and statically linked C++ libraries are found by the namespace of their weak (COMDAT) symbols."""

from __future__ import annotations

from firmbom.analyze.elf import cxx_namespace_keys
from firmbom.analyze.rules.index import get_database


def test_namespace_keys():
    assert cxx_namespace_keys("_ZN4asio6detail17posix_global_implINS_14system_contextEE9instance_E") == [
        "asio", "asio::detail"]
    assert cxx_namespace_keys("_ZNK7openvpn9ClientAPI13OpenVPNClient4evalEv") == ["openvpn", "openvpn::ClientAPI"]
    assert cxx_namespace_keys("_ZN3fooE") == ["foo"]
    assert cxx_namespace_keys("_ZNSt6vectorIiE") == []  # std:: abbreviations are not a project namespace
    assert cxx_namespace_keys("main") == [] and cxx_namespace_keys("_ZN99999x") == []


def test_signature_namespaces_identify_asio_and_openvpn3():
    db = get_database()
    assert {h.sig for h in db.match_namespaces({"asio": 1053, "asio::detail": 900})} == {"asio"}
    assert {h.sig for h in db.match_namespaces({"openvpn::ClientAPI": 112, "openvpn": 4000})} == {"openvpn3"}
    assert db.match_namespaces({"asio": 3}) == []  # a few symbols are not the library
    assert db.match_namespaces({"boost": 5000, "boost::asio": 900}) == []  # Boost.Asio is another project
    assert db.match_namespaces({}) == []
