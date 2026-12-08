"""Declared licences from firmbom's knowledge base (compose: ``_knowledge_declared``): an identified open-source
component with no licence from its metadata or shipped text takes its project's licence, as declared, with the
knowledge-base basis recorded. Component names are invented except where the knowledge base names them."""

from types import SimpleNamespace

from firmbom.compose.compose import KNOWLEDGE_BASIS, Composer, _Comp, _knowledge_licences
from firmbom.model import ORIGIN_OSS, ORIGIN_PROPRIETARY


def _comp(name: str, origin: str, licenses: list[str] | None = None) -> _Comp:
    return _Comp(key=("name", name), name=name, version="1.0", type="library", origin=origin,
                 licenses=list(licenses or []))


def test_knowledge_base_names_a_project_licence():
    kb = _knowledge_licences()
    assert kb["openssl"] == ("Apache-2.0", "openssl") or kb["openssl"][0] == "Apache-2.0"
    assert kb["zlib"][0] == "Zlib"


def test_component_without_licence_takes_the_project_licence_as_declared():
    comps = {("name", "zlib"): _comp("zlib", ORIGIN_OSS),
             ("name", "acme-tool"): _comp("acme-tool", ORIGIN_OSS)}
    fake = SimpleNamespace(comps=comps)
    Composer._knowledge_declared(fake)  # the pass uses nothing else of the composer
    z = comps[("name", "zlib")]
    assert z.licenses == ["Zlib"]
    assert any(e.method == KNOWLEDGE_BASIS for e in z.evidence)
    assert z.properties["firmbom:licence_basis"].startswith("Zlib: knowledge-base")
    # a name the knowledge base does not know keeps no licence
    assert comps[("name", "acme-tool")].licenses == []


def test_licence_from_the_image_is_not_replaced():
    comps = {("name", "zlib"): _comp("zlib", ORIGIN_OSS, ["GPL-2.0-only"])}
    Composer._knowledge_declared(SimpleNamespace(comps=comps))
    assert comps[("name", "zlib")].licenses == ["GPL-2.0-only"]
    assert not any(e.method == KNOWLEDGE_BASIS for e in comps[("name", "zlib")].evidence)


def test_proprietary_components_are_left_alone():
    comps = {("name", "zlib"): _comp("zlib", ORIGIN_PROPRIETARY)}
    Composer._knowledge_declared(SimpleNamespace(comps=comps))
    assert comps[("name", "zlib")].licenses == []
