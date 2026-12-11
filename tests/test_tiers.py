"""Tiers (firmbom:tier): the rules per evidence kind, sibling families in the fingerprint pack (W2), leads in the
outputs and no findings for leads. Every project is invented ("acme"); the pack is built at test time."""

from __future__ import annotations

import json
import lzma
import types
from pathlib import Path

import pytest

from firmbom import tiers
from firmbom.analyze.detectors import fingerprints as fp
from firmbom.model import Component, Evidence, Node, ORIGIN_OSS
from firmbom.output import report

CORE_SHARE = 0.8  # tools/build_fingerprints.py


def _feats(texts) -> set[int]:
    out = set()
    for t in texts:
        n = fp.normalize_string(t)
        assert n is not None, t
        out.add(fp.feature_hash("s", n))
    return out


def _write_pack(tmp_path: Path, projects: list[dict]) -> Path:
    """The pack file as tools/build_fingerprints.py writes it: core features (present in nearly every release), each
    release's other features and the core features it misses. Same layout as tests/test_fingerprints.py."""
    df: dict[int, int] = {}
    unions = []
    for p in projects:
        u: set[int] = set()
        for _v, texts in p["releases"]:
            u |= _feats(texts)
        unions.append(u)
        for f in u:
            df[f] = df.get(f, 0) + 1
    out = []
    for p, u in zip(projects, unions):
        rows = [(v, _feats(t)) for v, t in p["releases"]]
        counts: dict[int, int] = {}
        for _v, fs in rows:
            for f in fs:
                counts[f] = counts.get(f, 0) + 1
        k = len(rows)
        need = CORE_SHARE * k if k >= 3 else k
        core = sorted(f for f, c in counts.items() if c >= need - 1e-9)
        cs = set(core)
        out.append({"name": p["name"], "cpe": f"acme:{p['name']}", "license": "MIT", "supplier": "Acme Labs",
                    "core": core,
                    "releases": [{"version": v, "dist": sorted(fs - cs), "miss": sorted(cs - fs)}
                                 for v, fs in rows]})
    path = tmp_path / "pack.json.xz"
    path.write_bytes(lzma.compress(json.dumps({"format": 1, "projects": out}, sort_keys=True).encode("utf-8"),
                                   format=lzma.FORMAT_XZ))
    return path

# --- tier rules -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("methods, conf, expected", [
    (["unattributed"], 0.99, "lead"),                      # a file-name grouping never identifies a project
    (["unattributed", "copyright"], 0.5, "lead"),
    (["version-string", "perl-xs-version"], 0.9, "lead"),  # lead-only kinds
    (["filename-version"], 0.9, "lead"),                   # a file name alone
    (["project-member", "filename-version"], 0.95, "lead"),
    (["signature:acmelib"], 0.95, "confirmed"),
    (["signature:acmelib"], 0.9, "confirmed"),
    (["signature:acmelib"], 0.85, "likely"),
    (["signature:acmelib"], 0.8, "likely"),
    (["signature:acmelib"], 0.7, "lead"),
    (["binary:fingerprint:acmecodec", "version-string"], 0.95, "confirmed"),  # a strong kind beside a weak one
    (["binary:fingerprint:acmecodec"], 0.95, "confirmed"),
    (["debug-link", "unattributed"], 0.83, "likely"),
    (["package-db:opkg"], 0.6, "lead"),
    ([], 1.0, "lead"),
])
def test_tier_per_evidence_kind(methods, conf, expected):
    assert tiers.tier_of(methods, conf) == expected


def test_shared_fingerprint_is_a_lead_however_confident():
    assert tiers.tier_of(["binary:fingerprint:libssh2"], 0.99, shared_fingerprint=True) == "lead"
    # a shared fingerprint beside an independent kind is judged on the confidence
    assert tiers.tier_of(["binary:fingerprint:libssh2", "signature:acmessh"], 0.95, shared_fingerprint=True) == "confirmed"


def test_thresholds_are_the_calibrated_ones():
    assert tiers.CONFIRMED_MIN == 0.9
    assert tiers.LIKELY_MIN == 0.8
    assert tiers.method_kind("binary:fingerprint:xz") == "binary:fingerprint"
    assert tiers.method_kind("binary:fingerprint-shared:xz") == "binary:fingerprint-shared"
    assert tiers.method_kind("signature:openssh") == "signature"
    assert tiers.method_kind("project-member") == "project-member"


def test_is_lead_reads_model_and_dict_forms():
    c = Component(bom_ref="x", name="bridge", version=None, type="application", origin="unknown",
                  properties={"firmbom:tier": "lead"})
    assert tiers.is_lead(c)
    assert tiers.is_lead({"properties": {"firmbom:tier": "lead"}})
    assert not tiers.is_lead({"properties": {"firmbom:tier": "likely"}})
    assert not tiers.is_lead(Component(bom_ref="y", name="z", version=None, type="library", origin=ORIGIN_OSS))


# --- sibling families (W2) ---------------------------------------------------------------------------------------

# two projects that speak the same SSH protocol: their protocol strings are shared, their own are not
SHARED = [f"acme ssh protocol string {i:02d} kex negotiation" for i in range(20)]
CLIENT_CORE = [f"acmessh library literal {i:02d} for the channel tables" for i in range(24)]
SERVER_CORE = [f"acmesshd server literal {i:02d} for the session tables" for i in range(24)]
COMMON = ["malloc", "free", "GLIBC_2.2.5", "unknown error", "usage: prog [options] file", "memcpy failed",
          "strerror", "Hello world", "invalid argument", "write error on stdout"]
PROJECTS = [
    {"name": "acmessh", "releases": [("1.0.0", CLIENT_CORE + SHARED),
                                     ("1.1.0", CLIENT_CORE + SHARED + [f"acmessh 1.1 extension {i}" for i in range(8)])]},
    {"name": "acmesshd", "releases": [("7.0.0", SERVER_CORE + SHARED),
                                       ("7.1.0", SERVER_CORE + SHARED + [f"acmesshd 7.1 extension {i}" for i in range(8)])]},
    {"name": "acmecodec", "releases": [("2.0.0", [f"acmecodec core literal {i:02d} for the encoder" for i in range(30)])]},
]


@pytest.fixture(scope="module")
def family_pack(tmp_path_factory) -> fp.Pack:
    return fp.load_pack(_write_pack(tmp_path_factory.mktemp("pack"), PROJECTS))


def _conf(c) -> float:
    p = 1.0
    for e in c.evidence:
        p *= 1.0 - max(0.0, min(0.99, e.confidence))
    return round(1.0 - p, 3)


class _Facts:
    def __init__(self, strings: list[str]):
        self._s = strings

    def strings(self, node, offset=0, length=None, min_len=4):
        return [(i, s) for i, s in enumerate(self._s)]

    def elf(self, node):
        return {"defined_symbols": []}


class _View:
    def __init__(self, node: Node):
        self._node = node

    def unique_leaf_files(self):
        return {self._node.sha256: [self._node]}


def _node() -> Node:
    return Node(id=1, path="fw/bin/prog", kind="file", parent=None, size=8192, sha256="b" * 64, fmt="elf")


def _detect(pack, strings, monkeypatch):
    monkeypatch.setattr(fp, "_pack", lambda: pack)
    return fp.detect_fingerprints(_View(_node()), _Facts(strings))


def test_own_features_name_only_their_project(family_pack):
    """Collision check: each pack project's own feature set, scanned against the whole pack, names that project and
    no other, and its match carries features of its own (so it is above lead)."""
    for p in family_pack.projects:
        feats = {h: "" for h in set(p.core) | set(p.releases[-1].dist)}
        found = fp._identify(family_pack, feats)
        assert found is not None, p.name
        chosen, unique = found[0], found[6]
        assert chosen.name == p.name, (p.name, chosen.name)
        assert unique >= fp.MIN_UNIQUE_FEATURES, p.name


def test_shared_features_never_name_another_project_above_lead(family_pack, monkeypatch):
    """The SSH case: a shared-only sample (protocol strings both projects carry) is at most a lead."""
    shared_only = {fp.feature_hash("s", s): s for s in SHARED}
    found = fp._identify(family_pack, {h: t for h, t in shared_only.items()})
    if found is not None:
        assert found[6] < fp.MIN_UNIQUE_FEATURES
    for c in _detect(family_pack, SHARED + COMMON, monkeypatch):
        assert tiers.tier_of([e.method for e in c.evidence], _conf(c),
                             shared_fingerprint=c.properties.get("firmbom:fingerprint_shared") == "true") == "lead"


def test_server_binary_is_its_own_project_above_lead(family_pack, monkeypatch):
    """An invented SSH server binary: its own project is named (not the client it shares protocol strings with)."""
    cands = _detect(family_pack, SERVER_CORE + SHARED + COMMON, monkeypatch)
    assert [c.name for c in cands] == ["acmesshd"]
    c = cands[0]
    assert c.properties["firmbom:fingerprint_unique"] != "0"
    assert "firmbom:fingerprint_shared" not in c.properties
    assert tiers.tier_of([e.method for e in c.evidence], _conf(c)) != "lead"


def test_detection_is_deterministic(family_pack, monkeypatch):
    strings = SERVER_CORE + SHARED + COMMON
    a = _detect(family_pack, strings, monkeypatch)
    b = _detect(family_pack, strings, monkeypatch)
    assert [(c.name, c.version, _conf(c), c.properties) for c in a] == \
        [(c.name, c.version, _conf(c), c.properties) for c in b]


# --- leads in the outputs ---------------------------------------------------------------------------------------


def _stub_result(components):
    return types.SimpleNamespace(
        components=components, info={"platforms": "linux"},
        coverage={"executables_identified": 0, "executables": 0, "leaf_files": 0, "unextracted_containers": 0},
        images=[], tree=types.SimpleNamespace(stats=types.SimpleNamespace(unextracted_containers=[])),
        errors=[], vulnerabilities=None,
        root=types.SimpleNamespace(name="fw", version=None, properties={}, hashes={}))


def _component(name: str, tier: str, method: str) -> Component:
    return Component(bom_ref=f"pkg:generic/{name}", name=name, version="1.0", type="library", origin=ORIGIN_OSS,
                     files=[f"fw/usr/lib/{name}.so"], evidence=[Evidence(method, "test", confidence=0.9)],
                     confidence=0.9, properties={"firmbom:tier": tier})


def test_leads_are_listed_in_html_and_left_out_of_the_table():
    comps = [_component("acmecodec", "confirmed", "binary:fingerprint:acmecodec"),
             _component("bridge", "lead", "unattributed")]
    html = report.to_html(_stub_result(comps))
    start = html.index('<script id="data" type="application/json">') + len('<script id="data" type="application/json">')
    data = json.loads(html[start:html.index("</script>", start)])
    assert [c["name"] for c in data["components"]] == ["acmecodec"]
    assert [c["name"] for c in data["leads"]] == ["bridge"]
    assert '<h2>Leads</h2>' in html and 'id="lead"' in html


def test_leads_get_no_vulnerability_findings(monkeypatch, tmp_path):
    from firmbom import scan as scan_mod
    from firmbom.vulns import db as vdb
    from firmbom.vulns import match as vmatch

    seen = {}

    def fake_open(path):
        return types.SimpleNamespace(close=lambda: None)

    def fake_match_all(con, subjects, **kw):
        seen["names"] = sorted(getattr(s, "name", None) or "" for s in subjects)
        return {"findings": [], "summary": {}}

    monkeypatch.setattr(vdb, "open_db", fake_open)
    monkeypatch.setattr(vdb, "meta", lambda con: {})
    monkeypatch.setattr(vmatch, "match_all", fake_match_all)
    monkeypatch.setattr(vmatch, "FeedLookup", lambda con: None)  # the stub database has no tables
    comps = [_component("acmecodec", "confirmed", "binary:fingerprint:acmecodec"),
             _component("bridge", "lead", "unattributed")]
    res = _stub_result(comps)
    res.root = types.SimpleNamespace(properties={})
    res.kernel_configs = []
    res.applicability_facts = {}
    res.dependencies = {}
    scan_mod.match_vulnerabilities(res, tmp_path / "db.sqlite")
    assert "bridge" not in seen["names"]
    assert "acmecodec" in seen["names"]


def test_not_assessed_rows_read_the_database_before_it_is_closed(monkeypatch, tmp_path):
    """The V1 feed lookup reads the vulnerability database: match_vulnerabilities makes the not-assessed rows while
    the connection is open (a lookup after close raised sqlite3.ProgrammingError on every real scan)."""
    import sqlite3

    from firmbom import scan as scan_mod
    from firmbom.vulns import db as vdb
    from firmbom.vulns import match as vmatch

    path = tmp_path / "db.sqlite"
    con = sqlite3.connect(path)
    con.executescript("CREATE TABLE cpe (vendor TEXT, product TEXT); CREATE TABLE osv (ecosystem TEXT, name TEXT);"
                      "CREATE TABLE meta (key TEXT, value TEXT); INSERT INTO cpe VALUES ('acme', 'acmewidget');")
    con.commit()
    con.close()
    monkeypatch.setattr(vdb, "open_db", lambda p: sqlite3.connect(p))
    monkeypatch.setattr(vdb, "meta", lambda con: {})
    monkeypatch.setattr(vmatch, "match_all", lambda con, subjects, **kw: {"findings": [], "summary": {}})
    comps = [_component("acmecodec", "confirmed", "binary:fingerprint:acmecodec")]
    for c in comps:
        c.version = "1.0"
    res = _stub_result(comps)
    res.root = types.SimpleNamespace(properties={})
    res.kernel_configs = []
    res.applicability_facts = {}
    res.dependencies = {}
    out = scan_mod.match_vulnerabilities(res, path)
    assert [r["reason"] for r in out["not_assessed"]] == ["no_feed_entry"]


# --- interpreter library trees (coordinator: perl-modules directories) ----------------------------------------

def test_interpreter_library_tree_is_recognised_and_metadata_is_not_under_it():
    from firmbom.compose import compose as cm

    assert cm._INTERPRETER_LIB.search("/usr/share/perl/5.36.0/IO/Compress/Adapter/Bzip2.pm")
    assert cm._INTERPRETER_LIB.search("/usr/lib/python3.11/json/decoder.py")
    assert cm._INTERPRETER_LIB.search("/usr/lib/lua/5.1/socket.lua")
    assert not cm._INTERPRETER_LIB.search("/usr/lib/lua/luci/controller/acme/acme.lua")
    assert not cm._INTERPRETER_LIB.search("/usr/share/acme/perl/mod.pm")
    # a module with its own metadata keeps its directory: the metadata directory is an ancestor of its files
    assert cm._under_any("/opt/x/perl/Acme/Mod/Mod.pm", {"/opt/x/perl/Acme/Mod"})
    assert not cm._under_any("/usr/share/perl/5.36.0/IO/Adapter.pm", {"/opt/x/perl/Acme/Mod"})
    assert cm._MODULE_METADATA.search("/opt/x/perl/Acme/Mod/META.json")
    assert cm._MODULE_METADATA.search("/usr/lib/python3/dist-packages/acme-1.0.dist-info/METADATA")
