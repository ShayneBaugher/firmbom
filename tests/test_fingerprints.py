"""Tests for feature fingerprints: threshold, margin, runner-up rejection, version narrowing, determinism.

The pack is synthetic (invented "acme" projects) and built at test time in the format written by
tools/build_fingerprints.py; the real pack is not needed.
"""

from __future__ import annotations

import json
import lzma
from pathlib import Path

import pytest

from firmbom.analyze.detectors import fingerprints as fp
from firmbom.model import Node

CORE_SHARE = 0.8  # tools/build_fingerprints.py


def _feats(texts) -> set[int]:
    out = set()
    for t in texts:
        n = fp.normalize_string(t)
        assert n is not None, t
        out.add(fp.feature_hash("s", n))
    return out


def _write_pack(tmp_path: Path, projects: list[dict]) -> Path:
    """projects: [{"name", "releases": [(version, [strings])]}]; core and distinguishing sets as the build makes them."""
    n = len(projects)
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
    doc = {"format": 1, "projects": out}
    path = tmp_path / "pack.json.xz"
    path.write_bytes(lzma.compress(json.dumps(doc, sort_keys=True).encode("utf-8"), format=lzma.FORMAT_XZ))
    return path


CORE = [f"acmecodec core literal {i:02d} for the encoder tables" for i in range(30)]
F1 = [f"acmecodec 1.1 extension frame {i}" for i in range(8)]
F2 = [f"acmecodec 2.0 streaming mode {i}" for i in range(8)]
COMMON = ["malloc", "free", "GLIBC_2.2.5", "unknown error", "usage: prog [options] file", "memcpy failed",
          "strerror", "Hello world", "invalid argument", "write error on stdout"]


def _pack(tmp_path: Path, extra: list[dict] | None = None) -> fp.Pack:
    projects = [{"name": "acmecodec", "releases": [
        ("1.0.0", CORE),
        ("1.1.0", CORE + F1),
        ("2.0.0", CORE + F1 + F2),
    ]}]
    projects += extra or []
    return fp.load_pack(_write_pack(tmp_path, projects))


class _Facts:
    def __init__(self, strings: list[str], syms: list[str] | None = None):
        self._s = strings
        self._y = syms or []

    def strings(self, node, offset=0, length=None, min_len=4):
        return [(i, s) for i, s in enumerate(self._s)]

    def elf(self, node):
        return {"defined_symbols": list(self._y)}


class _View:
    def __init__(self, node: Node):
        self._node = node

    def unique_leaf_files(self):
        return {self._node.sha256: [self._node]}


def _node(size: int = 8192) -> Node:
    return Node(id=1, path="fw/bin/prog", kind="file", parent=None, size=size, sha256="a" * 64, fmt="elf")


def _run(pack: fp.Pack, strings: list[str], syms: list[str] | None = None, monkeypatch=None):
    monkeypatch.setattr(fp, "_pack", lambda: pack)
    return fp.detect_fingerprints(_View(_node()), _Facts(strings, syms))


def test_normalize_drops_build_specific_and_short_strings():
    assert fp.normalize_string("short") is None
    assert fp.normalize_string("/build/zlib-1.2.11/inflate.c") is None
    assert fp.normalize_string("GCC: (Debian 12.2.0) 12.2.0") is None
    assert fp.normalize_string("built at 12:34:56 on host") is None
    assert fp.normalize_string("acmecodec core literal 01") == "acmecodec core literal 01"


def test_feature_hash_is_stable_and_64_bit():
    a = fp.feature_hash("s", "acmecodec core literal 01")
    assert a == fp.feature_hash("s", "acmecodec core literal 01")
    assert 0 <= a < 1 << 64
    assert a != fp.feature_hash("y", "acmecodec core literal 01")


def test_pack_loads_with_idf_and_core_sets(tmp_path):
    pack = _pack(tmp_path)
    (p,) = pack.projects
    assert p.name == "acmecodec"
    assert len(p.core) == len(CORE)  # present in every release
    assert [r.version for r in p.releases] == ["1.0.0", "1.1.0", "2.0.0"]
    assert p.core_weight > 0
    f1 = next(iter(_feats(F1)))
    assert pack.index[f1][1] == (0,)  # only this project carries it
    assert pack.index[f1][0] > 0


def test_reports_project_above_threshold_and_lists_the_single_candidate_release(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    cands = _run(pack, COMMON + CORE + F1 + F2, monkeypatch=monkeypatch)
    assert len(cands) == 1
    c = cands[0]
    # one release survives, but the pack holds only one distribution's releases: listed, not claimed
    assert c.name == "acmecodec" and c.version is None
    assert c.evidence[0].method == "binary:fingerprint:acmecodec"
    assert c.properties["firmbom:version_basis"] == "fingerprint-single-candidate"
    assert c.properties["firmbom:possible_versions"] == "2.0.0"
    assert c.evidence and c.evidence[0].method.startswith("binary:")
    assert float(c.properties["firmbom:fingerprint_score"]) >= fp.MIN_SCORE


def test_threshold_rejects_a_binary_with_few_core_features(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    strings = COMMON + [f"unrelated program text number {i} here" for i in range(30)] + CORE[:4]
    assert _run(pack, strings, monkeypatch=monkeypatch) == []


def test_ambiguous_versions_are_listed_not_guessed(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    cands = _run(pack, CORE + F1, monkeypatch=monkeypatch)  # 1.1.0 and 2.0.0 both explain it
    assert len(cands) == 1
    c = cands[0]
    assert c.version is None
    assert c.properties["firmbom:possible_versions"] == "1.1.0,2.0.0"
    assert c.properties["firmbom:version_basis"] == "fingerprint-ambiguous"


def test_core_only_binary_lists_every_release(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    cands = _run(pack, CORE + COMMON, monkeypatch=monkeypatch)
    assert len(cands) == 1
    assert cands[0].version is None
    assert cands[0].properties["firmbom:possible_versions"] == "1.0.0,1.1.0,2.0.0"


def test_one_minor_line_is_listed_not_claimed(tmp_path, monkeypatch):
    projects = [{"name": "acmecodec", "releases": [
        ("1.1.0", CORE + F1), ("1.1.2", CORE + F1 + ["acmecodec 1.1.2 security note text"]), ("2.0.0", CORE + F2),
    ]}]
    pack = fp.load_pack(_write_pack(tmp_path, projects))
    cands = _run(pack, CORE + F1, monkeypatch=monkeypatch)
    assert len(cands) == 1
    assert cands[0].version is None
    assert cands[0].properties["firmbom:version_basis"] == "fingerprint-one-minor-line"
    assert cands[0].properties["firmbom:possible_versions"] == "1.1.0,1.1.2"


def test_runner_up_with_identical_core_blocks_the_report(tmp_path, monkeypatch):
    twin = {"name": "acmetwin", "releases": [("2.0.0", CORE + F1 + F2)]}  # the same full release
    pack = _pack(tmp_path, extra=[twin])
    assert _run(pack, CORE + F1 + F2 + COMMON, monkeypatch=monkeypatch) == []


def test_runner_up_with_weaker_match_does_not_block(tmp_path, monkeypatch):
    own = [f"acmeplain private table {i} entry" for i in range(30)]
    plain = {"name": "acmeplain", "releases": [("3.0.0", CORE + own), ("3.1.0", CORE + own)]}
    pack = _pack(tmp_path, extra=[plain])
    cands = _run(pack, CORE + F1 + F2 + COMMON, monkeypatch=monkeypatch)
    names = [c.name for c in cands]
    assert names == ["acmecodec"]
    assert float(cands[0].properties["firmbom:fingerprint_margin"]) >= fp.MIN_MARGIN


def test_static_program_names_each_component(tmp_path, monkeypatch):
    # a statically linked program carries its C library beside the library it was built from: the two match about
    # as well and share nothing, so neither is the other's rival and both are named
    libc = [f"acmelibc runtime message {i} for the loader" for i in range(40)]
    runtime = {"name": "acmelibc", "releases": [("2.0", libc), ("2.1", libc)]}
    pack = _pack(tmp_path, extra=[runtime])
    cands = _run(pack, CORE + F1 + F2 + libc + COMMON, monkeypatch=monkeypatch)
    assert sorted(c.name for c in cands) == ["acmecodec", "acmelibc"]
    assert all(float(c.properties["firmbom:fingerprint_margin"]) >= fp.MIN_MARGIN for c in cands)


def test_tied_pair_does_not_hide_another_component(tmp_path, monkeypatch):
    # two C libraries sharing their symbol names tie, so neither is named; the codec in the same static program is
    libc = [f"acmelibc runtime message {i} for the loader" for i in range(40)]
    own1 = [f"acmelibc private table {i} entry" for i in range(5)]
    own2 = [f"acmeklibc private table {i} entry" for i in range(5)]
    one = {"name": "acmelibc", "releases": [("2.0", libc + own1), ("2.1", libc + own1)]}
    two = {"name": "acmeklibc", "releases": [("1.0", libc + own2), ("1.1", libc + own2)]}
    pack = _pack(tmp_path, extra=[one, two])
    # the C libraries are matched in full and the codec only in part, so the tied pair ranks first
    cands = _run(pack, CORE + libc + own1 + own2 + COMMON, monkeypatch=monkeypatch)
    assert [c.name for c in cands] == ["acmecodec"]


def _fillers(n: int = 20) -> list[dict]:
    """Unrelated projects, so that feature weights (idf) are those of a pack of some size."""
    return [{"name": f"acmefill{k}", "releases": [("1.0", [f"acmefill{k} message {i} text" for i in range(20)])]}
            for k in range(n)]


def test_small_project_with_few_matches_is_no_rival(tmp_path, monkeypatch):
    # a small library whose four strings also occur in the codec covers its own tiny feature set better than the
    # sample covers the codec, but four features could never name it: it does not block the codec
    tiny = {"name": "acmetiny", "releases": [("0.1", CORE[:4] + ["acmetiny only string one"])]}
    pack = _pack(tmp_path, extra=[tiny] + _fillers())
    cands = _run(pack, CORE + COMMON, monkeypatch=monkeypatch)
    assert [c.name for c in cands] == ["acmecodec"]


def test_common_strings_only_give_no_component(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    strings = COMMON + [f"generic message {i} about files" for i in range(40)]
    assert _run(pack, strings, monkeypatch=monkeypatch) == []


PHRASES = ["Moved Temporarily", "Not Found", "Forbidden", "Bad Gateway", "Service Unavailable", "Payment Required",
           "Precondition Failed", "Transfer-Encoding", "keep-alive", "Switching Protocols", "Not Acceptable",
           "Proxy Authentication Required", "Request Entity Too Large", "Expectation Failed", "Multiple Choices",
           "Partial Content", "Reset Content", "Temporary Redirect", "Unsupported Media Type", "Length Required",
           "Not Implemented", "Method Not Allowed", "Internal Server Error", "Gateway Timeout", "Conflict",
           "Unauthorized", "Bad Request", "See Other", "No Content", "Not Modified"]
SERVER = [f"acmehttpd: failed to bind port %u ({i})" for i in range(12)]


def test_plain_word_phrases_alone_do_not_name_a_project(tmp_path, monkeypatch):
    # an HTTP client carries the reason phrases an HTTP server library also carries; in a small pack they look rare
    httpd = {"name": "acmehttpd", "releases": [("0.9.0", PHRASES + SERVER), ("0.9.1", PHRASES + SERVER)]}
    codec = {"name": "acmecodec", "releases": [("1.0.0", CORE)]}
    pack = fp.load_pack(_write_pack(tmp_path, [codec, httpd]))
    assert _run(pack, COMMON + PHRASES, monkeypatch=monkeypatch) == []
    # the same phrases with the library's own messages are a match
    cands = _run(pack, COMMON + PHRASES + SERVER, monkeypatch=monkeypatch)
    assert [c.name for c in cands] == ["acmehttpd"]


def test_symbol_names_count_as_features(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    syms = [f"acme_codec_api_{i}" for i in range(4)]  # not in the pack: no hit
    assert _run(pack, [], syms, monkeypatch=monkeypatch) == []


def test_detection_is_deterministic(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    strings = COMMON + CORE + F1
    first = _run(pack, strings, monkeypatch=monkeypatch)
    second = _run(pack, list(reversed(strings)), monkeypatch=monkeypatch)
    assert [(c.name, c.version, c.properties, c.purl_type) for c in first] == \
        [(c.name, c.version, c.properties, c.purl_type) for c in second]
    again = fp.load_pack(tmp_path / "pack.json.xz")
    assert [p.name for p in again.projects] == [p.name for p in pack.projects]
    assert [r.version for r in again.projects[0].releases] == [r.version for r in pack.projects[0].releases]


def test_one_sighting_per_project_and_stated_release(tmp_path, monkeypatch):
    def cand(name, version, path, score):
        c = fp.Candidate(name=name, version=version, files=[path], evidence=[])
        return c, score

    out = fp._one_per_project([cand("p", "2.0.0", "a", 0.9), cand("p", None, "b", 0.95),
                               cand("p", "2.0.0", "c", 0.5), cand("p", "1.0.0", "d", 0.4),
                               cand("q", None, "e", 0.3)])
    by = {(c.name, c.version): c for c in out}
    # copies of the same stated release join; another stated release stands alone; a copy that states no release
    # is a sighting of its own (another program's release is not read into it)
    assert by[("p", "2.0.0")].files == ["a", "c"]
    assert by[("p", "1.0.0")].files == ["d"]
    assert by[("p", None)].files == ["b"]
    assert by[("q", None)].files == ["e"]


def test_bare_version_literals():
    strings = [(0, "1.19.1"), (9, "10.42 2022-12-11"), (30, "v2.0.0"), (40, "Acme 1.2.3 build"), (60, "3.1")]
    assert fp.bare_versions(strings) == {"1.19.1": "1.19.1", "10.42": "10.42 2022-12-11", "2.0.0": "v2.0.0",
                                         "3.1": "3.1"}
    # libevent's event_get_version() for a stable release (NETGEAR R7000 libbdnc.so); other suffixes stay unread
    assert fp.bare_versions([(0, "2.1.10-stable"), (20, "2.2.1-alpha"), (40, "1.2.3-rc1")]) == {
        "2.1.10": "2.1.10-stable"}


def test_a_version_literal_among_the_candidates_becomes_the_version(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    (c,) = _run(pack, CORE + F1 + ["2.0.0"], monkeypatch=monkeypatch)  # features allow 1.1.0 and 2.0.0
    assert c.version == "2.0.0"
    assert c.properties["firmbom:version_basis"] == "fingerprint-and-version-string"
    assert any(e.quote == "2.0.0" for e in c.evidence)


def test_a_version_literal_that_is_a_release_of_the_project_names_it_even_outside_the_candidates(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    (c,) = _run(pack, CORE + F1 + ["1.0.0"], monkeypatch=monkeypatch)  # 1.0.0 lacks F1, but the pack knows it
    assert c.version == "1.0.0"
    assert c.properties["firmbom:version_basis"] == "fingerprint-project-and-version-string"


def test_a_literal_is_not_read_when_the_binary_names_another_release_beside_the_project(tmp_path, monkeypatch):
    # Netgear R7000's Bitdefender libssh2: zlib's "1.2.8" (a libssh2 release too) beside "SSH-2.0-libssh2_1.6.0"
    pack = _pack(tmp_path)
    (c,) = _run(pack, CORE + F1 + ["1.0.0", "SSH-2.0-acmecodec_2.0.0"], monkeypatch=monkeypatch)
    assert c.version != "1.0.0"


def test_a_version_literal_that_is_no_release_of_the_project_is_ignored(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    (c,) = _run(pack, CORE + F1 + ["7.3.1"], monkeypatch=monkeypatch)
    assert c.version is None


def test_reports_group_with_the_signature_database_only_for_known_names(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    (c,) = _run(pack, CORE + F1, monkeypatch=monkeypatch)
    assert c.group_key == "fp:acmecodec"


def test_no_pack_means_no_detection(monkeypatch):
    monkeypatch.setattr(fp, "_pack", lambda: None)
    assert fp.detect_fingerprints(_View(_node()), _Facts(CORE)) == []


def test_raw_text_blob_is_not_matched(tmp_path, monkeypatch):
    pack = _pack(tmp_path)
    node = Node(id=2, path="fw/readme.txt", kind="file", parent=None, size=8192, sha256="b" * 64, fmt=None)
    monkeypatch.setattr(fp, "_pack", lambda: pack)
    assert fp.detect_fingerprints(type("V", (), {"unique_leaf_files": lambda self: {"b" * 64: [node]},
                                                "blob_path": lambda self, n: Path(tmp_path / "missing")})(),
                                  _Facts(CORE + F1)) == []
