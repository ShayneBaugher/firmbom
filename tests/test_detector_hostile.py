"""Hostile and malformed input against every registered detector and everything that runs after them.

The trees are the fuzz harness's (bench/fuzz_detectors.py): a file for every path and name the detectors look for,
with its contents mutated per trial. A new detector is covered as soon as it is registered; add a seed file for the
paths it reads to ``seed_files()`` there. The harness itself runs far more trials than these.
"""

from __future__ import annotations

import json
import os
import random
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from bench import fuzz_detectors as fd
from firmbom.analyze.detectors import android_meta, detectors, perl, pkg_lang, pkg_portage, pkg_rpm, runtime_config
from firmbom.analyze.detectors._util import item, well_formed
from firmbom.analyze.facts import FactCache
from firmbom.analyze.view import ScanView
from firmbom.extract.engine import Extractor
from firmbom.model import Candidate, Evidence

ROOT = Path(__file__).resolve().parents[1]
# an exception a hostile file cannot cause: it must not end up as "one more unreadable file"
BUGS = ("NameError", "UnboundLocalError", "ImportError", "ModuleNotFoundError", "SyntaxError")


@pytest.fixture(scope="module")
def seed(tmp_path_factory):
    return fd.seed_case(tmp_path_factory.mktemp("seed"))


def _run(tree):
    """Every detector on ``tree``, each with its escaped exception, candidates and recorded errors."""
    view = ScanView(tree)
    facts = FactCache(view)
    for name, fn in detectors():
        before = len(facts.errors)
        try:
            found = [c for c in fn(view, facts) or [] if isinstance(c, Candidate) and c.name]
            raised = None
        except Exception as e:  # noqa: BLE001 - what the test looks for
            found, raised = [], e
        yield name, raised, found, facts.errors[before:]


# the mutations, then a repeated token each for brackets, tags, quotes, numbers, separators and line shapes
TRIALS = ["rand:0", "rand:1", "adv:4", "adv:10", "adv:29"]


def test_clean_tree_has_no_errors(seed, tmp_path):
    """The seed files are well formed: an error here is a bug that per-file isolation would otherwise hide."""
    failures = []
    for name, raised, _found, errors in _run(fd.build_tree(seed, "clean", 1, tmp_path)):
        if raised is not None:
            failures.append(f"{name}: {raised!r}")
        failures += [f"{name}: {e['where']}: {e['error']}" for e in errors if e["error"].startswith(BUGS)]
    assert not failures


@pytest.mark.parametrize("trial", TRIALS)
def test_no_detector_raises_on_hostile_content(seed, tmp_path, trial):
    failures = []
    for name, raised, found, errors in _run(fd.build_tree(seed, trial, 1, tmp_path)):
        if raised is not None:
            failures.append(f"{name} raised {raised!r}")
        failures += [f"{name}: {e['where']}: {e['error']}" for e in errors if e["error"].startswith(BUGS)]
        for c in found:
            if well_formed(c) is not None:
                failures += [f"{name}: {p}" for p in fd.candidate_problems(c)]
    assert not failures


# --- one bad file costs only that file ------------------------------------------------------


def _mentions(c: Candidate, path: str) -> bool:
    rel = path.split("/", 1)[-1]
    return any(rel in f for f in c.files) or any(rel in (e.location or "") or rel in (e.quote or "")
                                                 for e in c.evidence)


def test_an_unreadable_file_costs_only_its_own_records(seed, tmp_path):
    tree = fd.build_tree(seed, "clean", 1, tmp_path)
    files = {n.path for n in tree.nodes if n.kind == "file"}
    real = tree.blob_path
    poisoned: set[str] = set()

    def blob_path(node):
        if node.path in poisoned:
            raise RuntimeError(f"poisoned {node.path}")
        return real(node)

    tree.blob_path = blob_path
    failures = []
    for name, fn in detectors():
        poisoned.clear()
        view = ScanView(tree)
        baseline = list(fn(view, FactCache(view)) or [])
        victims = sorted({f for c in baseline for f in c.files if f in files})
        for victim in victims[:: max(1, len(victims) // 2)][:2]:
            poisoned.clear()
            poisoned.add(victim)
            view = ScanView(tree)
            try:
                after = {c.name for c in fn(view, FactCache(view)) or []}
            except Exception as e:  # noqa: BLE001
                failures.append(f"{name}: {victim} unreadable ends the detector: {e!r}")
                continue
            lost = {c.name for c in baseline if not _mentions(c, victim)} - after
            if lost:
                failures.append(f"{name}: {victim} unreadable also loses {sorted(lost)[:5]}")
    assert not failures, "\n".join(failures)


def test_no_detector_ends_when_every_file_is_unreadable(seed, tmp_path):
    tree = fd.build_tree(seed, "clean", 1, tmp_path)

    def unreadable(node):
        raise RuntimeError(f"unreadable {node.path}")

    tree.blob_path = unreadable
    failures = [f"{name}: {raised!r}" for name, raised, _found, _errors in _run(tree) if raised is not None]
    assert not failures, "\n".join(failures)


def test_item_records_the_failure_and_goes_on():
    facts = type("Facts", (), {"errors": []})()
    done = []
    for value in ("1", "x", "3"):
        with item(facts, f"file-{value}"):
            done.append(int(value))
    assert done == [1, 3]
    assert [e["where"] for e in facts.errors] == ["file-x"]


def test_item_expected_failures_are_not_scan_errors():
    facts = type("Facts", (), {"errors": []})()
    with item(facts, "not-that-format", expected=(ValueError,)):
        int("x")
    assert facts.errors == []


# --- after the detectors: composition and the writers ----------------------------------------

_HOSTILE = ["a\x00b\x1b[31m", "x\udcffy", "\ud800", "n" * 100_000, "é‮中\U0001f600", "a b/c?d#e@f%g",
            "pkg:?#@", '"<script>"', "1\r\n2", "9" * 5000, "../..", "MIT OR " * 500]


def test_writers_survive_hostile_names_versions_and_licences(seed, tmp_path):
    rng = random.Random(1)
    tree = fd.build_tree(seed, "clean", 1, tmp_path)
    owned = [n.path for n in tree.nodes if n.kind == "file"][:20]
    cands = []
    for i, text in enumerate(_HOSTILE):
        purl_type = ("generic", "deb", "npm", "pypi", "golang", "maven")[i % 6]
        cands.append(Candidate(
            name=text, version=rng.choice(_HOSTILE), type="library", purl_type=purl_type, supplier=text,
            namespace=rng.choice([None, text]), licenses=[text], files=[rng.choice(owned), "root/\udcff" + text[:40]],
            description=text, properties={"firmbom:x": text}, group_key=f"g{i}",
            evidence=[Evidence("package-db:test", text, "root/\udcfe", text, 0.9)]))
    cands = [c for c in cands if well_formed(c) is not None]
    work = tmp_path / "pipeline"
    work.mkdir()
    problems, _seconds = fd.run_pipeline(tree, cands, work, ("cyclonedx", "spdx"))
    assert not problems, "\n".join(problems)


def test_a_surrogate_file_name_reaches_every_document(seed, tmp_path):
    tree = fd.build_tree(seed, "clean", 1, tmp_path)
    node = next(n for n in tree.nodes if n.kind == "file" and n.path.endswith("METADATA"))
    node.path = node.path.replace("METADATA", "\udc80\udcff/METADATA")
    node.rel = (node.rel or "").replace("METADATA", "\udc80\udcff/METADATA")
    c = Candidate(name="acme", version="1.0", files=[node.path], licenses=[], properties={},
                  evidence=[Evidence("package-db:test", "acme", node.path, "acme", 0.9)])
    work = tmp_path / "pipeline"
    work.mkdir()
    problems, _seconds = fd.run_pipeline(tree, [well_formed(c)], work, ("cyclonedx", "spdx"))
    assert not problems, "\n".join(problems)
    doc = (work / "out" / "scan.json").read_text(encoding="utf-8")
    assert "\\\\x80\\\\xff" in doc  # the two bytes stay readable and distinct


# --- the defects the harness found ------------------------------------------------------------


def _detect(tmp_path, module, files: dict[str, bytes]):
    """One detector module on a small tree: its candidates by name and the errors it recorded."""
    img = tmp_path / "img"
    for rel, data in files.items():
        p = img / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    view = ScanView(Extractor(tmp_path / "w", isolate=False).scan_dir(img))
    facts = FactCache(view)
    found = [c for fn in module.DETECTORS for c in fn(view, facts)]
    return {c.name: c for c in found}, [f"{e['where']}: {e['error']}" for e in facts.errors]


_DEEP = b"[" * 100_000 + b"]" * 100_000


def test_deeply_nested_install_json_costs_that_module(tmp_path):
    found, errors = _detect(tmp_path, perl, {
        "usr/lib/perl5/.meta/Bad-1.0/install.json": _DEEP,
        "usr/lib/perl5/.meta/Good-2.0/install.json": b'{"name": "Good", "dist": "Good-2.0", "version": "2.0"}',
    })
    assert found["Good"].version == "2.0"
    assert any("Bad-1.0" in e and "RecursionError" in e for e in errors)


def test_apex_manifest_that_is_not_an_object(tmp_path):
    found, errors = _detect(tmp_path, android_meta, {
        "system/apex/com.bad/apex_manifest.json": b"[1]",
        "system/apex/com.good/apex_manifest.json": b'{"name": "com.good", "version": 3}',
    })
    assert found["com.good"].version == "3"
    assert any("com.bad" in e for e in errors)


def test_record_field_over_the_csv_limit_costs_that_row(tmp_path):
    base = "usr/lib/python3.11/site-packages"
    record = b'"' + b"a" * 200_000 + b'",,\nacme/__init__.py,,\n'
    found, _errors = _detect(tmp_path, pkg_lang, {
        f"{base}/acme-1.0.dist-info/METADATA": b"Name: acme\nVersion: 1.0\n",
        f"{base}/acme-1.0.dist-info/RECORD": record,
        f"{base}/acme/__init__.py": b"x = 1\n",
    })
    assert any(f.endswith("acme/__init__.py") for f in found["acme"].files)


def test_gentoo_license_nesting_is_bounded():
    with pytest.raises(ValueError):
        pkg_portage.gentoo_license("( " * 100_000)
    assert pkg_portage.gentoo_license("GPL-2 || ( MIT BSD )") == "GPL-2 AND (MIT OR BSD)"


def test_sshd_files_that_include_each_other_are_read_a_bounded_number_of_times():
    text = "Include sshd_config\n" * 40
    reads = []

    def include(_pattern):
        reads.append(1)
        return [text] * 40

    assert runtime_config.parse_sshd(text, include)[2] is True
    assert len(reads) <= runtime_config.MAX_INCLUDES


def test_sshd_include_pattern_longer_than_a_path_is_not_matched(tmp_path):
    t0 = time.perf_counter()
    found, errors = _detect(tmp_path, runtime_config, {"etc/ssh/sshd_config": b"Include " + b"[" * 200_000 + b"\n",
                                                       "etc/ssh/a.conf": b"Port 22\n"})
    assert not errors and time.perf_counter() - t0 < 20
    view = ScanView(Extractor(tmp_path / "w2", isolate=False).scan_dir(tmp_path / "img"))
    configs = [c for root in view.fs_roots for c in runtime_config.root_configs(root)]
    assert [(c["family"], c["open"]) for c in configs] == [("sshd", True)]


def test_rpm_header_with_repeated_huge_tags_is_decoded_once():
    store = b"a\x00" * 60_000
    index = struct.pack(">IIiI", pkg_rpm.TAG_BASENAMES, 8, 0, 60_000) * 4000
    blob = struct.pack(">II", 4000, len(store)) + index + store
    t0 = time.perf_counter()
    assert len(pkg_rpm.parse_rpm_header(blob)[pkg_rpm.TAG_BASENAMES]) == 60_000
    assert time.perf_counter() - t0 < 3.0


def test_bdb_overflow_pages_belong_to_one_value():
    page = bytearray(512)
    page[25] = pkg_rpm.BDB_P_OVERFLOW
    struct.pack_into("<H", page, 22, 10)
    page[pkg_rpm.BDB_PAGE_HDR:pkg_rpm.BDB_PAGE_HDR + 10] = b"0123456789"
    data, used = bytes(512) + bytes(page), set()
    assert pkg_rpm._overflow(data, "<", 1, 512, 10, used) == b"0123456789"
    assert pkg_rpm._overflow(data, "<", 1, 512, 10, used) is None


# --- super-linear hot spots that were fixed ---------------------------------------------------


def _fixed_patterns():
    from firmbom.analyze.detectors import crypto_material, erlang
    from firmbom.audit import secrets
    from firmbom.compose import compose
    from firmbom.core.names import base_name
    from firmbom.core.textscan import parse_paragraphs

    return {
        "base_name, digits then a letter": lambda: base_name("a" + "1" * 200_000 + "x"),
        "paragraph continuation lines": lambda: parse_paragraphs("Key: v\n" + " more\n" * 200_000),
        "PEM, unterminated blocks": lambda: list(crypto_material.PEM_RE.finditer(b"-----BEGIN AAAA-----\n" * 30_000)),
        "erlang applications": lambda: erlang._APPS.search("{applications,[{" * 20_000),
        "contact e-mail after spaces": lambda: compose.split_contact("x" + " " * 200_000 + "<"),
        "license tags": lambda: android_meta.license_ids("<" * 200_000),
        "secret reference": lambda: secrets.REFERENCE.search("<" * 200_000),
    }


@pytest.mark.parametrize("what", sorted(_fixed_patterns()))
def test_hot_spot_stays_linear(what):
    run = _fixed_patterns()[what]
    t0 = time.perf_counter()
    run()
    assert time.perf_counter() - t0 < 3.0  # linear work here is milliseconds; the old forms took far longer


# --- determinism ------------------------------------------------------------------------------

_CHILD = """
import json, sys, tempfile
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
from bench import fuzz_detectors as fd
from firmbom.analyze.detectors import run_all
from firmbom.analyze.facts import FactCache
from firmbom.analyze.view import ScanView

with tempfile.TemporaryDirectory() as td:
    tmp = Path(td)
    (tmp / "blobs").mkdir()
    tree = fd.build_tree(fd.seed_case(tmp), "clean", 1, tmp / "blobs")
    view = ScanView(tree)
    cands = run_all(view, FactCache(view), [], {})
    found = [[c.name, c.version, c.purl_type, c.namespace, c.group_key, sorted(c.files), c.licenses] for c in cands]
    (tmp / "w").mkdir()
    fd.run_pipeline(tree, cands, tmp / "w", ())
    doc = json.loads((tmp / "w" / "out" / "sbom.cdx.json").read_text(encoding="utf-8"))
    doc.pop("serialNumber", None)
    doc.get("metadata", {}).pop("timestamp", None)
    top = doc.get("metadata", {}).get("component", {})  # the two runs each write their own image file
    top["properties"] = [p for p in top.get("properties", []) if p["name"] != "firmbom:input_mtime"]
    text =json.dumps({"candidates": found, "sbom": doc}, sort_keys=True)
    print(text.replace(str(tmp).replace("\\\\", "\\\\\\\\"), "TMP"))
"""


def test_same_input_gives_the_same_candidates_and_sbom():
    command = [sys.executable, "-c", _CHILD, str(ROOT / "src"), str(ROOT)]
    runs = [subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8",
                             env={**os.environ, "PYTHONHASHSEED": hash_seed, "PYTHONIOENCODING": "utf-8"})
            for hash_seed in ("1", "2")]
    outputs = []
    for run in runs:
        out, err = run.communicate(timeout=600)
        assert run.returncode == 0, err[-3000:]
        outputs.append(json.loads(out.splitlines()[-1]))
    a, b = outputs
    assert a["candidates"] == b["candidates"]
    assert a["sbom"]["components"] == b["sbom"]["components"]
    assert a["sbom"].get("dependencies") == b["sbom"].get("dependencies")
    assert a["sbom"] == b["sbom"]
