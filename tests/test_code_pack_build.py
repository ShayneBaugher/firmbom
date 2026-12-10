"""Reference pack builder (tools/build_code_pack.py) on a tiny synthetic input.

A relocatable ELF64 object with one function is written by hand (no compiler, no network, no Docker). The tests
check: function constants come from the function's own bytes; the per-release collection; the pack's bytes are
identical when rebuilt from the same inputs; the compile script is LF-only and names only the listed sources.
"""

from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path

import pytest

from firmbom.analyze import code_features as cf

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("build_code_pack", ROOT / "tools" / "build_code_pack.py")
bcp = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("build_code_pack", bcp)
_spec.loader.exec_module(bcp)

needs_capstone = pytest.mark.skipif(not cf.HAVE_CAPSTONE, reason="capstone is not installed")


def _movabs(value: int) -> bytes:
    return b"\x48\xb8" + value.to_bytes(8, "little")  # movabs rax, imm64


def _elf64_object(text: bytes, func: str) -> bytes:
    """A relocatable x86-64 ELF with a .text section holding ``text`` and one global function ``func`` over it."""
    strtab = b"\0" + func.encode() + b"\0"
    shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    name = {n: shstr.index(n.encode()) for n in (".text", ".symtab", ".strtab", ".shstrtab")}
    syms = b"\0" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0, len(text))
    body = bytearray()
    offs = {}
    for key, blob in (("text", text), ("symtab", syms), ("strtab", strtab), ("shstrtab", shstr)):
        while len(body) % 8:
            body += b"\0"
        offs[key] = 64 + len(body)
        body += blob
    while len(body) % 8:
        body += b"\0"
    shoff = 64 + len(body)
    shdrs = [b"\0" * 64]
    shdrs.append(struct.pack("<IIQQQQIIQQ", name[".text"], 1, 6, 0, offs["text"], len(text), 0, 0, 16, 0))
    shdrs.append(struct.pack("<IIQQQQIIQQ", name[".symtab"], 2, 0, 0, offs["symtab"], len(syms), 3, 1, 8, 24))
    shdrs.append(struct.pack("<IIQQQQIIQQ", name[".strtab"], 3, 0, 0, offs["strtab"], len(strtab), 0, 0, 1, 0))
    shdrs.append(struct.pack("<IIQQQQIIQQ", name[".shstrtab"], 3, 0, 0, offs["shstrtab"], len(shstr), 0, 0, 1, 0))
    ehdr = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0,
                                                             64, 5, 4)
    return bytes(ehdr) + bytes(body) + b"".join(shdrs)


@needs_capstone
def test_function_constants_come_from_the_function_bytes(tmp_path):
    values = [0x123456789, 0x2468ACE13579, 0x1122334455667788]
    text = b"".join(_movabs(v) for v in values) + b"\xc3"  # ret
    obj = tmp_path / "acme.c.o"
    obj.write_bytes(_elf64_object(text, "acme_parse"))
    fns = bcp.object_functions(obj, "x86_64")
    assert set(fns) == {"acme_parse"}
    size, consts = fns["acme_parse"]
    assert size == len(text)
    assert set(values) <= set(consts)


@needs_capstone
def test_collect_release_on_a_synthetic_work_tree(tmp_path):
    sources = {"configurations": {"archs": {"x86_64": {"triple": "x86_64-zephyr-elf", "flags": []}}, "opts": ["-O2"]}}
    project = {"name": "acme", "sources": ["acme.c"], "includes": ["."]}
    text = _movabs(0x123456789) + _movabs(0x2468ACE13579) + _movabs(0x1122334455667788) + b"\xc3"
    work = tmp_path / "work"
    obj_root = work / "obj" / "acme" / "1.0.0"
    (obj_root / "x86_64-O2").mkdir(parents=True)
    (obj_root / "x86_64-O2" / "acme.c.o").write_bytes(_elf64_object(text, "acme_parse"))
    (obj_root / "status.txt").write_text("ok x86_64-O2 acme.c\n", encoding="ascii")
    rel = bcp.collect_project(work, project, "1.0.0", sources, ["acme.c"])
    assert rel["files"]["ok_all_configs"] == 1 and rel["files"]["total"] == 1
    assert [f["n"] for f in rel["functions"]] == ["acme_parse"]
    assert len(rel["functions"][0]["v"]) >= bcp.MIN_VALUES


def test_failed_files_are_counted_not_patched(tmp_path):
    sources = {"configurations": {"archs": {"x86_64": {"triple": "x86_64-zephyr-elf", "flags": []}}, "opts": ["-O2"]}}
    project = {"name": "acme", "sources": ["acme.c", "broken.c"], "includes": ["."]}
    work = tmp_path / "work"
    obj_root = work / "obj" / "acme" / "1.0.0"
    obj_root.mkdir(parents=True)
    (obj_root / "status.txt").write_text("ok x86_64-O2 acme.c\nfail x86_64-O2 broken.c\n", encoding="ascii")
    rel = bcp.collect_project(work, project, "1.0.0", sources, ["acme.c", "broken.c"])
    assert rel["files"] == {"ok_all_configs": 1, "total": 2, "configs": 1, "failed": ["broken.c"]}


def test_pack_bytes_are_identical_when_rebuilt(tmp_path):
    doc = {"format": bcp.FORMAT, "min_values": 3, "configurations": ["x86_64-O2"], "provenance": [],
           "projects": [{"name": "acme", "cpe": "acme:acme", "license": "MIT", "supplier": "Acme",
                         "releases": [{"version": "1.0.0", "files": {"total": 1},
                                       "functions": [{"n": "acme_parse", "s": 8, "v": [0x123456789, 0x2468ACE13579,
                                                                                       0x1122334455667788]}],
                                       "changed": []}]}]}
    a = bcp.encode(doc)
    b = bcp.encode(dict(reversed(list(doc.items()))))  # key order of the input must not matter
    assert a == b
    assert bcp.encode(doc) == a


def test_compile_script_is_lf_only_and_lists_the_sources(tmp_path):
    sources = {"configurations": {"archs": {"x86_64": {"triple": "x86_64-zephyr-elf", "flags": []}}, "opts": ["-O2", "-Os"]}}
    project = {"name": "acme", "sources": ["src/*.c"], "includes": ["src"]}
    tree = tmp_path / "src" / "acme" / "1.0.0" / "Acme-1.0.0"
    (tree / "src").mkdir(parents=True)
    (tree / "src" / "one.c").write_text("int a;\n")
    (tree / "src" / "two.c").write_text("int b;\n")
    script, files = bcp.write_compile_script(tmp_path, project, "1.0.0", tree, sources)
    raw = script.read_bytes()
    assert b"\r" not in raw
    assert files == ["src/one.c", "src/two.c"]
    text = raw.decode("ascii")
    assert text.count("-c -w") == 2 * 2  # two sources, two optimisation levels
    assert "x86_64-O2" in text and "x86_64-Os" in text
