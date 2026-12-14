"""Patch presence on synthetic ELF objects (no compiler, no network, no Docker).

Each function is a run of ``movabs rax, imm64`` (distinct constants, so the code carries them) followed by ``ret``.
A "before" and an "after" build differ in one function's constant; the tests check the four decisions (fix present,
affected, possibly affected, unknown for an ambiguous match), that the pack bytes are identical when rebuilt, and that
the linear sweep gives the same instructions whatever the chunk size.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from firmbom.analyze import code_features as cf
from firmbom.analyze import patch_presence as pp
from firmbom.core import elf as elfmap

needs_capstone = pytest.mark.skipif(not cf.HAVE_CAPSTONE, reason="capstone is not installed")
ROOT = Path(__file__).resolve().parents[1]


def _movabs(value: int) -> bytes:
    return b"\x48\xb8" + value.to_bytes(8, "little")  # movabs rax, imm64


def _body(constants: list[int]) -> bytes:
    return b"".join(_movabs(v) for v in constants) + b"\xc3"  # ret


def _elf64_object(funcs: list[tuple[str, bytes]]) -> bytes:
    """A relocatable x86-64 ELF: one .text section holding the functions back to back, one global function symbol
    per function (sized exactly), a symbol table and a string table."""
    text = bytearray()
    places = []
    for name, code in funcs:
        while len(text) % 16:
            text += b"\xcc"  # int3 padding between functions
        places.append((name, len(text), len(code)))
        text += code
    strtab = b"\0" + b"".join(n.encode() + b"\0" for n, _o, _s in places)
    shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    name_off = {n: shstr.index(n.encode()) for n in (".text", ".symtab", ".strtab", ".shstrtab")}
    syms = b"\0" * 24
    pos = 1
    for name, off, size in places:
        syms += struct.pack("<IBBHQQ", pos, 0x12, 0, 1, off, size)  # GLOBAL FUNC, section 1 (.text)
        pos += len(name) + 1
    body = bytearray()
    offs = {}
    for key, blob in (("text", bytes(text)), ("symtab", syms), ("strtab", strtab), ("shstrtab", shstr)):
        while len(body) % 8:
            body += b"\0"
        offs[key] = 64 + len(body)
        body += blob
    while len(body) % 8:
        body += b"\0"
    shoff = 64 + len(body)
    shdrs = [b"\0" * 64]
    shdrs.append(struct.pack("<IIQQQQIIQQ", name_off[".text"], 1, 6, 0, offs["text"], len(text), 0, 0, 16, 0))
    shdrs.append(struct.pack("<IIQQQQIIQQ", name_off[".symtab"], 2, 0, 0, offs["symtab"], len(syms), 3, 1, 8, 24))
    shdrs.append(struct.pack("<IIQQQQIIQQ", name_off[".strtab"], 3, 0, 0, offs["strtab"], len(strtab), 0, 0, 1, 0))
    shdrs.append(struct.pack("<IIQQQQIIQQ", name_off[".shstrtab"], 3, 0, 0, offs["shstrtab"], len(shstr), 0, 0, 1, 0))
    ehdr = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0,
                                                             64, 5, 4)
    return bytes(ehdr) + bytes(body) + b"".join(shdrs)


def _pair(before_funcs, after_funcs):
    """Two builds of the same functions: the before and after objects, parsed, plus their fingerprints."""
    b_obj = elfmap.parse(_elf64_object(before_funcs))
    a_obj = elfmap.parse(_elf64_object(after_funcs))
    bf, _ = pp.functions(b_obj, b_obj)
    af, _ = pp.functions(a_obj, a_obj)
    return b_obj, a_obj, bf, af


KEEP = [0x1122334455667788, 0x2468ACE13579BDF0, 0x0F0E0D0C0B0A0908, 0x1357AAEE99887766, 0x4242424242420001,
        0x0102030405060708, 0x3C3C3C3C3C3C3C3D, 0x7A7B7C7D7E7F8081]
# eight movabs and a ret: nine instructions, above MIN_INSNS. The last constant is the one the fix changes; its
# three or more distinct bytes keep it among the constants the fingerprint reads.
BEFORE_B = _body(KEEP[:7] + [0x1234567890ABCD01])
AFTER_B = _body(KEEP[:7] + [0x1234567890ABCD02])
THIRD_B = _body(KEEP[:7] + [0x1234567890ABCD03])
OTHER = _body(KEEP[1:8] + [0x6A6B6C6D6E6F7071])


def _changed(bf, af):
    return [(n, bf[n], af[n]) for n in sorted(set(bf) & set(af)) if bf[n] != af[n]]


@needs_capstone
def test_fix_present_and_affected_on_the_builds_themselves():
    b, a, bf, af = _pair([("acme_parse", BEFORE_B), ("acme_free", OTHER)],
                         [("acme_parse", AFTER_B), ("acme_free", OTHER)])
    pairs = _changed(bf, af)
    assert [n for n, _b, _a in pairs] == ["acme_parse"]
    assert pp.judge(pairs, pp.Index(a))["decision"] == pp.FIX_PRESENT
    assert pp.judge(pairs, pp.Index(b))["decision"] == pp.AFFECTED


@needs_capstone
def test_a_build_with_another_change_is_possibly_affected():
    _b, _a, bf, af = _pair([("acme_parse", BEFORE_B)], [("acme_parse", AFTER_B)])
    _b2, third_obj, _bf2, _af2 = _pair([("acme_parse", BEFORE_B)], [("acme_parse", THIRD_B)])
    pairs = _changed(bf, af)
    assert pp.judge(pairs, pp.Index(third_obj))["decision"] == pp.POSSIBLY


@needs_capstone
def test_a_function_found_in_both_forms_is_unknown_not_fix_present():
    # a file holding the vulnerable form and the fixed form of the same function, one after the other
    both = _elf64_object([("acme_parse", BEFORE_B), ("acme_copy", AFTER_B)])
    obj = elfmap.parse(both)
    bf, _ = pp.functions(obj, obj)
    after_fn = pp.functions(elfmap.parse(_elf64_object([("acme_parse", AFTER_B)])),
                            elfmap.parse(_elf64_object([("acme_parse", AFTER_B)])))[0]["acme_parse"]
    pairs = [("acme_parse", bf["acme_parse"], after_fn)]
    res = pp.judge(pairs, pp.Index(obj))
    assert res["decision"] == pp.UNKNOWN
    assert res["functions"][0]["state"] == "ambiguous"


@needs_capstone
def test_pack_bytes_are_identical_when_rebuilt():
    b, a, bf, af = _pair([("acme_parse", BEFORE_B)], [("acme_parse", AFTER_B)])
    fn = _changed(bf, af)[0]
    doc = {"format": pp.FORMAT, "entries": [{"id": "acme|1|x", "changed": [{"n": "acme_parse",
                                                                              "b": fn[1].to_dict(),
                                                                              "a": fn[2].to_dict()}]}]}
    assert pp.encode(doc) == pp.encode(dict(reversed(list(doc.items()))))
    assert pp.encode(doc) == pp.encode(doc)
    again = _pair([("acme_parse", BEFORE_B)], [("acme_parse", AFTER_B)])
    assert again[2] == bf and again[3] == af


@needs_capstone
def test_sweep_does_not_depend_on_the_chunk_size(monkeypatch):
    code = b"".join(_body(KEEP[i:i + 3] + [0x1000000000000 + i]) for i in range(6))
    obj = elfmap.parse(_elf64_object([("f", code)]))
    sec = pp._exec_sections(obj)[0]
    whole = [(r.addr, r.size, r.tid) for r in pp._sweep(sec[1], sec[2], "x86_64")]
    monkeypatch.setattr(cf, "SWEEP_CHUNK", 37)
    chunked = [(r.addr, r.size, r.tid) for r in pp._sweep(sec[1], sec[2], "x86_64")]
    assert whole == chunked
    assert sum(s for _a, s, _t in whole) == len(code)


@needs_capstone
def test_short_functions_are_not_fingerprinted():
    obj = elfmap.parse(_elf64_object([("tiny", b"\x48\xb8" + (0x123456789).to_bytes(8, "little") + b"\xc3")]))
    fns, skipped = pp.functions(obj, obj)
    assert "tiny" not in fns and skipped["tiny"] == "too short to identify"


@needs_capstone
def test_a_function_is_found_in_the_second_object_and_not_across_objects():
    o1 = elfmap.parse(_elf64_object([("acme_a", BEFORE_B)]))
    o2 = elfmap.parse(_elf64_object([("acme_b", AFTER_B)]))
    fn_b = pp.functions(o2, o2)[0]["acme_b"]
    assert pp.Index(o1, o2).matches(fn_b), "found in the second object"
    # a function whose bytes are the first object's tail followed by the second's head matches nowhere
    straddle = _elf64_object([("acme_c", BEFORE_B[: len(BEFORE_B) // 2] + AFTER_B[: len(AFTER_B) // 2])])
    fn_c = pp.functions(elfmap.parse(straddle), elfmap.parse(straddle))[0].get("acme_c")
    if fn_c is not None:
        assert pp.Index(o1, o2).matches(fn_c) == []


@needs_capstone
def test_later_fixed_forms_count_as_fixed():
    b, a, bf, af = _pair([("acme_parse", BEFORE_B)], [("acme_parse", AFTER_B)])
    _b2, later, _bf2, later_f = _pair([("acme_parse", BEFORE_B)], [("acme_parse", THIRD_B)])
    third = later_f["acme_parse"]
    pairs = [("acme_parse", bf["acme_parse"], [af["acme_parse"], third])]
    # the file is the later build: its form is one of the fixed forms, so the decision is fix_present
    assert pp.judge(pairs, pp.Index(later))["decision"] == pp.FIX_PRESENT


def test_changelog_cut_stops_at_the_fixed_version(tmp_path):
    import importlib.util
    import tarfile
    spec = importlib.util.spec_from_file_location("bpp", ROOT / "tools" / "build_patch_pack.py")
    bpp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bpp)
    text = ("acme (1.0-3) x; urgency=medium\n\n  * fix CVE-2099-0003.\n\n -- A <a@x> Mon, 1 Jan 2024 00:00:00 +0000\n\n"
            "acme (1.0-2) x; urgency=medium\n\n  * fix CVE-2099-0002.\n\n -- A <a@x> Mon, 1 Jan 2024 00:00:00 +0000\n\n"
            "acme (1.0-1) x; urgency=medium\n\n  * fix CVE-2099-0001.\n\n -- A <a@x> Mon, 1 Jan 2024 00:00:00 +0000\n\n"
            "acme (1.0) unstable; urgency=low\n\n  * release.\n\n -- A <a@x> Mon, 1 Jan 2024 00:00:00 +0000\n")
    src = tmp_path / "acme.debian.tar"
    data = text.encode()
    with tarfile.open(src, "w") as tf:
        info = tarfile.TarInfo("acme-1.0/debian/changelog")
        info.size = len(data)
        import io
        tf.addfile(info, io.BytesIO(data))
    assert bpp.changelog_cves(src, "1.0", "1.0-2") == ["CVE-2099-0001", "CVE-2099-0002"]
    assert bpp.changelog_cves(src, "1.0", "1.0-3") == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]


def test_load_rejects_another_format(tmp_path):
    p = tmp_path / "x.json.xz"
    p.write_bytes(pp.encode({"format": "other/1", "entries": []}))
    with pytest.raises(ValueError):
        pp.load(str(p))
