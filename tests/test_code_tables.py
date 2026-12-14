"""Libraries named by their code's constant tables (detectors/code_tables.py), and cJSON by its number formats."""

from __future__ import annotations

import struct

from firmbom.analyze.rules import index as S
from firmbom.analyze.detectors import code_tables as ct

INC = struct.pack("<8I", 0, 1, 2, 1, 0, 4, 4, 4)
DEC = struct.pack("<8i", 0, 0, 0, -1, -4, 1, 2, 3)


def test_both_lz4_tables_name_lz4_in_either_byte_order():
    assert ct.find_tables(b"\x90" * 100 + INC + DEC + b"\x00" * 10) == {"lz4": 100}
    big = struct.pack(">8I", 0, 1, 2, 1, 0, 4, 4, 4) + struct.pack(">8i", 0, 0, 0, -1, -4, 1, 2, 3)
    assert ct.find_tables(b"\x00" * 7 + big) == {"lz4": 7}


def test_one_table_alone_is_not_lz4():
    assert ct.find_tables(b"\x90" * 64 + INC) == {}
    assert ct.find_tables(DEC + b"\x90" * 64) == {}


def test_the_release_is_the_one_literal_on_lz4s_lines():
    rx = ct.TABLES["lz4"][1]
    assert ct.release_literal([(0, "1.9.4"), (9, "ld.so-1.7.0")], rx) == ("1.9.4", "1.9.4")
    assert ct.release_literal([(0, "1.10.0")], rx) == ("1.10.0", "1.10.0")
    # zlib's 1.2.13 is not on lz4's lines; two lz4-line literals abstain
    assert ct.release_literal([(0, "1.2.13")], rx) == (None, None)
    assert ct.release_literal([(0, "1.9.4"), (8, "1.8.3")], rx) == (None, None)


def test_cjson_number_formats_identify_cjson_without_a_version():
    hits = S.scan_strings([(0, "%1.15g"), (10, "%1.17g"), (20, "null")])
    assert [(h.sig, h.version) for h in hits if h.sig == "cjson"] == [("cjson", None)]
    # jansson's and json-c's "%.17g" is not cJSON's, nor one format alone
    assert not [h for h in S.scan_strings([(0, "%.17g"), (10, "%1.15g")]) if h.sig == "cjson"]
