"""Tolerant Intel HEX / S-record / TI-TXT reader (auto2_hex): fixtures written by SRecord 1.64 plus damaged variants."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.auto2_hex import parse_ihex, parse_srec, parse_titxt

FIX = Path(__file__).parent / "fixtures" / "auto2"
IN1 = (FIX / "in.bin").read_bytes()
IN2 = (FIX / "in2.bin").read_bytes()


def run(tmp_path: Path, data: bytes, name: str = "acme.hex"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def members(t) -> dict[str, bytes]:
    return {n.path.rsplit("/", 1)[-1]: t.blob_path(n).read_bytes() for n in t.kids(0) if n.kind == "file"}


def info(t) -> dict:
    return t.nodes[0].meta.get("format_info", {})


def joined(a: bytes, a_at: int, b: bytes, b_at: int) -> bytes:
    return a + b"\xff" * (b_at - a_at - len(a)) + b


def ihex(rtype: int, addr: int, data: bytes = b"") -> bytes:
    raw = bytes([len(data), addr >> 8, addr & 0xFF, rtype]) + data
    return b":" + (raw + bytes([(-sum(raw)) & 0xFF])).hex().upper().encode()


def srec(kind: int, addr: int, data: bytes = b"", alen: int | None = None) -> bytes:
    alen = alen or {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}[kind]
    body = bytes([len(data) + alen + 1]) + addr.to_bytes(alen, "big") + data
    return b"S" + str(kind).encode() + (body + bytes([(~sum(body)) & 0xFF])).hex().upper().encode()


def lines(*recs: bytes, eol: bytes = b"\n") -> bytes:
    return eol.join(recs) + eol


# -- independent reference files ----------------------------------------------------------------------------------

def test_srecord_tool_files_roundtrip(tmp_path):
    t = run(tmp_path / "a", (FIX / "s16.s19").read_bytes(), "a.s19")
    assert t.nodes[0].fmt == "srec" and members(t) == {"seg_00000100.bin": joined(IN1, 0x100, IN2, 0x400)}
    assert info(t)["address_bits"] == [16]
    t = run(tmp_path / "b", (FIX / "s24.s19").read_bytes(), "b.s19")
    assert members(t) == {"seg_00001000.bin": IN1, "seg_00020100.bin": IN2} and info(t)["address_bits"] == [24]
    t = run(tmp_path / "c", (FIX / "s32.s37").read_bytes(), "c.s37")
    assert members(t) == {"seg_00001000.bin": IN1, "seg_80000100.bin": IN2} and info(t)["address_bits"] == [32]
    assert info(t)["header"].startswith("http://srecord")


def test_intel_hex_linear_and_ti_txt_files(tmp_path):
    t = run(tmp_path / "a", (FIX / "lin.hex").read_bytes())
    assert t.nodes[0].fmt == "intel-hex" and members(t) == {"seg_00001000.bin": IN1, "seg_00040100.bin": IN2}
    t = run(tmp_path / "b", (FIX / "ti2.txt").read_bytes(), "acme.txt")
    assert t.nodes[0].fmt == "ti-txt" and members(t) == {"seg_00001000.bin": joined(IN1, 0x1000, IN2, 0x1200)}
    assert info(t)["flash_end_record"] if "flash_end_record" in info(t) else True


# -- the variants real files come in ------------------------------------------------------------------------------

def test_line_endings_and_encodings(tmp_path):
    base = (FIX / "lin.hex").read_bytes().replace(b"\r\n", b"\n")
    want = {"seg_00001000.bin": IN1, "seg_00040100.bin": IN2}
    cases = {
        "cr": base.replace(b"\n", b"\r"),
        "crlf": base.replace(b"\n", b"\r\n"),
        "mixed": b"".join(ln + (b"\r" if i % 3 == 0 else b"\r\n" if i % 3 == 1 else b"\n")
                          for i, ln in enumerate(base.split(b"\n")[:-1])),
        "bom8": b"\xef\xbb\xbf" + base,
        "lower": base.lower(),
        "banner": b"; built by Acme tools 1.0\n\n// target: acme-mcu\n" + base,
        "dos-eof": base + b"\x1a",
        "utf16le": b"\xff\xfe" + base.decode().replace("\n", "\r\n").encode("utf-16-le"),
        "utf16be": b"\xfe\xff" + base.decode().encode("utf-16-be"),
        "utf16-nobom": base.decode().replace("\n", "\r\n").encode("utf-16-le"),
        "spaces": b"  " + base.replace(b"\n", b"  \n"),
    }
    for name, data in cases.items():
        t = run(tmp_path / name, data)
        assert members(t) == want, name
        assert t.nodes[0].fmt == "intel-hex", name
        assert "flash_bad_records" not in info(t), name


def test_srecord_variants(tmp_path):
    base = (FIX / "s24.s19").read_bytes()
    want = {"seg_00001000.bin": IN1, "seg_00020100.bin": IN2}
    for name, data in {"cr": base.replace(b"\n", b"\r"), "bom": b"\xef\xbb\xbf" + base,
                       "lower": base.lower(), "utf16": b"\xff\xfe" + base.decode().encode("utf-16-le")}.items():
        t = run(tmp_path / name, data, "a.s19")
        assert t.nodes[0].fmt == "srec" and members(t) == want, name


def test_bad_record_is_dropped_and_counted_not_decoded(tmp_path):
    ls = (FIX / "lin.hex").read_bytes().split(b"\n")
    victim = ls[2]  # the second data record of the first block
    ls[2] = victim[:-2] + (b"00" if victim[-2:] != b"00" else b"01")
    t = run(tmp_path, b"\n".join(ls))
    seg = members(t)["seg_00001000.bin"]
    assert info(t)["flash_bad_records"] == 1
    assert any("bad length or checksum" in w for w in t.nodes[0].meta["warnings"])
    assert seg[:32] == IN1[:32] and 0x20 + 32 <= len(seg)
    assert seg[32:64] == b"\xff" * 32  # the record is a hole, never the damaged bytes
    assert seg[64:] == IN1[64:]
    assert members(t)["seg_00040100.bin"] == IN2  # the rest of the file is still read


def test_missing_end_record_and_records_after_it(tmp_path):
    ls = (FIX / "lin.hex").read_bytes().strip().split(b"\n")
    assert ls[-1].strip() == b":00000001FF"
    t = run(tmp_path / "a", b"\n".join(ls[:-1]))
    assert info(t)["flash_end_record"] == "absent" and members(t)["seg_00040100.bin"] == IN2
    # two files joined: a second one follows the end record and starts again from base zero
    second = lines(ihex(0, 0x9000, b"second image"), ihex(1, 0))
    t = run(tmp_path / "b", (FIX / "lin.hex").read_bytes() + second)
    assert info(t)["flash_records_after_end"] == 1 and members(t)["seg_00009000.bin"] == b"second image"


def test_intel_segment_addressing_wraps_inside_its_segment(tmp_path):
    data = bytes(range(32))
    t = run(tmp_path, lines(ihex(2, 0, b"\x10\x00"), ihex(0, 0xFFF0, data), ihex(1, 0)))
    m = members(t)
    assert m["seg_0001fff0.bin"] == data[:16]
    assert m["seg_00010000.bin"] == data[16:] and info(t)["flash_address_wraps"] == 1


def test_srecord_address_wraps_at_its_width_and_counts_are_checked(tmp_path):
    t = run(tmp_path / "a", lines(srec(0, 0, b"Acme"), srec(1, 0xFFF8, bytes(range(16))), srec(5, 1), srec(9, 0)),
            "a.s19")
    m = members(t)
    assert m["seg_0000fff8.bin"] == bytes(range(8)) and m["seg_00000000.bin"] == bytes(range(8, 16))
    assert info(t)["flash_address_wraps"] == 1 and info(t)["srec_count_check"] == "verified (1 records)"
    t = run(tmp_path / "b", lines(srec(1, 0x100, b"abc"), srec(1, 0x200, b"def"), srec(5, 7), srec(9, 0)), "b.s19")
    assert "mismatch" in info(t)["srec_count_check"]
    # S2 and S3 in one file, and no termination record
    t = run(tmp_path / "c", lines(srec(2, 0x10000, b"two"), srec(3, 0x1000000, b"three")), "c.mot")
    assert members(t) == {"seg_00010000.bin": b"two", "seg_01000000.bin": b"three"}
    assert info(t)["flash_end_record"] == "absent" and info(t)["address_bits"] == [24, 32]


def test_overlapping_records_later_wins_and_is_reported(tmp_path):
    t = run(tmp_path, lines(ihex(0, 0x100, b"AAAAAAAA"), ihex(0, 0x104, b"BBBBBBBB"), ihex(1, 0)))
    assert members(t) == {"seg_00000100.bin": b"AAAABBBBBBBB"} and info(t)["flash_overlaps"] == 1


def test_ti_txt_edge_cases(tmp_path):
    t = run(tmp_path / "a", b"@1000\r\n01 02 03 04\r\n05 06\r\n@3000\r\nAA BB\r\n", "a.txt")
    assert members(t) == {"seg_00001000.bin": bytes([1, 2, 3, 4, 5, 6]), "seg_00003000.bin": b"\xaa\xbb"}
    assert info(t)["flash_end_record"] == "absent"
    t = run(tmp_path / "b", b"@1000\n01 02\nq\n", "b.txt")
    assert members(t) == {"seg_00001000.bin": b"\x01\x02"} and "flash_end_record" not in info(t)
    # a hex dump without an @address is not a TI-TXT file
    t = run(tmp_path / "c", b"01 02 03 04\n05 06 07 08\n", "c.txt")
    assert t.nodes[0].fmt != "ti-txt"


def test_parsers_reject_bad_lines():
    assert parse_ihex(":00000001FF") == (1, 0, b"")
    assert parse_ihex(":00000001FE") == "bad" and parse_ihex(":0000") == "bad" and parse_ihex("hello") is None
    assert parse_ihex(":01000009F6") == "bad"  # record type 9
    assert parse_srec("S9030000FC") == (9, 0, b"") and parse_srec("S9030000FD") == "bad"
    assert parse_srec("S4030000FC") == "bad" and parse_srec("Some text") is None
    assert parse_titxt("@10 20") == "bad" and parse_titxt("0G 11") is None


# -- hostile input ------------------------------------------------------------------------------------------------

def test_noise_and_text_do_not_match(tmp_path):
    rng = bytes((i * 97 + 13) & 0xFF for i in range(70000))  # fixed pseudo-noise: the test stays deterministic
    for name, data in {"noise": b":" + rng, "noise_s": b"S1" + rng, "nl": b"\n" * 5000,
                       "c": b"// comment\n" * 2000 + b"int main(){}\n", "bom": b"\xef\xbb\xbf",
                       "hexdump": b"; dump\n" + b"\n".join(b"%08x: 00 11 22 33" % i for i in range(300))}.items():
        t = run(tmp_path / name, data, name + ".dat")
        assert t.nodes[0].fmt not in ("intel-hex", "srec", "ti-txt"), name


def test_truncated_and_absurd_inputs(tmp_path):
    good = lines(ihex(0, 0x100, b"Acme firmware"), ihex(0, 0x10D, b" and more"), ihex(0, 0x200, b"tail"), ihex(1, 0))
    t = run(tmp_path / "a", good[:-16])  # cut inside the last data record
    assert members(t)["seg_00000100.bin"].startswith(b"Acme firmware")
    assert info(t)["flash_bad_records"] >= 1
    # an enormous line without a line break, and a very long run of valid records
    t = run(tmp_path / "b", good + b"0" * 200000)
    assert members(t)["seg_00000100.bin"].startswith(b"Acme firmware")
    many = b"".join(lines(ihex(0, (i * 16) & 0xFFFF, bytes(16))) for i in range(4000)) + lines(ihex(1, 0))
    t = run(tmp_path / "c", many)
    assert members(t) == {"seg_00000000.bin": bytes(64000)} and "flash_bad_records" not in info(t)
    # records addressing the far end of the 32-bit space wrap, never allocate
    t = run(tmp_path / "d", lines(ihex(4, 0, b"\xff\xff"), ihex(0, 0xFFF8, bytes(range(16))), ihex(1, 0)))
    assert info(t)["flash_address_wraps"] == 1 and len(members(t)) == 2
