"""Tektronix hex (standard '/' and extended '%')."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.auto_tekhex import parse_extended, parse_standard

FIX = Path(__file__).parent / "fixtures" / "auto"


def std_line(addr: int, data: bytes) -> bytes:
    head = f"{addr:04X}{len(data):02X}"
    pre = sum(int(c, 16) for c in head) & 0xFF
    if not data:
        return f"/{head}{pre:02X}\n".encode()
    body = data.hex().upper()
    return f"/{head}{pre:02X}{body}{sum(int(c, 16) for c in body) & 0xFF:02X}\n".encode()


def ext_line(kind: int, addr: int, data: bytes = b"", digits: int = 8) -> bytes:
    a = f"{addr:0{digits}X}"
    rest = f"{digits:X}{a}{data.hex().upper()}"
    length = 2 + 1 + 2 + len(rest)
    pre = f"{length:02X}{kind:X}"
    cs = (sum(int(c, 16) for c in pre) + sum(int(c, 16) for c in rest)) & 0xFF
    return f"%{pre}{cs:02X}{rest}\n".encode()


def run(tmp_path: Path, data: bytes, name: str = "acme.tek"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def members(t) -> dict[str, bytes]:
    return {n.path.rsplit("/", 1)[-1]: t.blob_path(n).read_bytes() for n in t.kids(0) if n.kind == "file"}


def test_public_example_lines_parse():
    # Lines of the Tektronix hex article (nibble-sum checksums). The srec_tektronix(5) example line carries a
    # byte-sum data checksum, which the tool's own output (fixtures below) does not use: not a test vector.
    assert parse_standard(b"/00000000") == ("end", 0, b"")
    assert parse_standard(b"/F81E03290030DD1D") == ("data", 0xF81E, bytes.fromhex("0030DD"))
    # lines from the test-suite of an independent library (bin_file): 8-digit and 3-digit addresses
    assert parse_extended(b"%1A626810000000202020202020") == ("data", 0x10000000, b"\x20" * 6)
    assert parse_extended(b"%1561C3100202020202020") == ("data", 0x100, b"\x20" * 6)


def test_checksums_are_enforced():
    assert parse_standard(b"/00000D0E48656C6C6F2C20576F726C640A52") is None  # prefix checksum
    assert parse_standard(b"/00000D0D48656C6C6F2C20576F726C640A53") is None  # data checksum
    assert parse_extended(b"%1A626910000000202020202020") is None
    assert parse_extended(b"%1B626810000000202020202020") is None  # length


def test_standard_file_joined_by_address(tmp_path):
    data = std_line(0x1000, b"Acme boot " * 6) + std_line(0x103C, b"loader 1.0") + std_line(0x9000, b"cal") + \
        std_line(0x1000, b"")
    t = run(tmp_path, data)
    assert t.nodes[0].fmt == "tekhex"
    m = members(t)
    assert m["seg_00001000.bin"] == b"Acme boot " * 6 + b"loader 1.0" and m["seg_00009000.bin"] == b"cal"
    assert t.nodes[0].meta["format_info"]["start_address"] == "0x1000"


def test_extended_file_with_big_addresses_symbol_and_termination(tmp_path):
    sym = ext_line(3, 0)  # a symbol block: checked, not decoded
    data = ext_line(6, 0x20000000, b"Acme RTOS 7.1 ") + ext_line(6, 0x2000000E, b"build 5") + sym + \
        ext_line(6, 0x80, b"low", digits=3) + ext_line(8, 0x20000000)
    t = run(tmp_path, data, "acme.tek")
    assert t.nodes[0].fmt == "tekhex"
    m = members(t)
    assert m["seg_20000000.bin"] == b"Acme RTOS 7.1 build 5" and m["seg_00000080.bin"] == b"low"
    assert t.nodes[0].meta["format_info"]["start_address"] == "0x20000000"


def test_malformed_line_stops_with_warning_keeping_earlier_records(tmp_path):
    data = std_line(0x100, b"abcd") + std_line(0x104, b"efgh") + b"/garbage line\n" + std_line(0x200, b"zz")
    t = run(tmp_path, data)
    assert members(t) == {"seg_00000100.bin": b"abcdefgh"}
    assert any("malformed" in w for w in t.nodes[0].meta["warnings"])


def test_single_line_text_and_random_data_are_not_tekhex(tmp_path):
    assert run(tmp_path / "a", std_line(0x100, b"abcd")).nodes[0].fmt != "tekhex"
    assert run(tmp_path / "b", b"/usr/bin/acme\n/etc/acme.conf\n").nodes[0].fmt != "tekhex"
    assert run(tmp_path / "c", b"%" + bytes(range(256)) * 8).nodes[0].fmt != "tekhex"


def test_overlap_is_reported(tmp_path):
    t = run(tmp_path, ext_line(6, 0x100, b"A" * 16) + ext_line(6, 0x108, b"B" * 16) + ext_line(8, 0))
    assert members(t) == {"seg_00000100.bin": b"A" * 8 + b"B" * 16}
    assert any("overlapping" in w for w in t.nodes[0].meta["warnings"])


def test_files_written_by_the_reference_tool(tmp_path):
    """srec_cat (SRecord 1.64) wrote these from in.bin at 0x1000 and in2.bin; every format must give the same bytes."""
    a, b = (FIX / "in.bin").read_bytes(), (FIX / "in2.bin").read_bytes()
    joined = a + b"\xff" * (0x200 - len(a)) + b
    for name in ("std.tek", "ref.hex", "ref.s19"):
        t = run(tmp_path / name, (FIX / name).read_bytes(), name)
        assert members(t) == {"seg_00001000.bin": joined}, name
    t = run(tmp_path / "ext", (FIX / "ext.tek").read_bytes(), "ext.tek")
    assert t.nodes[0].fmt == "tekhex"
    assert members(t) == {"seg_00001000.bin": a, "seg_02000100.bin": b}