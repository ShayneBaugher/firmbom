"""Caesar CBF/CFF containers are named, not opened."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor


def stub(version: bytes = b"04.00", ident: int = 3, size: int = 0x410) -> bytes:
    s = bytearray(size)
    head = b"CBF-TRANSLATOR-VERSION:" + version
    s[:len(head)] = head
    s[0x401] = ident
    return bytes(s)


def run(tmp_path: Path, data: bytes, name: str = "acme.cff"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def test_container_is_named_with_its_reason(tmp_path):
    t = run(tmp_path, stub() + bytes(range(256)) * 8)
    assert t.nodes[0].fmt == "caesar-container"
    assert [n.kind for n in t.kids(0)] == ["other"]
    assert t.nodes[0].meta["format_info"]["caesar_translator_version"] == "04.00"
    assert any("no public layout" in w for w in t.nodes[0].meta["warnings"])


def test_not_a_container(tmp_path):
    assert run(tmp_path / "a", stub(ident=7) + bytes(64)).nodes[0].fmt != "caesar-container"
    assert run(tmp_path / "b", stub(version=b"x4.00") + bytes(64)).nodes[0].fmt != "caesar-container"
    assert run(tmp_path / "c", stub()[:0x300]).nodes[0].fmt != "caesar-container"
    assert run(tmp_path / "d", b"CBF-TRANSLATOR-VERSION:04.00" + bytes(range(256)) * 8).nodes[0].fmt \
        != "caesar-container"
