"""The fuzzall seed index is incremental and keyed by image content."""

from __future__ import annotations

from bench.fuzzall import seedcache as S


def test_incremental_scan_and_reuse(tmp_path, monkeypatch):
    img = tmp_path / "a.bin"
    img.write_bytes(b"\0" * 10 + b"MAGIC1" + b"\0" * 20 + b"MAGIC1" + b"MAGIC2")
    cache = tmp_path / "idx.json"
    calls: list[list[bytes]] = []
    real = S._scan

    def spy(path, magics):
        calls.append(list(magics))
        return real(path, magics)

    monkeypatch.setattr(S, "_scan", spy)
    idx = S.build_index(cache, [("a", img)], [b"MAGIC1"])
    assert idx == {"a": {b"MAGIC1".hex(): [10, 36]}}
    # same image, same magic: nothing is scanned
    assert S.build_index(cache, [("a", img)], [b"MAGIC1"]) == idx
    assert len(calls) == 1
    # a new magic scans only itself
    idx2 = S.build_index(cache, [("a", img)], [b"MAGIC1", b"MAGIC2", b"NOPE"])
    assert calls[-1] == [b"MAGIC2", b"NOPE"]
    assert idx2["a"][b"MAGIC2".hex()] == [42]
    assert b"NOPE".hex() not in idx2["a"]
    # a renamed copy has the same content: no scan, no new hash scan needed for the magics already done
    img2 = tmp_path / "b.bin"
    img2.write_bytes(img.read_bytes())
    n = len(calls)
    assert S.build_index(cache, [("b", img2)], [b"MAGIC1", b"MAGIC2", b"NOPE"])["b"] == idx2["a"]
    assert len(calls) == n


def test_one_pass_scan_across_chunks(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "CHUNK", 7)
    img = tmp_path / "a.bin"
    data = b"xxABCDxABABCDABCD" + b"\0" * 20 + b"ABCDAB"
    img.write_bytes(data)

    def ref(m):
        return [i for i in range(len(data)) if data.startswith(m, i)]
    got = S._scan(img, [b"ABCD", b"AB", b"QQ"])
    assert got == {b"ABCD".hex(): ref(b"ABCD"), b"AB".hex(): ref(b"AB")}


def test_cache_is_saved_before_the_scan_ends(tmp_path, monkeypatch):
    a, b = tmp_path / "a.bin", tmp_path / "b.bin"
    a.write_bytes(b"MAGIC1")
    b.write_bytes(b"xMAGIC1")
    cache = tmp_path / "idx.json"
    monkeypatch.setattr(S, "SAVE_EVERY", -1.0)
    real = S._scan
    seen = []

    def spy(path, magics):
        seen.append(cache.exists())
        if path == b:
            raise KeyboardInterrupt
        return real(path, magics)

    monkeypatch.setattr(S, "_scan", spy)
    try:
        S.build_index(cache, [("a", a), ("b", b)], [b"MAGIC1"])
    except KeyboardInterrupt:
        pass
    assert seen == [False, True]
    monkeypatch.setattr(S, "_scan", real)
    assert S._load(cache)["scans"]  # image a is kept


def test_changed_image_is_rescanned(tmp_path):
    img = tmp_path / "a.bin"
    img.write_bytes(b"xxMAGIC1")
    cache = tmp_path / "idx.json"
    assert S.build_index(cache, [("a", img)], [b"MAGIC1"])["a"] == {b"MAGIC1".hex(): [2]}
    img.write_bytes(b"xxxxxxMAGIC1")
    assert S.build_index(cache, [("a", img)], [b"MAGIC1"])["a"] == {b"MAGIC1".hex(): [6]}


def test_corrupt_cache_is_rebuilt(tmp_path):
    img = tmp_path / "a.bin"
    img.write_bytes(b"MAGIC1")
    cache = tmp_path / "idx.json"
    cache.write_text("{not json", encoding="utf-8")
    assert S.build_index(cache, [("a", img)], [b"MAGIC1"])["a"] == {b"MAGIC1".hex(): [0]}
