"""Round-15 codec gaps (recipes in fixtures/cod15/README.md; every sample was written by its own producer)."""

from __future__ import annotations

import json
import lzma
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.cod15_xzchain import DeltaDecoder

FIX = Path(__file__).parent / "fixtures" / "cod15"
EXPECT = json.loads((FIX / "expect.json").read_text())


def scan(tmp_path, path):
    return Extractor(tmp_path / "w").scan(path)


@pytest.mark.parametrize("name", sorted(n for n, w in EXPECT.items() if "stream" in w))
def test_stream_variant_content(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    assert EXPECT[name]["stream"] in {n.sha256 for n in tree.nodes if n.kind == "file" and n.id}


@pytest.mark.parametrize("dist", [1, 2, 3, 7, 256])
def test_delta_decoder_matches_liblzma_in_any_chunking(dist):
    data = random.Random(dist).randbytes(5000)
    enc = lzma.compress(data, format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_DELTA, "dist": dist}, {"id": lzma.FILTER_LZMA2}])
    ref = lzma.decompress(enc, format=lzma.FORMAT_RAW,
                          filters=[{"id": lzma.FILTER_DELTA, "dist": dist}, {"id": lzma.FILTER_LZMA2}])
    assert ref == data
    # the encoded form of delta alone: out[i] = in[i] + out[i - dist]
    enc_delta = bytes((data[i] - (data[i - dist] if i >= dist else 0)) & 255 for i in range(len(data)))
    dec = DeltaDecoder(dist)
    out = b"".join(dec.run(enc_delta[i:i + 333]) for i in range(0, len(enc_delta), 333))
    assert out == data


def test_truncated_and_corrupt_chain_files_are_not_opened_wrongly(tmp_path):
    raw = (FIX / "xz-delta2-arm64.xz").read_bytes()
    want = EXPECT["xz-delta2-arm64.xz"]["stream"]
    for n, blob in (("cut", raw[: len(raw) // 2]), ("flip", raw[:200] + bytes([raw[200] ^ 1]) + raw[201:])):
        p = tmp_path / (n + ".xz")
        p.write_bytes(blob)
        tree = scan(tmp_path / n, p)
        assert want not in {x.sha256 for x in tree.nodes if x.kind == "file" and x.id}

# --- zstd frames that need a dictionary taken from a file beside the input (zstd 1.5.5: `zstd --train`, `-D`, `--no-dictID`)
SRC_SHA = "2a27d770fb4e10f988d67a0cf22c813958d81ae2d7884d0a2757c4416ca8e425"


def _kids(tree):
    return {n.sha256 for n in tree.nodes if n.kind == "file" and n.id}


@pytest.mark.parametrize("sub,name,dict_name", [("zdict-id", "id.zst", "trained.dict"),
                                                ("zdict-noid", "noid.zst", "trained.dict"),
                                                ("zdict-raw", "raw-noid.zst", "raw.dict")])
def test_zstd_frame_is_decoded_with_the_dictionary_beside_it(tmp_path, sub, name, dict_name):
    tree = scan(tmp_path, FIX / sub / name)
    assert SRC_SHA in _kids(tree)
    assert tree.nodes[0].meta.get("format_info", {}).get("zstd_dictionary") == dict_name


def test_zstd_frame_without_its_dictionary_is_named_and_closed(tmp_path):
    tree = scan(tmp_path, FIX / "zdict-none" / "nodict-beside.zst")
    assert SRC_SHA not in _kids(tree)
    assert tree.nodes[0].fmt == "zstd"
    assert any("no file beside the input is its dictionary" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_zstd_frame_with_a_wrong_file_beside_it_is_not_decoded(tmp_path):
    tree = scan(tmp_path, FIX / "zdict-wrong" / "id-wrongdict.zst")
    assert SRC_SHA not in _kids(tree)
    assert any("needs dictionary" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_zstd_frame_without_checksum_or_id_cannot_be_proved(tmp_path):
    tree = scan(tmp_path, FIX / "zdict-nocheck" / "nocheck.zst")
    assert SRC_SHA not in _kids(tree)
    assert tree.nodes[0].fmt == "data"


# --- lz4 legacy and frame streams joined as one (lz4 1.9.4 `lz4 -d` reads them as one stream)
LZ4_MIXED = [n for n in sorted(EXPECT) if n.startswith("lz4-") and n != "lz4-legacy-frame-cut.lz4"]


@pytest.mark.parametrize("name", LZ4_MIXED)
def test_lz4_mixed_stream_is_one_member(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    assert tree.nodes[0].fmt == "lz4-mixed"
    assert [n for n in tree.nodes if n.id and n.kind == "file"] != [] and EXPECT[name]["stream"] in _kids(tree)
    assert len([n for n in tree.nodes if n.id and n.kind == "file"]) == 1


def test_lz4_mixed_trailing_bytes_are_reported(tmp_path):
    tree = scan(tmp_path, FIX / "lz4-legacy-frame-tail.lz4")
    assert any("20 bytes after the last lz4 stream" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_lz4_cut_frame_keeps_what_decodes(tmp_path):
    tree = scan(tmp_path, FIX / "lz4-legacy-frame-cut.lz4")
    assert EXPECT["lz4-legacy-frame-cut.lz4"]["stream"] in _kids(tree)
    assert any("cut short" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_lz4_legacy_streams_only_stay_with_the_round_1_handler(tmp_path):
    p = tmp_path / "x.lz4"
    p.write_bytes((Path(__file__).parent / "fixtures" / "cod14" / "lz4-legacy-concat.lz4").read_bytes())
    assert scan(tmp_path, p).nodes[0].fmt == "lz4-legacy"


# --- zip: members of the archives written by Info-ZIP, 7-Zip and python zipfile (see README)
@pytest.mark.parametrize("name", sorted(n for n, w in EXPECT.items() if "arch" in w))
def test_zip_variant_members(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    for rel, want in EXPECT[name]["arch"].items():
        assert any(n.kind == "file" and n.path.endswith("/" + rel) and n.sha256 == want for n in tree.nodes), rel


# --- lzma-alone with a known size and the end marker (xz 5.4.5 decodes it; the 5.2 liblzma some Pythons bundle does not)
@pytest.mark.parametrize("name", ["lzma-known-eopm.lzma", "lzma-known-eopm-junk.lzma"])
def test_lzma_alone_known_size_with_end_marker(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    assert tree.nodes[0].fmt == "lzma"
    assert EXPECT[name]["stream"] in _kids(tree)


def test_lzma_alone_known_size_that_the_payload_does_not_match_is_refused(tmp_path):
    tree = scan(tmp_path, FIX / "lzma-known-eopm-wrongsize.lzma")
    assert tree.nodes[0].fmt == "data"


# --- PPMd: the zip method 98 decoder, as rewritten for speed in round 15, still equals 7-Zip's input
def test_ppmd_zip_members_equal_the_originals(tmp_path):
    name = "zip-7z-ppmd-o6.zip"
    tree = scan(tmp_path, FIX / name)
    for rel, want in EXPECT[name]["arch"].items():
        assert any(n.kind == "file" and n.path.endswith("/" + rel) and n.sha256 == want for n in tree.nodes), rel


# --- a saved HTTP response opened to its decoded body (python http.server + curl -si --raw captured the files)
@pytest.mark.parametrize("name", sorted(n for n in EXPECT if n.startswith("http-")))
def test_http_response_body_is_decoded(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    assert tree.nodes[0].fmt == "http"
    assert EXPECT[name]["stream"] in _kids(tree)
    assert tree.nodes[0].meta["format_info"]["http_status"] == 200


def test_http_response_cut_in_the_body_keeps_what_decodes(tmp_path):
    raw = (FIX / "http-identity-chunked.http").read_bytes()
    p = tmp_path / "cut.http"
    p.write_bytes(raw[: len(raw) // 2])
    tree = scan(tmp_path, p)
    assert tree.nodes[0].fmt == "http"
    assert any("cut short" in w for w in tree.nodes[0].meta.get("warnings", []))
    assert EXPECT["http-identity-chunked.http"]["stream"] not in _kids(tree)


def test_http_log_line_and_unknown_coding_are_not_decoded(tmp_path):
    p = tmp_path / "log.txt"
    p.write_bytes(b"HTTP/1.1 200 OK\r\n\r\nplain text, no header says anything about a body\r\n" * 3)
    assert scan(tmp_path, p).nodes[0].fmt != "http"
    q = tmp_path / "odd.http"
    q.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\nContent-Length: 11\r\n\r\nhello world")
    tree = scan(tmp_path / "q", q)
    assert any("not decoded" in w for w in tree.nodes[0].meta.get("warnings", []))


# --- WOFF2: tables written by woff2_compress (Google's reference encoder, Ubuntu `woff2` 1.0.2) and by fontTools 4.46
@pytest.mark.parametrize("name", sorted(n for n, w in EXPECT.items() if "woff2_tables" in w))
def test_woff2_untransformed_tables_equal_the_source_font(tmp_path, name):
    tree = scan(tmp_path, FIX / name)
    assert tree.nodes[0].fmt == "woff2"
    got = {n.path.split("/")[-1]: n for n in tree.nodes if n.kind == "file" and n.id}
    import hashlib

    for tag, want in EXPECT[name]["woff2_tables"].items():
        node = got[tag]
        if tag == "head":  # the encoder sets bit 11 of the flags and recomputes the checksum adjustment
            data = bytearray(tree.blob_path(node).read_bytes())
            data[8:12] = b"\0\0\0\0"
            data[16] &= 0xF7
            assert hashlib.sha256(bytes(data)).hexdigest() == want
        else:
            assert node.sha256 == want, tag
    assert "glyf.transformed" in got and "loca.transformed" in got


def test_woff2_with_a_damaged_brotli_block_is_not_opened(tmp_path):
    raw = bytearray((FIX / "woff2-lato-sub.woff2").read_bytes())
    for i in range(len(raw) - 600, len(raw) - 590):
        raw[i] ^= 0x5A
    p = tmp_path / "bad.woff2"
    p.write_bytes(bytes(raw))
    tree = scan(tmp_path, p)
    assert tree.nodes[0].fmt != "woff2" or not [n for n in tree.nodes if n.kind == "file" and n.id]


# --- the same dictionary frames as members of an archive: the dictionary is a sibling member
def _tar_of(tmp_path, members: dict[str, bytes]) -> Path:
    import tarfile

    p = tmp_path / "set.tar"
    with tarfile.open(p, "w", format=tarfile.USTAR_FORMAT) as t:
        for k, v in sorted(members.items()):
            ti = tarfile.TarInfo(k)
            ti.size = len(v)
            import io as _io

            t.addfile(ti, _io.BytesIO(v))
    return p


@pytest.mark.parametrize("sub,name,dict_name", [("zdict-id", "id.zst", "trained.dict"), ("zdict-noid", "noid.zst", "trained.dict"),
                                                ("zdict-raw", "raw-noid.zst", "raw.dict")])
def test_zstd_member_is_decoded_with_a_dictionary_member(tmp_path, sub, name, dict_name):
    tar = _tar_of(tmp_path, {"fw/" + name: (FIX / sub / name).read_bytes(), "fw/" + dict_name: (FIX / sub / dict_name).read_bytes(),
                             "fw/notes.txt": b"nothing to see\n"})
    tree = scan(tmp_path, tar)
    out = [n for n in tree.nodes if n.path.endswith("/fw/" + name.rsplit(".", 1)[0])]
    assert out and out[0].sha256 == SRC_SHA
    assert out[0].meta.get("zstd_dictionary") == "fw/" + dict_name


def test_zstd_member_without_its_dictionary_member_is_not_decoded(tmp_path):
    tar = _tar_of(tmp_path, {"fw/noid.zst": (FIX / "zdict-noid" / "noid.zst").read_bytes(), "fw/other.dict": (FIX / "zdict-raw" / "raw.dict").read_bytes()})
    tree = scan(tmp_path, tar)
    assert SRC_SHA not in _kids(tree)
