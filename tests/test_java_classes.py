"""Java libraries identified from the classes a DEX (or a pom-less jar) defines."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze import dex
from firmbom.analyze.detectors.java_classes import match_package
from firmbom.scan import scan

from test_build_paths import _tar


def make_dex(classes: list[str], extra_strings: list[str] = ()) -> bytes:
    """A minimal DEX: string pool, type ids and class defs (enough for the parser)."""
    strs = sorted(set(classes) | set(extra_strings) | {"Ljava/lang/Object;"})
    n = len(strs)
    o_str = 0x70
    o_typ = o_str + 4 * n
    o_cls = o_typ + 4 * n
    o_data = o_cls + 32 * len(classes)
    data, offs = b"", []
    for s in strs:
        offs.append(o_data + len(data))
        b = s.encode()
        data += bytes([len(b)]) + b + b"\0"  # lengths < 128: one-byte uleb128
    hdr = bytearray(0x70)
    hdr[:8] = b"dex\n035\0"
    struct.pack_into("<I", hdr, 32, o_data + len(data))
    struct.pack_into("<I", hdr, 36, 0x70)
    struct.pack_into("<I", hdr, 40, 0x12345678)
    struct.pack_into("<4I", hdr, 56, n, o_str, n, o_typ)
    struct.pack_into("<2I", hdr, 96, len(classes), o_cls)
    body = struct.pack(f"<{n}I", *offs) + struct.pack(f"<{n}I", *range(n))
    defs = b"".join(struct.pack("<I", strs.index(c)) + b"\0" * 28 for c in classes)
    return bytes(hdr) + body + defs + data


def test_dex_parser_returns_defined_classes_only():
    buf = make_dex(["Lokhttp3/OkHttpClient;", "Lokhttp3/Call;"], ["okhttp/4.9.0"])
    assert dex.defined_classes(buf) == ["Lokhttp3/OkHttpClient;", "Lokhttp3/Call;"]
    assert "okhttp/4.9.0" in dex.strings(buf) and "Ljava/lang/Object;" in dex.strings(buf)
    assert dex.defined_classes(b"dex\n035\0" + b"\xff" * 200) == []


def test_package_prefixes_and_relocation():
    entries = __import__("firmbom.analyze.detectors.java_classes", fromlist=["_table"])._table()[0]
    i, rel = match_package("org/apache/http/impl/client/DefaultHttpClient")
    assert entries[i]["artifact"] == "httpclient" and not rel
    i, rel = match_package("com/acme/shaded/com/google/gson/Gson")
    assert entries[i]["artifact"] == "gson" and rel
    assert match_package("com/acme/kotlin/Foo") is None  # one-segment prefixes only at the root
    assert match_package("com/acme/app/MainActivity") is None


def test_apk_libraries_from_dex(tmp_path: Path):
    app = make_dex([
        "Lokhttp3/OkHttpClient;", "Lokhttp3/Call;", "Lokhttp3/internal/Util;",
        "Lorg/bouncycastle/crypto/Digest;", "Lorg/bouncycastle/util/Arrays;",
        "Lkotlinx/coroutines/Job;", "Lkotlinx/coroutines/Deferred;",
        "Lcom/google/gson/Gson;",  # a single class: below the threshold
        "Lcom/acme/app/MainActivity;", "Lcom/acme/app/Util;",
    ], ["okhttp/4.9.0", "BouncyCastle Security Provider v1.68"])
    apk = "/system/app/Acme/Acme.apk"
    img = tmp_path / "sys.tar"
    _tar(img, {f"{apk}/classes.dex": app,
               f"{apk}/META-INF/kotlinx_coroutines_core.version": b"1.7.3"})
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.name, c.version) for c in comps}
    assert ("okhttp", "4.9.0") in got
    assert ("bcprov", "1.68") in got
    # the DEX sighting takes the version the version file gives: one component, not two
    assert [v for n, v in got if n == "kotlinx-coroutines-core"] == ["1.7.3"]
    assert not any(n == "gson" for n, _ in got)
    ok = next(c for c in comps if c.name == "okhttp")
    assert ok.purl.startswith("pkg:maven/com.squareup.okhttp3/okhttp@4.9.0")
    assert ok.origin == "open-source" and "Apache-2.0" in str(ok.licenses)


def test_shaded_classes_in_a_pomless_jar(tmp_path: Path):
    img = tmp_path / "opt.tar"
    _tar(img, {"/opt/tool/tool.jar/com/acme/Main.class": b"\xca\xfe\xba\xbe",
               "/opt/tool/tool.jar/com/acme/shaded/com/google/gson/Gson.class": b"\xca\xfe\xba\xbe",
               "/opt/tool/tool.jar/com/acme/shaded/com/google/gson/JsonParser.class": b"\xca\xfe\xba\xbe"})
    comps = scan(img, tmp_path / "w", isolate=False).components
    gson = [c for c in comps if c.name == "gson"]
    assert len(gson) == 1
    assert gson[0].properties.get("firmbom:relocated") == "true"
