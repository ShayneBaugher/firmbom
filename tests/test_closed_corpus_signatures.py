"""Signature behaviours found on the closed-source vendor corpus (bench/closed-source)."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors import signature_scan as SS

from test_signatures import FakeFacts, FakeView, _node

_ELF = b"\x7fELF" + b"\x00" * 64
_ZLIB = b"incorrect header check\x00invalid distance too far back\x00invalid block type\x00invalid stored block lengths\x00"


def _found(tmp_path: Path, blob: bytes, path: str = "fw/bin/x") -> set[tuple[str, str | None]]:
    p = tmp_path / "blob.bin"
    p.write_bytes(_ELF + b"\x00" + blob + b"\x00" * 64)
    view = FakeView([_node(1, path, "sha-x")], {"sha-x": p})
    return {(c.name, c.version) for c in SS.detect_signatures(view, FakeFacts(view))}


def test_shaped_format_takes_a_snapshot_release(tmp_path):
    # iproute2 prints "ip utility, iproute2-ss%s" with its snapshot date stored as a separate string
    assert ("iproute2", "171113") in _found(tmp_path, b"ip utility, iproute2-ss%s\x00Usage: ip [ OPTIONS ]\x00171113\x00")
    # a release of another shape is not taken for it
    assert ("iproute2", "4.14.1") not in _found(tmp_path, b"ip utility, iproute2-ss%s\x004.14.1\x00")


def test_superseded_library_folds_into_its_project(tmp_path):
    with_ffmpeg = _found(tmp_path, b"FFmpeg version 4.2.2\x00Lavc58.54.100\x00Lavf58.29.100\x00")
    assert ("ffmpeg", "4.2.2") in with_ffmpeg
    assert not {n for n, _ in with_ffmpeg} & {"libavcodec", "libavformat"}


def test_kernel_tree_library_inside_the_kernel_is_the_kernel(tmp_path):
    # the kernel's own zlib (lib/zlib_inflate) is no separate component of a kernel image
    assert {n for n, _ in _found(tmp_path, b"Linux version 4.14.54 (b@h) (gcc 7) #1 SMP\x00" + _ZLIB)} == {"linux_kernel"}
    assert ("zlib", None) in _found(tmp_path, _ZLIB)


def test_single_soname_number_that_is_the_release():
    """Wireless Tools builds libiw.so.$(WT_VERSION): libiw.so.29 is release 29 (data/so_release.json)."""
    from firmbom.compose.compose import _soname_is_release
    assert _soname_is_release("libiw.so.29") == "29"
    assert _soname_is_release("libz.so.1") is None  # an ABI number, not a release
    assert _soname_is_release("libiw.so.29.1") is None


def test_a_name_in_a_list_of_projects_is_not_that_project():
    """strongSwan's curl plugin lists libcurl's TLS backends by name; "BoringSSL" there is no BoringSSL."""
    from firmbom.analyze import signatures as S
    listed = [(0, "OpenSSL"), (8, "LibreSSL"), (17, "openssl-threading"), (35, "GnuTLS"), (42, "NSS"),
              (46, "BoringSSL"), (56, "no usable CURL protocols found, curl disabled")]
    assert not any(h.sig == "boringssl" for h in S.scan_strings(listed))
    # BoringSSL's own OpenSSL_version() returns the bare name
    assert any(h.sig == "boringssl" for h in S.scan_strings([(0, "compiler: n/a"), (14, "BoringSSL"), (24, "built on: n/a")]))


def test_hinted_release_beside_the_format_that_prints_it():
    """sdparm compiles in sg3_utils sources stamped "1.37 20071005"; its own release follows "version: %s"."""
    from firmbom.analyze import signatures as S
    strings = [(0, "sg_lib: %s"), (12, "1.37 20071005"), (30, "Available transport protocols:"),
               (64, "version: %s"), (76, "1.02 20071008"), (90, "1.40 20070803")]
    assert [(h.sig, h.version) for h in S.get_database().scan_hinted(strings, "sdparm")] == [("sdparm", "1.02")]
