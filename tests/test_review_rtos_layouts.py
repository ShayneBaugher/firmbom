"""RTOS framework identification (review round 2): Zephyr's real west layout and its prefix-mapped paths, the
kernel's release read from the image, Zephyr without its boot banner, ESP-IDF component paths under any checkout
prefix and the examples' shared components, vendored upstream components that never take the IDF release, and
the app descriptor's application kept apart from a component of the same name. Names are invented; the bytes are
built at run time."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.detectors.build_paths import zephyr_image_version, zephyr_layout
from firmbom.analyze.detectors.firmware_meta import _idf_components
from firmbom.scan import scan


def _z(*strings: bytes) -> bytes:
    return b"\0" + b"\0".join(strings) + b"\0"


def _found(buf: bytes) -> set[tuple[str, str, str]]:
    return {(k, n, v) for k, n, v, _ in zephyr_layout(buf)}


# ---------------------------------------------------------------- Zephyr layout


def test_real_west_layout_kernel_and_modules_take_the_banner_release():
    buf = _z(b"/home/dev/zephyrproject/zephyr/kernel/sched.c",
             b"/home/dev/zephyrproject/modules/hal/nordic/nrfx/drivers/src/nrfx_clock.c",
             b"/home/dev/zephyrproject/modules/lib/acmelib/src/lib.c",
             b"*** Booting Zephyr OS build v3.6.0 ***")
    assert _found(buf) == {("zephyr-kernel", "zephyr", "3.6.0"), ("zephyr-module", "hal_nordic", ""),
                           ("zephyr-module", "acmelib", "")}


def test_prefix_mapped_paths_name_the_kernel_and_modules():
    buf = _z(b"ZEPHYR_BASE/kernel/sched.c", b"WEST_TOPDIR/zephyr/subsys/bluetooth/host/hci_core.c",
             b"WEST_TOPDIR/modules/fs/acmefs/lfs.c")
    # no release stated in the image or the paths: the kernel is named, its release is unknown
    assert _found(buf) == {("zephyr-kernel", "zephyr", ""), ("zephyr-module", "acmefs", "")}


def test_west_topdir_module_alone_is_a_module():
    assert _found(_z(b"WEST_TOPDIR/modules/fs/acmefs/lfs.c")) == {("zephyr-module", "acmefs", "")}


def test_a_modules_directory_of_another_project_is_not_a_west_module():
    buf = _z(b"/usr/src/httpd-2.4.62/modules/ssl/mod_ssl.c", b"/build/acme/modules/core/x.c")
    assert _found(buf) == set()


def test_release_named_workspace_still_works_and_the_image_statement_wins():
    paths = (b"/work/zephyr/3.9.1/zephyr/kernel/sched.c", b"/work/zephyr/3.9.1/modules/fs/acmefs/lfs.c")
    assert _found(_z(*paths)) == {("zephyr-kernel", "zephyr", "3.9.1"), ("zephyr-module", "acmefs", "")}
    stated = _z(*paths, b"*** Booting Zephyr OS build v3.9.2 ***")
    assert ("zephyr-kernel", "zephyr", "3.9.2") in _found(stated)


def test_kernel_headers_are_not_compiled_sources():
    assert _found(_z(b"/home/dev/zp/zephyr/include/zephyr/kernel.h")) == set()


# ---------------------------------------------------------------- Zephyr without the boot banner

SHELL = (b"zd] = %s\n", b"3.7.2", b"Zephyr version %s\n", b"argv[%zd] = %s",
         b">>> ZEPHYR FATAL ERROR %d: %s on CPU %d")


def test_version_command_beside_its_release_and_the_fatal_error_message_name_zephyr():
    buf = _z(*SHELL)
    assert zephyr_image_version(buf)[0] == "3.7.2"
    assert _found(buf) == {("zephyr-version", "zephyr", "3.7.2")}


def test_version_command_alone_is_not_enough():
    assert _found(_z(*SHELL[:4])) == set()


def test_two_literals_beside_the_version_command_abstain():
    buf = _z(b"1.2.3", b"3.7.2", b"Zephyr version %s\n", b">>> ZEPHYR FATAL ERROR %d: %s on CPU %d")
    assert zephyr_image_version(buf) is None and _found(buf) == set()


def test_the_words_inside_another_string_are_not_the_version_command():
    buf = _z(b"3.7.2", b"Built with Zephyr version %s headers", b">>> ZEPHYR FATAL ERROR %d: %s on CPU %d")
    assert zephyr_image_version(buf) is None


def test_bannerless_zephyr_image_is_reported(tmp_path: Path):
    img = tmp_path / "fw.bin"
    img.write_bytes(b"\xff" * 512 + _z(*SHELL) + b"\x00\x13\x37" * 400)
    res = scan(img, tmp_path / "w", isolate=False)
    z = [c for c in res.components if c.name == "zephyr"]
    assert [c.version for c in z] == ["3.7.2"], sorted((c.name, c.version) for c in res.components)


# ---------------------------------------------------------------- ESP-IDF component paths


def test_idf_component_paths_under_any_checkout_prefix_and_example_components():
    buf = _z(b"/opt/esp/idf/components/acme_a/src/a.c",
             b"/home/u/esp-idf-v5.4/components/acme_b/b.c",
             b"/IDF/examples/common_components/protocol_examples_common/connect.c",
             b"/IDF/examples/bluetooth/nimble/common/nimble_peripheral_utils/scli.c",
             b"IDF/examples/peripherals/acme/components/acme_ex/ex.c",
             b"//IDF/components/console/argtable3/argtable3.c",
             b"/IDF/examples/protocols/https_request/main/main.c",  # the example's own main: not a component
             b"/opt/other/components/acme_other/x.c")  # not an IDF checkout
    assert set(_idf_components(buf)) == {"acme_a", "acme_b", "protocol_examples_common", "nimble_peripheral_utils",
                                         "acme_ex", "console", "console/argtable3"}, _idf_components(buf)


ESP_MAGIC = 0xABCD5432


def _pad(s: bytes, n: int) -> bytes:
    return s[:n].ljust(n, b"\0")


def _app_desc(project: bytes, version: bytes, idf: bytes) -> bytes:
    rec = (struct.pack("<II", ESP_MAGIC, 0) + b"\0" * 8 + _pad(version, 32) + _pad(project, 32)
           + _pad(b"12:00:00", 16) + _pad(b"Jan  1 2026", 16) + _pad(idf, 32) + b"\0" * 32)
    return rec.ljust(256, b"\0")


def _idf_image(tmp_path: Path, project: bytes, paths: list[bytes]) -> list:
    blob = b"\xff" * 0x100 + _app_desc(project, b"1", b"v5.4.5") + b"\0".join(paths) + b"\0" + b"\xff" * 64
    img = tmp_path / "app.bin"
    img.write_bytes(blob)
    return scan(img, tmp_path / "w", isolate=False).components


def test_vendored_upstream_components_never_take_the_idf_release(tmp_path: Path):
    comps = _idf_image(tmp_path, b"acme_app", [b"//IDF/components/http_parser/http_parser.c",
                                               b"//IDF/components/console/argtable3/argtable3.c",
                                               b"//IDF/components/console/commands.c",
                                               b"//IDF/components/acme_sensor/a.c"])
    by = {(c.name, c.version) for c in comps}
    # plan/to5 W5 (d5bd5c02): IDF's own components keep the host release as a property, never as their version
    assert ("acme_sensor", None) in by and ("console", None) in by, sorted(by, key=str)
    sensor = next(c for c in comps if c.name == "acme_sensor")
    assert "5.4.5" in sensor.properties.get("firmbom:host_release", "")
    # http_parser is a signature the database holds (display name "http-parser"): it takes that identity
    assert ("http-parser", None) in by and ("argtable3", None) in by, sorted(by, key=str)
    hp = next(c for c in comps if c.name == "http-parser")
    assert hp.supplier != "Espressif Systems" and hp.licenses == ["MIT"]
    assert "firmbom:host_release" not in hp.properties


def test_the_tlsf_allocator_nested_in_the_heap_component_is_its_own_project(tmp_path: Path):
    # IDF's heap allocator is a submodule (components/heap/tlsf, espressif/tlsf): a compiled source under it names TLSF,
    # with TLSF's identity, beside the heap component that holds it
    comps = _idf_image(tmp_path, b"acme_app", [b"//IDF/components/heap/tlsf/tlsf.c",
                                               b"//IDF/components/heap/heap_caps.c"])
    by = {c.name: c for c in comps}
    assert "heap" in by and "tlsf" in by, sorted(by)
    assert by["tlsf"].version is None and by["tlsf"].supplier != "Espressif Systems"
    assert by["tlsf"].licenses == ["BSD-3-Clause"]  # the signature's identity, not the IDF's Apache-2.0


def test_the_app_descriptor_application_stays_apart_from_a_component_of_its_name(tmp_path: Path):
    comps = _idf_image(tmp_path, b"acme_store", [b"//IDF/components/acme_store/store.c",
                                                 b"//IDF/components/acme_sensor/a.c"])
    named = sorted(((c.name, c.version, c.type) for c in comps if c.name == "acme_store"), key=lambda t: t[2])
    # the IDF component carries no version since plan/to5 W5 (d5bd5c02); the application keeps its own
    assert named == [("acme_store", "1", "application"), ("acme_store", None, "library")], named
