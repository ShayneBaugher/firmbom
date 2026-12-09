"""Framework source layouts a compiled path states: ESP-IDF components (named with the release the app descriptor
states) and Zephyr's kernel and west modules. Names are invented; the bytes are built at run time."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.detectors.build_paths import zephyr_layout
from firmbom.analyze.detectors.firmware_meta import _idf_components
from firmbom.scan import scan

ESP_MAGIC = 0xABCD5432


def _pad(s: bytes, n: int) -> bytes:
    return s[:n].ljust(n, b"\0")


def _app_desc(project: bytes, version: bytes, idf: bytes) -> bytes:
    """esp_app_desc_t: magic, secure_version, reserved[2], version[32], project_name[32], time[16], date[16],
    idf_ver[32], app_elf_sha256[32]; the record is read as 256 bytes."""
    rec = (struct.pack("<II", ESP_MAGIC, 0) + b"\0" * 8 + _pad(version, 32) + _pad(project, 32)
           + _pad(b"12:00:00", 16) + _pad(b"Jan  1 2026", 16) + _pad(idf, 32) + b"\0" * 32)
    return rec.ljust(256, b"\0")


def _tar(path: Path, files: dict[str, bytes]) -> None:
    import io
    import tarfile
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))


def _elf(*paths: bytes) -> bytes:
    return b"\x7fELF\x01\x01\x01" + b"\0" * 9 + b"\x02\x00\x28\x00" + b"\0" * 600 + b"\0".join(paths) + b"\0" * 64


def test_idf_component_directories_are_named_by_compiled_sources():
    buf = b"\0".join([
        b"//IDF/components/acme_sensor/src/acme_sensor.c",
        b"/home/u/esp-idf-5.4/components/acme_net/src/net.cpp",
        b"//IDF/components/acme_sensor/src/acme_sensor_util.c",
        b"//IDF/components/acme_hdr/include/acme_hdr.h",  # a header: included, not compiled in
        b"/opt/other/components/acme_other/src/x.c",  # not an IDF checkout
    ]) + b"\0"
    assert set(_idf_components(buf)) == {"acme_sensor", "acme_net"}, _idf_components(buf)


def test_idf_components_take_the_descriptor_release(tmp_path: Path):
    desc = _app_desc(b"acme_app", b"1.2.0", b"v5.4.5-dirty")
    blob = (b"\xff" * 0x100 + desc + b"\0".join([b"//IDF/components/acme_sensor/src/acme_sensor.c",
                                                  b"//IDF/components/acme_net/src/net.c"]) + b"\0" + b"\xff" * 64)
    img = tmp_path / "acme-app.bin"
    img.write_bytes(blob)
    res = scan(img, tmp_path / "w", isolate=False)
    by = {(c.name, c.version): c for c in res.components}
    # W5: the framework's release is the host's, not the component's: the components are versionless
    assert ("acme_sensor", None) in by and ("acme_net", None) in by, sorted((c.name, c.version) for c in res.components)
    sensor = by[("acme_sensor", None)]
    assert "5.4.5" in sensor.properties.get("firmbom:host_release", "")
    assert not any(c.version == "5.4.5" and c.name.startswith("acme_") for c in res.components)
    assert ("esp-idf", "5.4.5") in by
    app = next(c for c in res.components if c.name == "acme_app")
    assert app.version == "1.2.0" and app.properties.get("firmbom:idf_version") == "v5.4.5-dirty"


def test_vendored_upstream_component_keeps_its_own_release(tmp_path: Path):
    desc = _app_desc(b"acme_app", b"1.0", b"v5.4.5")
    blob = (b"\xff" * 0x100 + desc + b"\0".join([b"//IDF/components/acme_sensor/src/a.c",
                                                  b"//IDF/components/wpa_supplicant/src/w.c"]) + b"\0" + b"\xff" * 64)
    img = tmp_path / "vendored.bin"
    img.write_bytes(blob)
    res = scan(img, tmp_path / "w", isolate=False)
    by = {(c.name, c.version) for c in res.components}
    assert ("acme_sensor", None) in by, sorted(by)
    assert not any(v == "5.4.5" and n != "esp-idf" for n, v in by), sorted(by)
    assert not any(n == "wpa_supplicant" and v == "5.4.5" for n, v in by), sorted(by)
    # the upstream project keeps its own identity: not Espressif's supplier or the IDF licence
    wpa = [c for c in res.components if "wpa" in c.name.lower()]
    assert wpa and all(c.supplier != "Espressif Systems" and c.licenses != ["Apache-2.0"] for c in wpa), \
        [(c.name, c.supplier, c.licenses) for c in wpa]


def test_idf_components_without_descriptor_have_no_release(tmp_path: Path):
    blob = b"\xff" * 0x100 + b"\0".join([b"//IDF/components/acme_sensor/src/acme_sensor.c"]) + b"\0" + b"\xff" * 64
    img = tmp_path / "bare.bin"
    img.write_bytes(blob)
    res = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in res.components}
    assert "acme_sensor" in by and by["acme_sensor"].version in (None, ""), by.keys()
    assert "esp-idf" in by


def test_zephyr_kernel_and_west_modules():
    buf = b"\0" + b"\0".join([
        b"/work/zephyr/3.9.1/zephyr/kernel/sched.c",
        b"/work/zephyr/3.9.1/modules/hal/nordic/nrfx/drivers/src/nrfx_clock.c",
        b"/work/zephyr/3.9.1/modules/hal/acmevendor/src/acme_hal.c",
        b"/work/zephyr/3.9.1/modules/hal/cmsis/CMSIS/Core/Include/core.h",  # an include directory: no source
        b"/work/zephyr/3.9.1/modules/lib/acmelib/src/lib.c",
        b"/work/zephyr/3.9.1/modules/fs/acmefs/src/fs.c",
        b"/work/zephyr/3.9.1/zephyr/modules/littlefs/lfs.c",
        b"/work/zephyr/3.9.1/zephyr/modules/hal_nordic/nrfx/x.c",
        b"/work/zephyr/3.9.1/modules/hal/cmsis/Core/src/y.c",
    ]) + b"\0"
    found = {(k, n, v) for k, n, v, _ in zephyr_layout(buf)}
    assert found == {
        ("zephyr-kernel", "zephyr", "3.9.1"),
        ("zephyr-module", "hal_nordic", ""),
        ("zephyr-module", "hal_acmevendor", ""),
        ("zephyr-module", "cmsis", ""),
        ("zephyr-module", "acmelib", ""),
        ("zephyr-module", "acmefs", ""),
        ("zephyr-module", "littlefs", ""),
    }, found


def test_zephyr_layout_in_a_linked_image(tmp_path: Path):
    img = tmp_path / "img.tar"
    _tar(img, {"/etc/hostname": b"dev\n",
               "/usr/bin/acmeapp": _elf(b"/work/zephyr/3.9.1/zephyr/kernel/sched.c",
                                        b"/work/zephyr/3.9.1/modules/hal/nordic/nrfx/drivers/src/nrfx_clock.c")})
    res = scan(img, tmp_path / "w", isolate=False)
    by = {(c.name, c.version): c for c in res.components}
    k = by[("zephyr", "3.9.1")]
    assert k.properties.get("firmbom:build_system") == "zephyr" and any(f.endswith("acmeapp") for f in k.files)
    assert ("hal_nordic", None) in by or ("hal_nordic", "") in by, sorted(by)
