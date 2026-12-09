"""Unit tests for corpus D matching rules (bench/scorers/_d_match.py) and the SPDX tag-value parser."""

from pathlib import Path

from bench.corpora._d_truth import _tv_blocks, zephyr_modules
from bench.scorers._d_match import (canonical, dotted, is_toolchain, match_components, norm, version_verdict)


def test_norm_and_alias_keys():
    assert norm("Zephyr_RTOS") == "zephyr-rtos"
    assert canonical("zephyr-rtos") == "zephyr" == canonical("zephyr")
    assert canonical("mbed-tls") == canonical("mbedtls") == "mbedtls"
    assert canonical("nrfx") == canonical("hal_nordic") == "hal_nordic"
    # no alias: the normalised name is the key
    assert canonical("tinycbor") == "tinycbor"
    assert canonical("") == ""


def test_esp_idf_component_prefixes_are_dropped():
    assert canonical("component-esp_wifi") == canonical("esp_wifi") == canonical("esp-wifi") == "esp-wifi"
    assert canonical("submodule-esp_wifi-lib") == "esp-wifi-lib"
    assert canonical("component-") == "component"  # nothing after the prefix: not stripped to nothing


def test_toolchain_runtime_is_neutral():
    assert is_toolchain("newlib")
    assert is_toolchain("libgcc")
    assert is_toolchain("Picolibc")
    assert not is_toolchain("mbedtls")


def test_dotted_and_version_verdict():
    assert dotted("v3.7.2") == "3.7.2"
    assert dotted("3.7.2-rc1") == "3.7.2"
    assert dotted("abc") == ""
    assert version_verdict("3.6.2", "v3.6.2") == "match"
    assert version_verdict("3.6.1", "3.6.2") == "contradict"
    # a commit as truth version is not comparable
    assert version_verdict("3.6.1", "a1b2c3d4e5f6") == "unknown"
    # firmbom less precise than manifest is not comparable
    assert version_verdict("3.7", "3.7.2") == "unknown"
    assert version_verdict("", "3.7.2") == "unknown"


def test_match_components_recall_and_wrong():
    truth = [{"name": "zephyr", "version": "3.7.2"},
             {"name": "mbedtls", "version": "3.6.2"},
             {"name": "hal_nordic", "version": "a1b2c3d4"},
             {"name": "tinycrypt", "version": ""}]
    comps = [{"name": "Zephyr-RTOS", "version": "3.7.2"},   # found, match
             {"name": "mbed-tls", "version": "3.5.0"},       # found, contradicts -> wrong
             {"name": "nrfx", "version": "3.0.0"},            # found by alias, no comparable verdict -> ok
             {"name": "newlib", "version": "4.3.0"},          # toolchain: neutral
             {"name": "lwip", "version": "2.1.2"},            # not in manifest -> wrong
             {"name": "", "version": "1.0"}]                  # empty name: ignored
    r = match_components(truth, comps)
    assert r["total"] == 4
    assert r["found"] == 3          # zephyr, mbedtls, hal_nordic (tinycrypt not reported)
    assert r["answered"] == 4       # zephyr, mbedtls, hal_nordic, lwip (newlib excluded)
    assert r["wrong"] == 2          # mbedtls contradiction, lwip not in manifest
    keys = {p["key"]: p["found"] for p in r["per_module"]}
    assert keys == {"hal_nordic": True, "mbedtls": True, "tinycrypt": False, "zephyr": True}


def test_no_components_gives_zero_recall_and_no_denominator():
    r = match_components([{"name": "zephyr", "version": "3.7.2"}], [])
    assert r["found"] == 0 and r["total"] == 1
    assert r["answered"] == 0 and r["wrong"] == 0


def test_duplicate_reports_count_once():
    truth = [{"name": "mbedtls", "version": "3.6.2"}]
    comps = [{"name": "mbedtls", "version": "3.6.2"}, {"name": "mbed-tls", "version": "3.6.2"}]
    r = match_components(truth, comps)
    assert r["answered"] == 1 and r["found"] == 1 and r["wrong"] == 0


def test_unversioned_match_is_not_wrong():
    truth = [{"name": "littlefs", "version": "2.9.3"}]
    r = match_components(truth, [{"name": "littlefs", "version": ""}])
    assert r["found"] == 1 and r["answered"] == 1 and r["wrong"] == 0


def test_spdx_tag_value_parser(tmp_path: Path):
    # layout of west spdx output: each -sources package is followed by its FileName entries
    text = (
        "PackageName: zephyr-sources\n"
        "PackageVersion: 3.7.2\n"
        "PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/zephyr@bbbf8b30094dacd0d6830946ba206bcec8af6b0c\n"
        "ExternalRef: PACKAGE_MANAGER purl pkg:github.com/zephyrproject-rtos/zephyr@v3.7.2\n"
        "FilesAnalyzed: true\n"
        "\n"
        "FileName: ./zephyr/kernel/a.c\n"
        "FileName: ./zephyr/kernel/b.c\n"
        "\n"
        "PackageName: mbedtls-sources\n"
        "PackageVersion: 5f4c2a1b9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a\n"
        "PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/mbedtls@5f4c2a1b9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a\n"
        "FilesAnalyzed: true\n"
        "\n"
        "FileName: ./modules/mbedtls/library/x.c\n"
        "\n"
        "PackageName: lvgl-sources\n"
        "PackageVersion: 1111111111111111111111111111111111111111\n"
        "FilesAnalyzed: true\n"
        "\n"
    )
    spdx = tmp_path / "spdx"
    spdx.mkdir()
    (spdx / "zephyr.spdx").write_text(text, encoding="utf-8")
    (spdx / "app.spdx").write_text("PackageName: hello_world\nPackageVersion: 3.7.2\n", encoding="utf-8")
    mods, app = zephyr_modules(spdx)
    assert app == "hello_world"
    # lvgl has no compiled files: not in the image, not a truth module
    assert [m["name"] for m in mods] == ["mbedtls", "zephyr"]
    z = next(m for m in mods if m["name"] == "zephyr")
    assert z["version"] == "3.7.2" and z["purl"].endswith("zephyr@v3.7.2") and z["files"] == 2
    assert z["commit"] == "bbbf8b30094dacd0d6830946ba206bcec8af6b0c"
    mb = next(m for m in mods if m["name"] == "mbedtls")
    assert mb["version"] == "" and mb["commit"].startswith("5f4c") and mb["files"] == 1


def test_project_name_is_neutral_only_when_not_a_module():
    from bench.corpora._d_truth import _project_neutral
    # an ESP example project (https_request) is neutral; a project whose name is a component is not
    assert _project_neutral("https_request", {"component-esp_wifi", "mbedtls"}) == ["https_request"]
    assert _project_neutral("spiffs", {"component-spiffs"}) == []
    assert _project_neutral("littlefs", {"littlefs"}) == []
    assert _project_neutral("", {"zephyr"}) == []


def test_tv_blocks_keep_repeated_tags():
    blocks = _tv_blocks("A: 1\nA: 2\n\nB: x\n")
    assert blocks[0]["A"] == ["1", "2"]
    assert blocks[1]["B"] == ["x"]


def test_cryptographic_assets_are_neutral():
    from bench.scorers._d_match import match_components
    truth = [{"name": "mbedtls", "version": "3.6.2"}]
    comps = [{"name": "mbedtls", "version": "3.6.2", "type": "library"},
             {"name": "AES", "version": "", "type": "cryptographic-asset"},
             {"name": "ISRG Root X1", "version": "", "type": "cryptographic-asset"}]
    r = match_components(truth, comps)
    assert (r["found"], r["total"], r["wrong"], r["answered"]) == (1, 1, 0, 1)


def test_newlib_main_partition_table_and_toolchain_are_neutral_on_both_sides():
    truth = [{"name": "component-newlib", "version": "v5.4.5"}, {"name": "component-main", "version": ""},
             {"name": "component-partition_table", "version": "v5.4.5"},
             {"name": "toolchain-xtensa-esp-elf", "version": "esp-14.2.0"},
             {"name": "component-log", "version": "v5.4.5"}]
    comps = [{"name": "newlib", "version": ""}, {"name": "main", "version": ""},
             {"name": "partition_table", "version": ""}, {"name": "log", "version": "5.4.5"}]
    r = match_components(truth, comps)
    assert (r["found"], r["total"], r["wrong"], r["answered"]) == (1, 1, 0, 1)


def test_unlinked_modules_leave_recall_but_stay_in_the_manifest():
    truth = [{"name": "component-log", "version": "v5.4.5", "linked": True},
             {"name": "component-esp_driver_isp", "version": "v5.4.5", "linked": False},
             {"name": "esp-idf", "version": "v5.4.5"}]  # no flag: kept
    r = match_components(truth, [{"name": "log", "version": "5.4.5"}, {"name": "esp_driver_isp", "version": ""}])
    assert (r["found"], r["total"]) == (1, 2)
    assert (r["found_all"], r["total_all"]) == (2, 3)
    assert r["wrong"] == 0 and r["answered"] == 2  # a report of an unlinked manifest module is not wrong


def test_idf_module_linked_from_compile_units_and_markers():
    from bench.corpora._d_truth import compile_units, idf_module_linked
    elf = (b"\x00/opt/esp/idf/components/console/argtable3/arg_dstr.c\x00//IDF/components/heap/tlsf/tlsf.c\x00"
           b"\x00btdm_controller_init\x00uECC_compute_public_key\x00")
    cus = compile_units(elf)
    frag = "pkg:github/espressif/esp-idf@5e2c#components/"
    assert idf_module_linked({"name": "component-console", "purl": frag + "console"}, elf, cus, "esp32")
    assert not idf_module_linked({"name": "component-esp_driver_isp", "purl": frag + "esp_driver_isp"}, elf, cus,
                                 "esp32")
    assert idf_module_linked({"name": "submodule-heap-tlsf", "purl": "pkg:github/espressif/tlsf@2867"}, elf, cus,
                             "esp32")
    assert not idf_module_linked({"name": "submodule-spiffs-spiffs", "purl": "pkg:github/pellepl/spiffs@ad90"},
                                 elf, cus, "esp32")
    # a prebuilt library: marker symbol, and only on its own chip
    assert idf_module_linked({"name": "submodule-bt-controller/lib_esp32", "purl": ""}, elf, cus, "esp32")
    assert not idf_module_linked({"name": "submodule-bt-controller/lib_esp32c3_family", "purl": ""}, elf, cus,
                                 "esp32")
    assert not idf_module_linked({"name": "submodule-esp_wifi-lib", "purl": ""}, elf, cus, "esp32")
    assert idf_module_linked({"name": "micro-ecc", "purl": "pkg:github/kmackay/micro-ecc@24c6"}, elf, cus, "esp32")
    assert idf_module_linked({"name": "esp-idf", "purl": "pkg:github/espressif/esp-idf@5e2c"}, elf, cus, "esp32")
    assert idf_module_linked({"name": "component-main", "purl": ""}, elf, cus, "esp32") is None


def test_scanned_file_itself_is_neutral():
    from bench.scorers.D import _usable
    truth = {"headline": "zephyr.bin", "elf": "zephyr.elf", "neutral": ["shell_module"]}
    comps = [{"name": "zephyr.bin", "version": ""}, {"name": "shell_module", "version": ""},
             {"name": "zephyr", "version": "3.7.2"}, {"name": "zephyr.elf", "version": "1.0"}]
    assert [c["name"] for c in _usable(truth, comps)] == ["zephyr", "zephyr.elf"]
