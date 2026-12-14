"""CMake package config-version files (<Pkg>ConfigVersion.cmake and friends): real excerpts, malformed input, scan."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

from firmbom.analyze.detectors.cmake_packages import package_name, package_version
from firmbom.scan import scan


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))


# --- real excerpts (Debian -dev packages; trimmed to the header and the version assignment) -------------------

FMT = b"""# This is a basic version file for the Config-mode of find_package().
# It is used by write_basic_package_version_file() as input file for configure_file()
# to create a version-file which can be installed along a config.cmake file.
#
# The variable CVF_VERSION must be set before calling configure_file().

set(PACKAGE_VERSION "12.2.1")

if (PACKAGE_FIND_VERSION_RANGE)
"""

SPDLOG = b"""# This is a basic version file for the Config-mode of find_package().
# It is used by write_basic_package_version_file() as input file for configure_file()
#
# The variable CVF_VERSION must be set before calling configure_file().


set(PACKAGE_VERSION "1.17.0")
"""

GTEST = b"""# This is a basic version file for the Config-mode of find_package().
# The variable CVF_VERSION must be set before calling configure_file().

set(PACKAGE_VERSION "1.17.0")

if (PACKAGE_FIND_VERSION_RANGE)
"""

# absl: the first literal wins; the later assignment is computed from it and must not replace it
ABSL = b"""# This is a basic version file for the Config-mode of find_package().
# The variable CVF_VERSION must be set before calling configure_file().


set(PACKAGE_VERSION "20260817")

if("20260817" MATCHES "^([0-9]+)\\\\.([0-9]+)\\\\.([0-9]+)") # strip the tweak version
  set(CVF_VERSION_MAJOR "${CMAKE_MATCH_1}")
endif()

# check that the installed version has the same 32/64bit-ness as the one which is currently searching:
if(NOT CMAKE_SIZEOF_VOID_P STREQUAL "8")
  math(EXPR installedBits "8 * 8")
  set(PACKAGE_VERSION "${PACKAGE_VERSION} (${installedBits}bit)")
  set(PACKAGE_VERSION_UNSUITABLE TRUE)
endif()
"""

NLOHMANN = b"""# This is essentially cmake's BasicConfigVersion-SameMajorVersion.cmake.in but
# without the 32/64-bit check.  Since json is a header-only library, it doesn't
# matter if it was built on a different platform than what it is used on (see
# https://github.com/nlohmann/json/issues/1697).
set(PACKAGE_VERSION "3.12.0")

if(PACKAGE_VERSION VERSION_LESS PACKAGE_FIND_VERSION)
  set(PACKAGE_VERSION_COMPATIBLE FALSE)
else()

  if(PACKAGE_FIND_VERSION_MAJOR STREQUAL "3")
    set(PACKAGE_VERSION_COMPATIBLE TRUE)
  else()
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
  endif()
endif()
"""

# Qt 5: unquoted literal
QT5CORE = b"""
set(PACKAGE_VERSION 5.15.19)

if(PACKAGE_VERSION VERSION_LESS PACKAGE_FIND_VERSION)
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
else()
    set(PACKAGE_VERSION_COMPATIBLE TRUE)
endif()
"""

# OpenCV: the version is computed from another variable, so nothing is reported
OPENCV = b"""set(OpenCV_VERSION 4.10.0)
set(PACKAGE_VERSION ${OpenCV_VERSION})

set(PACKAGE_VERSION_EXACT False)
set(PACKAGE_VERSION_COMPATIBLE False)
"""


def test_package_name_from_file_names():
    assert package_name("/usr/lib/x86_64-linux-gnu/cmake/fmt/fmt-config-version.cmake") == "fmt"
    assert package_name("/usr/share/cmake/nlohmann_json/nlohmann_jsonConfigVersion.cmake") == "nlohmann_json"
    assert package_name("/usr/lib/x86_64-linux-gnu/cmake/opencv4/OpenCVConfig-version.cmake") == "OpenCV"
    assert package_name("/usr/lib/x86_64-linux-gnu/cmake/Qt5Core/Qt5CoreConfigVersion.cmake") == "Qt5Core"
    assert package_name("/usr/lib/cmake/zlib-ng/zlib-ng-config-version.cmake") == "zlib-ng"
    assert package_name("/usr/lib/cmake/absl/abslConfigVersion.cmake") == "absl"
    # not a version file, or not under a cmake directory
    assert package_name("/usr/lib/cmake/fmt/fmtConfig.cmake") is None
    assert package_name("/usr/lib/cmake/fmt/ConfigVersion.cmake") is None
    assert package_name("/usr/src/app/fmtConfigVersion.cmake") is None
    assert package_name("/usr/lib/cmake/fmt/fmtConfigVersion.txt") is None


def test_version_from_real_excerpts():
    assert package_version(FMT.decode()) == ("12.2.1", 'set(PACKAGE_VERSION "12.2.1")')
    assert package_version(SPDLOG.decode())[0] == "1.17.0"
    assert package_version(GTEST.decode())[0] == "1.17.0"
    assert package_version(NLOHMANN.decode())[0] == "3.12.0"
    assert package_version(QT5CORE.decode())[0] == "5.15.19"


def test_first_literal_wins_and_computed_is_not_reported():
    assert package_version(ABSL.decode())[0] == "20260817"
    assert package_version(OPENCV.decode()) is None


def test_non_version_assignments_are_ignored():
    assert package_version('set(PACKAGE_VERSION_COMPATIBLE TRUE)\nset(PACKAGE_VERSION_EXACT TRUE)\n') is None
    assert package_version('# set(PACKAGE_VERSION "9.9.9")\n') is None
    assert package_version('if(PACKAGE_VERSION VERSION_LESS 1)\n') is None
    assert package_version('set(PACKAGE_VERSION "1.2.3 (64bit)")\n') is None
    assert package_version('set(PACKAGE_VERSION "")\n') is None


# --- malformed input: no exception, no component ---------------------------------------------------------------

def test_malformed_text_yields_nothing():
    assert package_version("") is None
    assert package_version('set(PACKAGE_VERSION "1.2.') is None  # truncated mid-assignment
    assert package_version('set(PACKAGE_VERSION "1.2.3"') is None  # no closing parenthesis
    assert package_version("\x00\xff\xfe garbage \x89PNG\r\n" * 50) is None
    assert package_version('set(PACKAGE_VERSION "' + "9" * 100_000 + '")\n') is None  # huge field
    assert package_version('set(PACKAGE_VERSION "' + "9" * 2_000_000) is None  # huge and unterminated


def test_wrong_encoding_yields_nothing():
    # UTF-16 text: the NUL bytes between characters break the assignment for the utf-8 reader
    utf16 = 'set(PACKAGE_VERSION "1.2.3")\n'.encode("utf-16")
    assert package_version(utf16.decode("utf-8", "replace")) is None


def test_scan_end_to_end_fmt(tmp_path: Path):
    img = tmp_path / "sdk.tar"
    _tar(img, {
        "/etc/os-release": b"ID=debian\n",
        "/usr/lib/x86_64-linux-gnu/cmake/fmt/fmt-config-version.cmake": FMT,
        "/usr/share/cmake/nlohmann_json/nlohmann_jsonConfigVersion.cmake": NLOHMANN,
        "/usr/lib/x86_64-linux-gnu/cmake/opencv4/OpenCVConfig-version.cmake": OPENCV,
        "/usr/lib/x86_64-linux-gnu/cmake/absl/abslConfigVersion.cmake": ABSL,
        "/usr/lib/x86_64-linux-gnu/cmake/fmt/fmt-targets.cmake": b"set_target_properties(fmt::fmt)\n",
        "/usr/lib/x86_64-linux-gnu/libfmt.so.12": b"lib",
        "/usr/lib/x86_64-linux-gnu/cmake/bad/badConfigVersion.cmake": b"\x00\xff" * 64,
        "/usr/lib/x86_64-linux-gnu/cmake/empty/emptyConfigVersion.cmake": b"",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    by_name = {c.name: c for c in comps if any(e.method == "package-metadata:cmake-config-version" for e in c.evidence)}
    assert set(by_name) == {"fmt", "nlohmann_json", "absl"}
    fmt = by_name["fmt"]
    assert fmt.version == "12.2.1" and fmt.purl == "pkg:generic/fmt@12.2.1"
    # the file is reported under the archive's virtual path; only the version file itself is owned
    assert len(fmt.files) == 1 and fmt.files[0].endswith("/usr/lib/x86_64-linux-gnu/cmake/fmt/fmt-config-version.cmake")
    assert by_name["nlohmann_json"].version == "3.12.0"
    assert by_name["absl"].version == "20260817"


def test_package_db_owned_version_file_is_not_reported(tmp_path: Path):
    cfg = "/usr/lib/x86_64-linux-gnu/cmake/fmt/fmt-config-version.cmake"
    img = tmp_path / "debian.tar"
    _tar(img, {
        "/etc/os-release": b"ID=debian\n",
        "/var/lib/dpkg/status": (b"Package: libfmt-dev\nStatus: install ok installed\nArchitecture: amd64\n"
                                 b"Version: 12.2.1+ds1-1\nDescription: fmt development files\n\n"),
        "/var/lib/dpkg/info/libfmt-dev.list": (cfg + "\n").encode(),
        cfg.lstrip("/"): FMT,
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    assert not [c for c in comps if any(e.method == "package-metadata:cmake-config-version" for e in c.evidence)]
    assert any(c.name == "libfmt-dev" for c in comps)


def test_unowned_version_file_is_reported(tmp_path: Path):
    img = tmp_path / "sdk.tar"
    _tar(img, {
        "/etc/os-release": b"ID=debian\n",
        "/usr/lib/x86_64-linux-gnu/cmake/fmt/fmt-config-version.cmake": FMT,
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    assert any(c.name == "fmt" and c.version == "12.2.1" for c in comps)
