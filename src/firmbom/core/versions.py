"""Release strings: upstream versions, agreement, and releases that file names encode (data/so_release.json).

Shared by detection, labeling and vulnerability matching. Moved from compose/compose.py unchanged; this module is
the one loader of data/so_release.json for the rules below.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any

from .data import DATA


# A release in a firmware file name: "RadioA_v4.2.7.bin", "dsp-fw-2.3.bin" (dotted, so model
# numbers and build counters never qualify).
SO_RELEASE = re.compile(r"\.so\.(\d+\.\d+(?:\.\d+){0,2})$")


_FILENAME_VERSION = re.compile(r"(?:^|[_\- ])[vV]?(\d+(?:\.\d+){1,3})(?=[_\- ]|$)")


def filename_version(basename: str) -> str | None:
    stem = basename.rsplit(".", 1)[0] if re.search(r"\.[A-Za-z]\w{0,5}$", basename) else basename
    found = {m.group(1) for m in _FILENAME_VERSION.finditer(stem)}
    return found.pop() if len(found) == 1 else None


def strip_epoch_rev(v: str) -> str:
    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    return v


_PKG_REV = re.compile(r"^(?P<up>\d[\w.~]*?)(?:[-+](?:r?\d+[\w.~+-]*|[a-z0-9.]*(?:ubuntu|deb|el|fc|yocto|openwrt|git)[\w.+~-]*))$", re.I)


def upstream_version(v: str) -> str:
    """Strip epoch and distribution revision: '1:1.28.4-2' -> '1.28.4', '4.9.152-1-7887' -> '4.9.152'."""
    v = strip_epoch_rev(v)
    # a distribution's repack markers are not part of the upstream release: "2.58.0+dfsg-1", "1.2.3+ds2-1",
    # "1.0.2k-fips"
    v = re.sub(r"[+~.](?:dfsg|ds|repack|debian)\d*(?=$|[-+~.])", "", v)
    v = re.sub(r"(?<=\d|[a-z])-fips$", "", v)
    # Alpine/OpenWrt write a patch level with an underscore: OpenSSH "9.9_p2" is upstream's "9.9p2"
    v = re.sub(r"(?<=\d)_(p\d+)(?=$|[-+~.])", r"\1", v)
    if re.match(r"^\d{4}-\d{2}-\d{2}", v):  # date-based snapshot versions stay as they are,
        snap = re.match(r"^(\d{4}-\d{2}-\d{2}-[0-9a-f]{7,40})-\d+$", v)
        return snap.group(1) if snap else v  # less a package release after the commit (OpenWrt "-1")
    # a release followed by the snapshot it was built from: "2.4.9.git-2021-01-04", "1.2.3+git20210104"
    git = re.match(r"^(\d+(?:\.\d+)+)[.+~-]?(?:git|svn|cvs|hg)[.+~-]?(?:\d{4}-?\d{2}-?\d{2}|[0-9a-f]{7,40})\b", v)
    if git:
        return git.group(1)
    m = _PKG_REV.match(v)
    return m.group("up") if m else v


# OpenWrt 24.10 writes a dated snapshot "2024.10.16~38eccbb1" where earlier releases and the program itself write
# "2024-10-16-38eccbb1": one release
_DATED_SNAPSHOT = re.compile(r"^(\d{4})\.(\d{2})\.(\d{2})~")


def versions_agree(a: str, b: str) -> bool:
    a, b = strip_epoch_rev(a).lower().lstrip("v"), strip_epoch_rev(b).lower().lstrip("v")
    a, b = _DATED_SNAPSHOT.sub(r"\1-\2-\3-", a), _DATED_SNAPSHOT.sub(r"\1-\2-\3-", b)
    if a == b:
        return True
    short, long_ = sorted((a, b), key=len)
    return long_.startswith(short) and (len(long_) == len(short) or not long_[len(short)].isdigit())


# What follows a release when the longer string is that release's own pre-release: "1.0.1" + "-beta.4", "1.5" + "rc1"
_PRE_RELEASE_TAIL = re.compile(r"[-._~+]?(?:alpha|beta|rc|pre|dev)(?![a-z])")


def pre_release_apart(a: str, b: str) -> bool:
    """One string is the other plus a pre-release tag ("1.0.1" and "1.0.1-beta.4"): `versions_agree` takes them
    for one release (a package's "2.1.5-1" for upstream's "2.1.5-beta", a build directory's "net-snmp-5.9.4" for
    the banner's "5.9.4.pre2"), but where each is a file's own statement of itself they are two releases."""
    a, b = strip_epoch_rev(a).lower().lstrip("v"), strip_epoch_rev(b).lower().lstrip("v")
    short, long_ = sorted((a, b), key=len)
    return len(short) < len(long_) and long_.startswith(short) and bool(_PRE_RELEASE_TAIL.match(long_, len(short)))


@lru_cache(maxsize=1)
def so_release_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8"))["release"])


@lru_cache(maxsize=1)
def _major_in_name_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("major_in_name", ()))


_MAJOR_IN_NAME = re.compile(r"^lib([a-z0-9]+)-(\d+)\.so\.0\.(\d+)\.(\d+)$")


_SERIES_AFTER_SOVERSION = re.compile(r"^lib[a-z0-9+]+-(\d+)_(\d+)\.so\.\d+\.\1\.\2\.(\d+)$")


_SERIES_IN_NAME = re.compile(r"^lib([a-z0-9-]+?)-(\d+)\.(\d+)\.so\.\d+\.\d+\.(\d+)$")


@lru_cache(maxsize=1)
def _series_in_name_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("series_in_name", ()))


@lru_cache(maxsize=1)
def _encoded_release_stems() -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
    d = json.loads((DATA / "so_release.json").read_text(encoding="utf-8"))
    return (frozenset(d.get("packed_revision", ())), frozenset(d.get("release_after_major", ())),
            frozenset(d.get("major_thousands", ())), frozenset(d.get("gear_compact", ())))


_PACKED_REVISION = re.compile(r"^lib([a-z0-9-]+)\.so\.\d+\.\d+\.([1-9])(\d)(\d\d)$")


_AFTER_MAJOR = re.compile(r"^lib([a-z0-9-]+)\.so\.0\.([1-9]\d*\.\d+(?:\.\d+)?)$")


_MAJOR_THOUSANDS = re.compile(r"^lib([a-z0-9-]+?)-\d+\.\d+\.so\.0\.([1-9]\d*?)(\d{3})\.(\d+)$")


_GEAR_IN_NAME = re.compile(r"^lib([a-z0-9-]+)\.so\.\d+\.\d+\.(1[4-9]|[23]\d)(04|08|12)(\d\d)$")


def major_in_name_release(base: str) -> str | None:
    """Releases a library's real name encodes (data/so_release.json): APR's libtool scheme, the major in the
    name and the minor and patch in the real name (libaprutil-1.so.0.6.1 is apr-util 1.6.1, "major_in_name");
    acl's and attr's packed revision (libacl.so.1.1.2302 is acl 2.3.2, "packed_revision"); the release after
    a zero major (libwrap.so.0.7.6 is tcp_wrappers 7.6, "release_after_major"); major times 1000 plus minor,
    then micro (libvirt-glib-1.0.so.0.5000.0 is libvirt-glib 5.0.0, "major_thousands"); the KDE Gear release
    as YYMMPP (libKDEGames6.so.6.0.250402 is 25.04.2, "gear_compact")."""
    low = base.lower()
    m = _MAJOR_IN_NAME.match(low)
    if m is not None and m.group(1) in _major_in_name_stems():
        return f"{m.group(2)}.{m.group(3)}.{m.group(4)}"
    # the series in the name repeated after the soversion: libOpenEXR-3_3.so.32.3.3.11 is OpenEXR 3.3.11
    # (libImath-3_1.so.29.11.0 does not repeat it: no release there)
    m = _SERIES_AFTER_SOVERSION.match(low)
    if m is not None:
        return f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
    # the Document Liberation Project's libraries: the series in the name, the patch level last in the real name
    # (libvisio-0.1.so.1.0.8 is libvisio 0.1.8; not GNOME's libglib-2.0.so.0.8400.4, hence the list)
    m = _SERIES_IN_NAME.match(low)
    if m is not None and m.group(1) in _series_in_name_stems():
        return f"{m.group(2)}.{m.group(3)}.{m.group(4)}"
    packed, after, thousands, gear = _encoded_release_stems()
    m = _GEAR_IN_NAME.match(low)
    if m is not None and m.group(1) in gear:
        return f"{m.group(2)}.{m.group(3)}.{int(m.group(4))}"
    m = _MAJOR_THOUSANDS.match(low)
    if m is not None and m.group(1) in thousands:
        return f"{int(m.group(2))}.{int(m.group(3))}.{m.group(4)}"
    m = _PACKED_REVISION.match(low)
    if m is not None and m.group(1) in packed:
        return f"{m.group(2)}.{m.group(3)}.{int(m.group(4))}"
    m = _AFTER_MAJOR.match(low)
    if m is not None and m.group(1) in after:
        return m.group(2)
    # a fixed series and the patch level as the minor: libdrm_intel.so.1.124.0 is libdrm 2.4.124 (libtool's
    # libdrm.so.2.4.0 of older builds names nothing, hence three digits)
    m = _MINOR_RELEASE.match(low)
    if m is not None and m.group(1) in minor_release_series():
        return f"{minor_release_series()[m.group(1)]}.{m.group(2)}"
    # SDL's binary age: the major in the name, 100*minor and the micro in the real name
    # (libSDL2_image-2.0.so.0.800.8 is SDL2_image 2.8.8)
    m = _BINARY_AGE.match(low)
    if m is not None and m.group(1) in minor_release_series().get("binary_age", ()):
        return f"{m.group(2)}.{int(m.group(3))}.{m.group(4)}"
    # a zero major for the real one: libwayland-client.so.0.22.0 is wayland 1.22.0
    m = _ZERO_MAJOR.match(low)
    if m is not None and m.group(1) in minor_release_series().get("zero_major", {}):
        return f"{minor_release_series()['zero_major'][m.group(1)]}.{m.group(2)}.{m.group(3)}"
    # the release's minor as the libtool revision: liblcms2.so.2.0.14 is lcms2 2.14
    m = _REVISION_MINOR.match(low)
    if m is not None and m.group(1) in minor_release_series().get("revision_minor", {}):
        return f"{minor_release_series()['revision_minor'][m.group(1)]}.{m.group(2)}"
    return None


_MINOR_RELEASE = re.compile(r"^lib([a-z0-9_-]+)\.so\.\d+\.([1-9]\d{2})\.0$")


_REVISION_MINOR = re.compile(r"^lib([a-z0-9_-]+)\.so\.\d+\.0\.([1-9]\d*)$")


_ZERO_MAJOR = re.compile(r"^lib([a-z0-9_-]+)\.so\.0\.(\d+)\.(\d+)$")


_BINARY_AGE = re.compile(r"^lib([a-z0-9_-]+?)-(\d+)(?:\.0)?\.so\.0\.([1-9]\d*)00\.(\d+)$")


@lru_cache(maxsize=1)
def minor_release_series() -> dict[str, Any]:
    d = json.loads((DATA / "so_release.json").read_text(encoding="utf-8"))
    return {**d.get("minor_release", {}), "binary_age": frozenset(d.get("binary_age", ())),
            "zero_major": dict(d.get("zero_major", {})), "revision_minor": dict(d.get("revision_minor", {}))}


def release_named(name: str, release: str | None = None) -> bool:
    """Projects whose shared library real name carries the release (data/so_release.json). A family pattern
    naming the release series in the library name (libQt6Svg) holds only releases of that series: given the
    ``release``, libQt6Xdg.so.4.2.0 (libqtxdg) is not Qt 4.2.0."""
    bare = re.sub(r"^lib(?=[a-z0-9])", "", name.lower())
    stem = re.sub(r"-(?:\d+|posix)$", "", bare)
    if stem in so_release_stems():
        # (a generic stem names that project only without an API suffix: ncurses' libpanel.so.6.4, not GNOME's
        # libpanel-1.so.1.0.0)
        return stem == bare or stem not in so_release_exact_only()
    for rx in so_release_family():
        m = rx.fullmatch(stem)
        if m:
            major = m.groupdict().get("major")
            return not (major and release and not release.startswith(major + "."))
    return False


@lru_cache(maxsize=1)
def so_release_exact_only() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("exact_only", ()))


_SO_SINGLE = re.compile(r"^lib(?P<stem>[\w+-]+)\.so\.(?P<n>\d+)$")


@lru_cache(maxsize=1)
def _soname_release_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("soname_release", ()))


def soname_is_release(base: str) -> str | None:
    """The release of a project whose library's single soname number is its release (data/so_release.json
    "soname_release": Wireless Tools builds libiw.so.$(WT_VERSION), libiw.so.29 for release 29)."""
    m = _SO_SINGLE.match(base.lower())
    return m.group("n") if m and m.group("stem") in _soname_release_stems() else None


def release_off_series(name: str, release: str) -> bool:
    """A library named by a release-series family (libQt5Usb) whose real name states a release of another
    series (0.7.0): the name only borrows the family's prefix."""
    stem = re.sub(r"-(?:\d+|posix)$", "", re.sub(r"^lib(?=[a-z0-9])", "", name.lower()))
    for rx in so_release_family():
        m = rx.fullmatch(stem)
        if m:
            major = m.groupdict().get("major")
            return bool(major and not release.startswith(major + "."))
    return False


@lru_cache(maxsize=1)
def so_release_family() -> tuple[re.Pattern[str], ...]:
    """Library families whose every member's real name is the family release (KDE Frameworks:
    libKF6ColorScheme.so.6.13.0 is KDE Frameworks 6.13.0), as lower-case stem patterns; a "major" group is
    the release series the name carries."""
    pats = json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("release_patterns") or []
    return tuple(re.compile(p) for p in pats)
