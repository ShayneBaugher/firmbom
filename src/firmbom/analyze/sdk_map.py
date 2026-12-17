"""SDK component maps: the components of an ESP-IDF or Zephyr image, from the SDK's own release archives.

``data/sdk_map.json.xz`` (or the packs ``FIRMBOM_SDK_MAP`` names, or ``scan --sdk-map FILE``) holds, per SDK release,
the components of that release and the features each carries: log tags, exact C string literals, exported function
names and the compiled source path. ``tools/build_sdk_maps.py`` builds it from the public release tarballs. Every
feature is unique to one component of its release, so a feature found in the image is evidence for that component.

Rules:
  * Only for images that the scan already recognises as ESP-IDF or Zephyr (a candidate named ``esp-idf`` or
    ``zephyr``, or an ESP-IDF component). Nothing else fires.
  * A feature counts when its exact string occurs as a NUL-delimited string of the image (the form C literals,
    log tags and symbol names take in a linked image). A component is named when at least ``MIN_FEATURES``
    distinct features of it are present.
  * The release is established (S2) when the release the image states (the ESP-IDF application descriptor or a
    Zephyr version banner) is the release whose map matches best, or when exactly one release matches best and
    nothing is stated. Only then does an SDK-own component take that release as its version
    (``firmbom:version_basis``). Otherwise the component is versionless and the range of releases the evidence
    supports is stated (``firmbom:sdk_release_range``).
  * S3: a vendored third-party library (or a Zephyr module) with no version of its own takes the version its SDK
    release vendors, when the release is established and the binary states no version for it. The basis is
    "SDK manifest", and the source is recorded.
  * Each assignment records the hash of the pack it came from (``firmbom:sdk_map_pack``).
"""

from __future__ import annotations

import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from ..model import ORIGIN_OSS, Candidate, Evidence

log = logging.getLogger("firmbom.sdk_map")

FORMAT = "firmbom-sdk-map/1"
PACK_ENV = "FIRMBOM_SDK_MAP"
BUNDLED = Path(__file__).resolve().parents[1] / "data" / "sdk_map.json.xz"
MIN_FEATURES = 3  # distinct unique features a component needs in the image before it is named
MIN_ENV = "FIRMBOM_SDK_MIN_FEATURES"  # for measurements only (the threshold sweep); the default is the one above
RANGE_SHARE = 0.98  # releases whose match is at least this share of the best one form the stated range
SCAN_LIMIT = 32 << 20
_TAG_VERSION = re.compile(r"^v?(\d+\.\d+\.\d+)$")
SCAN_FMTS = {None, "data", "elf", "esp-image", "esp-app"}
FAMILY_SUPPLIER = {"esp-idf": "Espressif Systems", "zephyr": "Zephyr Project (Linux Foundation)"}
FAMILY_LICENCE = {"esp-idf": "Apache-2.0", "zephyr": "Apache-2.0"}


def _pack_paths(extra: Iterable[Path] = ()) -> list[Path]:
    """The packs in load order, later ones winning a release they share: the bundled default (unless
    ``FIRMBOM_SDK_MAP`` is set empty, which disables it), then the packs ``FIRMBOM_SDK_MAP`` names (os.pathsep
    separated), then the ``extra`` packs of a scan (``--sdk-map``)."""
    env = os.environ.get(PACK_ENV)
    out: list[Path] = []
    if env is None or env.strip():
        if BUNDLED.is_file():
            out.append(BUNDLED)
        if env is not None:
            out.extend(Path(p) for p in env.split(os.pathsep) if p.strip())
    out.extend(Path(p) for p in extra)
    return out


@lru_cache(maxsize=8)
def _load(path_str: str) -> dict[str, Any] | None:
    import json
    import lzma

    try:
        with lzma.open(path_str, "rt", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError, lzma.LZMAError) as exc:
        log.warning("SDK map %s unreadable: %s", path_str, exc)
        return None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("releases"), dict):
        log.warning("SDK map %s has an unknown format", path_str)
        return None
    return doc


def load(path: Path | None = None, extra: Iterable[Path] = ()) -> dict[str, Any] | None:
    """The merged pack (releases keyed 'family/X.Y.Z' with the pack hash each came from), or None."""
    paths = [Path(path)] if path is not None else _pack_paths(extra)
    docs = [(p, d) for p, d in ((p, _load(str(p))) for p in paths) if d is not None]
    if not docs:
        return None
    if len(docs) == 1 and path is not None:
        return docs[0][1]
    releases: dict[str, Any] = {}
    sources: dict[str, str] = {}
    hashes: list[str] = []
    for _, doc in docs:
        sha = str(doc.get("pack_sha256") or "")
        hashes.append(sha)
        for key, rel in doc["releases"].items():
            releases[key] = rel
            sources[key] = sha
    return {"format": FORMAT, "releases": releases, "sources": sources, "pack_sha256s": hashes,
            "pack_sha256": hashes[-1] if len(hashes) == 1 else _combined_hash(hashes)}


def _combined_hash(hashes: list[str]) -> str:
    import hashlib
    return hashlib.sha256("\n".join(hashes).encode("ascii")).hexdigest()


def _family_of(cands) -> str | None:
    names = {c.name for c in cands}
    if "esp-idf" in names or any((c.group_key or "").startswith(("idf-component:", "sig:esp_idf")) for c in cands):
        return "esp-idf"
    if "zephyr" in names:
        return "zephyr"
    return None


def _ascii(value: str) -> bytes:
    """A pack value as the bytes an image holds; a value that is not ASCII matches nothing (b"\\xff" never occurs
    in a pack built by tools/build_sdk_maps.py, which drops such values)."""
    try:
        return value.encode("ascii")
    except UnicodeEncodeError:
        return b"\xff\x00invalid"


def _norm(name: str) -> str:
    return name.lower().replace("_", "-")


def _stated_release(cands, family: str) -> str | None:
    """The release the image states: the framework candidate's version (ESP-IDF descriptor, Zephyr banner)."""
    want = "esp-idf" if family == "esp-idf" else "zephyr"
    for c in cands:
        if c.name == want and c.version:
            return c.version.lstrip("v")
    return None


def _version_key(v: str) -> tuple[int, ...]:
    out = []
    for part in v.split("."):
        out.append(int(part) if part.isdigit() else 0)
    return tuple(out)


_SHN_UNDEF, _SHN_ABS = 0, 0xFFF1
_SHT_SYMTAB, _SHT_NOBITS, _SHF_ALLOC = 2, 8, 0x2


def _elf_loaded(data: bytes) -> set[bytes] | None:
    """The strings of an ELF file that are in the program itself: NUL-delimited strings of its loaded sections, and
    the names of the symbols it defines in a section. None when ``data`` is not an ELF file with section headers
    (the caller then takes every string of the file).

    Left out on purpose: debug sections and string tables, which name every type, enumerator and function a header
    declared whether or not any code of it was compiled in; undefined symbols; and absolute symbols, which on
    microcontrollers are addresses of ROM functions given by linker scripts, not code of the image."""
    import struct

    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    is64, e = data[4] == 2, "<" if data[5] == 1 else ">"
    try:
        if is64:
            shoff, = struct.unpack_from(e + "Q", data, 0x28)
            shentsize, shnum = struct.unpack_from(e + "HH", data, 0x3A)
        else:
            shoff, = struct.unpack_from(e + "I", data, 0x20)
            shentsize, shnum = struct.unpack_from(e + "HH", data, 0x2E)
    except struct.error:
        return None
    if not shoff or not shnum or shentsize < (64 if is64 else 40) or shoff + shentsize * shnum > len(data):
        return None  # no section headers, or they lie beyond what was read
    secs = []
    for i in range(shnum):
        p = shoff + i * shentsize
        if is64:
            _n, typ, flags, _a, off, size, link, _info, _al, entsize = struct.unpack_from(e + "IIQQQQIIQQ", data, p)
        else:
            _n, typ, flags, _a, off, size, link, _info, _al, entsize = struct.unpack_from(e + "IIIIIIIIII", data, p)
        secs.append((typ, flags, off, size, link, entsize))
    out: set[bytes] = set()
    for typ, flags, off, size, _link, _es in secs:
        if flags & _SHF_ALLOC and typ != _SHT_NOBITS and size:
            for s in set(data[off:off + size].split(b"\x00")):
                if 4 <= len(s) <= 200:
                    out.add(s)
    for typ, _flags, off, size, link, entsize in secs:
        if typ != _SHT_SYMTAB or link >= len(secs):
            continue
        soff, ssize = secs[link][2], secs[link][3]
        strtab = data[soff:soff + ssize]
        step = entsize or (24 if is64 else 16)
        for p in range(off, min(off + size, len(data)) - step + 1, step):
            if is64:
                name, _info, _other, shndx = struct.unpack_from(e + "IBBH", data, p)
            else:
                name, _value, _size, _info, _other, shndx = struct.unpack_from(e + "IIIBBH", data, p)
            if shndx in (_SHN_UNDEF, _SHN_ABS) or not name or name >= len(strtab):
                continue
            end = strtab.find(b"\x00", name)
            s = strtab[name:end if end >= 0 else len(strtab)]
            if 4 <= len(s) <= 200:
                out.add(s)
    return out


def _image_strings(view) -> tuple[set[bytes], dict[bytes, list[str]]]:
    """The strings of the image's files that can show a component's code is in it, and the paths that carry them:
    NUL-delimited strings of a raw image; for an ELF file only those of the program itself (``_elf_loaded``)."""
    strs: set[bytes] = set()
    where: dict[bytes, list[str]] = {}
    for sha, nodes in view.unique_leaf_files().items():
        node = nodes[0]
        if node.fmt not in SCAN_FMTS or (node.size or 0) < 16:
            continue
        try:
            data = view.read(node, SCAN_LIMIT)
        except OSError:
            continue
        found = _elf_loaded(data)
        if found is None:
            found = {s for s in set(data.split(b"\x00")) if 4 <= len(s) <= 200}
        for s in sorted(found):
            strs.add(s)
            where.setdefault(s, []).append(node.path)
    return strs, where


def _file_with_bytes(view, needle: bytes) -> str | None:
    """"path#0xoffset" of the first file (in the order _image_strings reads them) whose bytes hold ``needle``."""
    for _sha, nodes in view.unique_leaf_files().items():
        node = nodes[0]
        if node.fmt not in SCAN_FMTS or (node.size or 0) < len(needle):
            continue
        try:
            data = view.read(node, SCAN_LIMIT)
        except OSError:
            continue
        pos = data.find(needle)
        if pos >= 0:
            return f"{node.path}#0x{pos:x}"
    return None


def _match_release(rel: dict[str, Any], strs: set[bytes], min_features: int):
    """{component: [matched feature values]} for the components named at ``min_features``, and the total matched."""
    named: dict[str, list[tuple[str, str]]] = {}
    for comp, feats in rel["components"].items():
        hit = [(k, v) for k, v in feats if _ascii(v) in strs]
        if len(hit) >= min_features:
            named[comp] = hit
    total = sum(len(v) for v in named.values())
    return named, total


# What an ESP-IDF application image implies about its own build, beyond the strings it carries. Each rule names a
# component of the stated release (a component the release's map does not have is never implied):
#   * the application descriptor (esp_app_desc_t) is defined in one source file of the SDK; an image that carries the
#     descriptor was linked with that file, so the component holding it is in the image;
#   * the processor architecture (the ESP image header's chip id, or an ELF machine type): the SDK's port of its
#     RTOS and its startup code for that architecture is its own component (xtensa, riscv), linked into every image;
#   * the components the SDK's build system adds to the requirements of every component (see "Common Component
#     Requirements" in the ESP-IDF build system guide) that its startup also forces into the link (cxx's -u symbols).
IDF_DESCRIPTOR_SOURCE = "esp_app_desc.c"
IDF_COMMON_LINKED = ("cxx", "esp_common")
# Components a common component requires that force their own code into the link (a "-u <name>_include_impl" link
# option of their CMakeLists, so the linker keeps a start-up function nothing calls by name): esp_security is a private
# requirement of esp_hw_support (5.4 and later) and links esp_security_init_include_impl. Measured in the
# project_description.json of the corpus D ESP-IDF 5.4.5 builds: in the requirement closure of the common components
# and its anchor symbol defined in every application ELF. A release whose map lacks the component implies nothing.
# esp_timer likewise: esp_system requires it, and its CMakeLists links esp_timer_init_include_func (its
# ESP_SYSTEM_INIT_FN start-up step); the anchor is defined in all 8 corpus D 5.4.5 application ELFs, with esp_timer in the
# common requirement closure of each. (component, first release it was measured in): an older release is not assumed.
# Not here: nvs_sec_provider and esp_vfs_console force their links too, but only a full build includes them (no common
# component requires them), so an application built with MINIMAL_BUILD has neither. pthread: newlib requires it and
# links newlib_include_pthread_impl, and pthread's CMakeLists links pthread_include_pthread_impl and four more anchors
# (cond_var, local_storage, rwlock, semaphore); all are defined in all 8 corpus D 5.4.5 application ELFs.
IDF_REQUIRED_FORCED = (("esp_security", "5.4.0"), ("esp_timer", "5.4.0"), ("pthread", "5.4.0"))
# confidence of each rule: the descriptor and the architecture are facts of the image; the common requirements are the
# SDK build system's documented rule, so a claim at the tier's lower bound (tiers.LIKELY_MIN)
IMPLIED_CONFIDENCE = {"descriptor": 0.9, "architecture": 0.85, "common": 0.8}
# chip ids of the ESP image header (esp_image_format.h, esp_chip_id_t), by core architecture
ESP_CHIP_ARCH = {0: "xtensa", 2: "xtensa", 9: "xtensa", 5: "riscv", 12: "riscv", 13: "riscv", 16: "riscv", 18: "riscv",
                 20: "riscv", 23: "riscv", 25: "riscv", 28: "riscv"}
# A Zephyr driver that wraps a vendor HAL names its device after it ("<subsystem>_nrfx_<peripheral>": uart_nrfx_uarte,
# spi_nrfx_spim), so an image carrying such a device name was linked with that HAL's module. The module must be one of
# the stated release's west projects.
ZEPHYR_DRIVER_MODULES = ((re.compile(rb"^[a-z][a-z0-9]{1,15}_nrfx_[a-z0-9_]{2,24}$"), "hal_nordic"),)
# Devices that only a SoC family's own drivers instantiate, by their devicetree node names (node@unit-address, the
# device name when the node has no label): every name must be a whole string of the image. nRF51/nRF52 put CLOCK at
# 0x40000000 and GPIO P0 at 0x50000000; Zephyr's clock_control_nrf.c and gpio_nrfx.c drive them through nrfx
# (nrfx_clock, nrfx_gpiote), so the image links hal_nordic even with no "_nrfx_" device name (logging off).
ZEPHYR_DEVICE_SETS = (((b"clock@40000000", b"gpio@50000000"), "hal_nordic",
                       "the nRF5 CLOCK and GPIO devices (clock@40000000, gpio@50000000), driven through nrfx"),)
# A constant that one module's own source defines, as a NUL-delimited string of the image. SEGGER_RTT.c (module
# "segger") keeps the RTT control block's ID reversed, static const char _aInitStr[] = "\0\0\0\0\0\0TTR REGGES", so that
# a debugger scanning RAM for "SEGGER RTT" never finds the copy in flash: no other source writes it.
ZEPHYR_MODULE_CONSTANTS = ((re.compile(rb"^TTR REGGES$"), "segger", "the reversed RTT control block ID of SEGGER_RTT.c"),)
# A constant table one module's source defines, as raw bytes of the image (not a string). TinyCrypt's ecc.c defines
# curve_secp256r1 as one struct whose p and n follow each other as little-endian 32-bit words; mbedtls (the other
# Zephyr crypto module) keeps p, b, gx, gy and n as separate arrays, and micro-ecc (same layout, TinyCrypt's origin)
# is not a Zephyr module. Corpus D Zephyr 3.7: present in the one image that links tinycrypt's ecc.c, absent in the
# ten others.
_P256_P = bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")[::-1]
_P256_N = bytes.fromhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")[::-1]
ZEPHYR_MODULE_TABLES = ((_P256_P + _P256_N, "tinycrypt", "TinyCrypt's secp256r1 curve struct (p then n)"),)
ZEPHYR_DRIVER_CONFIDENCE = 0.85
_ELF_MACHINE_ARCH = {94: "xtensa", 243: "riscv"}


def _head_arch(head: bytes) -> str | None:
    """The core architecture a file's first bytes state: an ESP image header (0xE9, segment count, chip id at 12) or an
    ELF header (machine type at 18)."""
    if len(head) >= 20 and head[:4] == b"\x7fELF" and head[5] == 1:
        return _ELF_MACHINE_ARCH.get(int.from_bytes(head[18:20], "little"))
    if len(head) >= 14 and head[0] == 0xE9 and 1 <= head[1] <= 16:
        return ESP_CHIP_ARCH.get(int.from_bytes(head[12:14], "little"))
    return None


def _image_arch(view) -> tuple[str | None, str]:
    """(architecture, path) the image's files agree on, or (None, "") when none states one or they disagree."""
    found: dict[str, str] = {}
    for _sha, nodes in view.unique_leaf_files().items():
        node = nodes[0]
        if node.fmt not in SCAN_FMTS or (node.size or 0) < 256:
            continue
        try:
            arch = _head_arch(view.read(node, 32))
        except OSError:
            continue
        if arch:
            found.setdefault(arch, node.path)
    if len(found) != 1:
        return None, ""
    arch, path = next(iter(found.items()))
    return arch, path


def _implied(view, cands, rel: dict[str, Any]) -> list[tuple[str, str, str, str, float]]:
    """[(component, why, location, quote, confidence)] of the components an ESP-IDF application image implies (see above)."""
    desc = next((e for c in cands for e in c.evidence if e.method == "firmware:esp_app_desc"), None)
    if desc is None:
        return []  # not an application image of the SDK: its build says nothing of the components linked
    comps = rel["components"]
    out: list[tuple[str, str, str, str, float]] = []
    owner = sorted(c for c, feats in comps.items()
                   if any(k == "source-path" and v.endswith("/" + IDF_DESCRIPTOR_SOURCE) and "/test" not in v
                          for k, v in feats))
    if len(owner) == 1:
        out.append((owner[0], f"the image carries the application descriptor that {IDF_DESCRIPTOR_SOURCE} defines",
                    desc.location, desc.quote, IMPLIED_CONFIDENCE["descriptor"]))
    arch, path = _image_arch(view)
    if arch and arch in comps:
        out.append((arch, f"the image's header states a {arch} core", path, arch, IMPLIED_CONFIDENCE["architecture"]))
    out.extend((c, "an SDK build requires it of every component and links it", desc.location, desc.quote,
                IMPLIED_CONFIDENCE["common"])
               for c in IDF_COMMON_LINKED if c in comps)
    out.extend((c, "a common component of the SDK requires it and its build forces its start-up code into the link",
                desc.location, desc.quote, IMPLIED_CONFIDENCE["common"])
               for c, since in IDF_REQUIRED_FORCED
               if c in comps and _version_key(str(rel.get("release") or "0")) >= _version_key(since))
    return out


# A prebuilt library of the SDK (a binary-only archive: the Wi-Fi, PHY, coexistence and Bluetooth controller libraries)
# is linked by the component whose directory holds it, and calls back into that component's adapter code (the OS and
# driver function tables the library is given at start-up): a library named by its own features in an image is
# evidence that its host component's code is in the image too.
LIBRARY_HOST_CONFIDENCE = 0.8
# A component whose code references another component's code unconditionally, so that the second is linked wherever
# the first is: (component, linked component, first release it was read in, what references it). ESP-IDF 5.4.5:
# esp_wifi/<chip>/esp_adapter.c fills its OS function table (g_wifi_osi_funcs) with esp_coex_common_*_wrapper entries
# outside any #if, and esp_coex/CMakeLists.txt compiles <chip>/esp_coex_adapter.c whenever CONFIG_ESP_WIFI_ENABLED; so
# a Wi-Fi image holds esp_coex's adapter even with no Bluetooth (coexist.c and libcoexist are not, without BT).
IDF_LINKED_WITH = (("esp_wifi", "esp_coex", "5.4.0",
                    "esp_wifi's OS adapter table references esp_coex's adapter functions unconditionally"),)


# ESP_ERROR_CHECK(x) keeps the text of its expression for the failure message (esp_err.h, _esp_error_check_failed's
# expression argument), so a checked call "esp_console_init(&console_config)" is a string of the image whose code
# calls that function: the component that defines it is linked. Only a whole string of that form, whose function is a
# symbol of exactly one component of the release.
_CHECKED_CALL = re.compile(rb"^([A-Za-z_][A-Za-z0-9_]{3,63})\((?:[^()]|\([^()]*\))*\)$")
CHECKED_CALL_CONFIDENCE = 0.85


def _checked_calls(strs: set[bytes], rel: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """{component: (function, call text)} for the checked calls of the image whose function one component defines."""
    owners: dict[str, set[str]] = {}
    for comp, feats in rel["components"].items():
        for kind, value in feats:
            if kind == "symbol":
                owners.setdefault(value, set()).add(comp)
    out: dict[str, tuple[str, str]] = {}
    for s in sorted(strs):
        m = _CHECKED_CALL.match(s)
        if m is None:
            continue
        fn = m.group(1).decode("ascii")
        comps = owners.get(fn) or set()
        if len(comps) == 1:
            out.setdefault(next(iter(comps)), (fn, s.decode("ascii", "replace")))
    return out


def _library_hosts(named: dict[str, list[tuple[str, str]]], rel: dict[str, Any]) -> list[tuple[str, str]]:
    """[(host component, library)] for the prebuilt libraries named in the image whose archives all lie in one
    component directory of the release (``components/<host>/...``) that the image does not name itself."""
    out: list[tuple[str, str]] = []
    libraries = rel.get("libraries") or {}
    for lib in sorted(named):
        info = libraries.get(lib)
        if not isinstance(info, dict):
            continue
        hosts = {a.split("/")[1] for a in info.get("archives") or () if a.startswith("components/") and a.count("/") >= 2}
        if len(hosts) != 1:
            continue
        host = next(iter(hosts))
        if host in rel["components"] and host not in named:
            out.append((host, lib))
    return out


def _idf_linked(cands, rel: dict[str, Any], named: dict[str, list[tuple[str, str]]], implied: set[str],
                strs: set[bytes], where: dict[bytes, list[str]], label: str) -> list[tuple[str, list, Evidence]]:
    """The ESP-IDF components the image's other components or code link (IDF_LINKED_WITH, checked calls, prebuilt
    library hosts), as (component, [], evidence), each once and none already named or implied."""
    out: list[tuple[str, list, Evidence]] = []
    implied = set(implied)
    present = set(named) | implied | {(c.group_key or "").split(":", 1)[1] for c in cands
                                      if (c.group_key or "").startswith("idf-component:")}
    for comp, linked, since, why in IDF_LINKED_WITH:
        if (comp in present and linked in rel["components"] and linked not in named and linked not in implied
                and _version_key(rel["release"]) >= _version_key(since)):
            implied.add(linked)
            src = next((c for c in cands if c.group_key == f"idf-component:{comp}"), None)
            hits = named.get(comp) or []
            loc = (sorted({p for _, v in hits for p in where.get(_ascii(v), [])}) or
                   ([src.evidence[0].location] if src is not None and src.evidence else [""]))[0]
            out.append((linked, [], Evidence(
                method="sdk-map-implied", detail=f"{linked} of {label}: the image carries {comp}; {why}",
                location=loc, quote=comp, confidence=LIBRARY_HOST_CONFIDENCE)))
    for comp, (fn, call) in sorted(_checked_calls(strs, rel).items()):
        if comp in named or comp in implied:
            continue
        implied.add(comp)
        out.append((comp, [], Evidence(
            method="sdk-map-implied", detail=f"{comp} of {label}: the image's code calls {fn}, which {comp} defines "
            "(the checked call's text)", location=(where.get(call.encode("ascii", "replace")) or [""])[0],
            quote=call[:120], confidence=CHECKED_CALL_CONFIDENCE)))
    for host, lib in _library_hosts(named, rel):
        if host in implied:
            continue
        implied.add(host)
        lib_paths = sorted({p for _, v in named[lib] for p in where.get(_ascii(v), [])})
        out.append((host, [], Evidence(
            method="sdk-map-implied", detail=f"{host} of {label}: the image carries {lib}, the prebuilt library {host} "
            "links and adapts", location=lib_paths[0] if lib_paths else "", quote=named[lib][0][1][:120],
            confidence=LIBRARY_HOST_CONFIDENCE)))
    return out


def candidates(view, cands: list[Candidate], pack: dict[str, Any] | None = None,
               min_features: int | None = None, extra: Iterable[Path] = ()) -> list[Candidate]:
    """SDK component sightings for ESP-IDF and Zephyr images; S2 and S3 adjust the versions of ``cands`` in place.

    ``pack``: an already loaded pack; without one the packs are loaded (the bundled one, ``FIRMBOM_SDK_MAP`` and
    ``extra``), and only when the image is an ESP-IDF or Zephyr one: the pack is large and every other scan must
    not pay for reading it."""
    family = _family_of(cands)
    if family is None:
        return []
    if min_features is None:
        min_features = int(os.environ.get(MIN_ENV, MIN_FEATURES))
    pack = pack if pack is not None else load(extra=extra)
    if not pack:
        return []
    keys = [k for k, r in pack["releases"].items() if r.get("family") == family]
    if not keys:
        return []
    strs, where = _image_strings(view)
    if not strs:
        return []
    scores: dict[str, tuple[dict[str, list[tuple[str, str]]], int]] = {}
    for key in keys:
        named, total = _match_release(pack["releases"][key], strs, min_features)
        scores[key] = (named, total)
    best_total = max(t for _, t in scores.values())
    stated = _stated_release(cands, family)
    if best_total == 0 and (stated is None or f"{family}/{stated}" not in scores):
        return []
    # no feature of any release in the image (a small Zephyr sample) but a release the image states: nothing is named
    # from features and the release is not established by the map, but what the stated release implies still holds
    versions = {k: pack["releases"][k]["release"] for k in keys}
    best = sorted((k for k in keys if scores[k][1] == best_total), key=lambda k: _version_key(versions[k]))
    best_versions = [versions[k] for k in best]
    established: str | None = None
    basis = ""
    if best_total == 0:
        pass  # nothing matched: the map agrees with no release
    elif stated is not None and stated in best_versions:
        established, basis = stated, "app descriptor or version banner agrees with the SDK map"
    elif stated is None and len(best) == 1 and len(keys) > 1:
        # nothing stated: the one release that matches best, and strictly better than every other release
        second = max((scores[k][1] for k in keys if k not in best), default=0)
        if second < best_total:
            established, basis = best_versions[0], "SDK component map (no version stated)"
    # the release range the evidence supports: every release whose match is near the best one
    near = [versions[k] for k in keys if scores[k][1] >= RANGE_SHARE * best_total]
    near = sorted(near, key=_version_key)
    rng = near[0] if len(near) == 1 else f"{near[0]}..{near[-1]}"
    if stated is not None and (best_total == 0 or stated not in best_versions) and stated in versions.values():
        rng = stated  # the image states this release; the map's best match is another one (a recorded conflict), or
        # none at all
    # the components named are those of the stated release when the pack has it (the image says which release it
    # is), otherwise those of the best-matching release
    stated_key = f"{family}/{stated}" if stated is not None and f"{family}/{stated}" in scores else None
    key = f"{family}/{established}" if established is not None else (stated_key or best[0])
    named = scores[key][0]
    mods = pack["releases"][key].get("modules") or {}
    conflict = stated_key is not None and stated not in best_versions  # the image says one release, the map another
    pack_hash = str(pack.get("sources", {}).get(key) or pack.get("pack_sha256") or "")
    vendored = (pack["releases"][key].get("vendored") or {}) if established is not None else {}
    out: list[Candidate] = []
    todo: list[tuple[str, list[tuple[str, str]], Evidence]] = []
    for comp, hits in sorted(named.items()):
        paths = sorted({p for _, v in hits for p in where.get(_ascii(v), [])})
        todo.append((comp, hits, Evidence(
            method="sdk-map", detail=f"{len(hits)} features of {comp} are unique to it in {family} {established or rng}",
            location=paths[0] if paths else "", quote=hits[0][1][:120], confidence=0.85)))
    if family == "esp-idf" and (established is not None or stated_key is not None):
        for comp, why, loc, quote, conf in _implied(view, cands, pack["releases"][key]):
            if comp not in named:
                todo.append((comp, [], Evidence(method="sdk-map-implied", detail=f"{comp} of {family} "
                                                f"{established or stated}: {why}", location=loc, quote=quote[:120],
                                                confidence=conf)))
        todo.extend(_idf_linked(cands, pack["releases"][key], named, {c for c, _h, _e in todo}, strs, where,
                                f"{family} {established or stated}"))
    if family == "zephyr" and (established is not None or stated_key is not None):
        for pattern, module in ZEPHYR_DRIVER_MODULES:
            names = sorted(s for s in strs if pattern.match(s))
            if names and module in mods and module not in named:
                todo.append((module, [], Evidence(
                    method="sdk-map-implied", detail=f"{module} of {family} {established or stated}: the image carries "
                    f"the device name {names[0].decode('ascii')} of a driver built on it", location=(
                        where.get(names[0]) or [""])[0], quote=names[0].decode("ascii"),
                    confidence=ZEPHYR_DRIVER_CONFIDENCE)))
        for devices, module, what in ZEPHYR_DEVICE_SETS:
            if (all(d in strs for d in devices) and module in mods and module not in named
                    and module not in {c for c, _h, _e in todo}):
                todo.append((module, [], Evidence(
                    method="sdk-map-implied", detail=f"{module} of {family} {established or stated}: the image carries "
                    f"{what}", location=(where.get(devices[0]) or [""])[0], quote=devices[0].decode("ascii"),
                    confidence=ZEPHYR_DRIVER_CONFIDENCE)))
        for pattern, module, what in ZEPHYR_MODULE_CONSTANTS:
            names = sorted(s for s in strs if pattern.match(s))
            if names and module in mods and module not in named and module not in {c for c, _h, _e in todo}:
                todo.append((module, [], Evidence(
                    method="sdk-map-implied", detail=f"{module} of {family} {established or stated}: the image carries "
                    f"{what}", location=(where.get(names[0]) or [""])[0], quote=names[0].decode("ascii"),
                    confidence=ZEPHYR_DRIVER_CONFIDENCE)))
        for table, module, what in ZEPHYR_MODULE_TABLES:
            if module not in mods or module in named or module in {c for c, _h, _e in todo}:
                continue
            loc = _file_with_bytes(view, table)
            if loc is not None:
                todo.append((module, [], Evidence(
                    method="sdk-map-implied", detail=f"{module} of {family} {established or stated}: the image carries "
                    f"{what}", location=loc, quote=table[:16].hex(), confidence=ZEPHYR_DRIVER_CONFIDENCE)))
    for comp, hits, ev in todo:
        # an implied component's evidence location may carry an offset (app.bin#0x20, the application descriptor);
        # its file is the part before it, so the component shares its file with the framework that holds it
        paths = sorted({p for _, v in hits for p in where.get(_ascii(v), [])}) or (
            [ev.location.split("#", 1)[0]] if ev.location else [])
        props = {"firmbom:sdk_map_pack": pack_hash, "firmbom:sdk_family": family,
                 "firmbom:sdk_features": str(len(hits)), "firmbom:sdk_component": comp}
        if not hits:
            props["firmbom:sdk_implied"] = ev.detail
        sig = _upstream_signature(comp) if family == "esp-idf" else None
        if sig is not None:
            # a vendored upstream project (wpa_supplicant, lwip, mbedtls): its own identity, never the SDK release
            out.append(Candidate(name=sig.name, version=None, type=sig.type, supplier=sig.supplier, origin=sig.origin,
                                 licenses=[sig.license] if sig.license else [], purl_type=sig.purl_type, cpe=sig.cpe,
                                 files=paths, owns_files=False, group_key=f"sig:{sig.id}", properties=props,
                                 description=sig.title, evidence=[ev]))
            continue
        # a Zephyr module (a west.yml project outside the tree) is named as its manifest names it, and takes no release
        # version: its own tag is the version (S3), a commit pin is recorded as the revision
        is_module = family == "zephyr" and comp in mods
        name = comp if family == "esp-idf" or is_module else f"zephyr-{comp.replace('/', '-')}"
        version = None if (comp in vendored or is_module) else established
        if is_module:
            props["firmbom:sdk_module_revision"] = str((mods[comp] or {}).get("revision") or "")
        if conflict:
            props["firmbom:sdk_release_conflict"] = (f"image states {stated}; the component map matches best "
                                                     f"{', '.join(best_versions)}")
        if version is not None:
            props["firmbom:version_basis"] = f"SDK release {established} component map: {basis}"
        else:
            props["firmbom:sdk_release_range"] = rng
        out.append(Candidate(
            name=name, version=version, type="library", supplier=FAMILY_SUPPLIER[family], origin=ORIGIN_OSS,
            licenses=[FAMILY_LICENCE[family]], purl_type="generic", files=paths or [], owns_files=False,
            group_key=f"{'idf-component' if family == 'esp-idf' else 'zephyr-component'}:{name}",
            properties=props, evidence=[ev]))
    out = _absorb(cands, out)
    if established is not None:
        _apply_manifest(cands + out, pack["releases"][f"{family}/{established}"], family, established, pack_hash)
    return out


def _upstream_signature(name: str):
    """The signature entry of a component directory that is a separate upstream project, or None (the framework
    detector's own rule, so both name such a component the same way)."""
    try:
        from .detectors.firmware_meta import _upstream_project
        return _upstream_project(name)
    except Exception:  # noqa: BLE001 - no signature index: the component is treated as the SDK's own
        log.debug("signature index unavailable for %s", name)
        return None


def _absorb(cands: list[Candidate], out: list[Candidate]) -> list[Candidate]:
    """A sighting of a component the framework detector already named (same group, no version yet) is the same
    component: its evidence and version basis go to that sighting, rather than a second, duplicate component.
    A sighting whose group already has a different version stays separate."""
    kept: list[Candidate] = []
    for c in out:
        same = [e for e in cands if e.group_key and e.group_key == c.group_key]
        targets = [e for e in same if e.version in (None, "", c.version)]
        if not targets or any(e.version and e.version != c.version for e in same):
            kept.append(c)
            continue
        for e in targets:
            if c.version and not e.version:
                e.version = c.version
            for k, v in c.properties.items():
                e.properties.setdefault(k, v)
            e.evidence.extend(c.evidence)
    return kept


def _apply_manifest(cands: list[Candidate], rel: dict[str, Any], family: str, release: str, pack_hash: str) -> None:
    """S3: a vendored library or Zephyr module with no version takes the one its release vendors. Never where the
    binary (any sighting) states a version for that name."""
    vendored: dict[str, dict[str, Any]] = {}
    if family == "esp-idf":
        vendored = rel.get("vendored") or {}
    else:
        for mod, info in ((rel.get("manifest") or {}).get("west_yml_modules") or {}).items():
            m = _TAG_VERSION.match(str(info.get("revision") or ""))
            if m:  # a tag revision is the module's version; a commit pin is not
                vendored[mod] = {"version": m.group(1), "source_file": "west.yml",
                                 "from": f"west.yml of {release}"}
    stated_names = {_norm(c.name) for c in cands if c.version}
    for c in cands:
        key = _norm(c.name)
        info = vendored.get(c.name) or vendored.get(key) or vendored.get(key.replace("-", "_"))
        if info is None or c.version or key in stated_names:
            continue
        c.version = info["version"]
        c.properties.setdefault("firmbom:version_basis", f"SDK manifest: {info['from']} of {family} {release}")
        c.properties.setdefault("firmbom:sdk_vendored_source", str(info.get("source_file") or ""))
        c.properties.setdefault("firmbom:sdk_map_pack", pack_hash)
        c.evidence.append(Evidence(method="sdk-map", detail=f"vendored {c.name} {info['version']} in {family} {release}",
                                   location=str(info.get("source_file") or ""), quote=f"{c.name} {info['version']}",
                                   confidence=0.7))


# --- ESP8266 SDK bundled libraries ------------------------------------------------------------------------------

ESP8266_LIBS = Path(__file__).resolve().parents[1] / "data" / "esp8266_sdk_libs.json"
ESP8266_FORMAT = "firmbom-esp8266-sdk-libs/1"
ESP8266_LINKED_CONFIDENCE = 0.8  # the SDK's own build files link the library into every application: a documented rule
ESP8266_FILL_CONFIDENCE = 0.7    # a version the release's headers state for a library the image already names
_RELEASE_TAG = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?)$")


@lru_cache(maxsize=1)
def _esp8266_table() -> dict[str, Any] | None:
    """The versions of lwIP, mbedTLS, axTLS and FreeRTOS that each ESP8266 SDK release states (``data/esp8266_sdk_libs.json``)."""
    import json

    try:
        doc = json.loads(ESP8266_LIBS.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("ESP8266 SDK library table unreadable: %s", exc)
        return None
    if not isinstance(doc, dict) or doc.get("format") != ESP8266_FORMAT or not isinstance(doc.get("families"), dict):
        log.warning("ESP8266 SDK library table has an unknown format")
        return None
    return doc


def _esp8266_release(sdk: list[Candidate]) -> str | None:
    """The SDK release the sightings of one SDK family establish: the version they state, when it is one release.

    An ESP8266 RTOS SDK v3 image states its release as ``git describe`` of the SDK in the application descriptor
    (``firmbom:idf_version``): "v3.4" is the release, "v3.4-12-g1a2b3c4" and "v3.4-dirty" are not (a build of some other
    tree), and any such sighting of the family leaves the release unestablished. Sightings that state different
    releases establish none."""
    releases: set[str] = set()
    for c in sdk:
        raw = c.properties.get("firmbom:idf_version")
        if raw is not None:
            m = _RELEASE_TAG.match(str(raw).strip())
            if m is None:
                return None
            releases.add(m.group(1))
        elif c.version:
            releases.add(c.version.lstrip("v"))
    return next(iter(releases)) if len(releases) == 1 else None


def esp8266_bundled(cands: list[Candidate]) -> list[Candidate]:
    """The libraries an established ESP8266 SDK release bundles, with the versions its source states.

    Only for an ESP8266 NONOS or RTOS SDK sighting whose release is in the table. A library that the image names itself
    (its own signature or any other detector) keeps its string evidence: it is never sighted twice, and a version the
    strings state is never replaced; one that the strings leave without a version takes the release's, with the basis
    recorded. A library the SDK links into every application (the table's ``linked``: lwIP, and FreeRTOS in the RTOS SDK)
    that no detector named is added with the release's version. A library the release does not bundle with a stated
    version, wpa_supplicant above all (no release states its version), is not named."""
    table = _esp8266_table()
    if not table:
        return []
    out: list[Candidate] = []
    for family, fam in sorted(table["families"].items()):
        sdk = [c for c in cands if c.name == family]
        release = _esp8266_release(sdk) if sdk else None
        rel = (fam.get("releases") or {}).get(release) if release else None
        if not rel:
            continue
        files = sorted({f for c in sdk for f in c.files})
        linked = set((rel.get("linked") or {}).get("libs") or ())
        for lib, info in sorted((rel.get("libs") or {}).items()):
            # the library in this SDK image's files: the same library in another image of the scan is another sighting
            same = [c for c in cands + out if (_norm(c.name) == _norm(lib) or c.group_key == f"sig:{lib}")
                    and (not c.files or set(c.files) & set(files))]
            if any(c.version for c in same):
                continue  # the strings state a version: that is the evidence
            basis = f"SDK release {release} manifest: {info['from']}"
            props = {"firmbom:version_basis": basis, "firmbom:sdk_vendored_source": str(info.get("source_file") or ""),
                     "firmbom:sdk_family": family, "firmbom:sdk_release": release}
            if same:
                for c in same:
                    c.version = info["version"]
                    for k, v in props.items():
                        c.properties.setdefault(k, v)
                    c.evidence.append(Evidence(method="sdk-bundled", detail=f"{lib} {info['version']} is bundled by "
                                               f"{family} {release}", location=str(info.get("source_file") or ""),
                                               quote=f"{lib} {info['version']}", confidence=ESP8266_FILL_CONFIDENCE))
                continue
            sig = _upstream_signature(lib) if lib in linked else None
            if sig is None:
                continue  # not linked into every application, or no identity to give it: only named by its own strings
            out.append(Candidate(
                name=sig.name, version=info["version"], type=sig.type, supplier=sig.supplier, origin=sig.origin,
                licenses=[sig.license] if sig.license else [], purl_type=sig.purl_type, cpe=sig.cpe, files=files,
                owns_files=False, group_key=f"sig:{sig.id}", description=sig.title,
                properties={**props, "firmbom:embedded": "true",
                            "firmbom:presence_basis": str(rel["linked"].get("basis") or "")},
                evidence=[Evidence(method="sdk-bundled", detail=f"{lib} {info['version']} is bundled by {family} "
                                   f"{release} and linked into every application of it", location=str(
                                       info.get("source_file") or ""), quote=f"{lib} {info['version']}",
                                   confidence=ESP8266_LINKED_CONFIDENCE)]))
    return out