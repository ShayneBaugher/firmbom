"""Corpus D matching rules (independent of firmbom).

Name rule (``canonical``)
  A name is normalised (lower case; ``_``, ``.``, space -> ``-``), then mapped through ``ALIASES`` to a canonical
  module key. Several spellings of one upstream project share a key: ``mbed-tls`` and ``mbedtls``, ``zephyr-rtos``
  and ``zephyr``, ``freertos-kernel`` and ``freertos``, ``nrfx`` and the Nordic HAL module ``hal_nordic``. A name
  with no alias maps to itself. The alias table is the one documented in the scorer detail.

Toolchain runtime (``is_toolchain``)
  C libraries and compiler runtimes (newlib, picolibc, libgcc, compiler-rt, ...) are neutral: a firmbom component
  with such a name is in neither the wrong count nor the denominator, because the build manifest does not list the
  toolchain as a module (``west spdx`` lists the Zephyr modules; ESP-IDF's SBOM lists the components). Where a
  manifest does list one (esp-idf-sbom's ``component-newlib``, ``toolchain-xtensa-esp-elf``) it is neutral there
  too, so the two sides agree. The application component ``main`` and the ``partition_table`` (data) are neutral
  on both sides as well (``NEUTRAL_KEYS``).

Linked modules
  Recall is over the manifest modules linked into the ELF (``linked`` not False; corpora/_d_truth.py decides it
  for ESP-IDF from the ELF's compile units and marker symbols). Recall over every manifest module is kept as a
  secondary figure.

Cryptographic assets
  Components of type ``cryptographic-asset`` (CBOM algorithm and certificate entries such as AES, SHA-256 or a
  root CA) are neutral, as in corpus C: they describe what the image contains, not a claimed module.

Version verdict (``version_verdict``)
  ``match``      both sides have the same dotted numeric version (a leading ``v`` and a trailing build suffix ignored);
  ``contradict`` both have a dotted numeric version and they differ;
  ``unknown``    one side has no dotted version (a commit hash, nothing), or firmbom gives a shorter version that is a
                 prefix of the truth (``3.7`` against ``3.7.2``): not comparable, so it cannot be wrong.
"""

from __future__ import annotations

import re

NEUTRAL_RUNTIME = {
    "newlib", "newlib-nano", "picolibc", "libgcc", "libgcc-eh", "libstdc++", "compiler-rt", "libc", "libm",
    "gcc", "libatomic", "libgloss", "nano",
}

ALIASES: dict[str, str] = {}


def _alias(key: str, *names: str) -> None:
    for n in names:
        ALIASES[n] = key


_alias("zephyr", "zephyr", "zephyr-rtos", "zephyrproject", "zephyr-project", "zephyr-kernel")
_alias("mbedtls", "mbedtls", "mbed-tls", "mbed-crypto", "polarssl")
_alias("freertos-kernel", "freertos-kernel", "freertos", "freertos-rtos")
_alias("cmsis", "cmsis", "cmsis-core", "cmsis-5", "cmsis-6", "arm-cmsis")
_alias("hal_nordic", "hal-nordic", "nrfx", "nrf5-sdk", "nordic-nrfx", "nrf-hal", "nordic-hal")
_alias("hal_espressif", "hal-espressif", "esp-hal", "espressif-hal", "esp-hal-espressif")
_alias("littlefs", "littlefs", "littlefs-lib", "little-fs")
_alias("fatfs", "fatfs", "fatfs-lib", "elm-chan-fatfs", "chan-fatfs")
_alias("tinycrypt", "tinycrypt", "tinycrypt-lib")
_alias("lvgl", "lvgl", "light-and-versatile-graphics-library")
_alias("segger", "segger", "segger-rtt", "rtt", "segger-rtt-lib")
_alias("mcuboot", "mcuboot", "mcu-boot")
_alias("openthread", "openthread", "open-thread")
_alias("lwip", "lwip", "lightweight-ip")
_alias("nimble", "nimble", "apache-nimble", "mynewt-nimble")

# ESP-IDF components are named as in the IDF (esp-wifi, mbedtls, lwip, freertos, ...); esp-idf-sbom names them the
# same way, so only the spelling pairs above are aliased for that family. Everything else is compared after norm().


def norm(name: str | None) -> str:
    return re.sub(r"[\s_.]+", "-", (name or "").strip().lower()).strip("-")


def canonical(name: str | None) -> str:
    n = norm(name)
    if not n:
        return ""
    # esp-idf-sbom names IDF's own components "component-<name>" and its libraries "submodule-<path>"
    for prefix in ("component-", "submodule-"):
        if n.startswith(prefix) and len(n) > len(prefix):
            n = n[len(prefix):]
            break
    if n in ALIASES:
        return ALIASES[n]
    # ``libxyz`` is ``xyz`` for the purpose of names (libmbedcrypto -> mbedcrypto); exact keys only
    return n


def is_toolchain(name: str | None) -> bool:
    """Toolchain runtime, by its own name or as a manifest component (``component-newlib``), or the toolchain
    itself (esp-idf-sbom's ``toolchain-xtensa-esp-elf``)."""
    n, k = norm(name), canonical(name)
    return n in NEUTRAL_RUNTIME or k in NEUTRAL_RUNTIME or k.startswith("toolchain-")


# Neither credited nor penalised, in the manifest and among reported components alike: the application's own
# component (ESP-IDF names it ``main``) and the partition table (data, not code).
NEUTRAL_KEYS = {"main", "partition-table"}


def is_neutral(name: str | None) -> bool:
    return is_toolchain(name) or canonical(name) in NEUTRAL_KEYS


_NUM = re.compile(r"^v?(\d+(?:\.\d+)*)")


def dotted(v: str | None) -> str:
    """The leading dotted numeric part of a version ('v3.7.2-rc1' -> '3.7.2'); '' when there is none."""
    m = _NUM.match((v or "").strip())
    return m.group(1) if m else ""


def version_verdict(firmbom_version: str | None, truth_version: str | None) -> str:
    fv, tv = dotted(firmbom_version), dotted(truth_version)
    if not fv or not tv:
        return "unknown"
    if fv == tv:
        return "match"
    if tv.startswith(fv + ".") or tv == fv:
        return "unknown"  # firmbom gives a less precise version than the manifest
    return "contradict"


def match_components(truth_modules: list[dict], components: list[dict]) -> dict:
    """Score one item.

    truth_modules: [{"name", "version", "commit"}]; components: [{"name", "version"}] from scan.json.
    Returns the counts behind both metrics:
      found            linked truth modules whose canonical key appears among the reported components (recall
                       numerator)
      total            linked truth modules (recall denominator): neutral modules out, ``linked`` False out
      found_all/total_all  the same over every non-neutral manifest module, linked or not (secondary)
      wrong            distinct reported keys (not neutral) that contradict the manifest: version contradicts, or
                       the key is not a truth module at all
      answered         distinct reported keys that are not neutral (wrong_rate denominator)
      per_module       [{"key","found","verdict"}] and wrong_examples for the detail
    """
    tkeys: dict[str, dict] = {}
    for m in truth_modules:
        k = canonical(m["name"])
        if k and k not in tkeys and not is_neutral(m["name"]):
            tkeys[k] = m
    # a module marked not linked into the ELF (``linked`` False, see corpora/_d_truth.idf_module_linked) is not
    # scored for recall; a report of it is judged against the manifest like any other (it is listed there)
    linked = {k for k, m in tkeys.items() if m.get("linked") is not False}
    reported: dict[str, list[str]] = {}
    for c in components:
        name = c.get("name") or ""
        if not norm(name) or is_neutral(name):
            continue
        if (c.get("type") or "") == "cryptographic-asset":
            continue  # CBOM entries (algorithms, certificates) are inventory, not claimed modules: neutral
        k = canonical(name)
        reported.setdefault(k, []).append(c.get("version") or "")
    found = [k for k in tkeys if k in reported]
    wrong_examples = []
    wrong = 0
    per_module = []
    for k, versions in sorted(reported.items()):
        if k not in tkeys:
            wrong += 1
            wrong_examples.append({"key": k, "reported": versions[:3], "why": "not in manifest"})
            continue
        tv = tkeys[k].get("version") or ""
        verdicts = [version_verdict(v, tv) for v in versions if v]
        if "match" in verdicts or not verdicts:
            verdict = "match" if "match" in verdicts else "unknown"
        elif all(v == "contradict" for v in verdicts):
            verdict = "contradict"
        else:
            verdict = "unknown"
        if verdict == "contradict":
            wrong += 1
            wrong_examples.append({"key": k, "reported": versions[:3], "truth": tv, "why": "version contradicts"})
    for k in sorted(tkeys):
        per_module.append({"key": k, "found": k in reported, "linked": k in linked,
                           "truth_version": tkeys[k].get("version", "")})
    return {"found": sum(1 for k in found if k in linked), "total": len(linked),
            "found_all": len(found), "total_all": len(tkeys),
            "wrong": wrong, "answered": len(reported),
            "per_module": per_module, "wrong_examples": wrong_examples}
