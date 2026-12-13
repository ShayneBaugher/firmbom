"""Corpus D matching rules (independent of firmbom).

Name rule (``canonical``)
  A name is normalised (lower case; ``_``, ``.``, space -> ``-``), then mapped through ``ALIASES`` to a canonical
  module key. Several spellings of one upstream project share a key: ``mbed-tls`` and ``mbedtls``, ``zephyr-rtos``
  and ``zephyr``, ``freertos-kernel`` and ``freertos``, ``nrfx`` and the Nordic HAL module ``hal_nordic``. A name
  with no alias maps to itself. The alias table is the one documented in the scorer detail.

Toolchain runtime (``is_toolchain``)
  C libraries and compiler runtimes (newlib, picolibc, libgcc, compiler-rt, ...) are neutral: a firmbom component
  with such a name is in neither the wrong count nor the denominator, because the build manifest does not list the
  toolchain as a module (``west spdx`` lists the Zephyr modules; ESP-IDF's SBOM lists the components).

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
# esp-idf-sbom names IDF's TLSF allocator by its submodule path (submodule-heap-tlsf, espressif/tlsf); its upstream
# name is tlsf
_alias("heap-tlsf", "tlsf", "espressif-tlsf")
# ESP-IDF prebuilt libraries named by their upstream repository (tools/build_sdk_maps.py, from .gitmodules)
_alias("bt-controller/lib-esp32", "esp32-bt-lib")
_alias("bt-controller/lib-esp32c2/esp32c2-bt-lib", "esp32c2-bt-lib")
_alias("bt-controller/lib-esp32c3-family", "esp32c3-bt-lib")
_alias("bt-controller/lib-esp32c5/esp32c5-bt-lib", "esp32c5-bt-lib")
_alias("bt-controller/lib-esp32c6/esp32c6-bt-lib", "esp32c6-bt-lib")
_alias("bt-controller/lib-esp32h2/esp32h2-bt-lib", "esp32h2-bt-lib")
_alias("bt-esp-ble-mesh/lib/lib", "esp-ble-mesh-lib")
_alias("esp-wifi-lib", "esp32-wifi-lib")
_alias("openthread-lib", "esp-thread-lib")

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
    return norm(name) in NEUTRAL_RUNTIME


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


PRESENCE_VIEWS = ("headline", "elf")


def module_presence(module: dict, view: str) -> str:
    """Presence of one truth module in a view: yes, no or unknown. A truth without presence is unknown everywhere."""
    state = (module.get("present") or {}).get(view)
    return state if state in ("yes", "no", "unknown") else "unknown"


def match_components(truth_modules: list[dict], components: list[dict], view: str = "headline") -> dict:
    """Score one item against the modules present in one view.

    truth_modules: [{"name", "version", "commit", "present": {"headline", "elf"}}]; components: [{"name", "version"}]
    from scan.json. Presence is per canonical key: a key is yes when any of its manifest modules is yes, unknown when
    none is yes and one is unknown, and no when every module with that key is no.
    Returns the counts behind the metrics:
      found / total           keys in the view's denominator (yes or unknown) that are reported / that exist
                              (D.module_recall = found / total)
      found_all / total_all   the same over every manifest key (D.module_recall_build)
      wrong                   distinct reported keys (not neutral) that contradict the manifest: version contradicts,
                              the key is not a truth module, or the key's presence in this view is no
      answered                distinct reported keys that are not neutral (wrong_rate denominator)
      yes / no / unknown      key counts by presence
      missing                 keys in the denominator that are not reported (full list)
      excluded                keys whose presence is no: [{"key", "basis"}]
      per_module              [{"key","found","presence"}]; wrong_examples: every wrong claim with its why
    """
    tkeys: dict[str, dict] = {}
    tversions: dict[str, list[str]] = {}  # every version the manifest gives a key (an IDF wrapper component and the
    kstates: dict[str, set[str]] = {}     # library it wraps share one: component-mbedtls v5.4.5, mbed_tls 3.6.7)
    kbasis: dict[str, list[str]] = {}
    for m in truth_modules:
        k = canonical(m["name"])
        if not k:
            continue
        # neutral on the manifest side as on the reported side: toolchain runtime (a reported newlib is ignored, so a
        # manifest newlib cannot be found) and the application's own code (role set by corpora/_d_presence.py)
        if k in NEUTRAL_RUNTIME or m.get("role") == "application":
            continue
        if k not in tkeys:
            tkeys[k] = m
        v = m.get("version") or ""
        if v and v not in tversions.setdefault(k, []):
            tversions[k].append(v)
        kstates.setdefault(k, set()).add(module_presence(m, view))
        if module_presence(m, view) == "no":
            kbasis.setdefault(k, []).append(f"{m['name']}: {(m.get('presence_basis') or 'no evidence text')}")
    kstate: dict[str, str] = {}
    for k, states in kstates.items():
        kstate[k] = "yes" if "yes" in states else ("unknown" if "unknown" in states else "no")
    reported: dict[str, list[str]] = {}
    for c in components:
        name = c.get("name") or ""
        if not norm(name) or is_toolchain(name):
            continue
        if (c.get("type") or "") == "cryptographic-asset":
            continue  # CBOM entries (algorithms, certificates) are inventory, not claimed modules: neutral
        k = canonical(name)
        reported.setdefault(k, []).append(c.get("version") or "")
    wrong_examples = []
    wrong = 0
    for k, versions in sorted(reported.items()):
        if k not in tkeys:
            wrong += 1
            wrong_examples.append({"key": k, "reported": versions[:3], "why": "not in manifest"})
            continue
        if kstate[k] == "no":
            wrong += 1
            wrong_examples.append({"key": k, "reported": versions[:3], "why": "claims a component the image does not "
                                                                             "contain",
                                   "presence": "no", "basis": kbasis.get(k, [""])[0]})
            continue
        tvs = tversions.get(k) or [""]
        tv = tvs[0] if len(tvs) == 1 else ", ".join(tvs)
        # a reported version is judged against the manifest version it fits best (match > unknown > contradict)
        rank = {"match": 0, "unknown": 1, "contradict": 2}
        verdicts = [min((version_verdict(v, t) for t in tvs), key=rank.__getitem__) for v in versions if v]
        if "match" in verdicts or not verdicts:
            verdict = "match" if "match" in verdicts else "unknown"
        elif all(v == "contradict" for v in verdicts):
            verdict = "contradict"
        else:
            verdict = "unknown"
        if verdict == "contradict":
            wrong += 1
            wrong_examples.append({"key": k, "reported": versions[:3], "truth": tv, "why": "version contradicts"})
    in_den = [k for k in tkeys if kstate[k] in ("yes", "unknown")]
    found = [k for k in in_den if k in reported]
    per_module = []
    for k in sorted(tkeys):
        per_module.append({"key": k, "found": k in reported, "presence": kstate[k],
                           "truth_version": tkeys[k].get("version", "")})
    counts = {s: sum(1 for k in tkeys if kstate[k] == s) for s in ("yes", "no", "unknown")}
    return {"found": len(found), "total": len(in_den),
            "found_all": sum(1 for k in tkeys if k in reported), "total_all": len(tkeys),
            "wrong": wrong, "answered": len(reported), "view": view,
            "yes": counts["yes"], "no": counts["no"], "unknown": counts["unknown"],
            "missing": sorted(k for k in in_den if k not in reported),
            "excluded": [{"key": k, "basis": "; ".join(kbasis.get(k, []))} for k in sorted(tkeys)
                         if kstate[k] == "no"],
            "key_state": kstate,
            "per_module": per_module, "wrong_examples": wrong_examples}
