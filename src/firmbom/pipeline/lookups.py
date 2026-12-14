"""The release lookups the scan runs after the detectors, in order (plan step 4.1).

A lookup asks something the image itself does not say (a release's file list, an SDK's component map) about the
sightings so far, and returns new sightings. It never changes the sightings it was given. One that raises is
recorded in the scan's errors under its ``name`` and the scan goes on without it (the scan is then partial).

To add one: a function ``(view, candidates, config) -> list[Candidate]`` and an entry in ``LOOKUPS``, at the place
in the order it needs (each sees what the ones before it added).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable

from .config import ScanConfig

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Lookup:
    name: str  # where a failure is recorded (errors[].where)
    failure: str  # the log message of a failure
    fn: Callable[[Any, list, ScanConfig], list]


def _openwrt(view: Any, cands: list, config: ScanConfig) -> list:
    # OpenWrt images that state their release: the official feed's file list names the package of each ELF file
    # (after the owners above, which it leaves alone; it never replaces a stated version)
    from ..analyze import openwrt_index as owi
    return owi.candidates(view, cands, owi.load(extra=config.openwrt_packs or ()))


def _alpine(view: Any, cands: list, config: ScanConfig) -> list:
    # Alpine images that state their release: the branch's file list names the package of each ELF file whose
    # content is the listed build's (same rules as the OpenWrt list)
    from ..analyze import alpine_index as api
    return api.candidates(view, cands)


def _sdk_map(view: Any, cands: list, config: ScanConfig) -> list:
    # ESP-IDF and Zephyr images: the SDK's own components, by the features its release archives make unique
    # (after the framework and vendored signatures, whose versions it may fill in: S2 and S3)
    from ..analyze import sdk_map as smap
    return smap.candidates(view, cands, extra=config.sdk_packs or ())


def _esp8266(view: Any, cands: list, config: ScanConfig) -> list:
    # ESP8266 NONOS / RTOS SDK images that state their release: the libraries that release bundles (lwIP, FreeRTOS,
    # mbedTLS, axTLS) at the versions its headers state
    from ..analyze import sdk_map as smap
    return smap.esp8266_bundled(cands)


LOOKUPS: tuple[Lookup, ...] = (
    Lookup("openwrt index", "OpenWrt file-list lookup failed", _openwrt),
    Lookup("alpine index", "Alpine file-list lookup failed", _alpine),
    Lookup("sdk map", "SDK map lookup failed", _sdk_map),
    Lookup("esp8266 sdk libraries", "ESP8266 SDK bundled libraries failed", _esp8266),
)


def run_lookups(view: Any, cands: list, errors: list[dict[str, Any]], config: ScanConfig) -> None:
    """Each lookup in order, adding its sightings to ``cands``; a failure is logged and recorded in ``errors``."""
    for lk in LOOKUPS:
        try:
            cands.extend(lk.fn(view, cands, config))
        except Exception as e:  # noqa: BLE001 - recorded: the scan goes on without this evidence
            log.exception(lk.failure)
            errors.append({"where": lk.name, "error": f"{type(e).__name__}: {e}"[:500]})
