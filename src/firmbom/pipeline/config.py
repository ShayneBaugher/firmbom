"""ScanConfig: every option a scan takes, in one value (``scan(image, workdir, config=ScanConfig(...))``).

The fields are ``scan``'s keyword options, with the same names and defaults (tests/test_scan_config.py keeps the
two in step). A config is a plain value: build it once (the CLI from its arguments, a tool from its own settings)
and pass it on; ``replace(config, ...)`` gives a variant.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

from ..extract.base import Limits


@dataclass(frozen=True)
class ScanConfig:
    limits: Limits | None = None
    keep_work: bool = True
    isolate: bool = True
    known_files: dict[str, Any] | None = None  # a firmbom-known-files/1 mapping
    debuginfod: list[str] | None = None  # debuginfod server URLs
    debuginfod_cache: Path | None = None
    exclude: tuple[Path, ...] = ()  # paths not to scan (the output directory)
    deep_extract: bool = False
    openwrt_packs: list[Path] | None = None
    sdk_packs: list[Path] | None = None
    analyst_identities: dict[str, Any] | None = None
    known_packs: list | None = None  # kbpack.Pack objects
    code_packs: list[Path] | None = None
    no_code_pack: bool = False
    pack_dir: Path | None = None  # the pack store (default: packs.default_dir())
    no_packs: bool = False
    known_paths: list[Path] | None = None  # the --known-files paths, for the record
    dump_candidates: Path | None = None
    replay_candidates: Path | None = None  # firmbom dev compose: label these saved sightings instead
    yara_rules: list[Path] | None = None

    def options(self) -> dict[str, Any]:
        """The keyword options ``scan`` takes, from this config."""
        return {f.name: getattr(self, f.name) for f in fields(self)}
