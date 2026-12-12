"""The checks. ``kernel_config`` always runs (unless off). STANDARD joins it by default: checks whose verdicts
rest on direct evidence in the image (owner's decision of 2026-12-05, after the oracle runs in
docs/APPLICABILITY_RESULTS.md). EXTRA runs only with ``--applicability=all``: the NVD platform conditions, and
the shipped configuration, whose verdicts are not counted unless trusted."""

from __future__ import annotations

from . import build_features, environment, kernel_exports, patch_presence, runtime_config

STANDARD: list = [environment.check_kernel_arch, kernel_exports.check, build_features.check, patch_presence.check]
EXTRA: list = [environment.check_platform, runtime_config.check]
