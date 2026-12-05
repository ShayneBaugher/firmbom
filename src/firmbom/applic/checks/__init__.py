"""The checks. ``kernel_config`` is on by default; EXTRA holds the checks that run with ``--applicability=all``
until each has passed its gate (docs/APPLICABILITY_PLAN.md) and joins the default set."""

from __future__ import annotations

from . import build_features, environment, kernel_exports, runtime_config

EXTRA: list = [environment.check_platform, environment.check_kernel_arch, kernel_exports.check, build_features.check,
               runtime_config.check]
