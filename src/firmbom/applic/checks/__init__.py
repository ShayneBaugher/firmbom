"""The checks. ``kernel_config`` is on by default; EXTRA holds the checks that run with ``--applicability=all``
until each has passed its gate (docs/APPLICABILITY_PLAN.md) and joins the default set."""

from __future__ import annotations

from . import environment, kernel_exports

EXTRA: list = [environment.check_platform, environment.check_kernel_arch, kernel_exports.check]
