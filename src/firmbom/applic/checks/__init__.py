"""The checks. ``kernel_config`` is on by default; EXTRA holds the checks that run with ``--applicability=all``
until each has passed its gate (docs/APPLICABILITY_PLAN.md) and joins the default set."""

from __future__ import annotations

from . import kernel_exports

EXTRA: list = [kernel_exports.check]
