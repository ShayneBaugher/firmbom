"""The one place a finding's VEX analysis is derived from its applicability steps.

Precedence, highest first:
  1. a statement the user or the build supplied (``--vex``, Yocto and Buildroot records): applied after this
     module by ``vulns.vex.apply_vex`` and always wins;
  2. the first step that says "does not apply" in a trusted layer;
  3. nothing: the finding stays affected.

The "configured" layer is trusted only on request: a device owner can change configuration after release, so
"not affected as configured" is recorded on the step and does not take the finding out of the counts by default.
"""

from __future__ import annotations

from typing import Any

TRUSTED = ("relevant", "environment", "built")


def decide(finding: Any, trust_configured: bool = False) -> None:
    layers = TRUSTED + (("configured",) if trust_configured else ())
    for st in finding.applicability:
        if st["result"] == "does_not_apply" and st["layer"] in layers:
            finding.analysis = {"state": "not_affected", "justification": st["justification"], "detail": st["detail"]}
            return
