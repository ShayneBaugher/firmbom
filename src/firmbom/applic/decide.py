"""The one place a finding's VEX analysis is derived from its applicability steps.

Precedence, highest first:
  1. a statement the user or the build supplied (``--vex``, Yocto and Buildroot records): applied after this
     module by ``vulns.vex.apply_vex`` and always wins;
  2. the first step that says "does not apply" in a trusted layer;
     a verdict already on the finding (the default platform verdict of vulns.match) is kept, and a platform step
     that disagrees with it is recorded on the finding as a "platform-conflict" step;
  3. nothing: the finding stays affected.

The "configured" layer is trusted only on request: a device owner can change configuration after release, so
"not affected as configured" is recorded on the step and does not take the finding out of the counts by default.
"""

from __future__ import annotations

from typing import Any

TRUSTED = ("relevant", "environment", "built")
PLATFORM = "platform"  # the env-table check (checks.environment.PLATFORM)


def decide(finding: Any, trust_configured: bool = False) -> None:
    layers = TRUSTED + (("configured",) if trust_configured else ())
    # a verdict already on the finding is the default platform verdict (vulns.match, the platform halves of AND
    # configurations): it stands, and the checks only add evidence
    preset = finding.analysis is not None
    for st in finding.applicability:
        if st["result"] == "does_not_apply" and st["layer"] in layers:
            if not preset:
                finding.analysis = {"state": "not_affected", "justification": st["justification"], "detail": st["detail"]}
            break
    if preset:
        for st in finding.applicability:
            if st.get("check") == PLATFORM and st["result"] == "applies":
                finding.applicability.append({
                    "layer": "environment", "check": "platform-conflict", "result": "unknown",
                    "detail": f"the default platform verdict stands ({finding.analysis['detail']}); the env-table "
                              f"check finds the image on a listed platform: {st['detail']}"})
                break
