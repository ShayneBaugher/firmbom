"""The one place a finding's VEX analysis is derived from its applicability steps.

Precedence, highest first:
  1. a statement the user or the build supplied (``--vex``, Yocto and Buildroot records): applied after this
     module by ``vulns.vex.apply_vex`` and always wins;
  2. the first step that says "does not apply" in a trusted layer, unless another step of the same check family
     contradicts it: the default platform verdict of vulns.match ("platform-and") and the env-table check
     ("platform") disagreeing leaves the finding open, with a "platform-conflict" step recording both;
  3. nothing: the finding stays affected.

Applicability "off" derives nothing: no automatic verdict is made, whatever steps a finding carries.

The "configured" layer is trusted only on request: a device owner can change configuration after release, so
"not affected as configured" is recorded on the step and does not take the finding out of the counts by default.
"""

from __future__ import annotations

from typing import Any

TRUSTED = ("relevant", "environment", "built")
PLATFORM = "platform"  # the env-table check (checks.environment.PLATFORM)
PLATFORM_DEFAULT = "platform-and"  # the default platform verdict recorded by vulns.match
_PLATFORM_CHECKS = (PLATFORM, PLATFORM_DEFAULT)


def decide(finding: Any, trust_configured: bool = False) -> None:
    if finding.analysis is not None:  # a statement supplied before the checks: it stands
        return
    layers = TRUSTED + (("configured",) if trust_configured else ())
    steps = finding.applicability
    for st in steps:
        if st["result"] != "does_not_apply" or st["layer"] not in layers:
            continue
        if st.get("check") in _PLATFORM_CHECKS:
            other = next((o for o in steps if o.get("check") in _PLATFORM_CHECKS and o["result"] == "applies"), None)
            if other is not None:
                steps.append({"layer": "environment", "check": "platform-conflict", "result": "unknown",
                              "detail": f"platform evidence disagrees: {st['detail']}; but {other['detail']}"})
                continue
        finding.analysis = {"state": "not_affected", "justification": st["justification"], "detail": st["detail"]}
        break
