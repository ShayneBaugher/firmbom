"""Applicability: does a matched vulnerability really apply to this image?

Each finding is put through the checks of four layers, in order:

  relevant      the vulnerable version is the one shipped
  environment   the vulnerability can exist on this platform
  built         the vulnerable code is compiled into the shipped binary
  configured    the vulnerable feature is switched on by the shipped configuration

A check answers with a :class:`Step`: it applies, it does not apply, or unknown, with a sentence a reviewer can
verify and the evidence it rests on. The rules every check keeps:

  * "does not apply" only on positive evidence of absence; anything else is "unknown", which changes nothing;
  * a check states its preconditions and answers "unknown" when one fails;
  * no code per vulnerability: what is specific to one CVE is data in the vulnerability database.

:func:`run` is the only entry point. :mod:`firmbom.applic.decide` is the only place a verdict is derived.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Callable

from .decide import decide
from .model import Facts, Step

# off       no check runs
# config    the kernel configuration check only (what firmbom did before this package)
# standard  the checks whose verdicts rest on direct evidence in the image: the default
# all       every check, and the reachability signals
MODES = ("off", "config", "standard", "all")

Check = Callable[[sqlite3.Connection, list, Facts], dict[int, Step]]


def _checks(mode: str) -> list[Check]:
    from .checks import kernel_config
    if mode == "off":
        return []
    checks: list[Check] = [kernel_config.check]
    if mode in ("standard", "all"):
        from .checks import STANDARD
        checks += STANDARD
    if mode == "all":
        from .checks import EXTRA
        checks += EXTRA
    return checks


def run(con: sqlite3.Connection, findings: list, facts: Facts, mode: str = "standard",
        trust_configured: bool = False) -> dict[str, Any]:
    """Run the checks of ``mode`` over ``findings``: each finding gains its steps (``applicability``) and, when a
    trusted step rules it out, its VEX ``analysis``. Returns counts per check for the summary."""
    if mode not in MODES:
        raise ValueError(f"applicability mode {mode!r}: expected one of {', '.join(MODES)}")
    stats: dict[str, int] = {}
    for check in _checks(mode):
        steps = check(con, findings, facts)
        for i in sorted(steps):
            st = steps[i]
            findings[i].applicability.append(st.to_dict())
            if st.result == "does_not_apply":
                stats[st.check] = stats.get(st.check, 0) + 1
    if mode != "off":  # "off": a raw assessment, no automatic verdict of any kind
        for f in findings:
            decide(f, trust_configured)
    out: dict[str, Any] = {"mode": mode, "ruled_out": dict(sorted(stats.items()))}
    if mode == "all":
        from .signals import attach
        out["with_signals"] = attach(findings, facts)
    return out


__all__ = ["Facts", "Step", "run", "MODES"]


def assess(con: sqlite3.Connection, findings: list, subjects: list, facts: Facts | None,
           kernel_configs: list[dict] | None, mode: str = "standard", trust_configured: bool = False) -> dict[str, Any]:
    """The applicability step of ``vulns.match.match_all`` (its ``assess`` parameter): the scan's facts, scoped to
    the subjects, and every check ``mode`` selects run over the findings (see ``run``)."""
    if facts is None:
        facts = Facts()
    # An unscoped kernel config, export table or module list cannot establish that code is absent from another
    # image: with independent images (subjects carry their image) none of them decides
    if any(s.image for s in subjects):
        facts.kernel_configs = []
        facts.kernel_symbols = []
        facts.kernel_module_files = {}
    elif not facts.kernel_configs:
        facts.kernel_configs = list(kernel_configs or [])
    from .checks.kernel_config import module_stem
    facts.kernel_modules |= {module_stem(s.name) for s in subjects
                             if s.name.lower().startswith(("kmod-", "kernel-module-"))
                             or s.name.lower().endswith(".ko")}
    return run(con, findings, facts, mode, trust_configured)


def match_all(*args: Any, **kw: Any) -> dict[str, Any]:
    """``vulns.match.match_all`` with the applicability checks (``assess``): what a scan and ``firmbom vulns`` run."""
    from ..vulns.match import match_all as _match_all
    kw.setdefault("assess", assess)
    return _match_all(*args, **kw)
