"""Patch presence: the fix for a CVE is in the shipped library, or it is not, by the machine code of the functions the
fix changed.

The detector (``firmbom.analyze.detectors.patch_presence``) records one decision per library file and fix update in
``facts.patch_presence``. This check gives each CVE finding of a component that owns such a file the step:

* ``fix_present``: "does not apply" in the ``built`` layer, justification ``code_not_present``;
* ``affected``: "applies" (the vulnerable code is present; the verdict is unchanged);
* ``possibly_affected`` and ``unknown``: "unknown" (changes nothing).

Preconditions, else nothing is said:
  * the finding comes from the upstream identity (NVD or another non-distribution source). A finding that a
    distribution's own record matched (an OSV ecosystem such as ``Debian:12``) is the exact package version and
    beats any fingerprint: it is not judged here;
  * the file is one the scan read and decoded, and the fix update is one the pack names for this CVE.

Two files of one component that disagree give "unknown", never a verdict.
"""

from __future__ import annotations

from ...analyze import patch_presence as pp
from ..model import Facts, Step

NAME = "patch-presence"


def _step(hits: list[tuple[str, dict]]) -> Step:
    decisions = {rec["decision"] for _p, rec in hits}
    evidence = tuple(("file", p) for p in sorted({p for p, _r in hits})) + tuple(
        ("patch-entry", rec["entry"]) for _p, rec in sorted(hits, key=lambda x: x[1]["entry"]))
    details = "; ".join(sorted({f"{rec['entry']}: {rec['detail']}" for _p, rec in hits}))
    if len(decisions) > 1:
        return Step("built", NAME, "unknown", "the files of this component disagree on the fix: " + details,
                    evidence=evidence)
    dec = decisions.pop()
    if dec == pp.FIX_PRESENT:
        return Step("built", NAME, "does_not_apply",
                    "the functions the fix changed are in their fixed form in the shipped binary (" + details + ")",
                    justification="code_not_present", evidence=evidence)
    if dec == pp.AFFECTED:
        return Step("built", NAME, "applies",
                    "the functions the fix changed are in their vulnerable form in the shipped binary (" + details
                    + ")", evidence=evidence)
    if dec == pp.POSSIBLY:
        return Step("built", NAME, "unknown",
                    "the changed functions are in neither the vulnerable nor the fixed form, so the build may carry "
                    "another change (" + details + ")", evidence=evidence)
    return Step("built", NAME, "unknown", "the fingerprints do not decide the fix (" + details + ")",
                evidence=evidence)


def check(con, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    files = (getattr(facts, "patch_presence", None) or {}).get("files") or {}
    if not files:
        return out
    for i, f in enumerate(findings):
        if not str(f.id).startswith("CVE-") or ":" in (f.source or ""):
            continue  # a distribution's own record decides; see the module note
        refs = [f.component] + [r for r in (f.affects or []) if r != f.component]
        per_ref = {}
        for ref in refs:
            per_ref[ref] = [(path, rec) for path in facts.component_files.get(ref) or []
                            for rec in files.get(path) or [] if f.id in rec.get("cves", ())]
        hits = [h for ref in refs for h in per_ref[ref]]
        if not hits:
            continue
        st = _step(hits)
        undecided = [r for r in refs if not per_ref[r]]
        if st.result == "does_not_apply" and undecided:
            # the fix is shown in some copies only: another copy the finding groups may still be vulnerable
            st = Step("built", NAME, "unknown", f"the fix is present in the copies examined, but {undecided[0]} "
                      f"has no decoded file for it ({st.detail})", evidence=st.evidence)
        out[i] = st
    return out
