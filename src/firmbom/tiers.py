"""Component tiers (``firmbom:tier``): how far a reported component can be relied on.

Every component carries one tier, derived from the kinds of evidence it stands on and its combined confidence:

- ``confirmed``: identified by evidence of a strong kind at a confidence of CONFIRMED_MIN or more;
- ``likely``: a claim at a confidence of LIKELY_MIN or more (below CONFIRMED_MIN);
- ``lead``: a name the image suggests but no evidence settles. A lead is listed (JSON, CycloneDX property, the HTML
  report's "Leads" section) but gets no vulnerability findings and is not counted in the default component count.

A component is a lead whatever its confidence when every one of its evidence kinds is a lead-only kind (a grouping of
unattributed files, a bare version literal, a Perl XS version, a copyright holder in the strings) or a file-name kind
(a release or a name taken from a file name alone). A file name names a file, not the project that built it: the
diagnosis of tuning corpus A showed ``bridge`` (iproute2), ``bunzip2`` (bzip2) and ``filan`` (socat) as file-name
identities of files other packages own.

The thresholds are measured on the tuning split (bench/calibrate.py, pooled corpora A to D, labelled components
with their reported confidence, scan 9913df64ac, before this change):

    band      components  right  share right  mean reported confidence
    40-50%       352        0        0%           0.40  (all unattributed file groupings, corpus A)
    50-60%        21       15       71%           0.50
    70-80%        89       23       26%           0.71  (mostly version-string and copyright evidence)
    80-90%       580      500       86%           0.81
    90-100%     1757     1648       94%           0.98

So a confidence of 0.9 is the first band that is mostly right on its own (94%), and 0.8 the first that is (86%).
Below 0.8 the share is not reliable, so a claim there is a lead.

Lead-only kinds carry the confidence their measured share supports (the evidence confidences in compose.py, which
bench/calibrate.py checks band by band): an unattributed grouping is 0 right of 351 labelled on corpus A (1378 of its
1393 groupings are phantoms on F); a bare version literal 8 of 55 labelled; a Perl XS version 0 of 38; a copyright
holder in the strings 0 of 9.

A Perl XS module listed in data/perl_xs_dists.json (a module whose $VERSION is its CPAN distribution's release) is
not a lead: it is named by its distribution, and its evidence (``perl-xs-dist``) is not lead-only. The 0 of 38 above
was measured when the scorer did not yet read a module name (Compress::Bzip2) as its package (perl-Compress-Bzip2).
"""

from __future__ import annotations

CONFIRMED = "confirmed"
LIKELY = "likely"
LEAD = "lead"
TIERS = (CONFIRMED, LIKELY, LEAD)

CONFIRMED_MIN = 0.9
LIKELY_MIN = 0.8

# Evidence kinds that never identify a project on their own (see the module docstring).
LEAD_ONLY_KINDS = frozenset({
    "unattributed",               # a grouping of files no package or known component owns: named by file name
    "version-string",             # a release stated next to a name: a bare version literal in the strings
    "perl-xs-version",            # a Perl XS module's version beside the perl API version
    "copyright",                  # a copyright holder in the strings
    "binary:fingerprint-shared",  # a fingerprint match whose features are all shared with other projects
})
# Kinds that come from a file name alone (its name, or a release in it).
FILE_NAME_KINDS = frozenset({"filename-version", "project-member", "filename"})


def method_kind(method: str) -> str:
    """The evidence kind of an Evidence method string: ``binary:fingerprint:xz`` is ``binary:fingerprint``,
    ``signature:openssh`` is ``signature``, ``project-member`` is itself."""
    if method.startswith("binary:fingerprint-shared:"):
        return "binary:fingerprint-shared"
    if method.startswith("binary:fingerprint:"):
        return "binary:fingerprint"
    return method.split(":", 1)[0]


def is_lead(component) -> bool:
    """True for a component (model object or scan.json dict) whose tier is lead."""
    props = component.get("properties") if isinstance(component, dict) else getattr(component, "properties", None)
    return bool(props) and props.get("firmbom:tier") == LEAD


def tier_of(methods, confidence: float, shared_fingerprint: bool = False) -> str:
    """The tier of a component from its evidence methods and combined confidence. ``shared_fingerprint``: its
    fingerprint match has fewer features of its own than fingerprints.MIN_UNIQUE_FEATURES (a sibling family's
    strings), so the match is a shared-only kind here."""
    kinds = {method_kind(m) for m in methods}
    if shared_fingerprint and "binary:fingerprint" in kinds:
        kinds.discard("binary:fingerprint")
        kinds.add("binary:fingerprint-shared")
    if not kinds or kinds <= (LEAD_ONLY_KINDS | FILE_NAME_KINDS):
        return LEAD
    if confidence >= CONFIRMED_MIN:
        return CONFIRMED
    if confidence >= LIKELY_MIN:
        return LIKELY
    return LEAD
