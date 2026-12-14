"""U3: each remediation row says how many distinct CVEs its upgrade target clears, and whether the target is a
distribution's package or an upstream release. Invented names only."""

from firmbom.vulns.match import Finding, remediation


def _f(i, fixed, source="nvd", version="2.0-1", component="k", name="acmed", severity="high"):
    return Finding(id=i, component=component, name=name, version=version, source=source, fixed=fixed,
                   severity=severity)


def test_distribution_fix_counts_the_cves_the_target_clears():
    (r,) = remediation([_f("CVE-1", "2.0-2", source="Debian:12"), _f("CVE-2", "2.0-4", source="Debian:12"),
                        _f("CVE-3", None, source="Debian:12"), _f("CVE-2b", "2.0-2", source="Debian:12")])
    assert r["upgrade_to"] == "2.0-4"
    assert r["clears"] == 3  # CVE-1, CVE-2 and CVE-2b are fixed at or below 2.0-4
    assert r["fix_kind"] == "distribution_update"
    assert r["without_fix"] == 1 and r["vulnerabilities"] == 4


def test_upstream_fix_counts_only_fixes_at_or_below_the_target():
    (r,) = remediation([_f("CVE-1", "1.4.2"), _f("CVE-2", "1.4.9"), _f("CVE-3", "1.5.0"), _f("CVE-4", None)])
    assert r["upgrade_to"] == "1.5.0"
    assert r["clears"] == 3
    assert r["fix_kind"] == "upstream_release"


def test_clears_is_zero_without_a_fix_and_existing_fields_stay():
    (r,) = remediation([_f("CVE-1", None, component="acmeo", name="acmeo", version="0.9")])
    assert r["upgrade_to"] is None and r["clears"] == 0 and r["without_fix"] == 1
    assert r["fix_kind"] == "upstream_release"
    assert set(r) >= {"component", "name", "version", "vulnerabilities", "upgrade_to", "without_fix", "clears",
                      "fix_kind"}
    (conflicting,) = remediation([_f("CVE-2", "2.1", version="2.0"), _f("CVE-2", None, version="2.0")])
    assert conflicting["clears"] == 0 and conflicting["upgrade_to"] is None


def test_remediation_rows_are_deterministic():
    fs = [_f("CVE-1", "2.0-2", source="Debian:12"), _f("CVE-2", "2.0-4", source="Debian:12", component="j",
                                                       name="acmej")]
    assert remediation(fs) == remediation(list(reversed(fs)))
