"""Compiled-in features: a vulnerability confined to a feature the build does not have."""

import json
import lzma
from pathlib import Path

from firmbom.applic.checks import build_features
from firmbom.applic.facts import from_doc
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject
from firmbom.applic import match_all

APPLETS = "[ ash awk cat chmod cp date dd echo grep ls mkdir mount mv ping rm sed sh tar udhcpc vi"
RULES = {"busybox": {"what": "applet", "property": "firmbom:busybox_applets", "min_features": 10, "rules": {
    "CVE-2099-5001": {"needs": ["wget"], "basis": "reviewed: the acme wget applet"},
    "CVE-2099-5002": {"needs": ["awk"], "basis": "reviewed: the awk applet"},
    "CVE-2099-5003": {"needs": ["udhcpd", "udhcpc"], "basis": "reviewed: the DHCP applets"},
    "CVE-2099-5004": {"needs": ["hush", "lash"], "basis": "reviewed: two shells"}}}}


def test_rules_file_is_well_formed():
    build_features.load.cache_clear()
    d = build_features.load()
    assert "busybox" in d and d["busybox"]["property"] == "firmbom:busybox_applets"
    for fam, spec in d.items():
        for cve, rule in spec["rules"].items():
            assert cve.startswith("CVE-") and rule["needs"] and all(isinstance(x, str) for x in rule["needs"])
            assert rule["basis"] and rule["reviewed"], cve  # every rule says what it rests on and when it was read
        assert not set(spec["rules"]) & set(spec.get("no_rule", {}))


def _db(tmp_path: Path):
    def item(cid):
        return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True,
                                                             "criteria": "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*",
                                                             "versionEndExcluding": "2.0"}]}]}]}
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": [item(f"CVE-2099-500{i}") for i in range(1, 6)]}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    return open_db(db)


SUBS = [Subject("bb", "busybox", "1.36.1", None, "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*")]


def test_feature_check(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(build_features, "load", lambda: RULES)
    con = _db(tmp_path)

    def run(props, mode="all"):
        facts = from_doc({"components": [{"bom_ref": "bb", "files": ["/bin/busybox"], "properties": props}]})
        r = match_all(con, SUBS, applicability=mode, facts=facts)
        return {f["id"]: next((s for s in f.get("applicability", []) if s["check"] == "build-features"), None)
                for f in r["findings"]}, r

    st, r = run({"firmbom:busybox_applets": APPLETS})
    one = st["CVE-2099-5001"]
    assert one["result"] == "does_not_apply" and one["justification"] == "code_not_present"
    assert "applet wget" in one["detail"] and "this build has 21 applets and that is not among them" in one["detail"]
    assert ["applet", "wget"] in one["evidence"] and ["component", "bb"] in one["evidence"]
    assert st["CVE-2099-5002"]["result"] == "applies" and "this build has awk" in st["CVE-2099-5002"]["detail"]
    assert st["CVE-2099-5003"]["result"] == "applies"            # one of the needed applets is enough
    assert st["CVE-2099-5004"]["result"] == "does_not_apply" and "none of those is" in st["CVE-2099-5004"]["detail"]
    assert st["CVE-2099-5005"] is None                           # no rule: nothing is said
    assert r["summary"]["applicability"]["ruled_out"] == {"build-features": 2}
    # the default mode does not run it; a component without the list is not judged; a stub list is not trusted
    assert all(v is None for v in run({"firmbom:busybox_applets": APPLETS}, "config")[0].values())
    assert all(v is None for v in run({})[0].values())
    st, r = run({"firmbom:busybox_applets": "sh ls"})
    assert st["CVE-2099-5001"]["result"] == "unknown" and r["summary"]["not_affected"] == 0
