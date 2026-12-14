"""pipeline/lookups.py: the release lookups run in order; a failure is recorded and the rest still run."""

from firmbom.pipeline import lookups
from firmbom.pipeline.config import ScanConfig


def test_order():
    assert [lk.name for lk in lookups.LOOKUPS] == ["openwrt index", "alpine index", "sdk map", "esp8266 sdk libraries"]


def test_a_failing_lookup_is_recorded_and_the_rest_run(monkeypatch):
    seen = []

    def boom(view, cands, config):
        raise ValueError("bad index")

    def ok(view, cands, config):
        seen.append(len(cands))
        return ["x"]

    monkeypatch.setattr(lookups, "LOOKUPS", (lookups.Lookup("first", "first failed", boom),
                                             lookups.Lookup("second", "second failed", ok)))
    cands, errors = [], []
    lookups.run_lookups(None, cands, errors, ScanConfig())
    assert cands == ["x"] and seen == [0]
    assert errors == [{"where": "first", "error": "ValueError: bad index"}]
