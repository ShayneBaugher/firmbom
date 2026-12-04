"""Image-level exploit-mitigation overview."""

from types import SimpleNamespace

from firmbom.scan import hardening_overview


def _node(path):
    return SimpleNamespace(kind="file", fmt="elf", extracted=False, path=path)


def test_overview_counts_and_weak_programs():
    good = {"nx": True, "pie": True, "relro": "full", "canary": True, "fortify": True, "textrel": False, "static": False}
    weak = {"nx": False, "pie": False, "relro": "none", "canary": False, "fortify": False, "textrel": False,
            "static": False}
    lib = {"nx": True, "pie": None, "relro": "partial", "canary": False, "fortify": False, "textrel": True,
           "static": False}
    elfs = {"bin/acme-good": {"type": "dyn", "interp": "/lib/ld.so", "arch": "arm", "hardening": good},
            "bin/acme-weak": {"type": "exec", "arch": "arm", "hardening": weak},
            "lib/libacme.so": {"type": "dyn", "arch": "arm", "hardening": lib},
            "fw/dsp.elf": {"type": "exec", "arch": "unknown-137", "hardening": weak}}
    elfs.update({f"bin/acme{i}": {"type": "dyn", "interp": "/lib/ld.so", "arch": "arm", "hardening": good}
                 for i in range(20)})
    tree = SimpleNamespace(nodes=[_node(p) for p in sorted(elfs)])
    facts = SimpleNamespace(elf=lambda n: elfs[n.path])
    out = hardening_overview(tree, facts, {"bin/acme-weak": "c1"}, {"c1": "acmetool"})
    p = out["programs"]
    assert p["total"] == 22 and p["nx"] == 21 and p["pie"] == 21 and p["relro_full"] == 21  # the DSP image is left out
    assert out["libraries"] == {"total": 1, "nx": 1, "relro_full": 0, "relro_partial": 1, "canary": 0, "fortify": 0,
                                "textrel": 1, "insecure_rpath": 0}
    assert out["weakest_programs"] == [{"path": "bin/acme-weak", "component": "acmetool",
                                        "missing": ["NX", "PIE", "RELRO", "canary"]}]
    assert hardening_overview(SimpleNamespace(nodes=[]), facts, {}, {}) == {}
