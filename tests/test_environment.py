"""Environment layer: NVD "running on" conditions against what the image is, and kernel architecture."""

import json
import lzma
from pathlib import Path

from firmbom.applic.checks.environment import family, image_families
from firmbom.applic.model import Facts
from firmbom.vulns.db import _nvd_env, build, open_db
from firmbom.vulns.match import Subject
from firmbom.applic import match_all


def _m(cpe, vulnerable=True, **kw):
    return {"vulnerable": vulnerable, "criteria": cpe, **kw}


ACME = "cpe:2.3:a:acme:acmed:*:*:*:*:*:*:*:*"
WIN = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"
MAC = "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"
LINUX = "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"
BOX = "cpe:2.3:h:acme:router_9000:-:*:*:*:*:*:*:*"


def _item(cid, configurations, files=None):
    return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}}]},
            "configurations": configurations,
            **({"affected": [{"source": "x", "affectedData": [{"vendor": "Linux", "product": "Linux",
                                                               "programFiles": files}]}]} if files else {})}


def _on(*platforms, end="2.0"):
    return {"operator": "AND", "nodes": [{"cpeMatch": [_m(ACME, versionEndExcluding=end)]},
                                         {"cpeMatch": [_m(p, False) for p in platforms]}]}


PLAIN = {"nodes": [{"cpeMatch": [_m(ACME, versionEndExcluding="2.0")]}]}
ITEMS = [
    _item("CVE-2099-3001", [_on(WIN)]),                 # only on Windows
    _item("CVE-2099-3002", [_on(WIN, MAC)]),            # Windows or macOS
    _item("CVE-2099-3003", [_on(WIN, LINUX)]),          # Windows or Linux
    _item("CVE-2099-3004", [_on(WIN), PLAIN]),          # one configuration has no condition
    _item("CVE-2099-3005", [_on(BOX)]),                 # on a hardware product: never judged
    _item("CVE-2099-3006", [PLAIN]),                    # no condition at all
    _item("CVE-2099-3007", [{"operator": "AND", "nodes": [{"cpeMatch": [_m(ACME, versionEndExcluding="2.0")]},
                                                          {"negate": True, "cpeMatch": [_m(WIN, False)]}]}]),
]


def test_env_rows_from_nvd_configurations():
    assert _nvd_env(ITEMS[0]) == [("CVE-2099-3001", "acme", "acmed", "o:microsoft:windows")]
    assert _nvd_env(ITEMS[1])[0][3] == "o:apple:macos,o:microsoft:windows"
    assert sorted(r[3] for r in _nvd_env(ITEMS[3])) == ["", "o:microsoft:windows"]  # the unconditional one is kept
    assert _nvd_env(ITEMS[4]) == [("CVE-2099-3005", "acme", "acmed", "h:acme:router_9000")]
    assert _nvd_env(ITEMS[5]) == []  # nothing conditional: no rows at all
    assert _nvd_env(ITEMS[6]) == []  # "not running on": not modelled


def test_families():
    assert family("o:microsoft:windows_10") == "windows" and family("o:apple:iphone_os") == "apple"
    assert family("o:linux:linux_kernel") == "linux" and family("o:debian:debian_linux") == "linux"
    assert family("o:google:android") == "android" and family("o:freebsd:freebsd") == "bsd"
    assert family("h:acme:router_9000") is None and family("a:acme:suite") is None and family("o:acme:acmeos") is None
    f = Facts()
    assert image_families(f) is None
    f.platform = {"os": {"linux", "rtos"}}
    assert image_families(f) == {"linux", "rtos"}
    f.platform = {"os": {"android"}}
    assert image_families(f) == {"android", "linux"}
    f.platform = {"os": {"linux", "unknown"}}
    assert image_families(f) is None  # something the scan could not classify: not known


def _db(tmp_path: Path, items=ITEMS):
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": items}, f)
    db = tmp_path / "v.sqlite"
    counts = build(db, nvd=[nvd])
    return open_db(db), counts


SUBS = [Subject("a", "acmed", "1.0", None, "cpe:2.3:a:acme:acmed:1.0:*:*:*:*:*:*:*")]


def _steps(con, facts, mode="all", subs=SUBS):
    r = match_all(con, subs, applicability=mode, facts=facts)
    return {f["id"]: next((s for s in f.get("applicability", []) if s["check"] == "platform"), None)
            for f in r["findings"]}, r


def test_platform_check(tmp_path: Path):
    con, counts = _db(tmp_path)
    assert counts["env"] == 6
    f = Facts()
    f.platform = {"os": {"linux"}}
    st, r = _steps(con, f)
    assert st["CVE-2099-3001"]["result"] == "does_not_apply" and st["CVE-2099-3001"]["justification"] == "requires_environment"
    assert "running on o:microsoft:windows" in st["CVE-2099-3001"]["detail"] and "this image is linux" in st["CVE-2099-3001"]["detail"]
    assert ["platform", "o:microsoft:windows"] in st["CVE-2099-3001"]["evidence"]
    assert st["CVE-2099-3002"]["result"] == "does_not_apply"       # neither Windows nor macOS
    assert st["CVE-2099-3003"]["result"] == "applies"              # Linux is one of the platforms
    assert st["CVE-2099-3004"] is None and st["CVE-2099-3006"] is None and st["CVE-2099-3007"] is None
    assert st["CVE-2099-3005"]["result"] == "unknown"              # a hardware platform is never judged
    by = {x["id"]: x for x in r["findings"]}
    assert by["CVE-2099-3001"]["analysis"]["justification"] == "requires_environment"
    assert r["summary"]["applicability"]["ruled_out"] == {"platform": 2} and r["summary"]["not_affected"] == 2
    # the default mode does not run it; an image of unknown kind decides nothing
    assert all(v is None for v in _steps(con, f, "config")[0].values())
    st, r = _steps(con, Facts())
    assert st["CVE-2099-3001"]["result"] == "unknown" and r["summary"]["not_affected"] == 0
    f.platform = {"os": {"linux", "unknown"}}
    assert _steps(con, f)[0]["CVE-2099-3001"]["result"] == "unknown"
    # a Windows CE image is a Windows
    f.platform = {"os": {"windows-ce"}}
    assert _steps(con, f)[0]["CVE-2099-3001"]["result"] == "applies"
    # the Linux image carries the component as Windows files: vulnerable where they will be run
    f.platform = {"os": {"linux"}}
    f.component_files = {"a": ["/srv/drivers/acmed-setup.exe"]}
    st, _ = _steps(con, f)
    assert st["CVE-2099-3001"]["result"] == "unknown" and "ships windows files" in st["CVE-2099-3001"]["detail"]


def test_older_database_has_no_env_table(tmp_path: Path):
    import sqlite3
    con, _ = _db(tmp_path)
    con.close()
    rw = sqlite3.connect(tmp_path / "v.sqlite")
    rw.execute("DROP TABLE env")
    rw.commit()
    rw.close()
    f = Facts()
    f.platform = {"os": {"linux"}}
    st, r = _steps(open_db(tmp_path / "v.sqlite"), f)
    assert all(v is None for v in st.values()) and r["summary"]["not_affected"] == 0


KCPE = {"nodes": [{"cpeMatch": [_m("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", versionStartIncluding="5.0",
                                   versionEndExcluding="6.1.60")]}]}
KSUBS = [Subject("k", "linux_kernel", "6.1.55", None, "cpe:2.3:o:linux:linux_kernel:6.1.55:*:*:*:*:*:*:*")]


def test_kernel_architecture(tmp_path: Path):
    con, _ = _db(tmp_path, [_item("CVE-2099-4001", [KCPE], ["arch/x86/kvm/x86.c", "arch/x86/include/asm/kvm_host.h"]),
                            _item("CVE-2099-4002", [KCPE], ["arch/arm/mm/fault.c"]),
                            _item("CVE-2099-4003", [KCPE], ["arch/x86/kernel/acme.c", "kernel/acme.c"]),
                            _item("CVE-2099-4004", [KCPE], ["arch/um/kernel/acme.c"])])

    def run(machines, versions=("6.1.55",)):
        f = Facts()
        f.kernel_module_files = {"count": 3, "versions": list(versions), "machines": machines, "stems": [], "names": []}
        r = match_all(con, KSUBS, applicability="all", facts=f)
        return {x["id"]: next((s for s in x.get("applicability", []) if s["check"] == "kernel-arch"), None)
                for x in r["findings"]}

    st = run(["mips"])
    assert st["CVE-2099-4001"]["result"] == "does_not_apply" and st["CVE-2099-4001"]["justification"] == "code_not_present"
    assert "arch/x86/" in st["CVE-2099-4001"]["detail"] and "built for mips" in st["CVE-2099-4001"]["detail"]
    assert st["CVE-2099-4002"]["result"] == "does_not_apply"
    assert st["CVE-2099-4003"] is None  # a file outside arch/: not for this check
    assert st["CVE-2099-4004"] is None  # arch/um is never judged
    st = run(["aarch64"])
    assert st["CVE-2099-4002"] is None and st["CVE-2099-4001"]["result"] == "does_not_apply"  # arm64 builds some arch/arm
    assert run(["arm"])["CVE-2099-4002"] is None
    # no modules, an unknown machine, or modules of another kernel release: nothing is said
    assert all(v is None for v in run([]).values())
    assert all(v is None for v in run(["em999"]).values())
    assert all(v is None for v in run(["mips"], versions=("6.1.5",)).values())
