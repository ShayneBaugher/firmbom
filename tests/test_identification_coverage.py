"""Identification coverage (U2) and component exposure (U4, the component half). Every name is invented ("acme")."""

from __future__ import annotations

import csv
import io
import json
import tarfile
from pathlib import Path
from types import SimpleNamespace

from firmbom.sbomtools import identification as ident
from firmbom.model import Component, Node, ORIGIN_OSS
from firmbom.output.cyclonedx import to_cyclonedx
from firmbom.output.report import to_html
from firmbom.scan import scan


# ---- synthetic trees: the scan's Node records and the composer's Component records ----------------------------

def _node(i, path, size, fmt="elf", mode=None, kind="file", extracted=False, meta=None):
    return Node(id=i, path=path, kind=kind, parent=None, size=size, fmt=fmt, mode=mode, extracted=extracted,
                meta=meta or {})


def _tree(*nodes):
    return SimpleNamespace(nodes=list(nodes))


def _comp(ref, name, tier=None, files=()):
    props = {"firmbom:tier": tier} if tier else {}
    return Component(bom_ref=ref, name=name, version="1.0", type="application", origin=ORIGIN_OSS, properties=props,
                     files=list(files))


def _svc(name, files, enabled=True, listen=()):
    return {"name": name, "kind": "sysv", "unit": f"/etc/init.d/{name}", "enabled": enabled, "files": list(files),
            "listen": list(listen)}


def test_split_and_share_by_tier():
    tree = _tree(
        _node(1, "img/usr/sbin/acmed", 1000),                 # claimed by a confirmed component
        _node(2, "img/usr/lib/acme/libgrp.so", 3000),          # claimed only by an unattributed lead
        _node(3, "img/opt/loose", 500),                        # claimed by nothing
        _node(4, "img/usr/bin/likely", 200),                   # claimed by a likely component
        _node(5, "img/etc/data", 9000, fmt="data"),            # not an executable format
        _node(6, "img/arch.tar/bin/x", 700, extracted=True),   # a container's content, not a leaf
    )
    comps = [_comp("acmed", "acmed", "confirmed", ["img/usr/sbin/acmed"]),
             _comp("grp", "unattributed", "lead", ["img/usr/lib/acme/libgrp.so"]),
             _comp("likely", "acme-tool", "likely", ["img/usr/bin/likely"])]
    owner = {"img/usr/sbin/acmed": "acmed", "img/usr/lib/acme/libgrp.so": "grp", "img/usr/bin/likely": "likely"}
    summary, unid = ident.identification(tree, comps, owner, [], {})
    assert summary["executables"] == 4 and summary["executable_bytes"] == 4700
    assert summary["explained_files"] == 2 and summary["explained_bytes"] == 1200
    assert summary["explained_share"] == round(1200 / 4700, 4)
    assert summary["unidentified"] == 2 and summary["unidentified_bytes"] == 3500
    assert summary["by_tier"]["confirmed"]["bytes"] == 1000
    assert summary["by_tier"]["likely"]["bytes"] == 200
    assert summary["by_tier"]["lead"] == {"files": 1, "bytes": 3000, "share": round(3000 / 4700, 4)}
    assert summary["by_tier"]["unclaimed"] == {"files": 1, "bytes": 500, "share": round(500 / 4700, 4)}
    # the grouping's lead is named, the unclaimed file has none
    assert [r["path"] for r in unid] == ["img/usr/lib/acme/libgrp.so", "img/opt/loose"]
    assert unid[0]["tier"] == "lead" and unid[0]["lead"] == "unattributed"
    assert unid[1]["tier"] == "unclaimed" and "lead" not in unid[1]


def test_no_executables_gives_no_share():
    summary, unid = ident.identification(_tree(_node(1, "img/readme", 10, fmt="data")), [], {}, [], {})
    assert summary["executables"] == 0 and summary["explained_share"] is None and unid == []


def test_ranking_exposure_first_then_size_then_path():
    tree = _tree(_node(1, "img/big", 5000), _node(2, "img/z", 300), _node(3, "img/a", 300),
                 _node(4, "img/sbin/sshd", 200))
    services = [_svc("sshd", ["img/sbin/sshd"], listen=["tcp/22"])]
    summary, unid = ident.identification(tree, [], {}, services, {})
    # the 200-byte program that starts at boot and listens outranks the larger one with no exposure; ties by path
    assert [r["path"] for r in unid] == ["img/sbin/sshd", "img/big", "img/a", "img/z"]
    assert unid[0] == {"path": "img/sbin/sshd", "size": 200, "tier": "unclaimed", "service": "sshd",
                       "starts_at_boot": True, "listens": ["tcp/22"]}
    assert summary["unidentified_starting_at_boot"] == 1 and summary["unidentified_listening"] == 1
    again = ident.identification(tree, [], {}, services, {})[1]
    assert again == unid


def test_no_service_facts_means_no_service_keys():
    tree = _tree(_node(1, "img/a", 100))
    summary, unid = ident.identification(tree, [], {}, [], {})
    assert set(unid[0]) == {"path", "size", "tier"}
    # no services and no file modes recorded: the counts are unknown (None), not zero
    assert summary["services_recorded"] is False and summary["unidentified_starting_at_boot"] is None
    assert summary["unidentified_listening"] is None
    assert summary["modes_recorded"] is False and summary["unidentified_setuid"] is None
    # services are recorded, but not this program: still no service keys for it
    _, unid = ident.identification(tree, [], {}, [_svc("other", ["img/zz"], enabled=False)], {})
    assert set(unid[0]) == {"path", "size", "tier"}
    # present but not enabled: a fact, and "does not start at boot" is then true
    _, unid = ident.identification(_tree(_node(1, "img/zz", 100)), [], {}, [_svc("zz", ["img/zz"], enabled=False)], {})
    assert unid[0]["starts_at_boot"] is False and unid[0]["service"] == "zz"


def test_setuid_only_when_the_mode_is_recorded():
    tree = _tree(_node(1, "img/su", 100, mode=0o104755), _node(2, "img/plain", 100, mode=0o100755),
                 _node(3, "img/unknown", 100))
    summary, unid = ident.identification(tree, [], {}, [], {})
    assert summary["modes_recorded"] is True and summary["unidentified_setuid"] == 1
    by = {r["path"]: r for r in unid}
    assert by["img/su"]["setuid"] is True and by["img/su"]["setgid"] is False
    assert by["img/plain"]["setuid"] is False
    assert "setuid" not in by["img/unknown"] and "setgid" not in by["img/unknown"]


def test_component_exposure_properties_and_no_change_to_components():
    tree = _tree(_node(1, "img/usr/sbin/sshd", 100, mode=0o100755), _node(2, "img/usr/lib/libssh.so", 50),
                 _node(3, "img/usr/bin/tool", 60, mode=0o104755))
    comps = [_comp("sshd", "sshd", "confirmed", ["img/usr/sbin/sshd"]),
             _comp("libssh", "libssh", "confirmed", ["img/usr/lib/libssh.so"]),
             _comp("tool", "tool", "likely", ["img/usr/bin/tool"])]
    before = [dict(c.properties) for c in comps]
    services = [_svc("sshd", ["img/usr/sbin/sshd"], listen=["tcp/22"])]
    deps = {"sshd": ["libssh"], "tool": ["libssh"]}
    exp = ident.component_exposure(comps, deps, services, tree)
    assert exp["sshd"] == {f"firmbom:exposure:{k}": v for k, v in {
        "service": "sshd", "starts_at_boot": "true", "listens": "tcp/22", "loaded_by_count": "0",
        "setuid": "false", "setgid": "false"}.items()}
    # libssh is started at boot through sshd, and two executables load it
    assert exp["libssh"] == {f"firmbom:exposure:{k}": v for k, v in {
        "used_by_boot_service": "true", "loaded_by_count": "2",
        "loaded_by": "img/usr/bin/tool, img/usr/sbin/sshd"}.items()}
    assert exp["tool"] == {f"firmbom:exposure:{k}": v for k, v in {
        "loaded_by_count": "0", "setuid": "true", "setgid": "false"}.items()}
    assert [dict(c.properties) for c in comps] == before  # tiers and everything else are untouched
    # no dependency and no service facts: no loaded-by and no service properties
    bare = ident.component_exposure(comps, {}, [], tree)
    assert all(not k.startswith("firmbom:exposure:service") and "loaded_by" not in k
               for v in bare.values() for k in v)


def test_cyclonedx_exposure_properties_are_added_and_nothing_else_changes():
    tree = _tree(_node(1, "img/usr/sbin/sshd", 100))
    comps = [_comp("sshd", "sshd", "confirmed", ["img/usr/sbin/sshd"])]
    root = _comp("firmware-image", "acme-board", None)
    root.type = "firmware"
    services = [_svc("sshd", ["img/usr/sbin/sshd"], listen=["tcp/22"])]
    exp = ident.component_exposure(comps, {}, services, tree)
    plain = to_cyclonedx(comps, root, {}, {"coverage_identification.executables": 1})
    with_exp = to_cyclonedx(comps, root, {}, {"coverage_identification.executables": 1}, exposure=exp)
    names = {p["name"]: p["value"] for p in with_exp["components"][0]["properties"] if p["name"].startswith("firmbom:exposure:")}
    assert names == {"firmbom:exposure:listens": "tcp/22", "firmbom:exposure:service": "sshd",
                     "firmbom:exposure:starts_at_boot": "true"}
    stripped = json.loads(json.dumps(with_exp))
    for c in stripped["components"]:
        c["properties"] = [p for p in c["properties"] if not p["name"].startswith("firmbom:exposure:")]
    stripped["serialNumber"] = plain["serialNumber"]
    stripped["metadata"]["timestamp"] = plain["metadata"]["timestamp"]
    plain["serialNumber"] = stripped["serialNumber"]
    assert stripped["components"] == plain["components"]


# ---- end to end: a synthetic image through the whole scan ------------------------------------------------------

def _elf(size: int, tag: bytes = b"") -> bytes:
    """A file that starts with the ELF magic (the scan's executable check), padded to ``size`` bytes."""
    head = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + tag
    pad = bytes((i * 37 + 11) % 256 | 0x80 for i in range(max(0, size - len(head))))
    return (head + pad)[:size]


def _image(tmp_path: Path) -> Path:
    files = {
        "/usr/lib/opkg/status": b"Package: acmed\nVersion: 2.1-1\nStatus: install user installed\n"
                                b"Architecture: mips\n\n",
        "/usr/lib/opkg/info/acmed.list": b"/usr/sbin/acmed\n",
        "/usr/sbin/acmed": _elf(4000, b"acmed"),
        "/usr/lib/acme/libgrp.so": _elf(3000, b"grp"),
        "/usr/share/acme/readme.txt": b"plain text\n" * 20,
    }
    path = tmp_path / "rootfs.tar"
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
    return path


def _scan(tmp_path: Path):
    return scan(_image(tmp_path), tmp_path / "work", isolate=False)


def test_scan_reports_the_split_and_the_ranked_list(tmp_path):
    res = _scan(tmp_path)
    ci = res.coverage_identification
    assert ci["executables"] == 2
    assert ci["executable_bytes"] == 7000
    tier = {c.name: c.properties.get("firmbom:tier") for c in res.components}
    assert tier.get("acmed") == "confirmed"  # the package database names it exactly
    assert ci["explained_bytes"] == 4000 and ci["explained_share"] == round(4000 / 7000, 4)
    assert ci["unidentified"] == 1 and res.unidentified[0]["size"] == 3000
    assert res.unidentified[0]["tier"] == "lead"  # the grouping of unattributed binaries
    assert "starts_at_boot" not in res.unidentified[0]  # the image has no services


def test_scan_outputs_carry_the_coverage_everywhere(tmp_path):
    res = _scan(tmp_path)
    cdx = to_cyclonedx(res.components, res.root, res.dependencies,
                       {f"coverage_identification.{k}": v for k, v in res.coverage_identification.items()
                        if v is not None and not isinstance(v, (dict, list))}, exposure=res.exposure)
    keys = {p["name"] for p in cdx["metadata"]["properties"]}
    assert "firmbom:scan:coverage_identification.explained_share" in keys
    html = to_html(res)
    assert "Not identified" in html and '"ident"' in html and "acmed" in html  # the list is in the page's data
    # the report names the share of the executable bytes in its sentence (computed in the page script)
    assert "of the executable bytes" in html


def test_cli_line_and_unidentified_round_trip(tmp_path, capsys):
    from firmbom.cli import main

    img = _image(tmp_path)
    out = tmp_path / "out"
    unid_json = tmp_path / "unidentified.json"
    unid_csv = tmp_path / "unidentified.csv"
    rc = main(["scan", str(img), "-o", str(out), "-f", "json", "--no-isolate", "--unidentified", str(unid_json),
               "-w", str(tmp_path / "work2")])
    text = capsys.readouterr().out
    assert rc in (0, 4)
    assert "identified 57.1% of executable bytes (1 of 2 binaries); 1 not identified" in text
    doc = json.loads(out.joinpath("scan.json").read_text(encoding="utf-8"))
    full = json.loads(unid_json.read_text(encoding="utf-8"))
    assert full["total"] == doc["coverage_identification"]["unidentified"] == 1  # "unidentified" is the count
    # scan.json carries the exposure properties by bom-ref, the same ones the CycloneDX components get
    assert doc["exposure"] and all(k.startswith("firmbom:exposure:") for v in doc["exposure"].values() for k in v)
    assert set(doc["exposure"]) <= {c["bom_ref"] for c in doc["components"]}
    assert full["unidentified"] == doc["coverage_identification"]["unidentified_files"]
    # CSV round trip: the same rows, the same paths
    ident.write_unidentified(unid_csv, full["unidentified"])
    rows = list(csv.DictReader(unid_csv.open(encoding="utf-8", newline="")))
    assert [r["path"] for r in rows] == [r["path"] for r in full["unidentified"]]
    assert rows[0]["size"] == "3000"


def test_summary_list_is_capped_and_the_total_is_stated(tmp_path, monkeypatch):
    res = _scan(tmp_path)
    many = [dict(res.unidentified[0], path=f"img/p{i:03d}", size=1) for i in range(ident.SUMMARY_LIST + 5)]
    res.unidentified = many
    res.coverage_identification = {**res.coverage_identification, "unidentified": len(many)}
    from firmbom.scan import write_outputs

    write_outputs(res, tmp_path / "o", ["json"])
    doc = json.loads((tmp_path / "o" / "scan.json").read_text(encoding="utf-8"))
    assert len(doc["coverage_identification"]["unidentified_files"]) == ident.SUMMARY_LIST
    assert doc["coverage_identification"]["unidentified"] == ident.SUMMARY_LIST + 5
