"""Release scan and policy regressions through the public CLI."""

import gzip
import io
import json
import tarfile
import zipfile
from pathlib import Path

from firmbom.cli import main
from firmbom.sbomtools.compare import compare
from firmbom.sbomtools.diff import diff


def _tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, value in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(value)
            archive.addfile(entry, io.BytesIO(value))
    return buf.getvalue()


def _root(version):
    return {
        "etc/os-release": b"ID=openwrt\nNAME=OpenWrt\n",
        "usr/lib/opkg/status": (f"Package: release-agent\nVersion: {version}\n"
                                "Status: install ok installed\nArchitecture: arm\n").encode(),
    }


def test_release_wrappers_and_multiple_images(tmp_path):
    primary = _tar(_root("2.4"))
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr("devices/main.img", primary)
        archive.writestr("devices/recovery/deep/recovery.blob", _tar(_root("1.8")))
        archive.writestr("factory/copy.img", primary)
        squashfs = Path(__file__).parent / "fixtures/fs_a/squashfs-gzip.sqsh"
        archive.writestr("devices/extensionless", squashfs.read_bytes())
        archive.writestr("optional/legacy.gz", gzip.compress(b"legacy payload\n" * 256)[:-8])
    files = {"delivery/updates/bundle.zip": payload.getvalue()}
    for branch, version in (("left", "3.0"), ("right", "4.0")):
        for name, value in _root(version).items():
            files[f"service/a/b/c/d/{branch}/rootfs/{name}"] = value
    source = tmp_path / "delivery.tar.gz"
    source.write_bytes(gzip.compress(_tar(files)))
    out = tmp_path / "artifacts"
    # the truncated legacy.gz makes the scan partial: exit 4, and scan.json says why
    assert main(["scan", str(source), "-o", str(out)]) == 4
    report = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    assert report["info"]["scan_status"] == "partial" and "partial image" in report["info"]["scan_status_reasons"]
    agents = [c for c in report["components"] if c["name"] == "release-agent"]
    assert sorted(c["version"] for c in agents) == ["1.8", "2.4", "2.4", "3.0", "4.0"]
    assert len({c["bom_ref"] for c in agents}) == 5
    assert all(c["properties"]["firmbom:image"] in c["evidence"][0]["location"] for c in agents)
    copied = next(i for i in report["images"] if i["path"].endswith("/copy.img"))
    assert copied["reused"] and copied["components"]
    assert any(i["path"].endswith("/extensionless") and i["format"] == "squashfs"
               for i in report["images"])
    assert any(i["path"].endswith("/legacy.gz") and i["status"] != "complete" for i in report["images"])
    assert (out / "tree.jsonl").is_file()


def test_directory_identity_and_repeated_scan(tmp_path, monkeypatch):
    ids = []
    for version in ("1.0", "2.0"):
        root = tmp_path / version / "rootfs"
        for name, contents in _root(version).items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        monkeypatch.chdir(root)
        assert main(["scan", "."]) == 0
        out = root / "firmbom-out"
        first_tree = (out / "tree.jsonl").read_bytes()
        first_doc = (out / "sbom.cdx.json").read_bytes()
        assert main(["scan", "."]) == 0
        assert (out / "tree.jsonl").read_bytes() == first_tree
        assert (out / "sbom.cdx.json").read_bytes() == first_doc
        assert b"firmbom-out" not in first_tree
        ids.append(json.loads(first_doc)["serialNumber"])
    assert ids[0] != ids[1]


def test_missing_assessment_is_not_a_fix(tmp_path):
    source = tmp_path / "old.json"
    target = tmp_path / "new.json"
    component = {"type": "library", "name": "example", "bom-ref": "x", "version": "1"}
    cdx = {"bomFormat": "CycloneDX", "components": [component]}
    source.write_text(json.dumps({**cdx, "vulnerabilities": [{"id": "TEST", "affects": [{"ref": "x"}]}]}))
    target.write_text(json.dumps(cdx))
    result = diff(source, target)
    assert "fixed" not in result["summary"]
    # the old document does not state a complete scan, so its assessment is partial (diff.py: a scan not stated
    # complete may have lost visibility, not fixed anything)
    assert result["vulnerability_assessments"] == {"old": {"partial": True}, "new": None}


def test_compare_uses_unique_package_identities(tmp_path):
    reference = tmp_path / "reference.json"
    scan = tmp_path / "candidate.json"
    component = {"name": "util", "version": "1.0", "type": "library"}
    pypi = {**component, "purl": "pkg:pypi/util@1.0"}
    npm = {**component, "purl": "pkg:npm/util@1.0"}
    reference.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [pypi, npm]}))
    scan.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [pypi]}))
    assert compare(reference, scan)["recall"] == 0.5


def test_policy_rejects_missing_database_and_unsupported_sbom(tmp_path):
    image = tmp_path / "image.bin"
    image.write_bytes(b"data")
    assert main(["scan", str(image), "--fail-on", "high"]) == 2
    assert main(["scan", str(image), "--fail-on-kev"]) == 2
    spdx = tmp_path / "sbom.json"
    spdx.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{"name": "example"}]}))
    # SPDX 2 is read now (accuracy-plan): the policy runs and fails on the unknown licence (3), not a usage error
    assert main(["licenses", str(spdx), "--fail-on-category", "unknown"]) == 3
    assert main(["vulns", str(spdx), "--vulndb", str(tmp_path / "missing.sqlite")]) == 2


def test_nist_feed_build_and_osv_severity(tmp_path):
    feed = tmp_path / "nist.json"
    db = tmp_path / "vuln.sqlite"
    feed.write_text(json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2099-0010"}}]}))
    assert main(["vulndb", "build", "--nvd", str(feed), "-o", str(db)]) == 0
    original = db.read_bytes()
    feed.write_text('{"vulnerabilities": [{"cve": {"id": "CVE-2099-0010"}}')
    assert main(["vulndb", "build", "--nvd", str(feed), "-o", str(db)]) == 2
    assert db.read_bytes() == original

    osv = tmp_path / "osv.zip"
    with zipfile.ZipFile(osv, "w") as archive:
        archive.writestr("advisory.json", json.dumps({
            "id": "PYSEC-TEST", "affected": [{"package": {"ecosystem": "PyPI", "name": "example"}, "versions": ["1.0"]}],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        }))
    assert main(["vulndb", "build", "--osv", str(osv), "-o", str(db)]) == 0
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"bom-ref": "x", "type": "library", "name": "example", "version": "1.0", "purl": "pkg:pypi/example@1.0"},
    ]}))
    output = tmp_path / "matched.json"
    assert main(["vulns", str(sbom), "--vulndb", str(db), "--fail-on", "high", "-o", str(output)]) == 3
    assert json.loads(output.read_text())["findings"][0]["rating_source"] == "OSV"
