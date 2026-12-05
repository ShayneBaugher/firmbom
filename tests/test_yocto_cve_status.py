"""A Yocto cve-check summary tells which CVEs the recipes patch or ignore; --vex accepts it."""

import json
from pathlib import Path

from firmbom.cli import main
from test_vex_policy import _setup


def test_yocto_cve_check_json_as_vex(tmp_path: Path, capsys):
    db, scan = _setup(tmp_path)
    base = ["vulns", str(scan), "--vulndb", str(db), "--fail-on", "high"]
    assert main(base) == 3
    cve = tmp_path / "cve-summary.json"
    cve.write_text(json.dumps({"version": "1", "package": [
        {"name": "other", "layer": "meta", "version": "1", "issue": [{"id": "CVE-2099-0001", "status": "Patched"}]},
        {"name": "acmelib", "layer": "meta", "version": "1.3", "issue": [
            {"id": "CVE-2099-0001", "status": "Patched", "detail": "backported-patch"},
            {"id": "CVE-2099-9999", "status": "Unpatched"}]}]}))
    capsys.readouterr()
    assert main(base + ["--vex", str(cve)]) == 0  # patched in the recipe: out of the counts
    # a recipe of another name does not decide it
    cve.write_text(json.dumps({"version": "1", "package": [
        {"name": "other", "issue": [{"id": "CVE-2099-0001", "status": "Patched"}]}]}))
    assert main(base + ["--vex", str(cve)]) == 3
