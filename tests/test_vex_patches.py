"""Patches that name a CVE become VEX rules for the recipe that carries them."""

import json
from pathlib import Path

from firmbom.cli import main
from firmbom.vulns.patches import scan_patches
from test_vex_policy import _setup


def _tree(root: Path):
    (root / "package/libs/acmelib/patches").mkdir(parents=True)
    (root / "package/libs/acmelib/patches/010-CVE-2099-0001.patch").write_text("--- a\n+++ b\n")
    (root / "package/libs/acmelib/patches/020-unrelated.patch").write_text("--- a\n+++ b\n")
    (root / "package/net/other").mkdir(parents=True)
    (root / "package/net/other/0001-fix.patch").write_text("Subject: fix overflow (CVE-2099-0777)\n--- a\n+++ b\n")
    return root


def test_patches_are_found_by_name_and_by_header(tmp_path: Path):
    found = scan_patches(_tree(tmp_path / "t"))
    assert found == {"acmelib": {"CVE-2099-0001": "package/libs/acmelib/patches/010-CVE-2099-0001.patch"},
                     "other": {"CVE-2099-0777": "package/net/other/0001-fix.patch"}}


def test_patch_inventory_resolves_findings(tmp_path: Path, capsys):
    db, scan = _setup(tmp_path)
    base = ["vulns", str(scan), "--vulndb", str(db), "--fail-on", "high"]
    assert main(base) == 3
    vex = tmp_path / "patched.json"
    assert main(["vex-patches", str(_tree(tmp_path / "t")), "-o", str(vex)]) == 0
    assert json.loads(vex.read_text())["package"][0]["name"] == "acmelib"
    assert main(base + ["--vex", str(vex)]) == 0  # the recipe patches CVE-2099-0001
