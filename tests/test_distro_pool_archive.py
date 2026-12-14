"""Archived suites: no InRelease, only a plain Release (Debian 9 on archive.debian.org), and a security suite whose
name holds a slash ("stretch/updates"). Invented packages, fake mirror (no network)."""

from __future__ import annotations

from pathlib import Path

from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import known_files as kf

from test_distro_pool_kb import BASE, SECURITY, Mirror, _one_pkg_deb, _popcon, _test_mirrors, debian_suite  # noqa: F401


def _plain(urls: dict[str, bytes], root: str, suite: str) -> dict[str, bytes]:
    """The same suite with its InRelease replaced by the plain Release text."""
    signed = urls.pop(f"{root}/dists/{suite}/InRelease")
    urls[f"{root}/dists/{suite}/Release"] = dp.release_body(signed)
    return urls


def test_a_suite_without_inrelease_is_read_from_its_release_file(tmp_path: Path):
    deb = _one_pkg_deb("acme-tools", "1.0", b"\xaa" * 20)
    urls = _plain(debian_suite(BASE, "oldrel", [("acme-tools", "1.0", "acme-tools", deb)]), BASE, "oldrel")
    urls["https://mirror.test/popcon/by_inst.gz"] = _popcon(tmp_path, ["acme-tools"])
    cfg = dp.Config(distro="debian", release="oldrel", arch="amd64", budget=0, state_dir=tmp_path / "s",
                    output=tmp_path / "out.json", pockets=("base",), workers=1)
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.done_now == 1
    assert any("plain Release file was used" in p for p in rep.problems)
    assert any(e["name"] == "acme-tools" for e in kf.load(cfg.output)["files"].values())


def test_a_security_suite_named_with_a_slash_is_read(tmp_path: Path):
    deb = _one_pkg_deb("acme-lib", "2.0+deb9u1", b"\xbb" * 20)
    urls = _plain(debian_suite(SECURITY, "stretch/updates", [("acme-lib", "2.0+deb9u1", "acme-lib", deb)]),
                  SECURITY, "stretch/updates")
    urls["https://mirror.test/popcon/by_inst.gz"] = _popcon(tmp_path, ["acme-lib"])
    cfg = dp.Config(distro="debian", release="stretch", arch="amd64", budget=0, state_dir=tmp_path / "s",
                    output=tmp_path / "out.json", pockets=("security",), workers=1)
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.done_now == 1, rep.problems
