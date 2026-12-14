"""Downloads cut short by a mirror are fetched again; transient failures get a second pass (invented packages)."""

from __future__ import annotations

from pathlib import Path

from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import known_files as kf

from test_distro_pool_kb import BASE, Mirror, _one_pkg_deb, _popcon, _test_mirrors, debian_suite  # noqa: F401


class Flaky(Mirror):
    """Serves the listed URLs wrongly the first ``bad`` times they are asked for: truncated, or a transient error."""

    def __init__(self, files, bad: dict[str, int], mode: str):
        super().__init__(files)
        self.bad = dict(bad)
        self.mode = mode

    def __call__(self, url: str, dest: Path):
        if self.bad.get(url, 0) > 0:
            self.bad[url] -= 1
            self.asked.append(url)
            if self.mode == "short":
                data = self.files[url][:-10]
                dest.write_bytes(data)
                import hashlib
                return hashlib.sha256(data).hexdigest(), len(data)
            raise dp.FetchError(f"{url}: timed out", permanent=False)
        return super().__call__(url, dest)


def _cfg(tmp: Path) -> dp.Config:
    return dp.Config(distro="debian", release="testrel", arch="amd64", budget=0, state_dir=tmp / "s",
                     output=tmp / "out.json", pockets=("base",), workers=1)


def _urls(tmp: Path):
    deb = _one_pkg_deb("acme-tools", "1.0", b"\xaa" * 20)
    urls = debian_suite(BASE, "testrel", [("acme-tools", "1.0", "acme-tools", deb)])
    urls["https://mirror.test/popcon/by_inst.gz"] = _popcon(tmp, ["acme-tools"])
    return urls, f"{BASE}/pool/main/x/acme-tools/acme-tools_1.0_amd64.deb"


def test_a_truncated_download_is_fetched_again(tmp_path: Path):
    urls, deb_url = _urls(tmp_path)
    m = Flaky(urls, {deb_url: 2}, "short")
    rep = dp.run(_cfg(tmp_path), m, log=lambda s: None)
    assert rep.done_now == 1 and rep.rejected == 0
    assert m.asked.count(deb_url) == 3
    assert any(e["name"] == "acme-tools" for e in kf.load(tmp_path / "out.json")["files"].values())


def test_a_transient_failure_gets_a_second_pass(tmp_path: Path):
    urls, deb_url = _urls(tmp_path)
    m = Flaky(urls, {deb_url: 1}, "error")
    rep = dp.run(_cfg(tmp_path), m, log=lambda s: None)
    assert rep.done_now == 1 and rep.failed == 0
