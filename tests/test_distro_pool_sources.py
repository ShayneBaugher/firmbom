"""New exact-layer sources: Raspbian (Debian-like, one suite per release), Entware (one rolling opkg feed per
architecture) and OpenWrt point releases read for their target feed only. Invented packages, fake mirror."""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

from firmbom.knowledge import distro_pool as dp
from firmbom.knowledge import known_files as kf

from test_distro_pool_kb import Mirror, _elf, _popcon, clearsigned, make_deb, packages_entry
from test_distro_pool_kb import _test_mirrors  # noqa: F401

RASPBIAN = "https://mirror.test/raspbian"
ENTWARE = "https://mirror.test/entware"
OPENWRT = "https://mirror.test/openwrt"


def _ipk(name: str, version: str, arch: str, files: list[tuple[str, bytes]]) -> bytes:
    def tgz(members: list[tuple[str, bytes]]) -> bytes:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w:gz") as t:
            for n, d in members:
                info = tarfile.TarInfo("./" + n.lstrip("/"))
                info.size = len(d)
                t.addfile(info, io.BytesIO(d))
        return raw.getvalue()
    control = f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n".encode()
    return tgz([("debian-binary", b"2.0\n"), ("control.tar.gz", tgz([("control", control)])),
                ("data.tar.gz", tgz(files))])


def _opkg_index(rows: list[tuple[str, str, str, str, bytes]]) -> bytes:
    text = "".join(f"Package: {n}\nVersion: {v}\nArchitecture: {a}\nFilename: {f}\nSize: {len(d)}\n"
                   f"SHA256sum: {hashlib.sha256(d).hexdigest()}\n\n" for n, v, a, f, d in rows)
    return gzip.compress(text.encode())


def test_raspbian_reads_one_suite_of_every_component(tmp_path: Path, monkeypatch):
    monkeypatch.setitem(dp.MIRRORS, "raspbian", {"base": RASPBIAN})
    monkeypatch.setitem(dp.POPCON, "raspbian", "https://mirror.test/popcon/by_inst.gz")
    debs = {c: make_deb(f"acme-{c}", "1.0+rpi1", f"acme-{c}", [(f"/usr/bin/acme-{c}", _elf(bytes([i + 1]) * 20))],
                        arch="armhf") for i, c in enumerate(("main", "rpi"))}
    urls = {"https://mirror.test/popcon/by_inst.gz": _popcon(tmp_path, ["acme-main", "acme-rpi"])}
    sha_lines = ""
    for c, deb in debs.items():
        fn = f"pool/{c}/a/acme-{c}/acme-{c}_1.0+rpi1_armhf.deb"
        idx = gzip.compress(packages_entry(f"acme-{c}", "1.0+rpi1", f"acme-{c}", fn, deb, arch="armhf").encode())
        urls[f"{RASPBIAN}/dists/bookworm/{c}/binary-armhf/Packages.gz"] = idx
        urls[f"{RASPBIAN}/{fn}"] = deb
        sha_lines += f" {hashlib.sha256(idx).hexdigest()} {len(idx)} {c}/binary-armhf/Packages.gz\n"
    urls[f"{RASPBIAN}/dists/bookworm/InRelease"] = clearsigned(f"Suite: bookworm\nSHA256:\n{sha_lines}".encode())
    cfg = dp.Config(distro="raspbian", release="bookworm", arch="armhf", budget=0, state_dir=tmp_path / "s",
                    output=tmp_path / "r.kb", workers=1)
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.done_now == 2
    from firmbom.knowledge import packs
    assert packs.read_pack(cfg.output)["distribution"] == {"namespace": "raspbian", "release": "bookworm",
                                                           "version": "12", "arch": "armhf"}


def test_arch_all_reads_the_architecture_independent_packages_once(tmp_path: Path, monkeypatch):
    base = "https://mirror.test/debian"
    monkeypatch.setitem(dp.MIRRORS, "debian", {"base": base, "security": base + "-security"})
    monkeypatch.setitem(dp.POPCON, "debian", "https://mirror.test/popcon/by_inst.gz")
    script = b"#!/usr/bin/perl\n" + b"print 'acme big module';\n" * 8
    deb_all = make_deb("acme-perl-modules", "1.0-1", "acme-perl", [("/usr/share/perl5/Acme/Big.pm", script)],
                       arch="all")
    deb_arm = make_deb("acme-tool", "1.0-1", "acme-tool", [("/usr/bin/acme-tool", _elf(b"\x09" * 20))], arch="amd64")
    fn_all, fn_arm = "pool/main/a/acme-perl/acme-perl-modules_1.0-1_all.deb", "pool/main/a/acme-tool/acme-tool_1.0-1_amd64.deb"
    idx = gzip.compress((packages_entry("acme-perl-modules", "1.0-1", "acme-perl", fn_all, deb_all, arch="all")
                         + packages_entry("acme-tool", "1.0-1", "acme-tool", fn_arm, deb_arm, arch="amd64")).encode())
    # no binary-all index in this Release: the amd64 index is read for its "all" packages
    rel = clearsigned(f"Suite: acme\nSHA256:\n {hashlib.sha256(idx).hexdigest()} {len(idx)} "
                      f"main/binary-amd64/Packages.gz\n".encode())
    urls = {"https://mirror.test/popcon/by_inst.gz": _popcon(tmp_path, ["acme-perl-modules", "acme-tool"]),
            f"{base}/dists/bookworm/InRelease": rel, f"{base}/dists/bookworm/main/binary-amd64/Packages.gz": idx,
            f"{base}/{fn_all}": deb_all, f"{base}/{fn_arm}": deb_arm}
    cfg = dp.Config(distro="debian", release="bookworm", arch="all", budget=0, state_dir=tmp_path / "s",
                    output=tmp_path / "all.json", workers=1)
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.selected == 1 and rep.done_now == 1
    recs = kf.load(cfg.output)["files"]
    assert [r["name"] for r in recs.values()] == ["acme-perl-modules"]


def test_entware_reads_its_architecture_feed(tmp_path: Path, monkeypatch):
    monkeypatch.setitem(dp.MIRRORS, "entware", {"base": ENTWARE})
    ipk = _ipk("acme-tool", "1.2-1", "mipsel-3.4", [("/opt/bin/acme-tool", _elf(b"\x05" * 20))])
    urls = {f"{ENTWARE}/mipselsf-k3.4/Packages.gz": _opkg_index(
                [("acme-tool", "1.2-1", "mipsel-3.4", "acme-tool_1.2-1_mipsel-3.4.ipk", ipk),
                 ("acme-doc", "1.2-1", "all", "acme-doc_1.2-1_all.ipk", b"x")]),
            f"{ENTWARE}/mipselsf-k3.4/acme-tool_1.2-1_mipsel-3.4.ipk": ipk}
    cfg = dp.Config(distro="entware", release="rolling", arch="mipselsf-k3.4", budget=0, state_dir=tmp_path / "s",
                    output=tmp_path / "e.json", workers=1)
    rep = dp.run(cfg, Mirror(urls), log=lambda m: None)
    assert rep.selected == 1 and rep.done_now == 1
    rec = next(iter(kf.load(cfg.output)["files"].values()))
    assert rec["name"] == "acme-tool" and rec["namespace"] == "entware"


def test_an_openwrt_point_release_can_read_its_target_feed_only(tmp_path: Path, monkeypatch):
    monkeypatch.setitem(dp.MIRRORS, "openwrt", {"base": OPENWRT})
    monkeypatch.setattr(dp, "OPENWRT_HOSTS", (OPENWRT,))
    ipk = _ipk("kmod-acme", "6.6.1-r1", "mips_24kc", [("/lib/modules/6.6.1/acme.ko", _elf(b"\x07" * 20))])
    tgt = "releases/24.10.8/targets/ath79/generic/packages"
    m = Mirror({f"{OPENWRT}/{tgt}/Packages.gz": _opkg_index(
                    [("kmod-acme", "6.6.1-r1", "mips_24kc", "kmod-acme_6.6.1-r1_mips_24kc.ipk", ipk)]),
                f"{OPENWRT}/{tgt}/kmod-acme_6.6.1-r1_mips_24kc.ipk": ipk})
    cfg = dp.Config(distro="openwrt", release="24.10.8", arch="mips_24kc", budget=0, state_dir=tmp_path / "s",
                    output=tmp_path / "o.json", workers=1, target="ath79/generic", feeds=())
    rep = dp.run(cfg, m, log=lambda s: None)
    assert rep.done_now == 1
    assert not [u for u in m.asked if "/packages/mips_24kc/" in u]  # no rolling branch feed was asked for
