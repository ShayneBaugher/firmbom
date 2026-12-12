"""OpenWrt distribution file lists: pack build, release detection, path lookup and its guards.

Synthetic packages only (Acme names). The pack is built with a stub fetcher, so no network is used.
"""

from __future__ import annotations

import gzip
import importlib.util
import io
import lzma
import tarfile
from pathlib import Path

import pytest

from firmbom.analyze import openwrt_index as owi
from firmbom.model import Candidate, Evidence
from firmbom.scan import scan

_TOOL = Path(__file__).resolve().parents[1] / "tools" / "build_openwrt_index.py"
_spec = importlib.util.spec_from_file_location("build_openwrt_index", _TOOL)
bo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bo)

REL, ARCH, TARGET = "23.05.5", "x86_64", "x86/64"
ACME_VERSION = "2022-02-21-b32a0e17-1"
ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x02\x00\x3e\x00" + b"\0" * 600 + b"acme payload\0" + b"\0" * 64
D = bo.sha256_hex(ELF)[:32]  # the pack's digest of ELF


def _tar_gz(files: dict[str, bytes]) -> bytes:
    """A gzip tar with a fixed gzip header time: two builds of the same stub world give the same bytes (the default
    header holds the current time, so builds a second apart differed)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
    # a fixed gzip timestamp: the same payload gives the same bytes (and index digests) in any second
    return gzip.compress(buf.getvalue(), mtime=0)


def make_ipk(payload: dict[str, bytes]) -> bytes:
    """An OpenWrt-style .ipk: a gzip tar holding data.tar.gz (the payload) and debian-binary."""
    data_tar = _tar_gz({"./" + k.lstrip("/"): v for k, v in payload.items()})
    return _tar_gz({"./debian-binary": b"2.0\n", "./data.tar.gz": data_tar})


def index_text(records: list[tuple[str, str, bytes]]) -> str:
    """Packages file lines for (name, version, ipk bytes)."""
    import hashlib
    paras = []
    for name, version, ipk in records:
        fname = f"{name}_{version}_x86_64.ipk"
        paras.append(f"Package: {name}\nVersion: {version}\nSource: {name}\nArchitecture: x86_64\n"
                     f"Filename: {fname}\nSHA256sum: {hashlib.sha256(ipk).hexdigest()}\n")
    return "\n".join(paras)


class StubFetch:
    def __init__(self, files: dict[str, bytes], dirs: dict[str, list[str]] | None = None):
        self.files = files
        self.dirs = dirs or {}
        self.errors: list[str] = []

    def get(self, rel: str, sha256: str | None = None, cache: bool = True, optional: bool = False) -> bytes | None:
        return self.files.get(rel)

    def get_text(self, rel: str, optional: bool = False) -> str | None:
        data = self.files.get(rel)
        return data.decode() if data is not None else None

    def subdirs(self, rel: str) -> list[str]:
        return self.dirs.get(rel, [])


def stub_world() -> tuple[StubFetch, dict[str, bytes]]:
    acme = make_ipk({"/usr/bin/acme-tool": ELF, "/usr/share/acme/readme.txt": b"not code\n"})
    lib = make_ipk({"/usr/lib/libacme.so.1": ELF})
    kmod = make_ipk({"/lib/modules/5.15.167/acme-dummy.ko": ELF + b"intree=Y\0"})  # in-tree: the kernel's
    ext = make_ipk({"/lib/modules/5.15.167/acme-ext.ko": ELF})  # out-of-tree: its own package
    base = f"{REL}/packages/{ARCH}/base/Packages.gz"
    tgt = f"{REL}/targets/x86/64/kmods/5.15.167-1-abc/Packages.gz"
    files = {
        base: gzip.compress(index_text([("acme-tool", ACME_VERSION, acme), ("libacme", "1.2-1", lib)]).encode(), mtime=0),
        tgt: gzip.compress(index_text([("kmod-acme-dummy", "5.15.167-1", kmod),
                                       ("kmod-acme-ext", "2.1-1", ext)]).encode(), mtime=0),
    }
    ipks = {
        f"{REL}/packages/{ARCH}/base/acme-tool_{ACME_VERSION}_x86_64.ipk": acme,
        f"{REL}/packages/{ARCH}/base/libacme_1.2-1_x86_64.ipk": lib,
        f"{REL}/targets/x86/64/kmods/5.15.167-1-abc/kmod-acme-dummy_5.15.167-1_x86_64.ipk": kmod,
        f"{REL}/targets/x86/64/kmods/5.15.167-1-abc/kmod-acme-ext_2.1-1_x86_64.ipk": ext,
    }
    return StubFetch(files, {f"{REL}/targets/x86/64/kmods": ["5.15.167-1-abc"]}), ipks


def build_stub_pack(tmp: Path) -> dict:
    fetch, ipks = stub_world()
    b = bo.Builder(tmp / "cache", jobs=2, fetcher=fetch, ipk_loader=lambda rec, rel: ipks.get(rel))
    b.build_arch(REL, ARCH)
    b.build_target(REL, "x86", "64")
    return b.document()


def write_pack(doc: dict, path: Path) -> Path:
    path.write_bytes(lzma.compress(bo.canonical_json(doc), format=lzma.FORMAT_XZ))
    return path


# --- pipeline ------------------------------------------------------------------------------------------------


def test_ipk_lists_only_elf_payload_files(tmp_path: Path):
    ipk = make_ipk({"/usr/bin/acme-tool": ELF, "/etc/acme.conf": b"x=1\n", "/usr/lib/libacme.so.1": ELF})
    assert bo.ipk_elf_paths(ipk) == ["/usr/bin/acme-tool", "/usr/lib/libacme.so.1"]


def test_pack_is_deterministic(tmp_path: Path):
    a = build_stub_pack(tmp_path / "a")
    b = build_stub_pack(tmp_path / "b")
    assert a["pack_sha256"] == b["pack_sha256"]
    assert bo.canonical_json(a) == bo.canonical_json(b)
    assert a["packs"][f"{REL}|{ARCH}"]["files"] == {"/usr/bin/acme-tool": [[0, D]], "/usr/lib/libacme.so.1": [[1, D]]}
    # the in-tree kmod (acme-dummy: modinfo intree=Y) is not carried: the kernel identifies it
    assert a["packs"][f"{REL}|{TARGET}"]["files"] == {"/lib/modules/5.15.167/acme-ext.ko": [[0, D]]}
    assert a["packs"][f"{REL}|{ARCH}"]["packages"][0] == ["acme-tool", ACME_VERSION, "acme-tool", "base"]


def test_target_index_repeating_kmods_is_not_ambiguous(tmp_path: Path):
    fetch, ipks = stub_world()
    kmod_index = fetch.files[f"{REL}/targets/x86/64/kmods/5.15.167-1-abc/Packages.gz"]
    # the target's package index lists the same kmod again (as OpenWrt's does)
    fetch.files[f"{REL}/targets/x86/64/packages/Packages.gz"] = kmod_index
    b = bo.Builder(tmp_path / "cache", jobs=2, fetcher=fetch, ipk_loader=lambda rec, rel: ipks.get(rel))
    b.build_target(REL, "x86", "64")
    entry = b.packs[f"{REL}|x86/64"]
    assert entry["files"] == {"/lib/modules/5.15.167/acme-ext.ko": [[0, D]]}
    assert b.report["packs"][f"{REL}|x86/64"]["shared_paths"] == 0


def test_shared_paths_keep_every_package_with_its_digest():
    entry, stats = bo.build_entry([
        ({"name": "acme-a", "Version": "1", "feed": "base"}, [["/usr/bin/x", "aa"], ["/usr/bin/a", "bb"]]),
        ({"name": "acme-b", "Version": "2", "feed": "packages"}, [["/usr/bin/x", "cc"]]),
    ])
    assert entry["files"] == {"/usr/bin/a": [[0, "bb"]], "/usr/bin/x": [[0, "aa"], [1, "cc"]]}
    assert stats["shared_paths"] == 1


def test_a_shared_path_takes_the_package_whose_build_the_file_is(fake_root):
    other = ELF + b"ipv6only\0"
    path = "/usr/sbin/odhcpd"
    pack = {"packs": {f"{REL}|{ARCH}": {
        "packages": [["odhcpd", "2024-05-08-r1", "odhcpd", "base"], ["odhcpd-ipv6only", "2024-05-08-r1", "odhcpd",
                                                                     "base"]],
        "files": {path: [[0, bo.sha256_hex(ELF)[:32]], [1, bo.sha256_hex(other)[:32]]]}}}}
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, path: other})
    assert [c.name for c in owi.candidates(None, [], pack)] == ["odhcpd-ipv6only"]
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, path: b"\x7fELF another build"})
    assert owi.candidates(None, [], pack) == []  # neither build: which variant is unknown


def test_a_later_build_at_a_listed_path_keeps_the_name_not_the_version(fake_root):
    path = "/usr/bin/jsonfilter"
    pack = {"packs": {f"{REL}|{ARCH}": {"packages": [["jsonfilter", "2025-10-04-r1", "jsonfilter", "base"]],
                                        "files": {path: [[0, bo.sha256_hex(ELF)[:32]]]}}}}
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, path: ELF + b"older build\0"})
    (c,) = owi.candidates(None, [], pack)
    assert (c.name, c.version) == ("jsonfilter", None)
    assert c.properties["firmbom:openwrt_index_versions"] == "2025-10-04-r1"


def test_a_listed_build_dated_after_the_image_build_gives_no_version(fake_root):
    # OpenWrt 23.05.5 x86-64 (built 2024-09-23): the release's base feed was rebuilt with jsonfilter
    # 2025-04-18-8a86fb78-1, whose binary is byte-identical to the image's 2024-01-23-594cfa86-1
    import datetime
    stamp = int(datetime.datetime(2024, 9, 23, 12, tzinfo=datetime.timezone.utc).timestamp())
    early = [(f"/usr/bin/t{i}", f"tool{i}", f"2023-0{i + 1}-01-abc{i}-1") for i in range(5)]
    path = "/usr/bin/jsonfilter"
    rows = [[n, v, n, "base"] for _, n, v in early] + [["jsonfilter", "2025-04-18-8a86fb78-1", "jsonfilter", "base"]]
    files = {p: ELF + p.encode() for p, _, _ in early}
    files[path] = ELF
    listed = {p: [[i, bo.sha256_hex(files[p])[:32]]] for i, (p, _, _) in enumerate(early)}
    listed[path] = [[len(early), bo.sha256_hex(ELF)[:32]]]
    pack = {"packs": {f"{REL}|{ARCH}": {"packages": rows, "files": listed}}}

    def got(times):
        root = fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, **files})
        root.times = times
        return {c.name: c.version for c in owi.candidates(None, [], pack)}
    v = got({p: stamp for p in files})
    assert v["jsonfilter"] is None and v["tool0"] == "2023-01-01-abc0-1"
    # no times kept, or one constant older than the packages it holds (Yocto's 2018 default): nothing is dated
    assert got({})["jsonfilter"] == "2025-04-18-8a86fb78-1"
    old = int(datetime.datetime(2018, 3, 9, tzinfo=datetime.timezone.utc).timestamp())
    assert got({p: old for p in files})["jsonfilter"] == "2025-04-18-8a86fb78-1"


def test_a_later_luci_base_build_takes_the_revision_its_version_file_states(fake_root):
    path = "/usr/lib/lua/luci/template/parser.so"
    pack = {"packs": {f"{REL}|{ARCH}": {"packages": [["luci-base", "26.301.70438~aa4865e", "luci", "luci"]],
                                        "files": {path: [[0, bo.sha256_hex(ELF)[:32]]]}}}}
    uc = b"export const revision = '26.205.85413~cac97ed', branch = 'LuCI openwrt-24.10 branch';\n"
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, path: ELF + b"older\0", "/usr/share/ucode/luci/version.uc": uc})
    (c,) = owi.candidates(None, [], pack)
    assert (c.name, c.version) == ("luci-base", "26.205.85413~cac97ed")
    assert "version.uc" in c.properties["firmbom:version_basis"]
    # a revision written without the release the feed appends (19.07: "git-...-786ebc9" vs "git-...-712bc8e-1")
    pack["packs"][f"{REL}|{ARCH}"]["packages"][0][1] = "git-22.115.68448-712bc8e-1"
    lua = b'luciname    = "LuCI openwrt-19.07 branch"\nluciversion = "git-22.099.58928-786ebc9"\n'
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, path: ELF + b"older\0", "/usr/lib/lua/luci/version.lua": lua})
    (c,) = owi.candidates(None, [], pack)
    assert (c.name, c.version) == ("luci-base", None)


def test_luci_files_unchanged_since_an_older_build_do_not_take_the_listed_version(fake_root):
    # OpenWrt 24.10.8 x86-64: the image's LuCI is 26.205.85413~cac97ed; the feed was rebuilt (26.342.72844~3e7785d)
    # and luci-mod-status' ELF file did not change, so its digest is the listed build's
    so, base_so = "/usr/lib/lua/luci/x.so", "/usr/lib/lua/luci/template/parser.so"
    other = ELF + b"base\0"
    pack = {"packs": {f"{REL}|{ARCH}": {
        "packages": [["luci-base", "26.342.72844~3e7785d", "luci", "luci"],
                     ["luci-mod-status", "26.342.72844~3e7785d", "luci", "luci"]],
        "files": {base_so: [[0, bo.sha256_hex(other)[:32]]], so: [[1, bo.sha256_hex(ELF)[:32]]]}}}}
    uc = b"export const revision = '26.205.85413~cac97ed', branch = 'LuCI openwrt-24.10 branch';\n"
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, so: ELF, base_so: other,
               "/usr/share/ucode/luci/version.uc": uc})
    got = {c.name: c.version for c in owi.candidates(None, [], pack)}
    assert got == {"luci-base": "26.205.85413~cac97ed", "luci-mod-status": None}
    # a package whose listed version predates the image's LuCI revision is the release the image built
    pack["packs"][f"{REL}|{ARCH}"]["packages"][1] = ["luci-mod-status", "2023.03.15~9b5b683f-r1", "luci", "luci"]
    got = {c.name: c.version for c in owi.candidates(None, [], pack)}
    assert got == {"luci-base": "26.205.85413~cac97ed", "luci-mod-status": "2023.03.15~9b5b683f-r1"}
    # the same build as the feed's: the listed versions stand
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, so: ELF, base_so: other,
               "/usr/share/ucode/luci/version.uc": uc.replace(b"26.205.85413~cac97ed", b"26.342.72844~3e7785d")})
    got = {c.name: c.version for c in owi.candidates(None, [], pack)}
    assert got == {"luci-base": "26.342.72844~3e7785d", "luci-mod-status": "2023.03.15~9b5b683f-r1"}


# --- release detection and lookup (fake root) ---------------------------------------------------------------


CONT = "/rootfs.tar"  # the container of a scanned image: node paths carry it, root-relative paths do not


class FakeNode:
    def __init__(self, path: str, kind: str = "file", sha256: str | None = None, mtime: int | None = None):
        self.path, self.kind, self.sha256 = path, kind, sha256
        self.meta = {"mtime": mtime} if mtime else {}


class FakeRoot:
    """The subset of FsRoot the lookup uses: paths() (root-relative), lget() and text(). Nodes carry the container
    prefix, as they do in a scan."""

    prefix = ""

    def __init__(self, files: dict[str, bytes]):
        self.files = {("/" + p.lstrip("/")): v for p, v in files.items()}
        self.times: dict[str, int] = {}

    def paths(self):
        return self.files.keys()

    def lget(self, path: str):
        return FakeNode(CONT + path, sha256=bo.sha256_hex(self.files[path]),
                        mtime=self.times.get(path)) if path in self.files else None

    def text(self, path: str, limit: int = 0):
        return self.files[path].decode() if path in self.files else None


OPENWRT_RELEASE = (f"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='{REL}'\nDISTRIB_TARGET='{TARGET}'\n"
                   f"DISTRIB_ARCH='{ARCH}'\n").encode()


@pytest.fixture
def pack(tmp_path: Path) -> dict:
    return build_stub_pack(tmp_path)


@pytest.fixture
def fake_root(monkeypatch):
    holder: dict = {}
    monkeypatch.setattr(owi, "detection_roots", lambda view: holder.get("roots", []))

    def use(files: dict[str, bytes]) -> FakeRoot:
        root = FakeRoot(files)
        holder["roots"] = [root]
        return root
    return use


def test_release_is_detected_only_when_stated(fake_root):
    root = fake_root({"/etc/openwrt_release": OPENWRT_RELEASE})
    assert owi.release_facts(root) == {"release": REL, "arch": ARCH, "target": TARGET}
    assert owi.release_facts(fake_root({"/etc/os-release": b"ID=debian\n"})) is None
    assert owi.release_facts(fake_root({"/etc/openwrt_release": b"DISTRIB_ID='OpenWrt'\n"})) is None


def test_listed_paths_get_the_listed_package_and_version(fake_root, pack):
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE,
               "/usr/bin/acme-tool": ELF, "/usr/lib/libacme.so.1": ELF,
               "/lib/modules/5.15.167/acme-dummy.ko": ELF, "/lib/modules/5.15.167/acme-ext.ko": ELF,
               "/usr/bin/unlisted": ELF})
    from firmbom.model import Candidate
    kernel = Candidate(name="linux_kernel", version="5.15.167", files=[CONT + "/lib/modules/5.15.167/acme-dummy.ko"])
    out = {c.name: c for c in owi.candidates(None, [kernel], pack)}
    tool = out["acme-tool"]
    assert tool.version == ACME_VERSION and tool.purl_type == "opkg" and tool.namespace == "openwrt"
    assert tool.files == [CONT + "/usr/bin/acme-tool"]
    assert tool.properties["firmbom:identity_basis"] == f"distribution file list for OpenWrt {REL} {ARCH}"
    assert tool.evidence[0].confidence < 0.95 and tool.evidence[0].method == "openwrt-index"
    assert out["kmod-acme-ext"].files == [CONT + "/lib/modules/5.15.167/acme-ext.ko"]  # out-of-tree: named
    assert "kmod-acme-dummy" not in out  # in-tree: the kernel's module, identified through the kernel
    assert out["libacme"].version == "1.2-1"
    assert all("/usr/bin/unlisted" not in c.files for c in out.values())


def test_a_kmod_of_the_kernels_version_that_nothing_claims_is_a_kernel_sighting(fake_root):
    # OpenWrt's own kernel packages (button-hotplug) carry the kernel's version; the kernel identification leaves
    # them out (modinfo: not in tree), so the file list reports them as the kernel they were built with
    path = "/lib/modules/5.15.167/button-hotplug.ko"
    pack = {"packs": {f"{REL}|{TARGET}": {"files": {path: 0},
                                          "packages": [["kmod-button-hotplug", "5.15.167-3", "button-hotplug",
                                                        "kmods"]]}}}
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, path: ELF})
    (c,) = owi.candidates(None, [], pack)
    assert (c.name, c.version, c.owns_files) == ("linux_kernel", "5.15.167", False)
    assert c.files == [CONT + path] and c.properties["firmbom:kernel_module"] == "kmod-button-hotplug"


def test_an_architecture_the_pack_lacks_uses_a_sibling_of_the_same_family():
    files = {"/usr/bin/ubus": 0}
    entry = {"files": files, "packages": [["ubus", "2025.10.17~60e04048-r1", "ubus", "base"]]}
    pack = {"packs": {"24.10.8|arm_cortex-a7_neon-vfpv4": entry, "24.10.8|mips_24kc": entry,
                      "24.10.8|armsr/armv7": {"files": {}, "packages": []}}}
    facts = {"release": "24.10.8", "arch": "arm_cortex-a15_neon-vfpv4", "target": "armsr/armv7"}
    assert [k for k, _ in owi._lookup(pack, facts)] == ["24.10.8|armsr/armv7", "24.10.8|arm_cortex-a7_neon-vfpv4"]
    # another family (mipsel against big-endian mips) or another release: nothing
    assert [k for k, _ in owi._lookup(pack, {**facts, "arch": "mipsel_24kc", "target": ""})] == []
    assert owi._lookup(pack, {**facts, "release": "23.05.5", "target": ""}) == []
    # the image's own architecture, when present, is used alone
    pack["packs"]["24.10.8|arm_cortex-a15_neon-vfpv4"] = entry
    assert [k for k, _ in owi._lookup(pack, {**facts, "target": ""})] == ["24.10.8|arm_cortex-a15_neon-vfpv4"]


def test_no_firing_on_a_non_openwrt_image(fake_root, pack):
    fake_root({"/etc/os-release": b"ID=debian\n", "/usr/bin/acme-tool": ELF})
    assert owi.candidates(None, [], pack) == []


def test_owner_left_alone_and_stated_version_never_replaced(fake_root, pack):
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, "/usr/bin/acme-tool": ELF, "/usr/lib/libacme.so.1": ELF})
    owner = Candidate(name="acme-tool", version="9.9-1", purl_type="opkg", files=[CONT + "/usr/bin/acme-tool"],
                      owns_files=True)
    stated = Candidate(name="libacme", version="7.0", purl_type="generic",
                       files=[CONT + "/usr/lib/libacme.so.1"], owns_files=False)
    out = owi.candidates(None, [owner, stated], pack)
    assert out == [], out  # the owner keeps its file; the stated version is not replaced by the list
    assert stated.version == "7.0" and stated.properties["firmbom:openwrt_index_version"] == "1.2-1"
    assert any(e.method == "openwrt-index" for e in stated.evidence)


def test_unversioned_claim_gets_the_listed_version(fake_root, pack):
    fake_root({"/etc/openwrt_release": OPENWRT_RELEASE, "/usr/lib/libacme.so.1": ELF})
    vague = Candidate(name="libacme", version=None, purl_type="generic", files=[CONT + "/usr/lib/libacme.so.1"],
                      owns_files=False, evidence=[Evidence("signature:x", "x", None, None, 0.5)])
    out = owi.candidates(None, [vague], pack)
    assert [c.version for c in out] == ["1.2-1"]


def test_pack_path_from_environment(monkeypatch, tmp_path: Path, pack):
    path = write_pack(pack, tmp_path / "pack.json.xz")
    monkeypatch.setenv(owi.PACK_ENV, str(path))
    owi._load.cache_clear()
    loaded = owi.load()  # the bundled pack, then the one the environment names (later wins)
    assert loaded is not None and loaded["pack_sha256s"][-1] == pack["pack_sha256"]
    assert owi.source_hash(loaded, f"{REL}|{ARCH}") == pack["pack_sha256"]
    monkeypatch.setenv(owi.PACK_ENV, "")
    assert owi.load() is None
    owi._load.cache_clear()


# --- end to end through scan() -----------------------------------------------------------------------------


def _elf_image(tmp_path: Path, with_release: bool) -> Path:
    img = tmp_path / ("openwrt.tar" if with_release else "other.tar")
    files = {"/etc/hostname": b"dev\n", "/usr/bin/acme-tool": ELF}
    if with_release:
        files["/etc/openwrt_release"] = OPENWRT_RELEASE
    else:
        files["/etc/os-release"] = b"ID=debian\nVERSION_ID=12\n"
    with tarfile.open(img, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))
    return img


def test_scan_names_the_package_only_for_a_stated_openwrt_release(monkeypatch, tmp_path: Path, pack):
    path = write_pack(pack, tmp_path / "pack.json.xz")
    monkeypatch.setenv(owi.PACK_ENV, str(path))
    owi._load.cache_clear()
    try:
        res = scan(_elf_image(tmp_path, True), tmp_path / "w1", isolate=False)
        tools = [c for c in res.components if c.name == "acme-tool"]
        assert len(tools) == 1 and tools[0].version == ACME_VERSION, [c.name for c in res.components]
        assert tools[0].purl and tools[0].purl.startswith("pkg:opkg/openwrt/acme-tool@")
        res2 = scan(_elf_image(tmp_path, False), tmp_path / "w2", isolate=False)
        assert not [c for c in res2.components if c.name == "acme-tool" and c.version == ACME_VERSION]
    finally:
        owi._load.cache_clear()
