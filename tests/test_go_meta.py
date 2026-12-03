"""Go build info: replaced modules, (devel) main modules with VCS settings, BoringCrypto."""

from __future__ import annotations

from types import SimpleNamespace

from firmbom.analyze.detectors.binary_meta import detect_go_rust


def _run(buildinfo: dict, strings: tuple[str, ...] = ()):
    node = SimpleNamespace(path="img/usr/bin/agent", fmt="elf")
    view = SimpleNamespace(unique_leaf_files=lambda: {"sha": [node]})
    facts = SimpleNamespace(elf=lambda n: {"go_buildinfo": buildinfo},
                            strings=lambda n: [(i, s) for i, s in enumerate(strings)])
    return {c.properties.get("firmbom:go_module", c.name): c for c in detect_go_rust(view, facts)}


def test_go_buildinfo_nuances():
    got = _run({
        "go_version": "go1.22.4",
        "main": {"path": "example.com/agent", "version": "(devel)"},
        "deps": [
            {"path": "golang.org/x/net", "version": "v0.20.0",
             "replace": {"path": "github.com/acme/net", "version": "v0.20.1-acme.1"}},
            {"path": "github.com/foo/bar", "version": "v1.2.3", "replace": {"path": "../bar"}},
            {"path": "github.com/pkg/errors", "version": "v0.9.1"},
        ],
        "settings": {"vcs": "git", "vcs.revision": "0123456789abcdef", "vcs.time": "2024-05-01T10:00:00Z",
                     "vcs.modified": "true", "GOOS": "linux", "GOARCH": "arm", "GOARM": "7", "CGO_ENABLED": "0",
                     "GOEXPERIMENT": "boringcrypto"},
    })
    main = got["example.com/agent"]
    assert main.version is None and main.owns_files
    assert main.properties["firmbom:vcs_revision"] == "0123456789abcdef"
    assert main.properties["firmbom:vcs_modified"] == "true"
    assert "GOARCH=arm" in main.properties["firmbom:go_build"]
    rep = got["github.com/acme/net"]
    assert (rep.name, rep.version) == ("github.com/acme/net", "v0.20.1-acme.1")
    from firmbom.compose.compose import _Comp, make_purl
    comp = _Comp(key=("", ""), name=rep.name, version=rep.version, type="library", origin="oss", purl_type="golang")
    assert make_purl(comp) == "pkg:golang/github.com/acme/net@v0.20.1-acme.1"
    comp.version = "v2.0.0+incompatible"
    assert make_purl(comp) == "pkg:golang/github.com/acme/net@v2.0.0%2Bincompatible"
    assert rep.properties["firmbom:go_replaces"] == "golang.org/x/net@v0.20.0"
    local = got["github.com/foo/bar"]
    assert local.version is None and local.properties["firmbom:go_replaced_by_local"] == "../bar"
    assert got["github.com/pkg/errors"].version == "v0.9.1"
    assert got["golang-stdlib"].version == "1.22.4"
    assert got["boringssl"].properties["firmbom:fips_module"] == "BoringCrypto"


def test_devel_main_module_takes_the_release_its_build_stamped():
    """-X sets the main module's own version variable: that release. A dependency's variable, or a Go/API
    version variable, says nothing about the program."""
    def main_of(ldflags: str):
        got = _run({"go_version": "go1.21.13", "main": {"path": "github.com/acme/cli", "version": "(devel)"},
                    "deps": [{"path": "github.com/pkg/errors", "version": "v0.9.1"}],
                    "settings": {"-ldflags": ldflags}})
        return got["github.com/acme/cli"].version

    assert main_of('-X "github.com/acme/cli/cli/version.Version=27.3.1" -extldflags -static') == "27.3.1"
    assert main_of("-s -w -X main.version=v0.51.3") == "0.51.3"
    assert main_of("-X github.com/other/lib/version.Version=1.2.3") is None
    assert main_of("-X github.com/acme/cli/version.GoVersion=1.21.13") is None
    assert main_of("-X github.com/acme/cli/v.Version=1.0.0 -X main.version=2.0.0") is None


def test_devel_main_module_takes_its_one_release_string_variable():
    """With -trimpath the build info drops -ldflags; the -X release is still a string variable. Go time
    layouts, linked modules' releases and protocol-version tables are not the program's release."""
    def main_of(strings):
        got = _run({"go_version": "go1.21.13", "main": {"path": "github.com/acme/cli", "version": "(devel)"},
                    "deps": [{"path": "github.com/acme/lib", "version": "v0.54.0"}], "settings": {},
                    "release_strings": strings})
        return got["github.com/acme/cli"].version

    assert main_of(["v1.9.2"]) == "1.9.2"
    assert main_of(["0.10.6", "12.1", "v0.10.6"]) == "0.10.6"
    assert main_of(["0.24.3", "2006.01.02", "2006.1.2"]) == "0.24.3"
    assert main_of(["1.7"]) == "1.7"
    assert main_of(["0.54.0", "1.9.2"]) == "1.9.2"
    assert main_of(["0.1.0", "0.2.0", "1.0.0"]) is None
    assert main_of(["11.0", "12.1"]) is None


def _go_elf(strings: list[bytes], version_in_mod: str = "(devel)") -> bytes:
    import struct
    base = 0x400000
    mod = (b"path\tgithub.com/acme/cli\nmod\tgithub.com/acme/cli\t" + version_in_mod.encode() + b"\t\n")
    modinfo = bytes(16) + mod + bytes(16)
    bi = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16)
    bi += bytes([9]) + b"go1.21.13" + bytes([len(modinfo)]) + modinfo
    rodata = b"".join(strings) + b"cachedirtmpfile"
    shstr = b"\x00.data\x00.shstrtab\x00"
    off_ro = 64 + 56
    off_bi = off_ro + len(rodata)
    off_data = off_bi + len(bi)
    off_data += (-off_data) % 8
    data = b""
    pos = off_ro
    for s in strings:
        data += struct.pack("<QQ", base + pos, len(s)) + struct.pack("<QQ", base + pos, 4096)
        pos += len(s)
    off_shs = off_data + len(data)
    off_sh = off_shs + len(shstr)
    off_sh += (-off_sh) % 8
    size = off_sh + 3 * 64
    ehdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, base, 64, off_sh, 0, 64,
                                                             56, 1, 64, 3, 2)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    body = ehdr + ph + rodata + bi
    body += bytes(off_data - len(body)) + data + shstr
    body += bytes(off_sh - len(body))
    sh = bytes(64)
    sh += struct.pack("<IIQQQQIIQQ", 1, 1, 3, base + off_data, off_data, len(data), 0, 0, 8, 0)
    sh += struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, off_shs, len(shstr), 0, 0, 1, 0)
    return body + sh


def test_go_release_string_headers_are_read_from_initialised_data(tmp_path):
    from firmbom.analyze.elf import elf_facts
    p = tmp_path / "cli"
    p.write_bytes(_go_elf([b"v1.9.2", b"2006.01.02", b"hello"]))
    gb = elf_facts(p)["go_buildinfo"]
    assert gb["main"]["version"] == "(devel)"
    assert gb["release_strings"] == ["2006.01.02", "v1.9.2"]
    p.write_bytes(_go_elf([b"v1.9.2"], version_in_mod="v1.9.2"))
    assert "release_strings" not in elf_facts(p)["go_buildinfo"]

def test_go_release_string_with_a_packaging_revision():
    """A distribution's "-X main.version=$pkgver-$pkgrel" ("3.11.0-5", "3.11.0-r5"): the release without it."""
    def main_of(strings):
        got = _run({"go_version": "go1.21.13", "main": {"path": "github.com/acme/cli", "version": "(devel)"},
                    "deps": [{"path": "github.com/acme/lib", "version": "v0.54.0"}], "settings": {},
                    "release_strings": strings})
        return got["github.com/acme/cli"].version

    assert main_of(["3.11.0-5"]) == "3.11.0"
    assert main_of(["3.11.0-r5"]) == "3.11.0"
    assert main_of(["v1.0.0-rc.1"]) == "1.0.0-rc.1"


def test_go_release_string_header_keeps_its_packaging_revision(tmp_path):
    from firmbom.analyze.elf import elf_facts
    p = tmp_path / "cli"
    p.write_bytes(_go_elf([b"3.11.0-5", b"hello"]))
    assert elf_facts(p)["go_buildinfo"]["release_strings"] == ["3.11.0-5"]

def test_go_release_string_may_be_a_date():
    def main_of(strings):
        got = _run({"go_version": "go1.21.13", "main": {"path": "github.com/acme/cli", "version": "(devel)"},
                    "deps": [{"path": "github.com/acme/lib", "version": "v0.54.0"}], "settings": {},
                    "release_strings": strings})
        return got["github.com/acme/cli"].version

    assert main_of(["20230207"]) == "20230207"
    assert main_of(["20230207", "1.4.2"]) == "1.4.2"
    assert main_of(["20060102"]) is None  # Go's reference-time layout

def test_devel_main_module_takes_its_release_tarball_directory():
    """Built from an unpacked release tarball without VCS data ("(devel)"): the source directory named for the
    module's repository states the release ("/builddir/acmecli-1.2.0/_build-acmecli-xbps/pkg/mod/...", Void's
    xbps-src). A module cache entry ("name@v0.5.0"), another directory's release, or two releases say nothing."""
    def main_of(*strings):
        got = _run({"go_version": "go1.21.13", "main": {"path": "github.com/acme/acmecli/v2", "version": "(devel)"},
                    "deps": [], "settings": {}}, strings)
        return got["github.com/acme/acmecli/v2"].version

    assert main_of("/usr/lib/go/src/regexp/regexp.go", "/builddir/acmecli-1.2.0/_build-acmecli-xbps/pkg/mod/"
                   "github.com/acme/lib@v0.5.0/lib.go") == "1.2.0"
    assert main_of("/builddir/acmecli-1.2.3/pkg/types/types.go") == "1.2.3"
    assert main_of("/builddir/acmecli-xbps/pkg/mod/github.com/acme/acmecli@v0.5.0/x.go") is None
    assert main_of("/builddir/other-1.2.3/pkg/types/types.go") is None
    assert main_of("/builddir/acmecli-1.2.3/a.go", "/builddir/acmecli-1.3.0/b.go") is None

def test_devel_main_module_tarball_named_with_its_owner_and_a_placeholder_variable():
    """A forge tarball "<owner>-<repo>-<release>" ("/builddir/AcmeAuth-pam-helper-0.1.5/"); an unset "0.0.0"
    version variable is no release and does not hide the build directory's."""
    got = _run({"go_version": "go1.21.13", "main": {"path": "github.com/acmeauth/pam-helper", "version": "(devel)"},
                "deps": [], "settings": {}},
               ("/builddir/AcmeAuth-pam-helper-0.1.5/_build-AcmeAuth-pam-helper-xbps/pkg/mod/x.go",))
    assert got["github.com/acmeauth/pam-helper"].version == "0.1.5"
    got = _run({"go_version": "go1.21.13", "main": {"path": "gitlab.com/acme/acmetris", "version": "(devel)"},
                "deps": [], "settings": {}, "release_strings": ["0.0.0"]},
               ("/builddir/acmetris-0.1.8/pkg/event/color.go",))
    assert got["gitlab.com/acme/acmetris"].version == "0.1.8"