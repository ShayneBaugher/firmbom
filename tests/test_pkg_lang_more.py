"""Ruby gems, Composer, NuGet deps.json, npm lockfiles, pkg-config and LuaRocks sightings in a tar rootfs."""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from firmbom.scan import scan


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))


GEMSPEC = b"""Gem::Specification.new do |s|
  s.name = "rake"
  s.version = "13.0.6"
  s.licenses = ["MIT"]
end
"""

COMPOSER = json.dumps({
    "packages": [{"name": "monolog/monolog", "version": "v2.9.1", "license": ["MIT"]}],
}).encode()

DEPS = json.dumps({
    "libraries": {
        "Newtonsoft.Json/13.0.1": {"type": "package"},
        "App/1.0.0": {"type": "project"},
    },
}).encode()

LOCK = json.dumps({
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/shared": {"version": "4.0.0", "license": "MIT"},
        "node_modules/@scope/thing": {"version": "2.0.0", "license": "ISC"},
        "node_modules/left-pad": {"version": "1.3.0"},
    },
}).encode()

PC = b"Name: libfoo\nDescription: Foo library\nVersion: 1.2.3\nprefix=/usr\nlibdir=${prefix}/lib\nLibs: -L${libdir} -lfoo\n"

ROCKSPEC = b'package = "lua-cjson"\nversion = "2.1.0-1"\n'


def _image(tmp_path: Path) -> Path:
    files = {
        "/usr/lib/ruby/gems/3.1.0/specifications/rake-13.0.6.gemspec": GEMSPEC,
        "/usr/lib/ruby/gems/3.1.0/specifications/broken-0.1.gemspec": b"\x00\xff ((( not ruby \x00",
        "/var/www/app/vendor/composer/installed.json": COMPOSER,
        "/opt/app/App.deps.json": DEPS,
        "/opt/app/bad.deps.json": b"{not json",
        "/srv/app/package-lock.json": LOCK,
        "/srv/app/node_modules/shared/package.json": b'{"name": "shared", "version": "4.0.0", "license": "MIT"}',
        "/usr/lib/pkgconfig/libfoo.pc": PC,
        "/usr/lib/pkgconfig/gio-2.0.pc": b"ver=2.78.6\nName: GIO\nVersion: ${ver}\nLibs: -lgio-2.0\n",
        # owned by an installed package: build metadata of that package, not a component of its own
        "/usr/lib/pkgconfig/gobject-2.0.pc": b"Name: GObject\nVersion: 2.78.6\n",
        "/usr/lib/opkg/status": b"Package: glib-2.0-dev\nVersion: 2.78.6-r0\nStatus: install ok installed\n"
                                b"Architecture: cortexa7hf\n\n",
        "/usr/lib/opkg/info/glib-2.0-dev.list": b"/usr/lib/pkgconfig/gobject-2.0.pc\n",
        "/usr/lib/luarocks/rocks-5.1/lpeg/1.0.2-1/rock_manifest": b"return {}\n",
        "/root/luarocks/lua-cjson-2.1.0-1.rockspec": ROCKSPEC,
    }
    img = tmp_path / "rootfs.tar"
    _tar(img, files)
    return img


def _purls(res) -> list[str]:
    return [c.purl or "" for c in res.components]


def test_each_ecosystem_is_reported(tmp_path: Path):
    res = scan(_image(tmp_path), tmp_path / "w", isolate=False)
    comps = {(c.name, c.version): c for c in res.components}
    purls = _purls(res)

    def has(name: str, version: str, prefix: str) -> None:
        c = comps.get((name, version))
        assert c is not None, f"missing {name} {version}; have {sorted(map(str, comps))}"
        assert c.purl is not None and c.purl.startswith(prefix), (c.purl, prefix)

    has("rake", "13.0.6", "pkg:gem/rake@13.0.6")
    assert "MIT" in comps[("rake", "13.0.6")].licenses
    has("monolog/monolog", "2.9.1", "pkg:composer/monolog/monolog@2.9.1")
    has("Newtonsoft.Json", "13.0.1", "pkg:nuget/Newtonsoft.Json@13.0.1")
    has("@scope/thing", "2.0.0", "pkg:npm/%40scope/thing@2.0.0")
    has("left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0")
    has("libfoo", "1.2.3", "pkg:generic/libfoo@1.2.3")
    has("gio-2.0", "2.78.6", "pkg:generic/gio-2.0@2.78.6")  # module name; ${ver} resolved
    assert comps[("gio-2.0", "2.78.6")].properties["firmbom:pkg_config_name"] == "GIO"
    assert not any(n in ("GObject", "gobject-2.0") for n, _ in comps), sorted(comps)
    assert ("glib-2.0-dev", "2.78.6-r0") in comps
    has("lpeg", "1.0.2-1", "pkg:luarocks/lpeg@1.0.2-1")
    has("lua-cjson", "2.1.0-1", "pkg:luarocks/lua-cjson@2.1.0-1")

    # project entries of deps.json are the application itself, not a package
    assert not any(c.name == "App" for c in res.components)
    assert any("pkg:composer/" in p and "monolog" in p for p in purls)


def test_python_egg_info_forms(tmp_path: Path):
    sp = "/usr/lib/python3.11/site-packages"
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/hostname": b"x\n",
        # distutils/setuptools: a single PKG-INFO file; licence only in a trove classifier
        "/usr/lib/python3/dist-packages/six.py": b"# six\n",
        # dist-info without RECORD: top_level.txt names the import package
        sp + "/PyYAML-6.0.1.dist-info/METADATA": b"Metadata-Version: 2.1\nName: PyYAML\nVersion: 6.0.1\nLicense: MIT\n",
        sp + "/PyYAML-6.0.1.dist-info/top_level.txt": b"_yaml\nyaml\n",
        sp + "/yaml/__init__.py": b"",
        sp + "/yaml/_yaml.cpython-311-arm-linux-gnueabihf.so": b"\x7fELF" + b"\0" * 60,
        "/usr/lib/python3/dist-packages/six-1.16.0.egg-info":
            b"Metadata-Version: 1.2\nName: six\nVersion: 1.16.0\nLicense: UNKNOWN\n"
            b"Classifier: Programming Language :: Python :: 3\nClassifier: License :: OSI Approved :: MIT License\n",
        # pip egg-info directory with installed-files.txt
        sp + "/foo-2.0-py3.11.egg-info/PKG-INFO": b"Metadata-Version: 2.1\nName: foo\nVersion: 2.0\n"
                                                   b"Classifier: License :: OSI Approved :: Apache Software License\n",
        sp + "/foo-2.0-py3.11.egg-info/installed-files.txt": b"../foo/__init__.py\n../foo/core.py\nPKG-INFO\n",
        sp + "/foo/__init__.py": b"",
        sp + "/foo/core.py": b"x = 1\n",
    })
    by = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    assert by["six"].version == "1.16.0" and by["six"].licenses == ["MIT"]
    assert any(f.endswith("/dist-packages/six.py") for f in by["six"].files)  # import name = project name
    assert by["six"].purl == "pkg:pypi/six@1.16.0"
    assert any(f.endswith("/yaml/_yaml.cpython-311-arm-linux-gnueabihf.so") for f in by["PyYAML"].files)
    foo = by["foo"]
    assert foo.licenses == ["Apache-2.0"]
    assert any(f.endswith("/foo/core.py") for f in foo.files), foo.files


def test_npm_packages_own_their_directory(tmp_path: Path):
    nm = "/usr/lib/node_modules/app/node_modules"
    img = tmp_path / "rootfs.tar"
    _tar(img, {
        "/etc/hostname": b"x\n",
        nm + "/socketcan/package.json": b'{"name": "socketcan", "version": "3.0.0", "license": "MIT"}',
        nm + "/socketcan/build/Release/can_signals.node": b"\x7fELF\x01\x01\x01" + b"\0" * 9 + b"\x03\x00\x28\x00"
                                                          + b"\0" * 200,
        nm + "/socketcan/node_modules/nan/package.json": b'{"name": "nan", "version": "2.17.0", "license": "MIT"}',
        nm + "/socketcan/node_modules/nan/nan.h": b"// nan\n",
        nm + "/@serialport/bindings/package.json": b'{"name": "@serialport/bindings", "version": "9.2.0"}',
        nm + "/@serialport/bindings/prebuilds/linux-arm/node.napi.node": b"\x7fELF" + b"\0" * 60,
        # entry-point stubs inside a package are not packages
        nm + "/socketcan/operators/package.json": b'{"name": "socketcan/operators", "main": "../index.js"}',
        nm + "/@serialport/bindings/lib/package.json": b'{"name": "bindings-lib", "version": "9.2.0"}',
    })
    by = {c.name: c for c in scan(img, tmp_path / "w", isolate=False).components}
    assert "socketcan/operators" not in by and "bindings-lib" not in by
    sc = by["socketcan"]
    assert any(f.endswith("/socketcan/build/Release/can_signals.node") for f in sc.files)
    assert not any("/nan/" in f for f in sc.files)  # the nested package keeps its own files
    assert any(f.endswith("/nan/nan.h") for f in by["nan"].files)
    assert any(f.endswith("/prebuilds/linux-arm/node.napi.node") for f in by["@serialport/bindings"].files)


def test_npm_pack_tarball_is_a_package(tmp_path: Path):
    import gzip
    import io
    import tarfile
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for name, data in (("package/package.json", b'{"name": "@acme/nmea-plugin", "version": "1.2.2"}'),
                           ("package/index.js", b"module.exports = 1;\n" * 40)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    nm = "/usr/lib/node_modules/app/node_modules/@acme/nmea-plugin"
    img = tmp_path / "rootfs.tar"
    _tar(img, {nm + "/package.json": b'{"name": "@acme/nmea-plugin", "version": "2.0.0"}',
               nm + "/acme-nmea-plugin-1.2.2.tgz": gzip.compress(raw.getvalue(), mtime=0)})
    comps = scan(img, tmp_path / "w", isolate=False).components
    got = {(c.name, c.version) for c in comps}
    assert {("@acme/nmea-plugin", "2.0.0"), ("@acme/nmea-plugin", "1.2.2")} <= got, got
    old = next(c for c in comps if c.version == "1.2.2")
    assert any(f.endswith("/package/index.js") for f in old.files)  # the tarball package owns its contents
    new = next(c for c in comps if c.version == "2.0.0")
    assert not any("/package/" in f for f in new.files)


def test_npm_lock_entry_with_package_json_reported_once(tmp_path: Path):
    res = scan(_image(tmp_path), tmp_path / "w", isolate=False)
    matches = [c for c in res.components if c.name == "shared" and c.version == "4.0.0"]
    assert len(matches) == 1, [(c.name, c.version, c.purl) for c in matches]


def test_pkg_config_module_owns_its_own_libraries(tmp_path: Path):
    from test_build_paths import _elf
    pc = (b"prefix=/usr\nexec_prefix=${prefix}\nlibdir=${exec_prefix}/lib\nName: libacmex\nVersion: 4.4.38\n"
          b"Libs: -L${libdir} -lacmex -lm -lacmezip\n")
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/pkgconfig/libacmex.pc": pc,
               "/usr/lib/libacmex.so.1.1.0": _elf(b"acme extended helper"),
               "/usr/lib/libacmex.a": b"!<arch>\n",
               "/usr/lib/libacmezip.so.1": _elf(b"acme zip helper"),
               "/usr/lib/libm.so.6": _elf(b"math helper")})
    res = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in res.components if c.name == "libacmex")
    assert c.version == "4.4.38"
    assert any(f.endswith("/usr/lib/libacmex.so.1.1.0") for f in c.files), c.files
    # what the module links with is another project's (libm), or not named by the module (libacmezip)
    assert not any(f.endswith(("/libm.so.6", "/libacmezip.so.1")) for f in c.files), c.files

def test_a_pkg_config_module_whose_header_names_its_project_is_that_projects(tmp_path: Path):
    """systemd's udev.pc (Fedora 40): "This file is part of systemd.", Name udev, Version 255 -- systemd 255,
    not a release 255 of udev. A header naming a phrase, not one project, names nothing."""
    udev = (b"#  SPDX-License-Identifier: LGPL-2.1-or-later\n#\n#  This file is part of systemd.\n#\n"
            b"Name: udev\nDescription: udev\nVersion: 255\n\nudev_dir=/usr/lib/udev\n")
    gnu = b"# This file is part of the GNU Acme Library.\nName: acmeglue\nVersion: 2.1\n"
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/share/pkgconfig/udev.pc": udev, "/usr/lib/pkgconfig/acmeglue.pc": gnu})
    res = scan(img, tmp_path / "w", isolate=False)
    got = {(c.name, c.version) for c in res.components}
    assert ("systemd", "255") in got and not any(n == "udev" for n, _ in got), got
    assert ("acmeglue", "2.1") in got, got


@pytest.mark.parametrize("path, project", [
    # Fedora 40 files the A bench found unowned and named after themselves
    ("/usr/lib64/gconv/ANSI_X3.110.so", "glibc"),  # a gconv module named with a dot
    ("/usr/lib64/gconv/T.61.so", "glibc"),
    ("/usr/lib64/liblber.so.2.0.200", "openldap"),
    ("/usr/lib64/libslapi.so.2.0.200", "openldap"),
    ("/usr/lib/x86_64-linux-gnu/liblber-2.5.so.0", "openldap"),
    ("/usr/lib64/bfd-plugins/libdep.so", "binutils"),
    ("/usr/libexec/gcc/x86_64-redhat-linux/14/collect2", "gcc"),
    ("/usr/libexec/gcc/x86_64-redhat-linux/14/liblto_plugin.so", "gcc"),
    ("/usr/lib/gcc/x86_64-redhat-linux/14/libhwasan_preinit.o", "gcc"),
    ("/usr/lib/gcc/x86_64-linux-gnu/12/lto1", "gcc"),
])
def test_a_projects_member_files_name_the_project(path: str, project: str):
    from firmbom.analyze.rules.index import load_database
    parts = path.split("/")
    hits = {s.name for s in load_database().signatures.values()
            if any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in s.members)}
    assert hits == {project}, hits
